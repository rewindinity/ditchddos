//! Signatures of a botnet that keeps every source under the limits: the smallest combination of
//! request features that most of an attack shares and normal traffic almost never has.

use super::{RuleId, WafDecision, WafRequest, WafVerdict};
use crate::config::{DitchConfig, SignatureAction, SignatureMode};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use http::StatusCode;
use serde::Serialize;
use std::collections::HashMap;
use std::hash::Hasher;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

pub const RULE_PREFIX: &str = "auto-signature";
pub const MAX_PER_DOMAIN: usize = 5;
/// An enforced signature ends this long after the attack that produced it.
pub const LINGER_SECS: u64 = 600;
const RESERVOIR: usize = 2_000;
const MIN_INCIDENT_SAMPLES: usize = 200;
const MIN_NORMAL_SAMPLES: usize = 100;
const NORMAL_STRIDE: u64 = 16;
const INCIDENT_STRIDE: u64 = 4;
const MIN_COVERAGE: f64 = 0.8;
const MAX_NORMAL_RATE: f64 = 0.01;
/// Of normal traffic, the share that may run the software a signature names, whatever it asks for.
const MAX_CLIENT_NORMAL_RATE: f64 = 0.25;
/// A part of the attack large enough to be a botnet of its own, when several attack together.
const MIN_FLEET_COVERAGE: f64 = 0.25;
/// Such a part may also be new visitors, so normal traffic must have next to nothing like it.
const MAX_FLEET_NORMAL_RATE: f64 = 0.001;
const MAX_CLEARED_SHARE: f64 = 0.05;
const MIN_CLEARED_FOR_REMOVAL: u64 = 20;
const MAX_LABEL: usize = 160;
/// Features in one signature.
const MAX_COMBINED: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    Ja4,
    UserAgent,
    HeaderOrder,
    Method,
    QueryShape,
    Http2,
}

pub const FEATURES: [Feature; 6] = [
    Feature::Ja4,
    Feature::UserAgent,
    Feature::HeaderOrder,
    Feature::Method,
    Feature::QueryShape,
    Feature::Http2,
];

/// What a client's software decides, as opposed to what it asks for.
const CLIENT_FEATURES: [Feature; 4] = [
    Feature::Ja4,
    Feature::UserAgent,
    Feature::HeaderOrder,
    Feature::Http2,
];

type Vector = [u64; FEATURES.len()];

fn hash(value: &str) -> u64 {
    hash_pieces(std::iter::once(value))
}

/// The hash of the pieces joined together, so that no request pays for joining them.
fn hash_pieces<'a>(pieces: impl Iterator<Item = &'a str>) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for piece in pieces {
        hasher.write(piece.as_bytes());
    }
    hasher.finish()
}

fn bounded(value: &str) -> &str {
    &value[..value.floor_char_boundary(MAX_LABEL)]
}

/// Hands `use_pieces` the text of one feature of a request, in pieces.
fn feature<R>(
    request: &WafRequest<'_>,
    feature: Feature,
    use_pieces: impl FnOnce(&mut dyn Iterator<Item = &str>) -> R,
) -> R {
    let req = request.req;
    let connection = request.ctx.connection();
    match feature {
        Feature::Ja4 => use_pieces(&mut connection.ja4().map(|ja4| ja4.client_stack()).into_iter()),
        Feature::UserAgent => use_pieces(
            &mut req
                .headers()
                .get(http::header::USER_AGENT)
                .and_then(|value| value.to_str().ok())
                .map(bounded)
                .into_iter(),
        ),
        Feature::HeaderOrder => use_pieces(&mut joined(
            req.headers().keys().map(http::HeaderName::as_str),
            ",",
        )),
        Feature::Method => use_pieces(&mut std::iter::once(req.method().as_str())),
        Feature::QueryShape => {
            let mut names: Vec<&str> = req
                .uri()
                .query()
                .unwrap_or_default()
                .split('&')
                .filter_map(|pair| pair.split('=').next())
                .filter(|name| !name.is_empty())
                .collect();
            names.sort_unstable();
            names.dedup();
            use_pieces(&mut joined(names.into_iter(), "&"))
        }
        Feature::Http2 => use_pieces(&mut connection.http2_fingerprint().into_iter()),
    }
}

fn joined<'a>(
    parts: impl Iterator<Item = &'a str>,
    separator: &'a str,
) -> impl Iterator<Item = &'a str> {
    parts
        .enumerate()
        .flat_map(move |(index, part)| [if index == 0 { "" } else { separator }, part])
}

fn vector(request: &WafRequest<'_>) -> Vector {
    FEATURES.map(|each| feature(request, each, |pieces| hash_pieces(pieces)))
}

/// The start of a feature's text, for showing it. The rest is the client's to choose, so keeping
/// it would let a flood fill the memory.
fn label(request: &WafRequest<'_>, each: Feature) -> String {
    feature(request, each, |pieces| {
        let mut text = String::new();
        for piece in pieces {
            text.push_str(bounded(piece));
            if text.len() > MAX_LABEL {
                text.truncate(text.floor_char_boundary(MAX_LABEL));
                break;
            }
        }
        text
    })
}

/// The features of one request, each worked out only if a signature asks for it.
struct Features<'a, 'r> {
    request: &'a WafRequest<'r>,
    known: [std::cell::Cell<Option<u64>>; FEATURES.len()],
}

impl<'a, 'r> Features<'a, 'r> {
    fn new(request: &'a WafRequest<'r>, sampled: Option<Vector>) -> Self {
        Self {
            request,
            known: std::array::from_fn(|index| {
                std::cell::Cell::new(sampled.map(|vector| vector[index]))
            }),
        }
    }

    fn get(&self, index: usize) -> u64 {
        self.known[index].get().unwrap_or_else(|| {
            let value = feature(self.request, FEATURES[index], |pieces| hash_pieces(pieces));
            self.known[index].set(Some(value));
            value
        })
    }
}

/// Algorithm R over a fixed capacity, with a cheap generator: the sample needs no strength.
struct Reservoir {
    items: Vec<Vector>,
    seen: u64,
    state: u64,
}

impl Reservoir {
    fn new(seed: u64) -> Self {
        Self {
            items: Vec::new(),
            seen: 0,
            state: seed | 1,
        }
    }

    fn next(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state
    }

    fn add(&mut self, item: Vector) {
        self.seen += 1;
        if self.items.len() < RESERVOIR {
            self.items.push(item);
            return;
        }
        let slot = self.next() % self.seen;
        if let Ok(slot) = usize::try_from(slot)
            && slot < RESERVOIR
        {
            self.items[slot] = item;
        }
    }

    fn clear(&mut self) {
        self.items.clear();
        self.seen = 0;
    }
}

#[derive(Debug, Serialize)]
pub struct Signature {
    pub id: String,
    #[serde(skip)]
    rule: RuleId,
    pub parts: Vec<(Feature, String)>,
    #[serde(skip)]
    keys: Vec<(usize, u64)>,
    /// Of the attack's sampled requests, the share it matched when found.
    pub coverage: f64,
    /// Of the normal sample, the share it matched.
    pub normal_rate: f64,
    pub created: u64,
    pub action: SignatureAction,
    #[serde(serialize_with = "atomic")]
    pub expires: AtomicU64,
    #[serde(serialize_with = "flag")]
    pub enforced: AtomicBool,
    #[serde(serialize_with = "atomic")]
    pub hits: AtomicU64,
    #[serde(serialize_with = "atomic")]
    pub cleared_hits: AtomicU64,
}

fn atomic<S: serde::Serializer>(value: &AtomicU64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(value.load(Ordering::Relaxed))
}

fn flag<S: serde::Serializer>(value: &AtomicBool, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bool(value.load(Ordering::Relaxed))
}

impl Signature {
    fn matches(&self, feature: impl Fn(usize) -> u64) -> bool {
        self.keys.iter().all(|(index, key)| feature(*index) == *key)
    }
}

pub(crate) struct DomainState {
    normal: Mutex<Reservoir>,
    incident: Mutex<Reservoir>,
    /// A few texts per feature value, for showing a signature.
    labels: Mutex<HashMap<(usize, u64), String>>,
    seen: AtomicU64,
    hot: AtomicBool,
    /// Requests with a clearance since the signatures were made, against which cleared hits count.
    cleared: AtomicU64,
    signatures: ArcSwap<Vec<Arc<Signature>>>,
}

impl DomainState {
    fn new(seed: u64) -> Self {
        Self {
            normal: Mutex::new(Reservoir::new(seed)),
            incident: Mutex::new(Reservoir::new(seed.rotate_left(17))),
            labels: Mutex::default(),
            seen: AtomicU64::new(0),
            hot: AtomicBool::new(false),
            cleared: AtomicU64::new(0),
            signatures: ArcSwap::from_pointee(Vec::new()),
        }
    }
}

/// Every domain's samples and signatures, process-wide like the detector the tick follows.
#[derive(Default)]
pub struct Signatures {
    domains: DashMap<String, Arc<DomainState>>,
}

static SIGNATURES: LazyLock<Signatures> = LazyLock::new(Signatures::default);

#[must_use]
pub fn global() -> &'static Signatures {
    &SIGNATURES
}

/// Feature indices with the value each must hold, the share of the attack they cover and the
/// share of normal traffic they match.
pub type Found = (Vec<(usize, u64)>, f64, f64);

/// The smallest combination of features whose most common value covers at least 80 % of the
/// attack and at most 1 % of normal traffic. The part of it that the client's software decides must
/// itself be uncommon: by method or query alone, an attacker could choose which visitors are
/// stopped, such as everyone who sends a form. Without one, the attack may come from several
/// botnets: then one that covers a quarter of it by the client's software alone and is all but
/// absent from normal traffic. A crowd on one new page shares no such thing. The next search
/// leaves out what it matches and finds the next.
#[must_use]
pub fn find(incident: &[Vector], normal: &[Vector]) -> Option<Found> {
    search(incident, normal, MIN_COVERAGE, MAX_NORMAL_RATE, |combo| {
        combo.iter().any(|index| is_client_feature(*index))
    })
    .or_else(|| {
        search(
            incident,
            normal,
            MIN_FLEET_COVERAGE,
            MAX_FLEET_NORMAL_RATE,
            |combo| combo.iter().all(|index| is_client_feature(*index)),
        )
    })
}

fn is_client_feature(index: usize) -> bool {
    CLIENT_FEATURES.contains(&FEATURES[index])
}

fn search(
    incident: &[Vector],
    normal: &[Vector],
    min_coverage: f64,
    max_normal_rate: f64,
    allowed: impl Fn(&[usize]) -> bool,
) -> Option<Found> {
    if incident.len() < MIN_INCIDENT_SAMPLES || normal.len() < MIN_NORMAL_SAMPLES {
        return None;
    }
    let combos: Vec<Vec<usize>> = (1..=MAX_COMBINED)
        .flat_map(|size| combinations(FEATURES.len(), size))
        .filter(|combo| allowed(combo))
        .collect();
    let mut best: Option<Found> = None;
    for combo in combos {
        if best
            .as_ref()
            .is_some_and(|(keys, _, _)| keys.len() < combo.len())
        {
            break;
        }
        let mut counts: HashMap<[u64; MAX_COMBINED], usize> = HashMap::new();
        for item in incident {
            let mut values = [0; MAX_COMBINED];
            for (value, index) in values.iter_mut().zip(&combo) {
                *value = item[*index];
            }
            *counts.entry(values).or_default() += 1;
        }
        let Some((values, count)) = counts.into_iter().max_by_key(|(_, count)| *count) else {
            continue;
        };
        #[allow(clippy::cast_precision_loss)]
        let coverage = count as f64 / incident.len() as f64;
        if coverage < min_coverage {
            continue;
        }
        let keys: Vec<(usize, u64)> = combo.iter().copied().zip(values).collect();
        let in_normal = normal
            .iter()
            .filter(|item| keys.iter().all(|(index, key)| item[*index] == *key))
            .count();
        #[allow(clippy::cast_precision_loss)]
        let normal_rate = in_normal as f64 / normal.len() as f64;
        if normal_rate > max_normal_rate {
            continue;
        }
        let same_client = normal
            .iter()
            .filter(|item| {
                keys.iter()
                    .filter(|(index, _)| is_client_feature(*index))
                    .all(|(index, key)| item[*index] == *key)
            })
            .count();
        #[allow(clippy::cast_precision_loss)]
        if same_client as f64 / normal.len() as f64 > MAX_CLIENT_NORMAL_RATE {
            continue;
        }
        if best.as_ref().is_none_or(|(_, cover, _)| coverage > *cover) {
            best = Some((keys, coverage, normal_rate));
        }
    }
    best
}

fn combinations(n: usize, size: usize) -> Vec<Vec<usize>> {
    if size == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for first in 0..n {
        for mut rest in combinations(n, size - 1) {
            if rest.first().is_none_or(|next| *next > first) {
                rest.insert(0, first);
                out.push(rest);
            }
        }
    }
    out
}

/// A domain's signatures as the panel shows them.
#[derive(Debug, Serialize)]
pub struct DomainSignatures {
    pub domain: String,
    pub attacking: bool,
    pub signatures: Vec<serde_json::Value>,
}

impl Signatures {
    fn state(&self, domain: &str) -> Arc<DomainState> {
        if let Some(state) = self.domains.get(domain) {
            return Arc::clone(&state);
        }
        let seed = hash(domain) ^ crate::challenge::unix_now();
        Arc::clone(
            &self
                .domains
                .entry(domain.to_owned())
                .or_insert_with(|| Arc::new(DomainState::new(seed))),
        )
    }

    /// Returns the request's vector when it was sampled.
    fn sample(state: &DomainState, request: &WafRequest<'_>) -> Option<Vector> {
        let hot = state.hot.load(Ordering::Relaxed);
        let stride = if hot { INCIDENT_STRIDE } else { NORMAL_STRIDE };
        if !state
            .seen
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(stride)
        {
            return None;
        }
        let reservoir = if hot { &state.incident } else { &state.normal };
        let Ok(mut reservoir) = reservoir.try_lock() else {
            return None;
        };
        let item = vector(request);
        reservoir.add(item);
        drop(reservoir);
        if hot && let Ok(mut labels) = state.labels.try_lock() {
            if labels.len() > 4 * RESERVOIR {
                labels.clear();
            }
            for (index, each) in FEATURES.into_iter().enumerate() {
                labels
                    .entry((index, item[index]))
                    .or_insert_with(|| label(request, each));
            }
        }
        Some(item)
    }

    /// Samples the request, then stops it if an enforced signature matches and the client holds
    /// no clearance. A match from a cleared client counts against the signature instead.
    pub fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        let domain = request.ctx.domain()?;
        if domain.waf.auto_signatures.mode == SignatureMode::Off
            || request.ctx.client().is_trusted_proxy
        {
            return None;
        }
        let state = request
            .ctx
            .domain_runtime()?
            .signatures(|| self.state(&domain.domain));
        let counted = !request.ctx.is_dry_run();
        let sampled = counted.then(|| Self::sample(state, request)).flatten();
        // As with the other guards that act on a guess: these addresses stand for many clients or
        // are vouched for.
        if super::adaptive::is_exempt(request) {
            return None;
        }
        let signatures = state.signatures.load();
        let enforced = |signature: &&Arc<Signature>| signature.enforced.load(Ordering::Relaxed);
        if !signatures.iter().any(|signature| enforced(&signature)) {
            return None;
        }
        // An API client cannot solve a challenge, so none is asked of it.
        let is_api = std::cell::LazyCell::new(|| {
            request
                .policy
                .is_some_and(|policy| policy.under_attack.is_api_path(request))
        });
        let features = Features::new(request, sampled);
        let cleared = request.clearance.passes_since(
            request.req.headers(),
            request.ctx,
            None,
            &|_| false,
            None,
        );
        if cleared && counted {
            state.cleared.fetch_add(1, Ordering::Relaxed);
        }
        let signature = signatures
            .iter()
            .filter(enforced)
            .filter(|signature| signature.matches(|index| features.get(index)))
            .find(|signature| signature.action != SignatureAction::Challenge || !*is_api)?;
        if cleared {
            if counted {
                signature.cleared_hits.fetch_add(1, Ordering::Relaxed);
            }
            return None;
        }
        if counted {
            signature.hits.fetch_add(1, Ordering::Relaxed);
        }
        Some(WafDecision::new(
            &signature.rule,
            match signature.action {
                SignatureAction::Challenge => WafVerdict::Challenge(None),
                SignatureAction::Drop => WafVerdict::Drop {
                    status: StatusCode::FORBIDDEN,
                },
            },
        ))
    }

    /// Once a second or so: follows which domains are under attack, looks for a signature in each,
    /// extends the live ones, and removes the expired and those that hit cleared clients.
    pub fn tick(&self, config: &DitchConfig, attacked: &[String], now: u64) -> Vec<Arc<Signature>> {
        let mut found = Vec::new();
        for domain in &config.domains {
            let settings = domain.waf.auto_signatures;
            let name = &domain.domain;
            if settings.mode == SignatureMode::Off {
                self.domains.remove(name);
                continue;
            }
            let state = self.state(name);
            let hot = attacked.iter().any(|attacked| attacked == name);
            let was_hot = state.hot.swap(hot, Ordering::Relaxed);
            if hot && !was_hot {
                if let Ok(mut incident) = state.incident.lock() {
                    incident.clear();
                }
                state.cleared.store(0, Ordering::Relaxed);
            }
            if was_hot
                && !hot
                && let Ok(mut labels) = state.labels.lock()
            {
                *labels = HashMap::new();
            }
            let current = state.signatures.load_full();
            let cleared = state.cleared.load(Ordering::Relaxed);
            #[allow(clippy::cast_precision_loss)]
            let mut kept: Vec<Arc<Signature>> = current
                .iter()
                .filter(|signature| {
                    let cleared_hits = signature.cleared_hits.load(Ordering::Relaxed);
                    let harmful = cleared_hits >= MIN_CLEARED_FOR_REMOVAL
                        && cleared_hits as f64 > cleared.max(1) as f64 * MAX_CLEARED_SHARE;
                    if harmful {
                        tracing::warn!(domain = %name, id = %signature.id, cleared_hits, "Removed an attack signature that matched cleared clients");
                    }
                    !harmful && (hot || signature.expires.load(Ordering::Relaxed) > now)
                })
                .cloned()
                .collect();
            if hot {
                for signature in &kept {
                    signature
                        .expires
                        .store(now + LINGER_SECS, Ordering::Relaxed);
                }
                if kept.len() < MAX_PER_DOMAIN
                    && let Some(signature) = Self::analyse(&state, &kept, settings, now)
                {
                    kept.push(Arc::clone(&signature));
                    found.push(signature);
                }
            }
            if kept.len() != current.len() || !found.is_empty() {
                state.signatures.store(Arc::new(kept));
            }
        }
        self.domains
            .retain(|name, _| config.domains.iter().any(|domain| &domain.domain == name));
        found
    }

    fn analyse(
        state: &DomainState,
        existing: &[Arc<Signature>],
        settings: crate::config::AutoSignatureConfig,
        now: u64,
    ) -> Option<Arc<Signature>> {
        let incident = state.incident.lock().ok()?.items.clone();
        let normal = state.normal.lock().ok()?.items.clone();
        // What a live signature already covers needs no second one.
        let incident: Vec<Vector> = incident
            .into_iter()
            .filter(|item| {
                !existing
                    .iter()
                    .any(|signature| signature.matches(|index| item[index]))
            })
            .collect();
        let (keys, coverage, normal_rate) = find(&incident, &normal)?;
        let labels = state.labels.lock().ok()?;
        let parts = keys
            .iter()
            .map(|(index, key)| {
                (
                    FEATURES[*index],
                    labels.get(&(*index, *key)).cloned().unwrap_or_default(),
                )
            })
            .collect();
        drop(labels);
        let id = format!("{:08x}", hash(&format!("{keys:?}")) as u32);
        Some(Arc::new(Signature {
            rule: format!("{RULE_PREFIX}:{id}").into(),
            id,
            parts,
            keys,
            coverage,
            normal_rate,
            created: now,
            action: settings.action,
            expires: AtomicU64::new(now + LINGER_SECS),
            enforced: AtomicBool::new(settings.mode == SignatureMode::Enforce),
            hits: AtomicU64::new(0),
            cleared_hits: AtomicU64::new(0),
        }))
    }

    #[must_use]
    pub fn list(&self) -> Vec<DomainSignatures> {
        let mut out: Vec<DomainSignatures> = self
            .domains
            .iter()
            .map(|entry| DomainSignatures {
                domain: entry.key().clone(),
                attacking: entry.hot.load(Ordering::Relaxed),
                signatures: entry
                    .signatures
                    .load()
                    .iter()
                    .filter_map(|signature| serde_json::to_value(&**signature).ok())
                    .collect(),
            })
            .filter(|domain| domain.attacking || !domain.signatures.is_empty())
            .collect();
        out.sort_by(|a, b| a.domain.cmp(&b.domain));
        out
    }

    /// Turns a suggested signature on. Returns `false` for one that does not exist.
    pub fn enforce(&self, domain: &str, id: &str) -> bool {
        self.domains.get(domain).is_some_and(|state| {
            state
                .signatures
                .load()
                .iter()
                .find(|signature| signature.id == id)
                .is_some_and(|signature| {
                    signature.enforced.store(true, Ordering::Relaxed);
                    true
                })
        })
    }

    pub fn remove(&self, domain: &str, id: &str) -> bool {
        let Some(state) = self.domains.get(domain) else {
            return false;
        };
        let current = state.signatures.load_full();
        let kept: Vec<Arc<Signature>> = current
            .iter()
            .filter(|signature| signature.id != id)
            .cloned()
            .collect();
        let removed = kept.len() != current.len();
        state.signatures.store(Arc::new(kept));
        removed
    }
}

/// Follows the detector's open L7 incidents and announces each signature it finds.
pub fn spawn(
    engine: crate::config::ConfigEngine,
    detector: crate::notify::AttackDetector,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            ticks.tick().await;
            let now = crate::challenge::unix_now();
            let attacked: Vec<String> = detector
                .incidents(now)
                .into_iter()
                .filter(|incident| incident.ended_at.is_none())
                .filter_map(|incident| incident.domain)
                .collect();
            let config = engine.snapshot();
            // The search goes through thousands of samples many times over.
            let search =
                tokio::task::spawn_blocking(move || global().tick(&config, &attacked, now));
            let found = search.await.unwrap_or_else(|err| {
                tracing::error!(%err, "The search for attack signatures failed");
                Vec::new()
            });
            for signature in found {
                let parts: Vec<String> = signature
                    .parts
                    .iter()
                    .map(|(feature, value)| format!("{feature:?}={value}"))
                    .collect();
                tracing::warn!(
                    id = %signature.id,
                    coverage = signature.coverage,
                    normal_rate = signature.normal_rate,
                    enforced = signature.enforced.load(Ordering::Relaxed),
                    parts = ?parts,
                    "Found an attack signature"
                );
                let mut fields = serde_json::Map::new();
                if let Ok(serde_json::Value::Object(map)) = serde_json::to_value(&*signature) {
                    fields = map;
                }
                crate::export::emit(
                    crate::config::ExportEventKind::Incident,
                    crate::config::ExportSeverity::Warning,
                    None,
                    format!("Found attack signature {}", signature.id),
                    fields,
                );
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainConfig;
    use crate::server::handler::empty_response_body;
    use crate::server::metadata::{ConnectionMetadata, RequestContext};
    use crate::waf::RequestPath;

    fn signature(
        id: &str,
        keys: Vec<(usize, u64)>,
        action: SignatureAction,
        on: bool,
    ) -> Arc<Signature> {
        Arc::new(Signature {
            rule: format!("{RULE_PREFIX}:{id}").into(),
            id: id.to_owned(),
            parts: Vec::new(),
            keys,
            coverage: 1.0,
            normal_rate: 0.0,
            created: 0,
            action,
            expires: AtomicU64::new(u64::MAX),
            enforced: AtomicBool::new(on),
            hits: AtomicU64::new(0),
            cleared_hits: AtomicU64::new(0),
        })
    }

    fn run(signatures: &Signatures, method: &str, uri: &str) -> Option<WafDecision> {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
        }))
        .expect("domain config");
        domain.waf.auto_signatures.mode = SignatureMode::Enforce;
        let config = Arc::new(DitchConfig {
            domains: vec![domain],
            ..DitchConfig::default()
        });
        let req = http::Request::builder()
            .method(method)
            .uri(uri)
            .header("user-agent", "bot/1.0")
            .header("accept", "*/*")
            .body(empty_response_body())
            .expect("request");
        let peer = "192.0.2.1:1000".parse().expect("peer");
        let local = "127.0.0.1:443".parse().expect("local");
        let ctx = RequestContext::new(
            Arc::new(ConnectionMetadata::plaintext(peer, local)),
            config,
            "example.com".to_string(),
            Some(0),
        );
        signatures.evaluate(&WafRequest {
            req: &req,
            ctx: &ctx,
            client_ip: peer.ip(),
            ip_sets: None,
            policy: None,
            path: RequestPath::parse(req.uri()),
            clearance: crate::challenge::ClearanceCheck::default(),
            agent: crate::waf::AgentCategories::default(),
        })
    }

    #[test]
    fn the_first_enforced_matching_signature_decides() {
        let signatures = Signatures::default();
        assert!(run(&signatures, "GET", "/").is_none());
        let state = signatures.state("example.com");
        let get = (3, hash("GET"));
        state.signatures.store(Arc::new(vec![
            signature("off", vec![get], SignatureAction::Drop, false),
            signature("post", vec![(3, hash("POST"))], SignatureAction::Drop, true),
            signature(
                "first",
                vec![get, (4, hash("a&b"))],
                SignatureAction::Challenge,
                true,
            ),
            signature("second", vec![get], SignatureAction::Drop, true),
        ]));
        let first = run(&signatures, "GET", "/x?b=1&a=2&a=3").expect("matched");
        assert_eq!(first.rule_id, "auto-signature:first");
        assert_eq!(first.verdict, WafVerdict::Challenge(None));
        let second = run(&signatures, "GET", "/x?c=1").expect("matched");
        assert_eq!(second.rule_id, "auto-signature:second");
        assert_eq!(
            second.verdict,
            WafVerdict::Drop {
                status: StatusCode::FORBIDDEN
            }
        );
        assert!(run(&signatures, "PUT", "/").is_none());
        let hits: Vec<u64> = state
            .signatures
            .load()
            .iter()
            .map(|signature| signature.hits.load(Ordering::Relaxed))
            .collect();
        assert_eq!(hits, [0, 0, 1, 1]);
    }

    #[test]
    fn sampling_while_hot_keeps_each_feature_text() {
        let signatures = Signatures::default();
        let state = signatures.state("example.com");
        state.hot.store(true, Ordering::Relaxed);
        state.signatures.store(Arc::new(vec![signature(
            "s",
            vec![(3, hash("GET"))],
            SignatureAction::Drop,
            true,
        )]));
        for _ in 0..INCIDENT_STRIDE {
            assert!(run(&signatures, "GET", "/x?b=1&a=2&a=3").is_some());
        }
        let expected = ["", "bot/1.0", "user-agent,accept", "GET", "a&b", ""];
        let labels = state.labels.lock().expect("labels");
        for (index, text) in expected.iter().enumerate() {
            assert_eq!(
                labels.get(&(index, hash(text))).map(String::as_str),
                Some(*text)
            );
        }
        assert_eq!(labels.len(), expected.len());
        assert_eq!(
            state.incident.lock().expect("incident").items,
            [expected.map(hash)]
        );
    }

    #[test]
    fn labels_are_bounded_and_go_when_the_attack_ends() {
        let signatures = Signatures::default();
        let state = signatures.state("example.com");
        state.hot.store(true, Ordering::Relaxed);
        let names = "long_name_".repeat(2_500);
        for n in 0..4 * INCIDENT_STRIDE {
            run(&signatures, "GET", &format!("/?{names}{n}&{n}{names}"));
        }
        let labels = state.labels.lock().expect("labels");
        assert_eq!(labels.len(), 5 + 4, "each query shape apart");
        assert!(labels.values().all(|text| text.len() <= MAX_LABEL));
        drop(labels);
        let domain = serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
        }))
        .expect("domain");
        let config = DitchConfig {
            domains: vec![domain],
            ..DitchConfig::default()
        };
        signatures.tick(&config, &[], 1);
        assert!(state.labels.lock().expect("labels").is_empty());
    }

    #[test]
    fn a_method_or_query_alone_is_no_signature() {
        let normal: Vec<Vector> = (0..200)
            .map(|n| item(n % 9, 100 + n % 40, n % 7, 0, n % 4))
            .collect();
        let incident: Vec<Vector> = (0..300)
            .map(|n| item(n % 9, 100 + n % 40, n % 7, 1, 77))
            .collect();
        assert!(find(&incident, &normal).is_none());
    }

    fn item(ja4: u64, agent: u64, order: u64, method: u64, query: u64) -> Vector {
        [ja4, agent, order, method, query, 0]
    }

    #[test]
    fn a_botnet_sharing_one_stack_and_header_order_yields_that_pair() {
        // Normal traffic: many browsers, orders and agents; the bots share JA4 1 with real Chrome
        // users, and header order 7, which no browser uses with that stack.
        let normal: Vec<Vector> = (0..1_000)
            .map(|n| item(n % 3, 100 + n % 40, n % 5, 0, n % 4))
            .collect();
        let mut incident: Vec<Vector> = (0..900)
            .map(|n| item(1, 100 + n % 40, 7, 0, n % 4))
            .collect();
        incident.extend((0..100).map(|n| item(n % 3, 100 + n % 40, n % 5, 0, n % 4)));
        let (keys, coverage, normal_rate) = find(&incident, &normal).expect("signature");
        assert_eq!(
            keys,
            vec![(2, 7)],
            "the header order alone already separates them"
        );
        assert!((coverage - 0.9).abs() < 1e-9);
        assert!(normal_rate.abs() < 1e-9);
    }

    #[test]
    fn nothing_is_found_when_the_attack_looks_like_everyone() {
        let normal: Vec<Vector> = (0..500).map(|n| item(1, 2, 3, 0, n % 2)).collect();
        let incident: Vec<Vector> = (0..500).map(|n| item(1, 2, 3, 0, n % 2)).collect();
        assert!(find(&incident, &normal).is_none());
        assert!(find(&incident[..10], &normal).is_none(), "too few samples");
    }

    #[test]
    fn botnets_attacking_together_are_found_one_after_the_other() {
        let normal: Vec<Vector> = (0..1_000)
            .map(|n| item(n % 3, 100 + n % 40, n % 5, 0, n % 4))
            .collect();
        let mut incident: Vec<Vector> = (0..1_000)
            .map(|n| match n % 10 {
                0..=4 => item(1, 100 + n % 40, 7, 0, n % 4),
                5..=8 => item(2, 100 + n % 40, 8, 0, n % 4),
                _ => item(n % 3, 100 + n % 40, n % 5, 0, n % 4),
            })
            .collect();
        let mut found = Vec::new();
        while let Some((keys, _, _)) = find(&incident, &normal) {
            incident.retain(|item| !keys.iter().all(|(index, key)| item[*index] == *key));
            found.push(keys);
        }
        assert_eq!(found, vec![vec![(2, 7)], vec![(2, 8)]]);
    }

    #[test]
    fn a_crowd_on_one_page_is_not_a_botnet() {
        let normal: Vec<Vector> = (0..1_000)
            .map(|n| item(n % 3, 100 + n % 40, n % 5, 0, n % 4))
            .collect();
        let incident: Vec<Vector> = (0..1_000)
            .map(|n| {
                let page = if n % 2 == 0 { 99 } else { n % 4 };
                item(n % 3, 100 + n % 40, n % 5, 0, page)
            })
            .collect();
        assert!(find(&incident, &normal).is_none());
    }

    #[test]
    fn combinations_go_from_small_to_large() {
        let combos: Vec<Vec<usize>> = (1..=3).flat_map(|size| combinations(5, size)).collect();
        assert_eq!(combos.len(), 5 + 10 + 10);
        assert_eq!(combos[0], vec![0]);
        assert_eq!(combos[5], vec![0, 1]);
        assert!(
            combos
                .iter()
                .all(|combo| combo.windows(2).all(|pair| pair[0] < pair[1]))
        );
    }

    #[test]
    fn the_reservoir_keeps_its_capacity() {
        let mut reservoir = Reservoir::new(42);
        for n in 0..10_000u64 {
            reservoir.add(item(n, 0, 0, 0, 0));
        }
        assert_eq!(reservoir.items.len(), RESERVOIR);
        assert_eq!(reservoir.seen, 10_000);
        assert!(
            reservoir
                .items
                .iter()
                .any(|item| item[0] >= RESERVOIR as u64)
        );
    }
}
