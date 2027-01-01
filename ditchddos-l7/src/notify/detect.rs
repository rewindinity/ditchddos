use super::topk::{ClientSketch, ClientTally, Hitter, Met, TopK};
use crate::adaptive::UsualLoad;
use crate::config::{
    AttackDetectionConfig, DetectionMode, DitchConfig, DomainThresholds, WafAction,
};
use crate::defense::carpet::Flood;
use crate::ipset::IpSetManager;
use crate::metrics::XDP_DROP_SLOTS;
use crate::server::handler::ReqBody;
use crate::server::metadata::RequestContext;
use crate::server::runtime::{Held, Slot};
use crate::striped::Striped;
use crate::waf::{WafDecision, WafVerdict};
use dashmap::DashMap;
use http::Request;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const TOP_CAPACITY: usize = 32;
pub(crate) const TOP_LISTED: usize = 5;
pub(crate) const NETWORKS_LISTED: usize = 20;
const CLIENT_CAPACITY: usize = 256;
pub(crate) const CLIENTS_LISTED: usize = 100;
/// Each report repeats this many seconds, so a panel that misses a few polls loses none.
pub(crate) const TIMELINE_SENT: usize = 60;
/// While a domain is under attack every n-th request is sampled so that about this many a second
/// reach the heavy-hitter lists, whatever the flood's rate.
const SAMPLES_PER_SEC: u64 = 1000;
const MAX_SAMPLED_PATH_BYTES: usize = 256;
/// The moving average follows normal traffic over about ten minutes.
const BASELINE_SECS: f64 = 600.0;
/// A young average counts this many quiet seconds as already seen, so a ramp cannot pull it up at
/// half its own speed and hide under the multiplier.
const WARMUP_SECS: f64 = 60.0;
const BAN_WINDOW_SECS: usize = 60;
const ENDED_KEPT: usize = 32;
/// Long enough for a panel that was briefly unreachable to still see how an incident ended.
const ENDED_KEPT_SECS: u64 = 3600;
/// Pressure at which a flood opens its incident in half of `start_after_secs`.
const FAST_PRESSURE: f64 = 8.0;
/// Pressure while the backend is held back from more requests than it can take.
const STRAIN_PRESSURE: f64 = 2.0;
/// Strain is an attack only with this much more traffic than usual; without it the backend has a
/// problem of its own, which challenging visitors would not solve.
const STRAIN_TRAFFIC: f64 = 1.5;
const STRAIN_MIN_RPS: f64 = 5.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentKind {
    L7,
    L3,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rates {
    pub rps: u64,
    pub blocked_rps: u64,
    pub challenged_rps: u64,
    pub bans_per_min: u64,
    /// Packets XDP dropped.
    pub pps: u64,
    /// Packets XDP let through.
    pub passed_pps: u64,
}

impl Rates {
    pub(crate) fn max(self, other: Self) -> Self {
        Self {
            rps: self.rps.max(other.rps),
            blocked_rps: self.blocked_rps.max(other.blocked_rps),
            challenged_rps: self.challenged_rps.max(other.challenged_rps),
            bans_per_min: self.bans_per_min.max(other.bans_per_min),
            pps: self.pps.max(other.pps),
            passed_pps: self.passed_pps.max(other.passed_pps),
        }
    }

    pub(crate) fn sum(self, other: Self) -> Self {
        Self {
            rps: self.rps.saturating_add(other.rps),
            blocked_rps: self.blocked_rps.saturating_add(other.blocked_rps),
            challenged_rps: self.challenged_rps.saturating_add(other.challenged_rps),
            bans_per_min: self.bans_per_min.saturating_add(other.bans_per_min),
            pps: self.pps.saturating_add(other.pps),
            passed_pps: self.passed_pps.saturating_add(other.passed_pps),
        }
    }
}

/// Which measure first went over its threshold, so that a notice names what it shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// Requests a second over the threshold.
    #[default]
    Requests,
    /// The share the WAF dropped or challenged, over `blocked_ratio`.
    Stopped,
    /// Packets XDP dropped a second.
    Dropped,
    /// Packets XDP let through a second, over the learnt level.
    Passed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Totals {
    pub requests: u64,
    pub blocked: u64,
    pub challenged: u64,
    pub bans: u64,
    pub dropped_packets: u64,
}

impl Totals {
    pub(crate) fn sum(self, other: Self) -> Self {
        Self {
            requests: self.requests.saturating_add(other.requests),
            blocked: self.blocked.saturating_add(other.blocked),
            challenged: self.challenged.saturating_add(other.challenged),
            bans: self.bans.saturating_add(other.bans),
            dropped_packets: self.dropped_packets.saturating_add(other.dropped_packets),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TopLists {
    pub ips: Vec<Hitter>,
    pub countries: Vec<Hitter>,
    pub asns: Vec<Hitter>,
    pub rules: Vec<Hitter>,
    pub ja4: Vec<Hitter>,
    pub paths: Vec<Hitter>,
    pub presets: Vec<Hitter>,
}

/// One second of an incident: requests for L7, packets for L3.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Second {
    pub at: u64,
    pub passed: u64,
    pub blocked: u64,
    pub challenged: u64,
    pub dropped: u64,
}

impl Second {
    pub(crate) fn add(&mut self, other: &Self) {
        self.passed = self.passed.saturating_add(other.passed);
        self.blocked = self.blocked.saturating_add(other.blocked);
        self.challenged = self.challenged.saturating_add(other.challenged);
        self.dropped = self.dropped.saturating_add(other.dropped);
    }
}

/// Times are Unix seconds. `id` is unique on the node that reported it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub kind: IncidentKind,
    pub domain: Option<String>,
    pub layer: String,
    pub started_at: u64,
    pub ended_at: Option<u64>,
    pub updated_at: u64,
    /// In the unit of `trigger`: requests or packets a second; for `stopped`, `stopped_pct`.
    pub threshold: u64,
    #[serde(default)]
    pub trigger: Trigger,
    /// For a `stopped` trigger, the share in percent that counts as an attack.
    #[serde(default)]
    pub stopped_pct: u64,
    /// The backend was overloaded. Not a [`Trigger`], as an older panel refuses one it does not
    /// know.
    #[serde(default)]
    pub strained: bool,
    /// The networks an attack is spread over, the heaviest first. Not a [`Trigger`] for the same
    /// reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    pub current: Rates,
    pub peak: Rates,
    pub totals: Totals,
    pub top: TopLists,
    /// The last [`TIMELINE_SENT`] seconds.
    #[serde(default)]
    pub timeline: Vec<Second>,
    /// The heaviest clients, with what each met; a node fills in their `state`.
    #[serde(default)]
    pub clients: Vec<ClientTally>,
}

struct Hitters {
    ips: TopK,
    countries: TopK,
    asns: TopK,
    rules: TopK,
    ja4: TopK,
    paths: TopK,
    clients: ClientSketch,
}

impl Default for Hitters {
    fn default() -> Self {
        Self {
            ips: TopK::new(TOP_CAPACITY),
            countries: TopK::new(TOP_CAPACITY),
            asns: TopK::new(TOP_CAPACITY),
            rules: TopK::new(TOP_CAPACITY),
            ja4: TopK::new(TOP_CAPACITY),
            paths: TopK::new(TOP_CAPACITY),
            clients: ClientSketch::new(CLIENT_CAPACITY),
        }
    }
}

impl Hitters {
    fn clear(&mut self) {
        for top in [
            &mut self.ips,
            &mut self.countries,
            &mut self.asns,
            &mut self.rules,
            &mut self.ja4,
            &mut self.paths,
        ] {
            top.clear();
        }
        self.clients.clear();
    }

    fn lists(&self) -> TopLists {
        TopLists {
            ips: self.ips.top(TOP_LISTED),
            countries: self.countries.top(TOP_LISTED),
            asns: self.asns.top(TOP_LISTED),
            rules: self.rules.top(TOP_LISTED),
            ja4: self.ja4.top(TOP_LISTED),
            paths: self.paths.top(TOP_LISTED),
            presets: Vec::new(),
        }
    }
}

const REQUESTS: usize = 0;
const BLOCKED: usize = 1;
const CHALLENGED: usize = 2;
const BANS: usize = 3;
/// Per stripe, so each thread samples one in a stride of the requests it sees.
const SEEN: usize = 4;

/// Read on every request and written once a second, so kept off the lines that requests write.
#[derive(Default)]
#[repr(align(128))]
struct Sampling {
    /// Set while the domain is above its threshold, which is the only time anything is sampled.
    hot: AtomicBool,
    stride: AtomicU64,
}

#[derive(Default)]
pub(crate) struct DomainCounters {
    sampling: Sampling,
    counts: Striped<5>,
    hitters: Mutex<Hitters>,
}

impl DomainCounters {
    fn read(&self) -> Totals {
        Totals {
            requests: self.counts.get(REQUESTS),
            blocked: self.counts.get(BLOCKED),
            challenged: self.counts.get(CHALLENGED),
            bans: self.counts.get(BANS),
            dropped_packets: 0,
        }
    }
}

pub(crate) type DetectorSlot = Slot<Inner, Arc<DomainCounters>>;

struct Sample {
    weight: u64,
    ip: IpAddr,
    ja4: Option<String>,
    path: String,
}

/// Carries a request from [`AttackDetector::begin`] to [`AttackDetector::finish`]. Dropped
/// unfinished, the client left mid-request, which is what HTTP/2 rapid reset looks like, so it
/// still counts.
pub struct Observation {
    counters: Held<Inner, DomainCounters>,
    sample: Option<Sample>,
    hot: bool,
    trusted_proxy: bool,
    finished: bool,
}

impl Observation {
    /// Whether the domain is above its attack threshold.
    #[must_use]
    pub const fn is_hot(&self) -> bool {
        self.hot
    }

    /// Whether this request stands for its share of a flood. Always true while the domain is calm.
    #[must_use]
    pub const fn is_sampled(&self) -> bool {
        !self.hot || self.sample.is_some()
    }
}

impl Drop for Observation {
    fn drop(&mut self) {
        if !self.finished {
            self.counters.counts.add(REQUESTS, 1);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Calm,
    Started,
    Ended,
}

/// Pressure is the measured rate over its threshold: `1` starts an incident, and it ends once
/// pressure stays under half that. Each second over it adds two points, or four from
/// [`FAST_PRESSURE`], and each second under takes one away, so that a flood pulsing on and off still
/// adds up while a lone spike fades.
#[derive(Debug, Default)]
struct Lifecycle {
    score: u32,
    pending_since: u64,
    open: Option<OpenIncident>,
    calm_secs: u32,
}

#[derive(Debug)]
struct OpenIncident {
    id: String,
    started_at: u64,
}

impl Lifecycle {
    fn is_active(&self) -> bool {
        self.score > 0 || self.open.is_some()
    }

    fn step(&mut self, pressure: f64, now: u64, start_after: u32, end_after: u32) -> Step {
        if self.open.is_some() {
            if pressure < 0.5 {
                self.calm_secs += 1;
                if self.calm_secs >= end_after {
                    return Step::Ended;
                }
            } else {
                self.calm_secs = 0;
            }
            return Step::Calm;
        }
        if pressure < 1.0 {
            self.score = self.score.saturating_sub(1);
            return Step::Calm;
        }
        if self.score == 0 {
            self.pending_since = now;
        }
        let points = if pressure >= FAST_PRESSURE { 4 } else { 2 };
        self.score = self.score.saturating_add(points);
        if self.score >= start_after.max(1).saturating_mul(2) {
            return Step::Started;
        }
        Step::Calm
    }

    /// When the calm that ended it began.
    fn ended_at(&self, now: u64) -> u64 {
        now.saturating_sub(u64::from(self.calm_secs.saturating_sub(1)))
    }
}

#[derive(Default)]
struct Accumulated {
    totals: Totals,
    peak: Rates,
    current: Rates,
    recent: VecDeque<Second>,
    /// Frozen when the rate first went over it, so the attack does not raise its own bar.
    threshold: f64,
    trigger: Trigger,
    stopped_pct: u64,
    strained: bool,
}

struct DomainTrack {
    counters: Arc<DomainCounters>,
    last: Totals,
    baseline: f64,
    samples: u64,
    bans: [u64; BAN_WINDOW_SECS],
    ban_cell: usize,
    lifecycle: Lifecycle,
    acc: Accumulated,
}

struct L3Track {
    last: Option<Vec<u64>>,
    /// Of packets that passed, learnt like a domain's request baseline.
    baseline: f64,
    samples: u64,
    lifecycle: Lifecycle,
    acc: Accumulated,
    presets: HashMap<&'static str, u64>,
    /// Packets dropped in the last second, attack or not.
    dropping: u64,
}

struct TickState {
    domains: HashMap<String, DomainTrack>,
    /// Baselines read from disk, taken by each track when it starts.
    restored: HashMap<String, SavedBaseline>,
    l3: L3Track,
    /// The attack on whole networks, while there is one.
    networks: Option<Incident>,
    ended: VecDeque<Incident>,
    sequence: u64,
}

pub(crate) struct Inner {
    domains: DashMap<String, Arc<DomainCounters>>,
    ip_sets: Option<IpSetManager>,
    state: Mutex<TickState>,
}

/// Counts every request in every telemetry mode, `off` included: a few atomic additions per
/// request, and sampling into the heavy-hitter lists only while a domain is above its threshold.
#[derive(Clone)]
pub struct AttackDetector {
    inner: Arc<Inner>,
}

impl Default for AttackDetector {
    fn default() -> Self {
        Self::new(None)
    }
}

impl std::fmt::Debug for AttackDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttackDetector").finish_non_exhaustive()
    }
}

fn bounded(value: &str, limit: usize) -> String {
    value[..value.floor_char_boundary(limit)].to_owned()
}

pub(crate) fn layer_of(rule: &str) -> &'static str {
    let prefix = rule.split([':', '-']).next().unwrap_or_default();
    match prefix {
        "ban" => "bans",
        "rate" | "hard" => "rate limiting",
        "geoip" => "GeoIP rules",
        "malicious" | "ip" => "network lists",
        "ja4" | "bot" => "anti-bot",
        "path" | "lfi" | "no" => "path rules",
        "challenge" => "challenges",
        "under" => "Under Attack",
        "protocol" | "body" | "invalid" => "protocol checks",
        "cors" => "CORS",
        "adaptive" => "adaptive protection",
        _ => "WAF rules",
    }
}

#[allow(clippy::cast_precision_loss)]
fn as_f64(value: u64) -> f64 {
    value as f64
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn as_u64(value: f64) -> u64 {
    value.max(0.0).round() as u64
}

impl AttackDetector {
    #[must_use]
    pub fn new(ip_sets: Option<IpSetManager>) -> Self {
        Self {
            inner: Arc::new(Inner {
                domains: DashMap::new(),
                ip_sets,
                state: Mutex::new(TickState {
                    domains: HashMap::new(),
                    restored: HashMap::new(),
                    l3: L3Track {
                        dropping: 0,
                        last: None,
                        baseline: 0.0,
                        samples: 0,
                        lifecycle: Lifecycle::default(),
                        acc: Accumulated::default(),
                        presets: HashMap::new(),
                    },
                    ended: VecDeque::new(),
                    networks: None,
                    sequence: 0,
                }),
            }),
        }
    }

    fn counters(&self, domain: &str) -> Arc<DomainCounters> {
        if let Some(counters) = self.inner.domains.get(domain) {
            return Arc::clone(&counters);
        }
        Arc::clone(&self.inner.domains.entry(domain.to_owned()).or_default())
    }

    /// Keyed by the configured name and never the `Host` header, so a wildcard domain stays one
    /// entry.
    #[must_use]
    pub fn begin(&self, req: &Request<ReqBody>, ctx: &RequestContext) -> Option<Observation> {
        let counters = Held::new(
            ctx.runtime(),
            ctx.domain_index()?,
            &self.inner,
            |runtime| &runtime.detector,
            |domain| self.counters(&domain.domain),
        )?;
        let hot = counters.sampling.hot.load(Ordering::Relaxed);
        let sample = hot.then(|| {
            let stride = counters.sampling.stride.load(Ordering::Relaxed).max(1);
            let seen = counters.counts.add_local(SEEN, 1);
            seen.is_multiple_of(stride).then(|| Sample {
                weight: stride,
                ip: ctx.client_ip(),
                ja4: ctx
                    .connection()
                    .ja4()
                    .map(|ja4| ja4.client_stack().to_owned()),
                path: bounded(req.uri().path(), MAX_SAMPLED_PATH_BYTES),
            })
        });
        Some(Observation {
            counters,
            sample: sample.flatten(),
            hot,
            trusted_proxy: ctx.client().is_trusted_proxy,
            finished: false,
        })
    }

    pub fn finish(&self, mut observation: Observation, decision: Option<&WafDecision>) {
        observation.finished = true;
        let counters = &observation.counters;
        counters.counts.add(REQUESTS, 1);
        let action = decision.map_or(WafAction::Pass, |decision| decision.verdict.action());
        match action {
            WafAction::Drop | WafAction::FullDrop => {
                counters.counts.add(BLOCKED, 1);
            }
            WafAction::Challenge => {
                counters.counts.add(CHALLENGED, 1);
            }
            WafAction::Pass => {}
        }
        if let Some(WafDecision {
            verdict: WafVerdict::FullDrop { ban_secs, .. },
            ..
        }) = decision
            && *ban_secs > 0
            && !observation.trusted_proxy
        {
            counters.counts.add(BANS, 1);
        }

        let Some(sample) = observation.sample.take() else {
            return;
        };
        let (country, asn) = self.inner.ip_sets.as_ref().map_or((None, None), |sets| {
            let snapshot = sets.load();
            let lookup = snapshot.lookup(sample.ip);
            (
                lookup.country().map(str::to_owned),
                lookup.asn().map(str::to_owned),
            )
        });
        let rule = decision
            .filter(|_| action != WafAction::Pass)
            .map(|decision| decision.rule_id.as_ref());
        let met = match action {
            WafAction::Drop | WafAction::FullDrop => Met::Blocked,
            WafAction::Challenge => Met::Challenged,
            WafAction::Pass => Met::Passed,
        };
        let Ok(mut hitters) = counters.hitters.lock() else {
            return;
        };
        let weight = sample.weight;
        hitters.ips.add(&sample.ip.to_string(), weight);
        hitters
            .clients
            .add(sample.ip, weight, met, || (country.clone(), asn.clone()));
        if let Some(country) = country {
            hitters.countries.add(&country, weight);
        }
        if let Some(asn) = asn {
            hitters.asns.add(&asn, weight);
        }
        if let Some(rule) = rule {
            hitters.rules.add(rule, weight);
        }
        if let Some(ja4) = &sample.ja4 {
            hitters.ja4.add(ja4, weight);
        }
        hitters.paths.add(&sample.path, weight);
    }

    /// Runs once a second. `xdp` holds this second's `xdp_stats`, indexed by slot.
    pub fn tick(&self, config: &DitchConfig, now: u64, xdp: Option<&[u64]>) {
        let Ok(mut state) = self.inner.state.lock() else {
            return;
        };
        let detection = &config.notifications.attack_detection;
        let state = &mut *state;
        // A domain learns from its quiet seconds too, so its first request is not its first sample.
        for domain in &config.domains {
            if !self.inner.domains.contains_key(&domain.domain) {
                self.counters(&domain.domain);
            }
        }

        let strained: HashSet<&str> = config
            .domains
            .iter()
            .filter(|domain| crate::adaptive::is_strained(config, domain))
            .map(|domain| domain.domain.as_str())
            .collect();
        for entry in &self.inner.domains {
            let counters = entry.value();
            // What arrived before the first tick spans an unknown time, so it is no rate.
            let Some(track) = state.domains.get_mut(entry.key()) else {
                let restored = state.restored.remove(entry.key()).unwrap_or_default();
                state.domains.insert(
                    entry.key().clone(),
                    DomainTrack {
                        counters: Arc::clone(counters),
                        last: counters.read(),
                        baseline: restored.baseline,
                        samples: restored.samples,
                        bans: [0; BAN_WINDOW_SECS],
                        ban_cell: 0,
                        lifecycle: Lifecycle::default(),
                        acc: Accumulated::default(),
                    },
                );
                continue;
            };
            let thresholds = detection.thresholds_for(entry.key());
            if let Some(ended) = track.step(
                entry.key(),
                &thresholds,
                strained.contains(entry.key().as_str()),
                detection,
                now,
                &mut state.sequence,
            ) {
                state.ended.push_back(ended);
            }
        }

        if let Some(counters) = xdp
            && let Some(ended) = state.l3.step(counters, detection, now, &mut state.sequence)
        {
            state.ended.push_back(ended);
        }

        let configured: HashSet<&str> = config
            .domains
            .iter()
            .map(|domain| domain.domain.as_str())
            .collect();
        state.domains.retain(|name, track| {
            let keep = configured.contains(name.as_str()) || track.lifecycle.is_active();
            if !keep {
                self.inner.domains.remove(name);
            }
            keep
        });

        while state.ended.len() > ENDED_KEPT
            || state
                .ended
                .front()
                .is_some_and(|incident| incident.ended_at.unwrap_or(now) + ENDED_KEPT_SECS < now)
        {
            state.ended.pop_front();
        }
    }

    /// Entries older than the average's own memory, or for domains no longer configured, are
    /// left out.
    pub fn restore(&self, saved: SavedBaselines, config: &DitchConfig, now: u64) {
        let Ok(mut state) = self.inner.state.lock() else {
            return;
        };
        let fresh = |entry: &SavedBaseline| {
            entry.saved_at <= now
                && as_f64(now - entry.saved_at) <= BASELINE_SECS
                && entry.baseline.is_finite()
                && entry.baseline >= 0.0
        };
        for (name, entry) in saved.domains {
            if !fresh(&entry) || !config.domains.iter().any(|d| d.domain == name) {
                continue;
            }
            crate::adaptive::restore(&name, entry.backend);
            match state.domains.get_mut(&name) {
                Some(track) if !track.lifecycle.is_active() && track.samples < entry.samples => {
                    track.baseline = entry.baseline;
                    track.samples = entry.samples;
                }
                Some(_) => {}
                None => {
                    state.restored.insert(name, entry);
                }
            }
        }
        if let Some(entry) = saved.l3.filter(|entry| fresh(entry))
            && !state.l3.lifecycle.is_active()
            && state.l3.samples < entry.samples
        {
            state.l3.baseline = entry.baseline;
            state.l3.samples = entry.samples;
        }
    }

    /// Learning stops while an incident is open, so this is the level from before an attack.
    #[must_use]
    pub fn baselines(&self, now: u64) -> SavedBaselines {
        let Ok(state) = self.inner.state.lock() else {
            return SavedBaselines::default();
        };
        let entry = |baseline: f64, samples: u64| SavedBaseline {
            baseline,
            samples,
            saved_at: now,
            backend: UsualLoad::default(),
        };
        SavedBaselines {
            domains: state
                .domains
                .iter()
                .filter(|(_, track)| track.samples > 0)
                .map(|(name, track)| {
                    let mut saved = entry(track.baseline, track.samples);
                    saved.backend = crate::adaptive::usual(name);
                    (name.clone(), saved)
                })
                .chain(
                    state
                        .restored
                        .iter()
                        .map(|(name, saved)| (name.clone(), saved.clone())),
                )
                .collect(),
            l3: (state.l3.samples > 0).then(|| entry(state.l3.baseline, state.l3.samples)),
        }
    }

    /// The country and network of an address, from the loaded sets.
    #[must_use]
    pub fn locate(&self, ip: IpAddr) -> (Option<String>, Option<String>) {
        self.inner.ip_sets.as_ref().map_or((None, None), |sets| {
            let snapshot = sets.load();
            let lookup = snapshot.lookup(ip);
            (
                lookup.country().map(str::to_owned),
                lookup.asn().map(str::to_owned),
            )
        })
    }

    /// Open incidents first, then those that ended within the last hour.
    /// Keeps one L3 incident open while [`crate::defense`] sees attacks spread over networks. They
    /// come with the thresholds and delays already applied.
    pub fn follow_networks(&self, floods: &[Flood], now: u64) {
        let Ok(mut state) = self.inner.state.lock() else {
            return;
        };
        let state = &mut *state;
        if floods.is_empty() {
            if let Some(mut over) = state.networks.take() {
                over.ended_at = Some(now);
                over.updated_at = now;
                over.current = Rates::default();
                if state.ended.len() >= ENDED_KEPT {
                    state.ended.pop_front();
                }
                state.ended.push_back(over);
            }
            return;
        }
        // Destinations are counted before the filter, so what it dropped has to come off.
        let arrived: u64 = floods.iter().map(|flood| flood.load.pps).sum();
        let dropped = state.l3.dropping.min(arrived);
        let current = if state.l3.lifecycle.is_active() {
            // The other L3 incident of this node reports the same packets, and a panel adds both.
            Rates::default()
        } else {
            Rates {
                pps: dropped,
                passed_pps: arrived - dropped,
                ..Rates::default()
            }
        };
        let dropped = current.pps;
        let started_at = floods.iter().map(|flood| flood.since).min().unwrap_or(now);
        let sequence = &mut state.sequence;
        let incident = state.networks.get_or_insert_with(|| Incident {
            id: next_id(sequence, started_at),
            kind: IncidentKind::L3,
            domain: None,
            layer: "none: packets passed the filter".to_string(),
            started_at,
            ended_at: None,
            updated_at: now,
            threshold: 0,
            trigger: Trigger::Passed,
            stopped_pct: 0,
            strained: false,
            networks: Vec::new(),
            current,
            peak: current,
            totals: Totals::default(),
            top: TopLists::default(),
            timeline: Vec::new(),
            clients: Vec::new(),
        });
        incident.updated_at = now;
        incident.current = current;
        incident.peak = incident.peak.max(current);
        incident.totals.dropped_packets = incident.totals.dropped_packets.saturating_add(dropped);
        if incident.timeline.len() >= TIMELINE_SENT {
            incident.timeline.remove(0);
        }
        incident.timeline.push(Second {
            at: now,
            passed: current.passed_pps,
            dropped,
            ..Second::default()
        });
        // Networks stay listed after their share of the attack moved on.
        for flood in floods {
            let network = flood.load.network.to_string();
            if incident.networks.len() < NETWORKS_LISTED && !incident.networks.contains(&network) {
                incident.networks.push(network);
            }
        }
    }

    #[must_use]
    pub fn incidents(&self, now: u64) -> Vec<Incident> {
        let Ok(state) = self.inner.state.lock() else {
            return Vec::new();
        };
        let mut incidents: Vec<Incident> = state
            .domains
            .iter()
            .filter_map(|(name, track)| track.open_incident(name, now))
            .collect();
        incidents.extend(state.l3.open_incident(now));
        incidents.extend(state.networks.clone());
        incidents.sort_by_key(|incident| incident.started_at);
        incidents.extend(state.ended.iter().rev().cloned());
        incidents
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SavedBaseline {
    pub baseline: f64,
    pub samples: u64,
    pub saved_at: u64,
    #[serde(default)]
    pub backend: UsualLoad,
}

/// What `state/detector-baselines.json` holds, so a restart during an attack does not learn the
/// attack as normal.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SavedBaselines {
    #[serde(default)]
    pub domains: BTreeMap<String, SavedBaseline>,
    #[serde(default)]
    pub l3: Option<SavedBaseline>,
}

impl SavedBaselines {
    /// A missing or unreadable file is an empty one: the detector then learns from zero.
    #[must_use]
    pub fn read(path: &Path) -> Self {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|err| {
                tracing::warn!(path = %path.display(), %err, "Ignoring unreadable detector baselines");
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    pub fn write(&self, path: &Path) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        crate::cluster::files::atomic_write(path, &bytes)
    }
}

fn learn_weight(samples: u64) -> f64 {
    (1.0 / (as_f64(samples) + WARMUP_SECS)).max(1.0 - (-1.0 / BASELINE_SECS).exp())
}

fn next_id(sequence: &mut u64, started_at: u64) -> String {
    *sequence += 1;
    format!("{started_at}-{sequence}")
}

impl Accumulated {
    fn record(&mut self, second: Second) {
        if self.recent.len() >= TIMELINE_SENT {
            self.recent.pop_front();
        }
        self.recent.push_back(second);
    }
}

impl DomainTrack {
    fn threshold(&self, thresholds: &DomainThresholds) -> f64 {
        let floor = as_f64(thresholds.min_rps);
        match thresholds.mode {
            DetectionMode::Fixed => floor,
            DetectionMode::Baseline => {
                floor.max(self.baseline * thresholds.baseline_multiplier.get())
            }
        }
    }

    fn pressure(
        &self,
        rates: &Rates,
        threshold: f64,
        thresholds: &DomainThresholds,
    ) -> (f64, Trigger) {
        let rps = as_f64(rates.rps);
        let by_rate = rps / threshold.max(1.0);
        if thresholds.mode == DetectionMode::Fixed || rates.rps == 0 {
            return (by_rate, Trigger::Requests);
        }
        let stopped = as_f64(rates.blocked_rps + rates.challenged_rps) / rps;
        let by_share = (rps / as_f64(thresholds.min_rps.max(1)))
            .min(stopped / thresholds.blocked_ratio.get().max(0.001));
        if by_share > by_rate {
            (by_share, Trigger::Stopped)
        } else {
            (by_rate, Trigger::Requests)
        }
    }

    fn step(
        &mut self,
        name: &str,
        thresholds: &DomainThresholds,
        strained: bool,
        detection: &AttackDetectionConfig,
        now: u64,
        sequence: &mut u64,
    ) -> Option<Incident> {
        let read = self.counters.read();
        let delta = Totals {
            requests: read.requests.saturating_sub(self.last.requests),
            blocked: read.blocked.saturating_sub(self.last.blocked),
            challenged: read.challenged.saturating_sub(self.last.challenged),
            bans: read.bans.saturating_sub(self.last.bans),
            dropped_packets: 0,
        };
        self.last = read;
        self.ban_cell = (self.ban_cell + 1) % BAN_WINDOW_SECS;
        self.bans[self.ban_cell] = delta.bans;
        let rates = Rates {
            rps: delta.requests,
            blocked_rps: delta.blocked,
            challenged_rps: delta.challenged,
            bans_per_min: self.bans.iter().sum(),
            ..Rates::default()
        };
        self.counters
            .sampling
            .stride
            .store((rates.rps / SAMPLES_PER_SEC).max(1), Ordering::Relaxed);

        let learning = !self.lifecycle.is_active();
        let threshold = if learning {
            self.threshold(thresholds)
        } else {
            // A raised `min_rps` can still end an incident opened under the old one.
            self.acc.threshold.max(as_f64(thresholds.min_rps))
        };
        // With nothing learnt the bar is `min_rps`, so a flood that is a domain's first traffic
        // still counts.
        let (mut pressure, trigger) = self.pressure(&rates, threshold, thresholds);
        let strained =
            strained && as_f64(rates.rps) >= (self.baseline * STRAIN_TRAFFIC).max(STRAIN_MIN_RPS);
        if strained {
            pressure = pressure.max(STRAIN_PRESSURE);
        }

        if learning && pressure < 1.0 {
            self.samples += 1;
            self.baseline += learn_weight(self.samples) * (as_f64(rates.rps) - self.baseline);
        }

        let was_active = self.lifecycle.is_active();
        let step = self.lifecycle.step(
            pressure,
            now,
            detection.start_after_secs,
            detection.end_after_secs,
        );
        if !was_active && self.lifecycle.is_active() {
            self.acc = Accumulated {
                threshold,
                trigger,
                stopped_pct: as_u64(thresholds.blocked_ratio.get() * 100.0),
                ..Accumulated::default()
            };
            self.counters.sampling.hot.store(true, Ordering::Relaxed);
        }
        if self.lifecycle.is_active() || step == Step::Ended {
            self.acc.strained |= strained;
            self.acc.totals = self.acc.totals.sum(delta);
            self.acc.current = rates;
            self.acc.peak = self.acc.peak.max(rates);
            self.acc.record(Second {
                at: now,
                passed: delta
                    .requests
                    .saturating_sub(delta.blocked + delta.challenged),
                blocked: delta.blocked,
                challenged: delta.challenged,
                dropped: 0,
            });
        }

        match step {
            Step::Started => {
                let started_at = self.lifecycle.pending_since;
                self.lifecycle.open = Some(OpenIncident {
                    id: next_id(sequence, started_at),
                    started_at,
                });
                None
            }
            Step::Ended => {
                let ended_at = self.lifecycle.ended_at(now);
                let mut incident = self.open_incident(name, now)?;
                incident.ended_at = Some(ended_at);
                incident.current = Rates::default();
                self.lifecycle = Lifecycle::default();
                self.counters.sampling.hot.store(false, Ordering::Relaxed);
                if let Ok(mut hitters) = self.counters.hitters.lock() {
                    hitters.clear();
                }
                Some(incident)
            }
            Step::Calm => {
                if was_active && !self.lifecycle.is_active() {
                    self.counters.sampling.hot.store(false, Ordering::Relaxed);
                    if let Ok(mut hitters) = self.counters.hitters.lock() {
                        hitters.clear();
                    }
                }
                None
            }
        }
    }

    fn open_incident(&self, name: &str, now: u64) -> Option<Incident> {
        let open = self.lifecycle.open.as_ref()?;
        let (top, clients) = self
            .counters
            .hitters
            .lock()
            .map(|hitters| (hitters.lists(), hitters.clients.top(CLIENTS_LISTED)))
            .unwrap_or_default();
        let totals = &self.acc.totals;
        // The heaviest sampled rule names the layer; without one, the largest of what was done.
        let layer = match top.rules.first() {
            Some(rule) => layer_of(&rule.key).to_string(),
            None if totals.blocked + totals.challenged + totals.bans == 0 => {
                "none: requests reached the backend".to_string()
            }
            None if totals.bans >= totals.blocked && totals.bans >= totals.challenged => {
                "bans".to_string()
            }
            None if totals.challenged >= totals.blocked => "challenges".to_string(),
            None => "WAF rules".to_string(),
        };
        Some(Incident {
            id: open.id.clone(),
            kind: IncidentKind::L7,
            domain: Some(name.to_owned()),
            layer,
            started_at: open.started_at,
            ended_at: None,
            updated_at: now,
            threshold: as_u64(self.acc.threshold),
            trigger: self.acc.trigger,
            stopped_pct: self.acc.stopped_pct,
            strained: self.acc.strained,
            networks: Vec::new(),
            current: self.acc.current,
            peak: self.acc.peak,
            totals: self.acc.totals,
            top,
            timeline: self.acc.recent.iter().copied().collect(),
            clients,
        })
    }
}

impl L3Track {
    fn step(
        &mut self,
        counters: &[u64],
        detection: &AttackDetectionConfig,
        now: u64,
        sequence: &mut u64,
    ) -> Option<Incident> {
        let last = self.last.replace(counters.to_vec())?;
        let mut by_preset: Vec<(&'static str, u64)> = Vec::with_capacity(XDP_DROP_SLOTS.len());
        for (slot, name) in XDP_DROP_SLOTS {
            let slot = usize::from(slot);
            let delta = counters
                .get(slot)
                .copied()
                .unwrap_or_default()
                .saturating_sub(last.get(slot).copied().unwrap_or_default());
            by_preset.push((name, delta));
        }
        let pps: u64 = by_preset.iter().map(|(_, delta)| delta).sum();
        self.dropping = pps;
        let passed_slot = crate::xdp::STAT_PASSED as usize;
        let passed = counters
            .get(passed_slot)
            .copied()
            .unwrap_or_default()
            .saturating_sub(last.get(passed_slot).copied().unwrap_or_default());
        let rates = Rates {
            pps,
            passed_pps: passed,
            ..Rates::default()
        };
        let threshold = as_f64(detection.xdp_min_pps);
        // A flood the filter lets through, such as one spread thinly over many sources, shows only
        // as passed packets. Fixed mode keeps to drops, as it has no baseline.
        let passing = detection.mode == DetectionMode::Baseline;
        let passed_threshold = threshold.max(self.baseline * detection.baseline_multiplier.get());
        let by_drops = as_f64(pps) / threshold.max(1.0);
        let by_passed = if passing {
            as_f64(passed) / passed_threshold.max(1.0)
        } else {
            0.0
        };
        let pressure = by_drops.max(by_passed);
        if !self.lifecycle.is_active() && pressure < 1.0 {
            self.samples += 1;
            self.baseline += learn_weight(self.samples) * (as_f64(passed) - self.baseline);
        }

        let was_active = self.lifecycle.is_active();
        let step = self.lifecycle.step(
            pressure,
            now,
            detection.start_after_secs,
            detection.end_after_secs,
        );
        if !was_active && self.lifecycle.is_active() {
            let (threshold, trigger) = if by_passed > by_drops {
                (passed_threshold, Trigger::Passed)
            } else {
                (threshold, Trigger::Dropped)
            };
            self.acc = Accumulated {
                threshold,
                trigger,
                ..Accumulated::default()
            };
            self.presets.clear();
        }
        if self.lifecycle.is_active() || step == Step::Ended {
            self.acc.totals.dropped_packets = self.acc.totals.dropped_packets.saturating_add(pps);
            self.acc.current = rates;
            self.acc.peak = self.acc.peak.max(rates);
            for (name, delta) in by_preset.into_iter().filter(|(_, delta)| *delta > 0) {
                *self.presets.entry(name).or_default() += delta;
            }
            self.acc.record(Second {
                at: now,
                passed,
                dropped: pps,
                ..Second::default()
            });
        }

        match step {
            Step::Started => {
                let started_at = self.lifecycle.pending_since;
                self.lifecycle.open = Some(OpenIncident {
                    id: next_id(sequence, started_at),
                    started_at,
                });
                None
            }
            Step::Ended => {
                let ended_at = self.lifecycle.ended_at(now);
                let mut incident = self.open_incident(now)?;
                incident.ended_at = Some(ended_at);
                incident.current = Rates::default();
                self.lifecycle = Lifecycle::default();
                Some(incident)
            }
            Step::Calm => None,
        }
    }

    fn open_incident(&self, now: u64) -> Option<Incident> {
        let open = self.lifecycle.open.as_ref()?;
        let mut presets: Vec<Hitter> = self
            .presets
            .iter()
            .map(|(name, count)| Hitter {
                key: (*name).to_string(),
                count: *count,
            })
            .collect();
        presets.sort_by(|left, right| {
            right
                .count
                .cmp(&left.count)
                .then_with(|| left.key.cmp(&right.key))
        });
        presets.truncate(TOP_LISTED);
        let layer = presets.first().map_or_else(
            || "none: packets passed the filter".to_string(),
            |top| format!("XDP: {}", top.key),
        );
        Some(Incident {
            id: open.id.clone(),
            kind: IncidentKind::L3,
            domain: None,
            layer,
            started_at: open.started_at,
            ended_at: None,
            updated_at: now,
            threshold: as_u64(self.acc.threshold),
            trigger: self.acc.trigger,
            stopped_pct: 0,
            strained: false,
            networks: Vec::new(),
            current: self.acc.current,
            peak: self.acc.peak,
            totals: self.acc.totals,
            top: TopLists {
                presets,
                ..TopLists::default()
            },
            timeline: self.acc.recent.iter().copied().collect(),
            clients: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainConfig;
    use crate::server::metadata::ConnectionMetadata;
    use http::StatusCode;
    use serde_json::json;

    fn config(detection: serde_json::Value) -> Arc<DitchConfig> {
        let domain: DomainConfig = serde_json::from_value(json!({
            "domain": "a.example",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
        }))
        .expect("domain");
        let mut config = DitchConfig {
            domains: vec![domain],
            ..DitchConfig::default()
        };
        config.notifications.attack_detection =
            serde_json::from_value(detection).expect("detection");
        Arc::new(config)
    }

    fn context(config: &Arc<DitchConfig>, peer: &str) -> RequestContext {
        let connection = Arc::new(ConnectionMetadata::plaintext(
            peer.parse().expect("peer"),
            "127.0.0.1:443".parse().expect("local"),
        ));
        RequestContext::new(connection, Arc::clone(config), "a.example".into(), Some(0))
    }

    fn request(path: &str) -> Request<ReqBody> {
        Request::builder()
            .uri(path)
            .body(crate::server::handler::empty_response_body())
            .expect("request")
    }

    fn drop_decision() -> WafDecision {
        WafDecision {
            rule_id: "geoip:CN".into(),
            verdict: WafVerdict::FullDrop {
                status: StatusCode::FORBIDDEN,
                ban_secs: 60,
                preset: crate::waf::BanPreset::DitchDdos,
            },
        }
    }

    #[test]
    fn an_attack_on_whole_networks_is_one_incident_from_start_to_end() {
        let detector = AttackDetector::new(None);
        let flood = |network: &str, pps, since| -> Flood {
            serde_json::from_value(json!({
                "network": network, "bps": pps * 8000, "pps": pps, "classes": [],
                "addresses": 200, "since": since, "peak_bps": 0, "peak_pps": 0,
            }))
            .expect("flood")
        };
        detector.follow_networks(&[], 90);
        assert!(detector.incidents(90).is_empty());
        detector.follow_networks(&[flood("192.0.2.0/24", 9000, 95)], 100);
        let first = detector.incidents(100);
        assert_eq!(first.len(), 1);
        assert_eq!((first[0].kind, first[0].started_at), (IncidentKind::L3, 95));
        assert_eq!(first[0].current.passed_pps, 9000);

        let both = [
            flood("192.0.2.0/24", 4000, 95),
            flood("2001:db8::/48", 1000, 101),
        ];
        detector.follow_networks(&both, 102);
        let now = detector.incidents(102);
        assert_eq!((now.len(), &now[0].id), (1, &first[0].id));
        assert_eq!(now[0].networks.len(), 2);
        assert_eq!(now[0].current.passed_pps, 5000);
        assert_eq!(now[0].peak.passed_pps, 9000);

        detector.follow_networks(&[], 110);
        assert_eq!(detector.incidents(110)[0].ended_at, Some(110));
        detector.follow_networks(&[flood("192.0.2.0/24", 9000, 120)], 125);
        let again = detector.incidents(125);
        assert!(
            again
                .iter()
                .any(|new| new.id != first[0].id && new.ended_at.is_none())
        );
    }

    /// A node that already learnt `rps` before the test starts.
    fn warm(detector: &AttackDetector, config: &DitchConfig, rps: f64, pps: Option<f64>, now: u64) {
        let entry = |baseline| SavedBaseline {
            baseline,
            samples: 600,
            saved_at: now,
            backend: UsualLoad::default(),
        };
        detector.restore(
            SavedBaselines {
                domains: BTreeMap::from([("a.example".to_owned(), entry(rps))]),
                l3: pps.map(entry),
            },
            config,
            now,
        );
    }

    fn send(
        detector: &AttackDetector,
        config: &Arc<DitchConfig>,
        count: u64,
        peer: &str,
        decision: Option<&WafDecision>,
    ) {
        let ctx = context(config, peer);
        for _ in 0..count {
            let observation = detector.begin(&request("/login"), &ctx).expect("domain");
            detector.finish(observation, decision);
        }
    }

    #[test]
    fn a_fixed_threshold_opens_an_incident_after_the_delay_and_closes_it_with_hysteresis() {
        let config = config(json!({
            "mode": "fixed", "min_rps": 10, "start_after_secs": 3, "end_after_secs": 2
        }));
        let detector = AttackDetector::default();
        let decision = drop_decision();

        send(&detector, &config, 1, "198.51.100.1:1", None);
        detector.tick(&config, 100, None);
        for second in 101..=103 {
            send(&detector, &config, 50, "203.0.113.9:1", Some(&decision));
            detector.tick(&config, second, None);
            if second < 103 {
                assert!(detector.incidents(second).is_empty(), "second {second}");
            }
        }

        let open = detector.incidents(103);
        assert_eq!(open.len(), 1);
        let incident = &open[0];
        assert_eq!(incident.domain.as_deref(), Some("a.example"));
        assert_eq!(incident.started_at, 101);
        assert_eq!(incident.ended_at, None);
        assert_eq!(incident.current.rps, 50);
        assert_eq!(incident.totals.blocked, 150);
        assert_eq!(incident.totals.bans, 150);
        assert_eq!(incident.layer, "GeoIP rules");
        assert_eq!(incident.top.ips[0].key, "203.0.113.9");
        assert_eq!(incident.top.rules[0].key, "geoip:CN");
        assert_eq!(incident.top.paths[0].key, "/login");

        // Above half the threshold keeps it open; below, for `end_after_secs`, ends it.
        send(&detector, &config, 6, "203.0.113.9:1", None);
        detector.tick(&config, 104, None);
        detector.tick(&config, 105, None);
        assert_eq!(detector.incidents(105)[0].ended_at, None);
        detector.tick(&config, 106, None);

        let ended = detector.incidents(106);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].ended_at, Some(105));
        assert_eq!(ended[0].peak.rps, 50);
        assert_eq!(ended[0].totals.requests, 156);
    }

    #[test]
    fn a_lone_spike_fades_without_an_incident() {
        let config = config(json!({ "mode": "fixed", "min_rps": 10, "start_after_secs": 3 }));
        let detector = AttackDetector::default();

        send(&detector, &config, 1, "198.51.100.1:1", None);
        detector.tick(&config, 0, None);
        for second in 1..=10 {
            let burst = match second {
                1 => 100,
                5 | 9 => 20,
                _ => 0,
            };
            send(&detector, &config, burst, "203.0.113.9:1", None);
            detector.tick(&config, second, None);
        }

        assert!(detector.incidents(10).is_empty());
    }

    #[test]
    fn a_flood_pulsing_on_and_off_still_opens_an_incident() {
        let config = config(json!({ "mode": "fixed", "min_rps": 10, "start_after_secs": 3 }));
        let detector = AttackDetector::default();

        send(&detector, &config, 1, "198.51.100.1:1", None);
        detector.tick(&config, 0, None);
        for second in 1..=10 {
            let burst = if second % 2 == 0 { 30 } else { 0 };
            send(&detector, &config, burst, "203.0.113.9:1", None);
            detector.tick(&config, second, None);
        }

        let open = detector.incidents(10);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].started_at, 2);
    }

    #[test]
    fn a_flood_far_over_the_threshold_opens_in_half_the_delay() {
        let config = config(json!({ "mode": "fixed", "min_rps": 10, "start_after_secs": 4 }));
        let detector = AttackDetector::default();

        send(&detector, &config, 1, "198.51.100.1:1", None);
        detector.tick(&config, 0, None);
        for second in 1..=2 {
            send(&detector, &config, 100, "203.0.113.9:1", None);
            detector.tick(&config, second, None);
        }

        assert_eq!(detector.incidents(2).len(), 1);
    }

    #[test]
    fn a_packet_flood_the_filter_lets_through_opens_an_l3_incident() {
        let config = config(json!({
            "xdp_min_pps": 1000, "baseline_multiplier": 4.0, "start_after_secs": 2
        }));
        let detector = AttackDetector::default();
        let passed = crate::xdp::STAT_PASSED as usize;
        let mut counters = vec![0u64; 32];
        warm(&detector, &config, 0.0, Some(3000.0), 0);

        detector.tick(&config, 0, Some(&counters));
        for second in 1..=30 {
            counters[passed] += 3000;
            detector.tick(&config, second, Some(&counters));
        }
        assert!(detector.incidents(30).is_empty(), "normal traffic");

        for second in 31..=32 {
            counters[passed] += 20_000;
            detector.tick(&config, second, Some(&counters));
        }
        let open = detector.incidents(32);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].kind, IncidentKind::L3);
        assert_eq!(open[0].layer, "none: packets passed the filter");
    }

    #[test]
    fn the_baseline_follows_normal_traffic_and_catches_a_multiple_of_it() {
        let config = config(json!({
            "mode": "baseline", "min_rps": 10, "baseline_multiplier": 4.0,
            "start_after_secs": 2, "end_after_secs": 2
        }));
        let detector = AttackDetector::default();
        warm(&detector, &config, 100.0, None, 0);

        detector.tick(&config, 0, None);
        for second in 1..=30 {
            send(&detector, &config, 100, "198.51.100.1:1", None);
            detector.tick(&config, second, None);
        }
        assert!(
            detector.incidents(30).is_empty(),
            "normal traffic above min_rps"
        );

        for second in 31..=32 {
            send(&detector, &config, 300, "198.51.100.1:1", None);
            detector.tick(&config, second, None);
        }
        assert!(detector.incidents(32).is_empty(), "three times normal");

        for second in 33..=34 {
            send(&detector, &config, 500, "203.0.113.9:1", None);
            detector.tick(&config, second, None);
        }
        let open = detector.incidents(34);
        assert_eq!(open.len(), 1);
        assert!(
            (400..=460).contains(&open[0].threshold),
            "{}",
            open[0].threshold
        );
        assert_eq!(open[0].layer, "none: requests reached the backend");
    }

    #[test]
    fn a_challenged_flood_is_caught_by_challenges_even_without_a_sampled_rule() {
        let config = config(json!({ "mode": "fixed", "min_rps": 10, "start_after_secs": 1 }));
        let detector = AttackDetector::default();
        let challenge = WafDecision {
            rule_id: "challenge-required".into(),
            verdict: WafVerdict::Challenge(None),
        };
        detector.tick(&config, 0, None);
        for second in 1..=2 {
            send(&detector, &config, 1, "198.51.100.1:1", None);
            send(&detector, &config, 40, "203.0.113.9:1", Some(&challenge));
            detector.tick(&config, second, None);
        }
        let open = detector.incidents(2);
        assert_eq!(open[0].layer, "challenges");
        assert_eq!(open[0].trigger, Trigger::Requests);
    }

    #[test]
    fn a_mostly_blocked_flood_counts_below_the_baseline() {
        let config = config(json!({
            "mode": "baseline", "min_rps": 10, "baseline_multiplier": 4.0, "blocked_ratio": 0.5,
            "start_after_secs": 1
        }));
        let detector = AttackDetector::default();
        let decision = drop_decision();
        warm(&detector, &config, 100.0, None, 0);

        detector.tick(&config, 0, None);
        for second in 1..=20 {
            send(&detector, &config, 100, "198.51.100.1:1", None);
            detector.tick(&config, second, None);
        }
        send(&detector, &config, 40, "198.51.100.1:1", None);
        send(&detector, &config, 60, "203.0.113.9:1", Some(&decision));
        detector.tick(&config, 21, None);

        assert_eq!(detector.incidents(21).len(), 1);
    }

    #[test]
    fn a_cold_domain_flooded_from_its_first_second_opens_an_incident() {
        let config = config(json!({ "mode": "baseline", "start_after_secs": 10 }));
        let detector = AttackDetector::default();

        detector.tick(&config, 0, None);
        for second in 1..=10 {
            send(&detector, &config, 1_400, "203.0.113.9:1", None);
            detector.tick(&config, second, None);
        }

        let open = detector.incidents(10);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].threshold, 200);
        assert_eq!(open[0].layer, "none: requests reached the backend");
    }

    #[test]
    fn a_ramp_from_ten_to_ten_thousand_in_a_minute_is_caught() {
        let config = config(json!({ "mode": "baseline", "start_after_secs": 10 }));
        let detector = AttackDetector::default();

        detector.tick(&config, 0, None);
        for second in 1..=60u64 {
            send(
                &detector,
                &config,
                10 + second * 9_990 / 60,
                "203.0.113.9:1",
                None,
            );
            detector.tick(&config, second, None);
        }
        assert_eq!(detector.incidents(60).len(), 1);

        // Even warm, a minute's ramp from the learnt level outruns a ten-minute average.
        let config = config_with_floor(10);
        let detector = AttackDetector::default();
        warm(&detector, &config, 10.0, None, 0);
        detector.tick(&config, 0, None);
        for second in 1..=60u64 {
            send(
                &detector,
                &config,
                10 + second * 9_990 / 60,
                "203.0.113.9:1",
                None,
            );
            detector.tick(&config, second, None);
        }
        assert_eq!(detector.incidents(60).len(), 1);
    }

    fn config_with_floor(min_rps: u64) -> Arc<DitchConfig> {
        config(json!({ "mode": "baseline", "min_rps": min_rps, "start_after_secs": 10 }))
    }

    #[test]
    fn a_restored_baseline_survives_a_restart() {
        let config = config_with_floor(10);
        let before = AttackDetector::default();
        warm(&before, &config, 50.0, None, 0);
        before.tick(&config, 0, None);
        for second in 1..=30 {
            send(&before, &config, 50, "198.51.100.1:1", None);
            before.tick(&config, second, None);
        }
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let path = tmp.path().join("detector-baselines.json");
        before.baselines(30).write(&path).expect("write");

        // The restarted node meets the attack at once and still measures it against 50 req/s.
        let after = AttackDetector::default();
        after.restore(SavedBaselines::read(&path), &config, 40);
        after.tick(&config, 40, None);
        for second in 41..=50 {
            send(&after, &config, 1_000, "203.0.113.9:1", None);
            after.tick(&config, second, None);
        }
        let open = after.incidents(50);
        assert_eq!(open.len(), 1);
        assert!(
            (190..=210).contains(&open[0].threshold),
            "{}",
            open[0].threshold
        );

        // Older than the average's memory, or for a domain no longer here, it is ignored.
        let stale = AttackDetector::default();
        stale.restore(SavedBaselines::read(&path), &config, 30 + 601);
        assert!(stale.baselines(631).domains.is_empty());
        let mut other = (*config).clone();
        other.domains.clear();
        let gone = AttackDetector::default();
        gone.restore(SavedBaselines::read(&path), &other, 40);
        assert!(gone.baselines(40).domains.is_empty());
    }

    #[test]
    fn a_second_with_no_requests_opens_nothing() {
        let config = config(json!({ "mode": "baseline", "start_after_secs": 1 }));
        let detector = AttackDetector::default();
        for second in 0..=30 {
            detector.tick(&config, second, None);
        }
        assert!(detector.incidents(30).is_empty());
        let saved = detector.baselines(30);
        assert_eq!(saved.domains["a.example"].baseline, 0.0);
        assert_eq!(saved.domains["a.example"].samples, 30);
    }

    #[test]
    fn xdp_drops_open_an_l3_incident_named_after_the_top_preset() {
        let config = config(json!({
            "xdp_min_pps": 1000, "start_after_secs": 2, "end_after_secs": 1
        }));
        let detector = AttackDetector::default();
        let synflood = usize::from(crate::xdp::PRESET_SYNFLOOD);
        let passed = crate::xdp::STAT_PASSED as usize;
        let mut counters = vec![0u64; 32];

        detector.tick(&config, 0, Some(&counters));
        for second in 1..=3 {
            counters[synflood] += 5000;
            counters[passed] += 1_000_000;
            detector.tick(&config, second, Some(&counters));
        }

        let open = detector.incidents(3);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].kind, IncidentKind::L3);
        assert_eq!(open[0].layer, "XDP: synflood");
        assert_eq!(open[0].current.pps, 5000);
        assert_eq!(open[0].totals.dropped_packets, 15_000);

        detector.tick(&config, 4, Some(&counters));
        assert_eq!(detector.incidents(4)[0].ended_at, Some(4));
    }

    #[test]
    fn nothing_is_sampled_while_a_domain_is_calm() {
        let config = config(json!({ "mode": "fixed", "min_rps": 1000 }));
        let detector = AttackDetector::default();

        send(&detector, &config, 50, "203.0.113.9:1", None);
        detector.tick(&config, 1, None);

        let counters = detector.counters("a.example");
        assert!(!counters.sampling.hot.load(Ordering::Relaxed));
        assert!(counters.hitters.lock().expect("lock").ips.top(1).is_empty());
    }

    #[test]
    fn floods_are_sampled_with_weights_that_keep_the_counts_close() {
        let config = config(json!({ "mode": "fixed", "min_rps": 10, "start_after_secs": 1 }));
        let detector = AttackDetector::default();

        detector.tick(&config, 0, None);
        send(&detector, &config, 20_000, "203.0.113.9:1", None);
        detector.tick(&config, 1, None);
        send(&detector, &config, 20_000, "203.0.113.9:1", None);
        detector.tick(&config, 2, None);
        send(&detector, &config, 20_000, "203.0.113.9:1", None);
        detector.tick(&config, 3, None);

        let counters = detector.counters("a.example");
        assert_eq!(counters.sampling.stride.load(Ordering::Relaxed), 20);
        // The two seconds after the first, which made the domain hot.
        let open = detector.incidents(3);
        let sampled = open[0].top.ips[0].count;
        assert!((38_000..=42_000).contains(&sampled), "{sampled}");
    }

    #[test]
    fn a_calm_domain_samples_every_request_and_a_flood_one_per_stride() {
        let config = config(json!({ "mode": "fixed", "min_rps": 10, "start_after_secs": 1 }));
        let detector = AttackDetector::default();
        let ctx = context(&config, "203.0.113.9:1");

        let calm = detector.begin(&request("/"), &ctx).expect("domain");
        assert!(!calm.is_hot() && calm.is_sampled());
        detector.finish(calm, None);

        detector.tick(&config, 0, None);
        for second in 1..=3 {
            send(&detector, &config, 20_000, "203.0.113.9:1", None);
            detector.tick(&config, second, None);
        }
        let sampled = (0..2_000)
            .filter(|_| {
                let observation = detector.begin(&request("/"), &ctx).expect("domain");
                assert!(observation.is_hot());
                let sampled = observation.is_sampled();
                detector.finish(observation, None);
                sampled
            })
            .count();
        assert_eq!(sampled, 100);
    }

    #[test]
    fn a_context_keeps_its_counters_for_the_detector_that_filled_it() {
        let config = config(json!({}));
        let (first, second) = (AttackDetector::default(), AttackDetector::default());
        let ctx = context(&config, "203.0.113.9:1");

        for detector in [&first, &first, &second] {
            let observation = detector.begin(&request("/"), &ctx).expect("domain");
            detector.finish(observation, None);
        }

        let requests = |detector: &AttackDetector| detector.counters("a.example").read().requests;
        assert_eq!((requests(&first), requests(&second)), (2, 1));
    }

    #[test]
    fn domains_that_left_the_configuration_are_forgotten_once_calm() {
        let config = config(json!({}));
        let detector = AttackDetector::default();
        send(&detector, &config, 1, "198.51.100.1:1", None);
        detector.tick(&config, 1, None);

        let mut empty = (*config).clone();
        empty.domains.clear();
        detector.tick(&empty, 2, None);

        assert!(detector.inner.domains.is_empty());
    }

    #[test]
    fn rule_ids_map_to_the_layer_that_stopped_the_request() {
        for (rule, layer) in [
            ("ban:ratelimit", "bans"),
            ("rate-limit:hard", "rate limiting"),
            ("geoip:CN", "GeoIP rules"),
            ("malicious:spamhaus", "network lists"),
            ("ja4-mismatch", "anti-bot"),
            ("bot:scanner", "anti-bot"),
            ("path:traversal", "path rules"),
            ("lfi-target", "path rules"),
            ("challenge-verify", "challenges"),
            ("under-attack", "Under Attack"),
            ("body-size-limit", "protocol checks"),
            ("something", "WAF rules"),
        ] {
            assert_eq!(layer_of(rule), layer, "{rule}");
        }
    }
}
