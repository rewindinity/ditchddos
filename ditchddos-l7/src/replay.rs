//! What a change of the rules would do to the traffic of the last day. Each node keeps a random
//! sample of its requests, in memory only and without cookie values or credentials, and runs it
//! through the rules in force and the proposed ones. Only the differences are reported, so what a
//! sample cannot show, such as a body, does not turn up as a change.

use crate::config::{DitchConfig, DomainConfig, ExpectedAnswer};
use crate::ipset::IpSetManager;
use crate::rule_test::Recorded;
use crate::server::handler::ReqBody;
use crate::server::metadata::{RequestContext, TransportSecurity};
use crate::waf::{WafDecision, WafVerdict};
use dashmap::DashMap;
use http::header::{AUTHORIZATION, COOKIE, REFERER, USER_AGENT};
use http::{Request, StatusCode};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const WINDOW_SECS: u64 = 24 * 3600;
const BUCKET_SECS: u64 = 15 * 60;
/// Of each kind in each bucket.
const KEPT: usize = 40;
const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 8 * 1024;
/// Copying a request is what costs, so a flood does not have every one of its requests copied.
const COPIES_PER_SEC: u64 = 500;
const MAX_REPLAYED: usize = 6_000;
const TIME_LIMIT: Duration = Duration::from_secs(20);
const MAX_EXAMPLES: usize = 8;
const REDACTED: &[u8] = b"x";

/// Kept apart, or the few visitors who signed in would drown in what a flood sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    SignedIn = 0,
    Passed = 1,
    Stopped = 2,
}

struct Kept {
    at: u64,
    request: Recorded,
    bytes: usize,
}

#[derive(Default)]
struct Bucket {
    start: u64,
    seen: [u64; 3],
    kept: [Vec<Kept>; 3],
}

impl Bucket {
    fn bytes(&self) -> usize {
        self.kept.iter().flatten().map(|kept| kept.bytes).sum()
    }
}

/// The sample of one domain.
#[derive(Default)]
pub(crate) struct DomainSample {
    /// Requests of each kind since the newest bucket began.
    seen: [AtomicU64; 3],
    buckets: Mutex<VecDeque<Bucket>>,
}

static SAMPLES: LazyLock<DashMap<String, Arc<DomainSample>>> = LazyLock::new(DashMap::new);
static BYTES: AtomicUsize = AtomicUsize::new(0);
static HOLDS_ANY: AtomicBool = AtomicBool::new(false);
/// The second in the upper half, the copies made in it in the lower.
static COPIES: AtomicU64 = AtomicU64::new(0);

impl DomainSample {
    fn buckets(&self) -> MutexGuard<'_, VecDeque<Bucket>> {
        self.buckets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add(&self, kind: Kind, request: Option<Recorded>, now: u64) {
        let seen = &self.seen[kind as usize];
        let Some(request) = request else {
            seen.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let bytes = request.size();
        let start = now - now % BUCKET_SECS;
        let mut buckets = self.buckets();
        if buckets.back().is_none_or(|newest| newest.start < start) {
            let counts = [0, 1, 2].map(|at: usize| self.seen[at].swap(0, Ordering::Relaxed));
            if let Some(ended) = buckets.back_mut() {
                ended.seen = counts;
            }
            buckets.push_back(Bucket {
                start,
                ..Bucket::default()
            });
        }
        let nth = seen.fetch_add(1, Ordering::Relaxed) + 1;
        let Some(newest) = buckets.back_mut() else {
            return;
        };
        let kept = &mut newest.kept[kind as usize];
        let new = Kept {
            at: now,
            request,
            bytes,
        };
        // Every request of the bucket ends up equally likely to be in it.
        if kept.len() < KEPT {
            kept.push(new);
            BYTES.fetch_add(bytes, Ordering::Relaxed);
        } else if let Some(old) = usize::try_from(random() % nth)
            .ok()
            .and_then(|place| kept.get_mut(place))
        {
            BYTES.fetch_add(bytes, Ordering::Relaxed);
            BYTES.fetch_sub(old.bytes, Ordering::Relaxed);
            *old = new;
        }
        let expired = now.saturating_sub(WINDOW_SECS);
        while buckets.front().is_some_and(|oldest| oldest.start < expired) {
            drop_oldest(&mut buckets);
        }
    }

    fn oldest(&self) -> Option<u64> {
        self.buckets().front().map(|bucket| bucket.start)
    }
}

fn drop_oldest(buckets: &mut VecDeque<Bucket>) {
    if let Some(bucket) = buckets.pop_front() {
        BYTES.fetch_sub(bucket.bytes(), Ordering::Relaxed);
    }
}

/// Not for secrets.
fn random() -> u64 {
    thread_local! {
        static STATE: std::cell::Cell<u64> = std::cell::Cell::new(
            std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0) | 1,
        );
    }
    STATE.with(|state| {
        let mut next = state.get();
        next ^= next << 13;
        next ^= next >> 7;
        next ^= next << 17;
        state.set(next);
        next
    })
}

/// Shortens the window of whoever holds the oldest requests, until all fit.
fn make_room() {
    while BYTES.load(Ordering::Relaxed) > MAX_BYTES {
        let oldest = SAMPLES
            .iter()
            .filter_map(|entry| Some((entry.value().oldest()?, Arc::clone(entry.value()))))
            .min_by_key(|(start, _)| *start);
        let Some((_, sample)) = oldest else {
            return;
        };
        drop_oldest(&mut sample.buckets());
    }
}

fn forget_all() {
    // Looked at first, as with the sample off every request comes here.
    if HOLDS_ANY.load(Ordering::Acquire) && HOLDS_ANY.swap(false, Ordering::AcqRel) {
        SAMPLES.retain(|_, sample| {
            let mut buckets = sample.buckets();
            while !buckets.is_empty() {
                drop_oldest(&mut buckets);
            }
            false
        });
    }
}

fn may_copy(now: u64) -> bool {
    let second = now << 32;
    let held = COPIES.load(Ordering::Relaxed);
    if held >> 32 != second >> 32 {
        COPIES.store(second | 1, Ordering::Relaxed);
        return true;
    }
    held & 0xffff_ffff < COPIES_PER_SEC && {
        COPIES.fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// Names that applications give the cookie of a signed-in visitor.
fn is_session_cookie(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    !name.starts_with("__ditch")
        && ["sess", "sid", "auth", "token", "login", "logged_in", "jwt"]
            .iter()
            .any(|part| name.contains(part))
}

/// Of a header or of a query parameter.
fn is_secret(name: &str) -> bool {
    const PARTS: &[&str] = &[
        "auth",
        "token",
        "secret",
        "key",
        "session",
        "csrf",
        "xsrf",
        "passw",
        "pwd",
        "jwt",
        "signature",
        "credential",
    ];
    const WHOLE: &[&str] = &["code", "sig", "sid", "otp", "pass"];
    let name = name.to_ascii_lowercase();
    (PARTS.iter().any(|part| name.contains(part)) || WHOLE.contains(&name.as_str()))
        && name != "sec-websocket-key"
        && !name.contains("keyword")
}

/// The names of the cookies with their values gone. One without a name is all value.
fn without_values(cookies: &str) -> String {
    let names: Vec<String> = cookies
        .split(';')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, _)| name.trim())
        .filter(|name| !name.is_empty() && !name.starts_with("__ditch"))
        .map(|name| format!("{name}=x"))
        .collect();
    names.join("; ")
}

/// An address whose query holds no secrets, such as the token of a link to reset a password.
fn without_secrets(url: &str) -> Cow<'_, str> {
    let Some((path, query)) = url.split_once('?') else {
        return Cow::Borrowed(url);
    };
    let secret = |pair: &str| {
        pair.split_once('=').is_some_and(|(name, _)| {
            is_secret(&percent_encoding::percent_decode_str(name).decode_utf8_lossy())
        })
    };
    if !query.split('&').any(secret) {
        return Cow::Borrowed(url);
    }
    let pairs: Vec<Cow<'_, str>> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((name, _)) if secret(pair) => Cow::Owned(format!("{name}=x")),
            _ => Cow::Borrowed(pair),
        })
        .collect();
    Cow::Owned(format!("{path}?{}", pairs.join("&")))
}

/// A request on its way, to be kept or only counted once its answer is known.
pub(crate) struct Pending {
    sample: Arc<DomainSample>,
    signed_in: bool,
    request: Option<Recorded>,
}

pub(crate) fn begin(req: &Request<ReqBody>, ctx: &RequestContext) -> Option<Pending> {
    if !ctx.config().traffic_sample.enabled {
        forget_all();
        return None;
    }
    let (domain, runtime) = ctx.domain().zip(ctx.domain_runtime())?;
    let sample = Arc::clone(runtime.sample.get_or_init(|| {
        HOLDS_ANY.store(true, Ordering::Release);
        Arc::clone(&SAMPLES.entry(domain.domain.clone()).or_default())
    }));
    let cookies = req
        .headers()
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok());
    let mut signed_in = req.headers().contains_key(AUTHORIZATION);
    let mut cleared = false;
    for pair in cookies.flat_map(|cookies| cookies.split(';')) {
        let name = pair.split('=').next().unwrap_or_default().trim();
        signed_in |= is_session_cookie(name);
        cleared |= name == crate::challenge::CLEARANCE_COOKIE;
    }
    let request = may_copy(crate::challenge::unix_now())
        .then(|| record(req, ctx, cleared))
        .flatten();
    Some(Pending {
        sample,
        signed_in,
        request,
    })
}

fn record(req: &Request<ReqBody>, ctx: &RequestContext, cleared: bool) -> Option<Recorded> {
    let headers = req.headers();
    let size = headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len())
        .sum::<usize>()
        + req
            .uri()
            .path_and_query()
            .map_or(0, |path| path.as_str().len());
    if size > MAX_REQUEST_BYTES {
        return None;
    }
    let headers = headers
        .iter()
        .map(|(name, value)| {
            let value = if name == COOKIE {
                without_values(&String::from_utf8_lossy(value.as_bytes())).into_bytes()
            } else if is_secret(name.as_str()) {
                REDACTED.to_vec()
            } else if name == REFERER {
                without_secrets(&String::from_utf8_lossy(value.as_bytes()))
                    .into_owned()
                    .into_bytes()
            } else {
                value.as_bytes().to_vec()
            };
            (name.clone(), value.into_boxed_slice())
        })
        .collect();
    let connection = ctx.connection();
    let ja4 = match &connection.security {
        TransportSecurity::Tls { ja4, .. } | TransportSecurity::Quic { ja4, .. } => {
            ja4.as_ref().map(|ja4| ja4.as_str().to_owned())
        }
        _ => None,
    };
    Some(Recorded {
        peer: connection.peer_addr,
        encrypted: connection.is_encrypted(),
        ja4,
        host: ctx.host().to_owned(),
        method: req.method().clone(),
        uri: without_secrets(&req.uri().to_string()).into_owned(),
        version: req.version(),
        headers,
        cleared,
    })
}

impl Pending {
    pub(crate) fn finish(self, decision: Option<&WafDecision>, status: StatusCode) {
        let stopped = decision.is_some_and(|decision| {
            !matches!(decision.verdict, WafVerdict::Pass | WafVerdict::Bypass)
        });
        let kind = if stopped {
            Kind::Stopped
        } else if self.signed_in && status.as_u16() < 400 {
            Kind::SignedIn
        } else {
            Kind::Passed
        };
        self.sample
            .add(kind, self.request, crate::challenge::unix_now());
        if BYTES.load(Ordering::Relaxed) > MAX_BYTES {
            make_room();
        }
    }
}

/// A request whose answer changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Example {
    pub at: u64,
    pub client_ip: IpAddr,
    pub method: String,
    /// Without its query.
    pub path: String,
    pub agent: String,
    pub rule: Option<String>,
    pub signed_in: bool,
}

/// All requests that go from one answer to another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shift {
    pub from: ExpectedAnswer,
    pub to: ExpectedAnswer,
    /// Estimated for all traffic from the ones in the sample.
    pub requests: u64,
    /// Of them, those with a session cookie or credentials that the backend had accepted.
    pub signed_in: u64,
    /// Different addresses in the sample, so at least as many in all.
    pub clients: u64,
    /// The rules that change the answer, with their share of `requests`.
    pub rules: BTreeMap<String, u64>,
    pub examples: Vec<Example>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    /// The sample is on.
    pub enabled: bool,
    /// When the oldest request of the sample came.
    pub since: Option<u64>,
    /// All requests in that time.
    pub requests: u64,
    /// How many of them were replayed.
    pub checked: u64,
    pub shifts: Vec<Shift>,
}

impl ReplayReport {
    /// Adds what another node saw.
    pub fn merge(&mut self, other: Self) {
        self.enabled |= other.enabled;
        self.since = match (self.since, other.since) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.requests += other.requests;
        self.checked += other.checked;
        for shift in other.shifts {
            let same = |held: &&mut Shift| held.from == shift.from && held.to == shift.to;
            let Some(held) = self.shifts.iter_mut().find(same) else {
                self.shifts.push(shift);
                continue;
            };
            held.requests += shift.requests;
            held.signed_in += shift.signed_in;
            held.clients += shift.clients;
            for (rule, count) in shift.rules {
                *held.rules.entry(rule).or_default() += count;
            }
            held.examples.extend(shift.examples);
            held.examples.sort_by_key(|example| !example.signed_in);
            held.examples.truncate(MAX_EXAMPLES);
        }
    }
}

struct Tally {
    shift: Shift,
    clients: HashSet<IpAddr>,
    requests: f64,
    signed_in: f64,
    rules: BTreeMap<String, f64>,
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
const fn whole(estimate: f64) -> u64 {
    let rounded = estimate.round() as u64;
    if rounded == 0 { 1 } else { rounded }
}

/// The rules of a domain without what cannot be judged from a sample: a day replayed within a second
/// would run into every limit on how often something may happen.
fn timeless(mut config: DitchConfig, index: usize, under_attack: bool) -> DitchConfig {
    if under_attack {
        config = crate::under_attack::as_if_on(&config, index, crate::challenge::unix_now());
    }
    config.domains[index].waf.rate_limit.enabled = false;
    config
}

/// Replays the sample of `proposed.domain` on this node. `config` is the one in force, without
/// Under Attack mode applied; `under_attack` says whether it is on for the domain.
pub(crate) async fn run(
    config: Arc<DitchConfig>,
    current: &str,
    proposed: DomainConfig,
    under_attack: bool,
    ip_sets: IpSetManager,
) -> ReplayReport {
    let mut report = ReplayReport {
        enabled: config.traffic_sample.enabled,
        ..ReplayReport::default()
    };
    let Some(index) = config
        .domains
        .iter()
        .position(|domain| domain.domain == current)
    else {
        return report;
    };
    let Some(sample) = SAMPLES.get(current).map(|entry| Arc::clone(entry.value())) else {
        return report;
    };

    let expired = crate::challenge::unix_now().saturating_sub(WINDOW_SECS);
    // Copied out, as requests wait for this lock.
    let mut requests: Vec<(u64, bool, f64, Recorded)> = Vec::new();
    {
        let buckets = sample.buckets();
        let newest = buckets.len().saturating_sub(1);
        for (at, bucket) in buckets.iter().enumerate() {
            if bucket.start < expired {
                continue;
            }
            for (kind, kept) in bucket.kept.iter().enumerate() {
                let seen = if at == newest {
                    sample.seen[kind].load(Ordering::Relaxed)
                } else {
                    bucket.seen[kind]
                };
                report.requests += seen;
                #[allow(clippy::cast_precision_loss)]
                let weight = (seen as f64 / kept.len().max(1) as f64).max(1.0);
                requests.extend(kept.iter().map(|kept| {
                    (
                        kept.at,
                        kind == Kind::SignedIn as usize,
                        weight,
                        kept.request.clone(),
                    )
                }));
            }
        }
    }
    report.since = requests.iter().map(|(at, ..)| *at).min();
    let every = requests.len().div_ceil(MAX_REPLAYED).max(1);

    let before = (*config).clone();
    let mut after = before.clone();
    after.domains[index] = proposed;
    // The recorded requests name the hosts the domain has now.
    after.domains[index].domain = current.to_owned();
    let replayer = |config| {
        let config = timeless(config, index, under_attack);
        crate::rule_test::Replayer::new(config, index, ip_sets.clone())
    };
    let (before, after) = (replayer(before), replayer(after));

    let started = Instant::now();
    let mut tallies: Vec<Tally> = Vec::new();
    #[allow(clippy::cast_precision_loss)]
    let stride = every as f64;
    for (at, signed_in, weight, request) in requests.into_iter().step_by(every) {
        if started.elapsed() > TIME_LIMIT {
            break;
        }
        report.checked += 1;
        let (Some(was), Some(is)) = (before.answer(&request).await, after.answer(&request).await)
        else {
            continue;
        };
        let (from, to) = (was.answer(), is.answer());
        if from == to {
            continue;
        }
        let place = tallies
            .iter()
            .position(|tally| tally.shift.from == from && tally.shift.to == to)
            .unwrap_or_else(|| {
                tallies.push(Tally {
                    shift: Shift {
                        from,
                        to,
                        requests: 0,
                        signed_in: 0,
                        clients: 0,
                        rules: BTreeMap::new(),
                        examples: Vec::new(),
                    },
                    clients: HashSet::new(),
                    requests: 0.0,
                    signed_in: 0.0,
                    rules: BTreeMap::new(),
                });
                tallies.len() - 1
            });
        let tally = &mut tallies[place];
        let weight = weight * stride;
        // What lets a request through is the end of the rule that had stopped it.
        let rule = if to == ExpectedAnswer::Pass {
            was.rule.or(is.rule)
        } else {
            is.rule
        };
        tally.requests += weight;
        if signed_in {
            tally.signed_in += weight;
        }
        if let Some(rule) = &rule {
            *tally.rules.entry(rule.clone()).or_default() += weight;
        }
        let client_ip = after.client(&request).unwrap_or(request.peer.ip());
        if tally.clients.insert(client_ip)
            && (tally.shift.examples.len() < MAX_EXAMPLES || signed_in)
        {
            tally.shift.examples.push(Example {
                at,
                client_ip,
                method: request.method.to_string(),
                path: request
                    .uri
                    .split('?')
                    .next()
                    .unwrap_or_default()
                    .chars()
                    .take(200)
                    .collect(),
                agent: request
                    .headers
                    .iter()
                    .find(|(name, _)| name == USER_AGENT)
                    .map(|(_, value)| String::from_utf8_lossy(value).chars().take(200).collect())
                    .unwrap_or_default(),
                rule,
                signed_in,
            });
        }
    }
    report.shifts = tallies
        .into_iter()
        .map(|mut tally| {
            tally.shift.requests = whole(tally.requests);
            if tally.signed_in > 0.0 {
                tally.shift.signed_in = whole(tally.signed_in);
            }
            tally.shift.clients = tally.clients.len() as u64;
            tally.shift.rules = tally
                .rules
                .into_iter()
                .map(|(rule, count)| (rule, whole(count)))
                .collect();
            tally
                .shift
                .examples
                .sort_by_key(|example| !example.signed_in);
            tally.shift.examples.truncate(MAX_EXAMPLES);
            tally.shift
        })
        .collect();
    report
        .shifts
        .sort_by_key(|shift| std::cmp::Reverse(shift.requests));
    report
}

/// What the page says about the sample itself.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Held {
    pub(crate) bytes: usize,
    pub(crate) max_bytes: usize,
    pub(crate) window_secs: u64,
    pub(crate) since: Option<u64>,
}

pub(crate) fn held() -> Held {
    Held {
        bytes: BYTES.load(Ordering::Relaxed),
        max_bytes: MAX_BYTES,
        window_secs: WINDOW_SECS,
        since: SAMPLES
            .iter()
            .filter_map(|entry| entry.value().oldest())
            .min(),
    }
}

/// Longer than a node may take for its own share.
pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// One at a time on a node, as it keeps a core busy.
static RUNNING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// What the panel asks of each node.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ReplayRequest {
    pub(crate) current: String,
    pub(crate) proposed: DomainConfig,
}

/// # Errors
/// Another replay is running, or the rules do not compile on this node.
pub(crate) async fn run_off_reactor(
    engine: &crate::config::ConfigEngine,
    under_attack: &crate::under_attack::UnderAttack,
    ip_sets: IpSetManager,
    current: String,
    proposed: DomainConfig,
) -> Result<ReplayReport, String> {
    let Ok(_running) = RUNNING.try_acquire() else {
        return Err("another check of recent traffic is running".to_string());
    };
    let config = engine.snapshot();
    let active = under_attack
        .derive(&config)
        .domains
        .iter()
        .any(|domain| domain.domain == current && domain.waf.active_under_attack.is_some());
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        runtime.block_on(run(config, &current, proposed, active, ip_sets))
    })
    .await
    .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::handler::empty_response_body;
    use crate::server::metadata::ConnectionMetadata;
    use serde_json::json;
    use std::net::SocketAddr;

    fn config(name: &str, waf: serde_json::Value) -> Arc<DitchConfig> {
        let domain = serde_json::from_value(json!({
            "domain": name, "waf": waf,
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:8080" },
        }));
        Arc::new(DitchConfig {
            domains: vec![domain.expect("domain")],
            traffic_sample: crate::config::TrafficSampleConfig { enabled: true },
            ..DitchConfig::default()
        })
    }

    fn send(config: &Arc<DitchConfig>, ip: &str, path: &str, cookie: Option<&str>, stopped: bool) {
        let peer: SocketAddr = format!("{ip}:4000").parse().expect("peer");
        let host = config.domains[0].domain.clone();
        let ctx = RequestContext::new(
            Arc::new(ConnectionMetadata::plaintext(peer, peer)),
            Arc::clone(config),
            host.clone(),
            Some(0),
        );
        let mut req = Request::builder()
            .uri(path)
            .header("host", host)
            .header(
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
            )
            .header("accept", "text/html")
            .header("accept-language", "en")
            .header("accept-encoding", "gzip")
            .header("x-api-key", "hunter2");
        if let Some(cookie) = cookie {
            req = req.header("cookie", cookie);
        }
        let req = req.body(empty_response_body()).expect("request");
        let decision = stopped.then(|| {
            WafDecision::new(
                "test",
                WafVerdict::Drop {
                    status: StatusCode::FORBIDDEN,
                },
            )
        });
        begin(&req, &ctx)
            .expect("the sample is on")
            .finish(decision.as_ref(), StatusCode::OK);
    }

    async fn sets() -> IpSetManager {
        let base = tempfile::TempDir::new().expect("tempdir");
        let layout = crate::layout::DirectoryLayout::new(base.path());
        layout.ensure_directories().expect("directories");
        IpSetManager::load_from_layout(&layout).await.expect("sets")
    }

    async fn propose(config: &Arc<DitchConfig>, waf: serde_json::Value) -> ReplayReport {
        let name = config.domains[0].domain.clone();
        let mut proposed = config.domains[0].clone();
        proposed.waf = serde_json::from_value(waf).expect("waf");
        run(Arc::clone(config), &name, proposed, false, sets().await).await
    }

    #[tokio::test]
    async fn only_what_the_change_does_is_reported() {
        let config = config(
            "replay-diff.example",
            json!({ "ip_blacklist": ["9.9.9.9"] }),
        );
        for client in 1..=10 {
            send(&config, &format!("1.2.3.{client}"), "/shop", None, false);
        }
        send(
            &config,
            "5.5.5.5",
            "/account?id=7",
            Some("PHPSESSID=secret; a=b"),
            false,
        );
        send(&config, "9.9.9.9", "/", None, true);

        let same = propose(&config, json!({ "ip_blacklist": ["9.9.9.9"] })).await;
        assert_eq!((same.requests, same.checked), (12, 12));
        assert_eq!(same.shifts, [], "nothing changes");

        let report = propose(
            &config,
            json!({ "ip_blacklist": ["1.2.3.0/29", "5.5.5.5"] }),
        )
        .await;
        assert_eq!(report.shifts.len(), 2, "{report:?}");
        let blocked = &report.shifts[0];
        assert_eq!(
            (blocked.from, blocked.to),
            (ExpectedAnswer::Pass, ExpectedAnswer::Block)
        );
        assert_eq!(
            (blocked.requests, blocked.signed_in, blocked.clients),
            (8, 1, 8)
        );
        let first = &blocked.examples[0];
        assert!(first.signed_in, "the ones that hurt come first");
        assert_eq!(first.path, "/account");
        let freed = &report.shifts[1];
        assert_eq!((freed.to, freed.requests), (ExpectedAnswer::Pass, 1));
    }

    #[tokio::test]
    async fn a_flood_does_not_push_out_the_signed_in_and_is_estimated_whole() {
        let config = config("replay-flood.example", json!({}));
        for _ in 0..3 {
            send(&config, "5.5.5.5", "/account", Some("session_id=1"), false);
        }
        for _ in 0..400 {
            send(&config, "6.6.6.6", "/", None, false);
        }
        let report = propose(&config, json!({ "ip_blacklist": ["5.5.5.5", "6.6.6.6"] })).await;
        assert_eq!(report.requests, 403);
        assert!(report.checked <= 3 + KEPT as u64, "{}", report.checked);
        assert_eq!(report.shifts[0].signed_in, 3);
        assert_eq!(report.shifts[0].requests, 403);
    }

    #[tokio::test]
    async fn no_secret_is_kept() {
        let config = config("replay-secret.example", json!({}));
        let cookie = "sid=topsecret; __ditch_clearance=topsecret; topsecret";
        let path = "/reset?lang=pl&reset_%74oken=topsecret&code=topsecret&pass=topsecret";
        send(&config, "5.5.5.5", path, Some(cookie), false);
        let sample = Arc::clone(SAMPLES.get("replay-secret.example").expect("held").value());
        let kept = format!("{:?}", sample.buckets()[0].kept[0][0].request);
        let written = |text: &str| format!("{:?}", text.as_bytes());
        for secret in ["topsecret", "hunter2"] {
            let bytes = written(secret);
            assert!(!kept.contains(bytes.trim_matches(['[', ']'])), "{kept}");
            assert!(!kept.contains(secret), "{kept}");
        }
        assert!(
            kept.contains("/reset?lang=pl&reset_%74oken=x&code=x&pass=x"),
            "{kept}"
        );
        assert!(kept.contains("cleared: true"));
    }

    #[test]
    fn a_referer_keeps_no_secret_and_other_values_stay() {
        assert_eq!(
            without_secrets("https://a.example/x?q=1%27+OR+1&access_token=abc"),
            "https://a.example/x?q=1%27+OR+1&access_token=x"
        );
        for plain in ["/", "/token/abc", "/?keyword=a&page=2", "/?token"] {
            assert_eq!(without_secrets(plain), plain);
        }
    }

    #[test]
    fn nodes_are_added_up() {
        let shift = |requests, signed_in| Shift {
            from: ExpectedAnswer::Pass,
            to: ExpectedAnswer::Block,
            requests,
            signed_in,
            clients: 1,
            rules: BTreeMap::from([("a".into(), requests)]),
            examples: Vec::new(),
        };
        let mut one = ReplayReport {
            enabled: true,
            since: Some(20),
            requests: 5,
            checked: 5,
            shifts: vec![shift(3, 1)],
        };
        one.merge(ReplayReport {
            since: Some(10),
            shifts: vec![shift(4, 0)],
            ..one.clone()
        });
        assert_eq!((one.since, one.requests), (Some(10), 10));
        assert_eq!(one.shifts.len(), 1);
        assert_eq!((one.shifts[0].requests, one.shifts[0].rules["a"]), (7, 7));
    }
}
