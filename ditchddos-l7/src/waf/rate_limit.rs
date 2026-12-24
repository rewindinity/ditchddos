use super::path::PathMatcher;
use super::policy::WafConfigError;
use super::{BanPreset, RuleId, WafDecision, WafRequest, WafRule, WafVerdict};
use crate::config::{DomainConfig, RateLimitKey, RuleAction, WafAction};
use crate::metrics::ClientTable;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use http::StatusCode;
use std::collections::HashMap;
use std::hash::BuildHasher as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// A full table is swept this often instead, so expired counters make room soon.
const FULL_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
const MAX_CLIENT_COUNTERS: usize = 1 << 19;
const MAX_NETWORK_COUNTERS: usize = 1 << 17;
/// Apart from the clients' table, since a client can make up any number of cookies or headers.
const MAX_KEY_COUNTERS: usize = 1 << 17;

/// One host usually controls a whole IPv6 prefix, so counting single addresses would let it rotate
/// past the limit and fill the table.
pub(crate) fn rate_bucket(ip: IpAddr) -> IpAddr {
    crate::net::client_bucket(ip)
}

/// A number per scope name, the same across configurations so that a reload keeps the counters.
/// Names come from the configuration only.
static SCOPES: LazyLock<Mutex<HashMap<String, u32>>> = LazyLock::new(Mutex::default);

pub(crate) fn scope_id(name: String) -> u32 {
    let mut scopes = SCOPES.lock().unwrap_or_else(PoisonError::into_inner);
    let next = u32::try_from(scopes.len()).unwrap_or(u32::MAX);
    *scopes.entry(name).or_insert(next)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RateKey {
    scope: u32,
    client: IpAddr,
}

/// Two buckets instead of a timestamp log, so a client costs the same memory at any request rate.
/// The previous bucket counts in proportion to how much of it still overlaps the sliding window.
#[derive(Debug, Clone, Copy)]
struct WindowCounter {
    bucket_start: Instant,
    previous: u64,
    current: u64,
    expires_at: Instant,
}

impl WindowCounter {
    fn new(now: Instant) -> Self {
        Self {
            bucket_start: now,
            previous: 0,
            current: 0,
            expires_at: now,
        }
    }

    fn record(&mut self, now: Instant, window: Duration) -> u64 {
        let elapsed = now.saturating_duration_since(self.bucket_start);
        if elapsed >= window * 2 {
            self.previous = 0;
            self.current = 0;
            self.bucket_start = now;
        } else if elapsed >= window {
            self.previous = self.current;
            self.current = 0;
            self.bucket_start += window;
        }

        self.current = self.current.saturating_add(1);
        self.expires_at = now + window * 2;

        let in_bucket = now.saturating_duration_since(self.bucket_start);
        let overlap = window.saturating_sub(in_bucket).as_millis();
        let carried = u128::from(self.previous) * overlap / window.as_millis();
        self.current
            .saturating_add(u64::try_from(carried).unwrap_or(u64::MAX))
    }
}

pub(super) struct RateThresholds {
    scope: u32,
    window: Duration,
    soft_limit: u64,
    soft_rule_id: RuleId,
    soft_verdict: WafVerdict,
    hard_limit: u64,
    hard_rule_id: RuleId,
    hard_verdict: WafVerdict,
    network_soft_rule_id: RuleId,
    network_hard_rule_id: RuleId,
}

struct ThresholdConfig {
    window_secs: u64,
    soft_limit: u64,
    soft_action: RuleAction,
    hard_limit: u64,
    hard_ban_secs: u64,
}

impl RateThresholds {
    /// For a key that many clients may share: over the hard limit requests are refused, and no
    /// address is banned for what others did.
    fn without_bans(mut self) -> Self {
        for verdict in [&mut self.soft_verdict, &mut self.hard_verdict] {
            if let WafVerdict::FullDrop { status, .. } = *verdict {
                *verdict = WafVerdict::Drop { status };
            }
        }
        self
    }

    /// A limit of `0` is off rather than "block everything", and a `0` window has no rate to measure.
    fn compile(scope: String, rule_id: &str, config: &ThresholdConfig) -> Option<Self> {
        if config.window_secs == 0 || (config.soft_limit == 0 && config.hard_limit == 0) {
            return None;
        }

        let status = StatusCode::TOO_MANY_REQUESTS;
        let hard_verdict = WafVerdict::FullDrop {
            status,
            ban_secs: config.hard_ban_secs,
            preset: BanPreset::RateLimit,
        };
        let soft_verdict = match config.soft_action.action {
            WafAction::Pass => WafVerdict::Pass,
            WafAction::Challenge => WafVerdict::Challenge(config.soft_action.challenge),
            WafAction::Drop => WafVerdict::Drop { status },
            WafAction::FullDrop => WafVerdict::FullDrop {
                status,
                ban_secs: config.soft_action.ban_secs.unwrap_or(config.hard_ban_secs),
                preset: BanPreset::RateLimit,
            },
        };

        Some(Self {
            scope: scope_id(scope),
            window: Duration::from_secs(config.window_secs),
            soft_limit: config.soft_limit,
            soft_rule_id: format!("{rule_id}:soft").into(),
            soft_verdict,
            hard_limit: config.hard_limit,
            hard_rule_id: format!("{rule_id}:hard").into(),
            hard_verdict,
            network_soft_rule_id: format!("{rule_id}:network:soft").into(),
            network_hard_rule_id: format!("{rule_id}:network:hard").into(),
        })
    }

    fn decide(&self, requests: u64) -> Option<WafDecision> {
        self.judge(requests, 1, &self.soft_rule_id, &self.hard_rule_id)
    }

    fn decide_network(&self, requests: u64, factor: u64) -> Option<WafDecision> {
        self.judge(
            requests,
            factor,
            &self.network_soft_rule_id,
            &self.network_hard_rule_id,
        )
    }

    fn judge(
        &self,
        requests: u64,
        factor: u64,
        soft_id: &RuleId,
        hard_id: &RuleId,
    ) -> Option<WafDecision> {
        let over = |limit: u64| limit > 0 && requests > limit.saturating_mul(factor);
        if over(self.hard_limit) {
            return Some(WafDecision::new(hard_id, self.hard_verdict));
        }
        (over(self.soft_limit) && self.soft_verdict.stops_pipeline())
            .then(|| WafDecision::new(soft_id, self.soft_verdict))
    }
}

struct PathRateRule {
    matcher: PathMatcher,
    key: RateLimitKey,
    limits: RateThresholds,
}

pub(super) struct RateLimitPolicy {
    domain: Option<RateThresholds>,
    path_rules: Vec<PathRateRule>,
}

impl RateLimitPolicy {
    pub(super) fn compile(domain: &DomainConfig, errors: &mut Vec<WafConfigError>) -> Self {
        let config = &domain.waf.rate_limit;
        let name = &domain.domain;
        if !config.enabled {
            return Self {
                domain: None,
                path_rules: Vec::new(),
            };
        }

        let mut path_rules = Vec::with_capacity(config.path_rules.len());
        for rule in &config.path_rules {
            let matcher = match PathMatcher::compile(&rule.match_type, &rule.pattern) {
                Ok(matcher) => matcher,
                Err(source) => {
                    errors.push(WafConfigError::InvalidRegex {
                        domain: name.clone(),
                        rule_id: rule.id.clone(),
                        source,
                    });
                    continue;
                }
            };

            let limits = RateThresholds::compile(
                if rule.key.is_client_ip() {
                    format!("{name}#{}", rule.id)
                } else {
                    // Another key starts its own counters.
                    format!("{name}#{}#{}", rule.id, String::from(rule.key.clone()))
                },
                &format!("rate-limit:{}", rule.id),
                &ThresholdConfig {
                    window_secs: rule.window_secs,
                    soft_limit: rule.soft_limit_requests,
                    soft_action: rule.soft_limit_action,
                    hard_limit: rule.hard_limit_requests,
                    hard_ban_secs: rule.hard_limit_ban_secs,
                },
            );
            if let Some(limits) = limits {
                path_rules.push(PathRateRule {
                    matcher,
                    limits: if rule.key.is_client_ip() {
                        limits
                    } else {
                        limits.without_bans()
                    },
                    key: rule.key.clone(),
                });
            }
        }

        Self {
            domain: RateThresholds::compile(
                name.clone(),
                "rate-limit",
                &ThresholdConfig {
                    window_secs: config.window_secs,
                    soft_limit: config.soft_limit_requests,
                    soft_action: config.soft_limit_action,
                    hard_limit: config.hard_limit_requests,
                    hard_ban_secs: config.hard_limit_ban_secs,
                },
            ),
            path_rules,
        }
    }
}

/// The only part of a key a client chooses is its address, and the hasher is seeded at random, so
/// SipHash would cost every request more without protecting anything.
///
/// A full table leaves new clients out rather than evicting, so a flood of fresh addresses cannot
/// reset the counters of clients already being limited.
pub(super) struct Limiter {
    counters: DashMap<RateKey, WindowCounter, foldhash::fast::RandomState>,
    len: AtomicUsize,
    capacity: usize,
    table: ClientTable,
    started: Instant,
    last_sweep_ms: AtomicU64,
}

impl Limiter {
    pub(super) fn new(capacity: usize, table: ClientTable) -> Arc<Self> {
        Arc::new(Self {
            counters: DashMap::with_hasher(foldhash::fast::RandomState::default()),
            len: AtomicUsize::new(0),
            capacity,
            table,
            started: Instant::now(),
            last_sweep_ms: AtomicU64::new(0),
        })
    }

    /// The client's estimate for the window, or `None` when the table had no room for it.
    fn record(&self, limits: &RateThresholds, client: IpAddr, now: Instant) -> Option<u64> {
        self.record_in(limits.scope, limits.window, client, now)
    }

    pub(super) fn record_in(
        &self,
        scope: u32,
        window: Duration,
        client: IpAddr,
        now: Instant,
    ) -> Option<u64> {
        let key = RateKey { scope, client };
        match self.counters.entry(key) {
            Entry::Occupied(mut entry) => Some(entry.get_mut().record(now, window)),
            Entry::Vacant(entry) => {
                if self.len.load(Ordering::Relaxed) >= self.capacity {
                    crate::metrics::metrics().client_table_full(self.table);
                    return None;
                }
                self.len.fetch_add(1, Ordering::Relaxed);
                Some(entry.insert(WindowCounter::new(now)).record(now, window))
            }
        }
    }

    /// Takes one recorded request back. A counter left with nothing gives up its place, so
    /// requests that are taken back cannot fill the table.
    pub(super) fn refund(&self, scope: u32, client: IpAddr) {
        if let Entry::Occupied(mut entry) = self.counters.entry(RateKey { scope, client }) {
            let counter = entry.get_mut();
            if counter.current > 0 {
                counter.current -= 1;
            } else {
                counter.previous = counter.previous.saturating_sub(1);
            }
            if counter.current == 0 && counter.previous == 0 {
                entry.remove();
                self.len.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn tracked(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    fn sweep(&self, now: Instant) {
        let mut removed = 0;
        self.counters.retain(|_, counter| {
            let keep = counter.expires_at > now;
            removed += usize::from(!keep);
            keep
        });
        self.len.fetch_sub(removed, Ordering::Relaxed);
    }

    /// Sweeps off the request path, because `retain` walks every shard of a possibly huge table.
    pub(super) fn sweep_if_due(self: &Arc<Self>, now: Instant) {
        let elapsed_ms = now.saturating_duration_since(self.started).as_millis();
        let elapsed_ms = u64::try_from(elapsed_ms).unwrap_or(u64::MAX);
        let last = self.last_sweep_ms.load(Ordering::Relaxed);
        let interval = if self.len.load(Ordering::Relaxed) >= self.capacity {
            FULL_SWEEP_INTERVAL
        } else {
            SWEEP_INTERVAL
        };

        if elapsed_ms.saturating_sub(last) < interval.as_millis() as u64 {
            return;
        }
        let claimed = self
            .last_sweep_ms
            .compare_exchange(last, elapsed_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok();
        if claimed && let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let limiter = Arc::clone(self);
            runtime.spawn_blocking(move || limiter.sweep(Instant::now()));
        }
    }
}

/// Of a cookie or header sent more than once, so many values count each for itself. A request with
/// more counts under one key shared by all such requests, which no browser sends.
const MAX_KEY_VALUES: usize = 4;

fn keys_of(key: &RateLimitKey, request: &WafRequest<'_>) -> Vec<IpAddr> {
    let headers = request.req.headers();
    let values: Vec<IpAddr> = match key {
        RateLimitKey::Cookie(name) => distinct(
            super::cookies(headers)
                .filter(|(cookie, _)| cookie == name)
                .map(|(_, value)| value)
                .filter(|value| !value.is_empty())
                .map(|value| hashed(value.as_bytes())),
        ),
        RateLimitKey::Header(name) => distinct(
            headers
                .get_all(name)
                .iter()
                .filter(|value| !value.is_empty())
                .map(|value| hashed(value.as_bytes())),
        ),
        _ => return single_key(key, request).into_iter().collect(),
    };
    if values.len() > MAX_KEY_VALUES {
        return vec![hashed(b"\0several values")];
    }
    values
}

/// Up to one value past [`MAX_KEY_VALUES`], which is enough to tell that there are too many.
fn distinct(values: impl Iterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut found = Vec::new();
    for value in values {
        if !found.contains(&value) {
            found.push(value);
        }
        if found.len() > MAX_KEY_VALUES {
            break;
        }
    }
    found
}

/// What a request counts under, packed into an address so that the counters keep one shape.
/// `None` when the request has nothing to count by: the limits by address still hold for it.
fn single_key(key: &RateLimitKey, request: &WafRequest<'_>) -> Option<IpAddr> {
    let connection = request.ctx.connection();
    Some(match key {
        RateLimitKey::ClientIp => rate_bucket(request.client_ip),
        RateLimitKey::Network => match request.client_ip.to_canonical() {
            IpAddr::V4(ip) => IpAddr::V4((u32::from(ip) & 0xffff_ff00).into()),
            IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & (u128::MAX << 80)).into()),
        },
        RateLimitKey::Asn => hashed(request.ip_sets.as_ref()?.asn()?.as_bytes()),
        RateLimitKey::Ja4 => hashed(connection.ja4()?.as_str().as_bytes()),
        RateLimitKey::Http2Fingerprint => hashed(connection.http2_fingerprint()?.as_bytes()),
        RateLimitKey::Cookie(_) | RateLimitKey::Header(_) => return None,
    })
}

/// Seeded at random, so nobody can make two values share a counter.
pub(super) fn hashed(value: &[u8]) -> IpAddr {
    static SEEDS: LazyLock<[std::hash::RandomState; 2]> = LazyLock::new(Default::default);
    let [high, low] = [0, 1].map(|half| u128::from(SEEDS[half].hash_one(value)));
    IpAddr::V6((high << 64 | low).into())
}

/// Counts each client, and each IPv6 network wider than a client under `network_factor` times the
/// limits, so that rotating through the client prefixes of one allocation still converges.
pub struct RateLimitFilter {
    clients: Arc<Limiter>,
    networks: Arc<Limiter>,
    keys: Arc<Limiter>,
}

impl RateLimitFilter {
    #[must_use]
    pub fn new() -> Self {
        Self {
            clients: Limiter::new(MAX_CLIENT_COUNTERS, ClientTable::RateLimit),
            networks: Limiter::new(MAX_NETWORK_COUNTERS, ClientTable::RateLimitNetwork),
            keys: Limiter::new(MAX_KEY_COUNTERS, ClientTable::RateLimitKeys),
        }
    }

    fn check(
        &self,
        limits: &RateThresholds,
        client: IpAddr,
        network: Option<(IpAddr, u64)>,
        now: Instant,
    ) -> Option<WafDecision> {
        let wide = network.and_then(|(network, factor)| {
            let requests = self.networks.record(limits, network, now)?;
            limits.decide_network(requests, factor)
        });
        let own = self
            .clients
            .record(limits, client, now)
            .and_then(|requests| limits.decide(requests));
        wide.into_iter()
            .chain(own)
            .max_by_key(|decision| decision.verdict.severity())
    }
}

impl Default for RateLimitFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl WafRule for RateLimitFilter {
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        let policy = &request.policy?.rate_limit;
        let now = Instant::now();
        let client = rate_bucket(request.client_ip);
        let network = crate::net::network_bucket(request.client_ip);
        self.clients.sweep_if_due(now);
        self.networks.sweep_if_due(now);
        self.keys.sweep_if_due(now);

        let domain = policy
            .domain
            .as_ref()
            .and_then(|limits| self.check(limits, client, network, now));
        // The first rule of a path decides for each key, so a limit by cookie adds to the one by
        // address instead of replacing it.
        let mut seen: Vec<&RateLimitKey> = Vec::new();
        let paths: Vec<WafDecision> = policy
            .path_rules
            .iter()
            .filter(|rule| rule.matcher.matches(&request.path.normalized))
            .filter(|rule| {
                let first = !seen.contains(&&rule.key);
                if first {
                    seen.push(&rule.key);
                }
                first
            })
            .filter_map(|rule| {
                if rule.key.is_client_ip() {
                    return self.check(&rule.limits, client, network, now);
                }
                let requests = keys_of(&rule.key, request)
                    .into_iter()
                    .filter_map(|key| self.keys.record(&rule.limits, key, now))
                    .max()?;
                rule.limits.decide(requests)
            })
            .collect();

        domain
            .into_iter()
            .chain(paths)
            .max_by_key(|decision| decision.verdict.severity())
    }

    fn counts_stopped_requests(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(10);

    fn limits(soft_limit: u64, soft_action: WafAction, hard_limit: u64) -> RateThresholds {
        RateThresholds::compile(
            "example.com".to_string(),
            "rate-limit",
            &ThresholdConfig {
                window_secs: 10,
                soft_limit,
                soft_action: soft_action.into(),
                hard_limit,
                hard_ban_secs: 3600,
            },
        )
        .expect("enabled limits")
    }

    fn limiter() -> Arc<Limiter> {
        RateLimitFilter::new().clients
    }

    impl Limiter {
        fn check(
            &self,
            limits: &RateThresholds,
            client: IpAddr,
            now: Instant,
        ) -> Option<WafDecision> {
            limits.decide(self.record(limits, client, now)?)
        }
    }

    fn client(raw: &str) -> IpAddr {
        raw.parse().expect("ip")
    }

    fn burst(counter: &mut WindowCounter, requests: u64, at: Instant) -> u64 {
        (0..requests).fold(0, |_, _| counter.record(at, WINDOW))
    }

    #[test]
    fn counter_counts_within_one_bucket() {
        let start = Instant::now();
        let mut counter = WindowCounter::new(start);

        assert_eq!(counter.record(start, WINDOW), 1);
        assert_eq!(counter.record(start + Duration::from_secs(9), WINDOW), 2);
    }

    #[test]
    fn previous_bucket_fades_as_the_window_slides() {
        let start = Instant::now();
        let mut counter = WindowCounter::new(start);
        burst(&mut counter, 100, start);

        let at = |secs| start + Duration::from_secs(secs);

        assert_eq!(counter.record(at(10), WINDOW), 101);
        assert_eq!(counter.record(at(12), WINDOW), 82);
        assert_eq!(counter.record(at(15), WINDOW), 53);
        assert_eq!(counter.record(at(19), WINDOW), 14);
    }

    #[test]
    fn a_burst_straddling_a_bucket_boundary_is_not_forgiven() {
        let start = Instant::now();
        let mut counter = WindowCounter::new(start);
        burst(&mut counter, 90, start + Duration::from_millis(9_900));

        let estimate = burst(&mut counter, 90, start + Duration::from_millis(10_100));

        assert!(
            estimate >= 170,
            "fixed windows would report only 90: {estimate}"
        );
    }

    #[test]
    fn counter_starts_over_after_two_idle_windows() {
        let start = Instant::now();
        let mut counter = WindowCounter::new(start);
        burst(&mut counter, 100, start);

        assert_eq!(counter.record(start + Duration::from_secs(20), WINDOW), 1);
        assert_eq!(counter.record(start + Duration::from_secs(21), WINDOW), 2);
    }

    #[test]
    fn nothing_triggers_at_or_below_the_limits() {
        let limits = limits(100, WafAction::Drop, 300);

        assert_eq!(limits.decide(1), None);
        assert_eq!(limits.decide(100), None);
    }

    #[test]
    fn soft_limit_triggers_on_the_first_excess_request() {
        let drop = limits(100, WafAction::Drop, 300).decide(101).expect("soft");
        assert_eq!(drop.rule_id, "rate-limit:soft");
        assert_eq!(
            drop.verdict,
            WafVerdict::Drop {
                status: StatusCode::TOO_MANY_REQUESTS
            }
        );

        let challenge = limits(100, WafAction::Challenge, 300)
            .decide(300)
            .expect("soft");
        assert_eq!(challenge.verdict, WafVerdict::Challenge(None));
    }

    #[test]
    fn hard_limit_full_drops_under_the_ratelimit_preset() {
        let decision = limits(100, WafAction::Challenge, 300)
            .decide(301)
            .expect("hard");

        assert_eq!(decision.rule_id, "rate-limit:hard");
        assert_eq!(
            decision.verdict,
            WafVerdict::FullDrop {
                status: StatusCode::TOO_MANY_REQUESTS,
                ban_secs: 3600,
                preset: BanPreset::RateLimit
            }
        );
    }

    #[test]
    fn soft_full_drop_uses_the_ratelimit_preset_too() {
        let decision = limits(100, WafAction::FullDrop, 300)
            .decide(101)
            .expect("soft");

        assert!(matches!(
            decision.verdict,
            WafVerdict::FullDrop {
                preset: BanPreset::RateLimit,
                ..
            }
        ));
    }

    #[test]
    fn soft_pass_leaves_only_the_hard_limit() {
        let limits = limits(100, WafAction::Pass, 300);

        assert_eq!(limits.decide(200), None);
        assert!(limits.decide(301).is_some());
    }

    #[test]
    fn zero_limit_is_off_and_never_blocks_everyone() {
        assert_eq!(limits(0, WafAction::Drop, 300).decide(200), None);
        assert_eq!(limits(100, WafAction::Pass, 0).decide(1_000), None);
    }

    #[test]
    fn zero_window_or_two_zero_limits_disable_the_rule() {
        let config = |window_secs, soft_limit, hard_limit| ThresholdConfig {
            window_secs,
            soft_limit,
            soft_action: WafAction::Drop.into(),
            hard_limit,
            hard_ban_secs: 60,
        };

        assert!(RateThresholds::compile("s".into(), "r", &config(0, 10, 20)).is_none());
        assert!(RateThresholds::compile("s".into(), "r", &config(10, 0, 0)).is_none());
    }

    #[test]
    fn clients_and_scopes_are_counted_separately() {
        let limiter = limiter();
        let limits = limits(2, WafAction::Drop, 0);
        let other_scope = RateThresholds {
            scope: scope_id("other.example.com".into()),
            ..self::limits(2, WafAction::Drop, 0)
        };
        let now = Instant::now();
        let first = client("192.0.2.1");

        for _ in 0..2 {
            assert_eq!(limiter.check(&limits, first, now), None);
        }

        assert!(limiter.check(&limits, first, now).is_some());
        assert_eq!(limiter.check(&limits, client("192.0.2.2"), now), None);
        assert_eq!(limiter.check(&other_scope, first, now), None);
    }

    #[test]
    fn a_scope_keeps_its_number_across_configurations() {
        let first = limits(2, WafAction::Drop, 0);
        let again = limits(2, WafAction::Drop, 0);
        let other = RateThresholds {
            scope: scope_id("another.example.com".into()),
            ..limits(2, WafAction::Drop, 0)
        };

        assert_eq!(first.scope, again.scope);
        assert_ne!(first.scope, other.scope);
    }

    #[test]
    fn ipv6_clients_share_a_bucket_per_64() {
        assert_eq!(
            rate_bucket(client("2001:db8:1:2:aaaa::1")),
            rate_bucket(client("2001:db8:1:2:bbbb::2"))
        );
        assert_ne!(
            rate_bucket(client("2001:db8:1:2::1")),
            rate_bucket(client("2001:db8:1:3::1"))
        );
        assert_eq!(rate_bucket(client("192.0.2.1")), client("192.0.2.1"));
    }

    #[test]
    fn idle_counters_are_evicted_and_active_ones_kept() {
        let limiter = limiter();
        let limits = limits(100, WafAction::Drop, 0);
        let start = Instant::now();

        limiter.check(&limits, client("192.0.2.1"), start);
        limiter.check(
            &limits,
            client("192.0.2.2"),
            start + Duration::from_secs(15),
        );

        limiter.sweep(start + WINDOW * 2);

        assert_eq!(limiter.counters.len(), 1);

        limiter.sweep(start + Duration::from_secs(36));

        assert!(limiter.counters.is_empty());
    }

    #[test]
    fn sweeps_are_claimed_at_most_once_per_interval() {
        let limiter = limiter();
        let start = limiter.started;

        limiter.sweep_if_due(start + Duration::from_secs(1));
        assert_eq!(limiter.last_sweep_ms.load(Ordering::Relaxed), 0);

        limiter.sweep_if_due(start + SWEEP_INTERVAL);
        assert_eq!(limiter.last_sweep_ms.load(Ordering::Relaxed), 30_000);

        limiter.sweep_if_due(start + SWEEP_INTERVAL + Duration::from_secs(1));
        assert_eq!(limiter.last_sweep_ms.load(Ordering::Relaxed), 30_000);
    }

    #[test]
    fn a_full_table_leaves_new_clients_out_and_keeps_counting_known_ones() {
        let limiter = Limiter::new(2, ClientTable::RateLimit);
        let limits = limits(1, WafAction::Drop, 0);
        let now = Instant::now();
        let before = crate::metrics::metrics().clients_left_out(ClientTable::RateLimit);

        assert_eq!(limiter.check(&limits, client("192.0.2.1"), now), None);
        assert_eq!(limiter.check(&limits, client("192.0.2.2"), now), None);
        assert_eq!(limiter.record(&limits, client("192.0.2.3"), now), None);
        assert!(limiter.check(&limits, client("192.0.2.1"), now).is_some());
        assert_eq!(limiter.counters.len(), 2);
        assert!(crate::metrics::metrics().clients_left_out(ClientTable::RateLimit) > before);

        limiter.sweep(now + WINDOW * 2);
        assert_eq!(limiter.len.load(Ordering::Relaxed), 0);
        assert_eq!(
            limiter.record(&limits, client("192.0.2.3"), now + WINDOW * 2),
            Some(1)
        );
    }

    #[test]
    fn a_full_table_is_swept_sooner() {
        let limiter = Limiter::new(1, ClientTable::RateLimit);
        let start = limiter.started;
        limiter.record(&limits(1, WafAction::Drop, 0), client("192.0.2.1"), start);

        limiter.sweep_if_due(start + FULL_SWEEP_INTERVAL);
        assert_eq!(limiter.last_sweep_ms.load(Ordering::Relaxed), 1_000);
    }

    #[test]
    fn rotating_client_prefixes_inside_one_network_still_reaches_the_limits() {
        let filter = RateLimitFilter::new();
        let limits = limits(2, WafAction::Drop, 4);
        let now = Instant::now();
        let network = Some((client("2001:db8:1::"), 2));

        let decisions: Vec<_> = (0..10)
            .map(|n| {
                let rotated = client(&format!("2001:db8:1:{n:x}::1"));
                filter.check(&limits, rate_bucket(rotated), network, now)
            })
            .collect();

        assert!(decisions[..4].iter().all(Option::is_none));
        assert_eq!(
            decisions[4].as_ref().map(|decision| &*decision.rule_id),
            Some("rate-limit:network:soft")
        );
        assert!(decisions[8..].iter().all(|decision| {
            decision.as_ref().map(|decision| &*decision.rule_id) == Some("rate-limit:network:hard")
        }));
        assert_eq!(
            filter.check(&limits, client("2001:db8:2::1"), None, now),
            None
        );
    }
}
