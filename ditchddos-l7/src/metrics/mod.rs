pub mod catalog;
mod exposition;
mod server;

pub use server::{MetricsError, MetricsServer, MetricsSources};

pub(crate) use crate::xdp::DROP_SLOTS as XDP_DROP_SLOTS;
pub(crate) use exposition::Exposition;
pub(crate) use server::{check_metrics_config, has_usable_token};

use crate::config::WafAction;
use crate::proxy::ProxyError;
use crate::striped::Striped;
use dashmap::DashMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type FastDashMap<K, V> = DashMap<K, V, foldhash::fast::RandomState>;

static METRICS: LazyLock<Metrics> = LazyLock::new(Metrics::default);

/// Every label value is a domain or rule ID from the configuration, or a fixed name. Nothing a
/// client sends becomes a label, so a flood cannot grow the series.
#[must_use]
pub fn metrics() -> &'static Metrics {
    &METRICS
}

const LATENCY_BUCKETS_NANOS: [u128; 12] = [
    1_000_000,
    5_000_000,
    10_000_000,
    25_000_000,
    50_000_000,
    100_000_000,
    250_000_000,
    500_000_000,
    1_000_000_000,
    2_500_000_000,
    5_000_000_000,
    10_000_000_000,
];
/// The `le` values of `LATENCY_BUCKETS_NANOS` in seconds, then the overflow bucket.
const LATENCY_BUCKET_LABELS: [&str; LATENCY_BUCKETS_NANOS.len() + 1] = [
    "0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "+Inf",
];
const NO_RULE: &str = "none";

const HISTOGRAM_CELLS: usize = LATENCY_BUCKETS_NANOS.len() + 2;
const SUM_CELL: usize = HISTOGRAM_CELLS - 1;

/// Per bucket, not cumulative: the cell after the buckets holds what exceeds every bucket, and the
/// last one the sum in microseconds.
#[derive(Default)]
pub(crate) struct Histogram {
    cells: Striped<HISTOGRAM_CELLS>,
}

impl Histogram {
    fn observe(&self, elapsed: Duration) {
        let nanos = elapsed.as_nanos();
        let cell = LATENCY_BUCKETS_NANOS.partition_point(|&bound| nanos > bound);
        self.cells.add(cell, 1);
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.cells.add(SUM_CELL, micros);
    }

    pub(crate) fn counts(&self) -> impl Iterator<Item = u64> + '_ {
        (0..SUM_CELL).map(|cell| self.cells.get(cell))
    }

    pub(crate) fn sum_micros(&self) -> u64 {
        self.cells.get(SUM_CELL)
    }

    fn is_empty(&self) -> bool {
        self.counts().all(|count| count == 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Http1,
    Http2,
    Http3,
}

impl Protocol {
    const ALL: [Self; 3] = [Self::Http1, Self::Http2, Self::Http3];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "http1",
            Self::Http2 => "http2",
            Self::Http3 => "http3",
        }
    }
}

/// The key exchange a completed public TLS handshake used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExchange {
    X25519MlKem768,
    X25519,
    Secp256r1,
    Secp384r1,
    Other,
}

impl KeyExchange {
    const ALL: [Self; 5] = [
        Self::X25519MlKem768,
        Self::X25519,
        Self::Secp256r1,
        Self::Secp384r1,
        Self::Other,
    ];

    /// From the group's number in the IANA TLS Supported Groups registry.
    #[must_use]
    pub const fn from_group(group: u16) -> Self {
        match group {
            crate::tls::X25519_MLKEM768 => Self::X25519MlKem768,
            0x001d => Self::X25519,
            0x0017 => Self::Secp256r1,
            0x0018 => Self::Secp384r1,
            _ => Self::Other,
        }
    }

    #[must_use]
    pub const fn post_quantum(self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "x25519mlkem768",
            Self::X25519 => "x25519",
            Self::Secp256r1 => "secp256r1",
            Self::Secp384r1 => "secp384r1",
            Self::Other => "other",
        }
    }
}

/// A bounded per-client table that had to leave a new client out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientTable {
    RateLimit,
    RateLimitNetwork,
    RateLimitKeys,
    Logins,
    Scan,
    Trust,
    PowSalts,
    UpstreamClients,
    Unsolved,
    Behaviour,
    Pentest,
}

impl ClientTable {
    const ALL: [Self; 11] = [
        Self::RateLimit,
        Self::RateLimitNetwork,
        Self::RateLimitKeys,
        Self::Logins,
        Self::Scan,
        Self::Trust,
        Self::PowSalts,
        Self::UpstreamClients,
        Self::Unsolved,
        Self::Behaviour,
        Self::Pentest,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::RateLimit => "rate_limit",
            Self::RateLimitNetwork => "rate_limit_network",
            Self::RateLimitKeys => "rate_limit_keys",
            Self::Logins => "logins",
            Self::Scan => "scan",
            Self::Trust => "trust",
            Self::PowSalts => "pow_salts",
            Self::UpstreamClients => "upstream_clients",
            Self::Unsolved => "unsolved_challenges",
            Self::Behaviour => "behaviour",
            Self::Pentest => "pentest",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendErrorKind {
    ConnectTimeout,
    Connect,
    WriteTimeout,
    ReadTimeout,
    Protocol,
    Config,
    /// Every backend of the group was down.
    Unavailable,
    ServerError,
    /// `max_requests_per_backend` stayed full for the whole wait.
    Saturated,
    /// The client already held `max_requests_per_client`.
    ClientLimit,
}

impl BackendErrorKind {
    const ALL: [Self; 10] = [
        Self::ConnectTimeout,
        Self::Connect,
        Self::WriteTimeout,
        Self::ReadTimeout,
        Self::Protocol,
        Self::Config,
        Self::Unavailable,
        Self::ServerError,
        Self::Saturated,
        Self::ClientLimit,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectTimeout => "connect_timeout",
            Self::Connect => "connect",
            Self::WriteTimeout => "write_timeout",
            Self::ReadTimeout => "read_timeout",
            Self::Protocol => "protocol",
            Self::Config => "config",
            Self::Unavailable => "unavailable",
            Self::ServerError => "server_error",
            Self::Saturated => "saturated",
            Self::ClientLimit => "client_limit",
        }
    }

    #[must_use]
    pub const fn of(err: &ProxyError) -> Self {
        match err {
            ProxyError::ConnectTimeout => Self::ConnectTimeout,
            ProxyError::ConnectIo(_) => Self::Connect,
            ProxyError::WriteTimeout => Self::WriteTimeout,
            ProxyError::ReadTimeout => Self::ReadTimeout,
            ProxyError::UpstreamHttp(_) | ProxyError::NoHttp2 => Self::Protocol,
            ProxyError::NoDescriptor => Self::Saturated,
            ProxyError::InvalidBackendUrl { .. }
            | ProxyError::UnsupportedBackendScheme { .. }
            | ProxyError::MissingBackendAuthority { .. }
            | ProxyError::InvalidTargetUri { .. }
            | ProxyError::InvalidTlsServerName { .. }
            | ProxyError::UpstreamTlsConfig(_) => Self::Config,
        }
    }
}

const ACTIONS: [WafAction; 4] = [
    WafAction::Pass,
    WafAction::Drop,
    WafAction::FullDrop,
    WafAction::Challenge,
];

const fn action_cell(action: WafAction) -> usize {
    match action {
        WafAction::Pass => 0,
        WafAction::Drop => 1,
        WafAction::FullDrop => 2,
        WafAction::Challenge => 3,
    }
}

#[derive(Default)]
pub(crate) struct RuleCacheMetrics {
    hits: AtomicU64,
    misses: AtomicU64,
    stale: AtomicU64,
    collapsed: AtomicU64,
    bytes_served: AtomicU64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CacheRuleStats {
    pub rule: String,
    pub hits: u64,
    pub misses: u64,
    pub stale: u64,
    pub collapsed: u64,
    pub bytes_served: u64,
}

/// Never reused, unlike an address, so a thread's memo can't count into a removed domain.
struct MetricsId(u64);

impl Default for MetricsId {
    fn default() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// The counter a thread used last, so that a flood refused by one rule skips the map.
struct LastRuleCounter {
    domain: u64,
    cell: usize,
    rule: String,
    counter: Arc<AtomicU64>,
}

const RULE_MEMO_SLOTS: usize = 4;

/// The counters a thread used last, replaced in turn.
#[derive(Default)]
struct RuleMemo {
    slots: [Option<LastRuleCounter>; RULE_MEMO_SLOTS],
    next: usize,
}

thread_local! {
    static RULE_MEMO: std::cell::RefCell<RuleMemo> = std::cell::RefCell::default();
}

#[derive(Default)]
pub(crate) struct DomainMetrics {
    id: MetricsId,
    /// By action, then rule ID.
    requests: [FastDashMap<String, Arc<AtomicU64>>; ACTIONS.len()],
    /// Requests no rule decided, which is most of them, kept out of the map.
    unruled: Striped<{ ACTIONS.len() }>,
    request_duration: Histogram,
    backend_duration: Histogram,
    backend_errors: [AtomicU64; BackendErrorKind::ALL.len()],
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    cache_rules: FastDashMap<String, Arc<RuleCacheMetrics>>,
    header_rules_skipped: AtomicU64,
    /// What a rule in observe mode would have stopped, by rule ID.
    observed: FastDashMap<String, Arc<AtomicU64>>,
}

impl DomainMetrics {
    pub(crate) fn record_request(
        &self,
        action: WafAction,
        rule: Option<&str>,
        elapsed: Option<Duration>,
    ) {
        let cell = action_cell(action);
        match rule {
            None => {
                self.unruled.add(cell, 1);
            }
            Some(rule) => self.count_rule(cell, rule),
        }
        if let Some(elapsed) = elapsed {
            self.request_duration.observe(elapsed);
        }
    }

    fn count_rule(&self, cell: usize, rule: &str) {
        let counted = RULE_MEMO.with_borrow(|memo| {
            memo.slots
                .iter()
                .flatten()
                .find(|last| last.domain == self.id.0 && last.cell == cell && *last.rule == *rule)
                .map(|last| last.counter.fetch_add(1, Ordering::Relaxed))
                .is_some()
        });
        if counted {
            return;
        }
        let by_rule = &self.requests[cell];
        let counter = match by_rule.get(rule) {
            Some(counter) => Arc::clone(&counter),
            None => Arc::clone(&by_rule.entry(rule.to_owned()).or_default()),
        };
        counter.fetch_add(1, Ordering::Relaxed);
        RULE_MEMO.with_borrow_mut(|memo| {
            let next = memo.next;
            memo.next = (next + 1) % RULE_MEMO_SLOTS;
            match &mut memo.slots[next] {
                Some(last) => {
                    last.domain = self.id.0;
                    last.cell = cell;
                    last.rule.clear();
                    last.rule.push_str(rule);
                    last.counter = counter;
                }
                slot => {
                    *slot = Some(LastRuleCounter {
                        domain: self.id.0,
                        cell,
                        rule: rule.to_owned(),
                        counter,
                    });
                }
            }
        });
    }

    pub(crate) fn observe_backend(&self, elapsed: Duration) {
        self.backend_duration.observe(elapsed);
    }

    pub(crate) fn backend_error(&self, kind: BackendErrorKind) {
        self.backend_errors[kind as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn header_rules_skipped(&self, rules: u64) {
        self.header_rules_skipped
            .fetch_add(rules, Ordering::Relaxed);
    }

    pub(crate) fn observed(&self, rule: &str) {
        if let Some(count) = self.observed.get(rule) {
            count.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.observed
            .entry(rule.to_owned())
            .or_default()
            .fetch_add(1, Ordering::Relaxed);
    }

    fn observed_by_rule(&self) -> std::collections::BTreeMap<String, u64> {
        self.observed
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().load(Ordering::Relaxed)))
            .collect()
    }

    fn cache_rule(&self, rule: &str) -> Arc<RuleCacheMetrics> {
        if let Some(entry) = self.cache_rules.get(rule) {
            return Arc::clone(&entry);
        }
        Arc::clone(&self.cache_rules.entry(rule.to_owned()).or_default())
    }

    fn cache_rule_stats(&self) -> Vec<CacheRuleStats> {
        let mut out: Vec<CacheRuleStats> = self
            .cache_rules
            .iter()
            .map(|entry| CacheRuleStats {
                rule: entry.key().clone(),
                hits: entry.value().hits.load(Ordering::Relaxed),
                misses: entry.value().misses.load(Ordering::Relaxed),
                stale: entry.value().stale.load(Ordering::Relaxed),
                collapsed: entry.value().collapsed.load(Ordering::Relaxed),
                bytes_served: entry.value().bytes_served.load(Ordering::Relaxed),
            })
            .collect();
        out.sort_by(|a, b| a.rule.cmp(&b.rule));
        out
    }

    fn requests_by_rule(&self, cell: usize) -> Vec<(String, u64)> {
        let mut rules: Vec<_> = self.requests[cell]
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().load(Ordering::Relaxed)))
            .collect();
        let unruled = self.unruled.get(cell);
        if unruled > 0 {
            match rules.iter_mut().find(|(rule, _)| rule == NO_RULE) {
                Some((_, count)) => *count += unruled,
                None => rules.push((NO_RULE.to_owned(), unruled)),
            }
        }
        rules.sort_unstable();
        rules
    }
}

/// One cache rule's counters with its domain's, so a cached answer is counted without a lookup.
pub(crate) struct CacheSeries {
    domain: Arc<DomainMetrics>,
    rule: Arc<RuleCacheMetrics>,
}

impl CacheSeries {
    pub(crate) fn record(&self, hit: bool, stale: bool, bytes_served: u64) {
        let (domain, rule) = if hit {
            (&self.domain.cache_hits, &self.rule.hits)
        } else {
            (&self.domain.cache_misses, &self.rule.misses)
        };
        domain.fetch_add(1, Ordering::Relaxed);
        rule.fetch_add(1, Ordering::Relaxed);
        if stale {
            self.rule.stale.fetch_add(1, Ordering::Relaxed);
        }
        if bytes_served > 0 {
            self.rule
                .bytes_served
                .fetch_add(bytes_served, Ordering::Relaxed);
        }
    }

    pub(crate) fn collapsed(&self) {
        self.rule.collapsed.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy)]
struct AcmeAttempt {
    succeeded: bool,
    at_unix_secs: u64,
}

#[derive(Default)]
pub struct Metrics {
    /// Keyed by the configured name, never the `Host` header, so a wildcard domain stays one series.
    domains: FastDashMap<String, Arc<DomainMetrics>>,
    connections: [AtomicI64; Protocol::ALL.len()],
    telemetry_dropped: AtomicU64,
    tables_full: [AtomicU64; ClientTable::ALL.len()],
    /// TCP first, then QUIC.
    handshakes: [[AtomicU64; KeyExchange::ALL.len()]; 2],
    acme: FastDashMap<String, AcmeAttempt>,
    acme_schedule: FastDashMap<String, AcmeSchedule>,
    feeds: FastDashMap<String, FeedSample>,
}

#[derive(Debug, Clone, Copy, Default)]
struct FeedSample {
    last_success_unix_secs: Option<u64>,
    prefixes_v4: u64,
    prefixes_v6: u64,
    failures: u64,
}

#[derive(Debug, Clone, Copy)]
struct AcmeSchedule {
    next_attempt_unix_secs: Option<u64>,
    failures: u32,
}

impl Metrics {
    /// A domain's cells, for callers that keep them instead of naming the domain per request.
    #[must_use]
    pub(crate) fn domain(&self, domain: &str) -> Arc<DomainMetrics> {
        if let Some(metrics) = self.domains.get(domain) {
            return Arc::clone(&metrics);
        }
        Arc::clone(&self.domains.entry(domain.to_owned()).or_default())
    }

    #[must_use]
    pub(crate) fn cache_series(&self, domain: &str, rule: &str) -> CacheSeries {
        let domain = self.domain(domain);
        let rule = domain.cache_rule(rule);
        CacheSeries { domain, rule }
    }

    #[cfg(test)]
    pub fn record_request(
        &self,
        domain: &str,
        action: WafAction,
        rule: Option<&str>,
        elapsed: Option<Duration>,
    ) {
        self.domain(domain).record_request(action, rule, elapsed);
    }

    #[cfg(test)]
    pub fn backend_error(&self, domain: &str, kind: BackendErrorKind) {
        self.domain(domain).backend_error(kind);
    }

    #[cfg(test)]
    pub fn record_cache(
        &self,
        domain: &str,
        rule: &str,
        hit: bool,
        stale: bool,
        bytes_served: u64,
    ) {
        self.cache_series(domain, rule)
            .record(hit, stale, bytes_served);
    }

    #[must_use]
    pub fn cache_rule_stats(&self, domain: &str) -> Vec<CacheRuleStats> {
        self.domains
            .get(domain)
            .map(|metrics| metrics.cache_rule_stats())
            .unwrap_or_default()
    }

    /// What each rule in observe mode would have stopped since the start.
    #[must_use]
    pub fn observed_requests(&self, domain: &str) -> std::collections::BTreeMap<String, u64> {
        self.domains
            .get(domain)
            .map(|metrics| metrics.observed_by_rule())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn rule_hits(&self, domain: &str, rule: &str) -> u64 {
        let Some(metrics) = self.domains.get(domain) else {
            return 0;
        };
        let unruled: u64 = if rule == NO_RULE {
            (0..ACTIONS.len())
                .map(|cell| metrics.unruled.get(cell))
                .sum()
        } else {
            0
        };
        let ruled: u64 = metrics
            .requests
            .iter()
            .filter_map(|by_rule| by_rule.get(rule).map(|c| c.load(Ordering::Relaxed)))
            .sum();
        ruled + unruled
    }

    pub fn telemetry_dropped(&self) {
        self.telemetry_dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn tls_handshake(&self, quic: bool, key_exchange: KeyExchange) {
        self.handshakes[usize::from(quic)][key_exchange as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Completed handshakes on the public listeners since start: post-quantum, then all.
    #[must_use]
    pub fn tls_handshakes(&self) -> (u64, u64) {
        let mut post_quantum = 0;
        let mut total = 0;
        for transport in &self.handshakes {
            for (key_exchange, count) in KeyExchange::ALL.iter().zip(transport) {
                let count = count.load(Ordering::Relaxed);
                total += count;
                if key_exchange.post_quantum() {
                    post_quantum += count;
                }
            }
        }
        (post_quantum, total)
    }

    pub fn client_table_full(&self, table: ClientTable) {
        self.tables_full[table as usize].fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn clients_left_out(&self, table: ClientTable) -> u64 {
        self.tables_full[table as usize].load(Ordering::Relaxed)
    }

    pub fn acme_attempt(&self, domain: &str, succeeded: bool) {
        let at_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        self.acme.insert(
            domain.to_owned(),
            AcmeAttempt {
                succeeded,
                at_unix_secs,
            },
        );
    }

    /// `failed` adds one to the feed's failure counter.
    pub fn record_feed(
        &self,
        feed: &str,
        last_success_unix_secs: Option<u64>,
        prefixes: (u64, u64),
        failed: bool,
    ) {
        let mut sample = self.feeds.entry(feed.to_owned()).or_default();
        sample.last_success_unix_secs = last_success_unix_secs;
        (sample.prefixes_v4, sample.prefixes_v6) = prefixes;
        sample.failures += u64::from(failed);
    }

    /// Only feeds in `names`, which come from the configuration.
    pub(crate) fn render_streams(out: &mut Exposition, config: &crate::config::DitchConfig) {
        use crate::streams::Outcome;
        let streams = crate::streams::running_counters(config);
        if streams.is_empty() {
            return;
        }
        out.family(&catalog::STREAM_CONNECTIONS);
        for (name, counters) in &streams {
            let open = counters.open.load(Ordering::Relaxed);
            out.sample(catalog::STREAM_CONNECTIONS.name, &[("stream", name)], open);
        }
        out.family(&catalog::STREAM_CONNECTIONS_TOTAL);
        for (name, counters) in &streams {
            for outcome in Outcome::ALL {
                out.sample(
                    catalog::STREAM_CONNECTIONS_TOTAL.name,
                    &[("stream", name), ("result", outcome.as_str())],
                    counters.outcome(outcome),
                );
            }
        }
        out.family(&catalog::STREAM_BYTES_TOTAL);
        for (name, counters) in &streams {
            for (direction, bytes) in [
                ("in", &counters.from_clients),
                ("out", &counters.to_clients),
            ] {
                out.sample(
                    catalog::STREAM_BYTES_TOTAL.name,
                    &[("stream", name), ("direction", direction)],
                    bytes.load(Ordering::Relaxed),
                );
            }
        }
    }

    pub(crate) fn render_feeds(&self, out: &mut Exposition, names: &[&str]) {
        let samples: Vec<(&str, FeedSample)> = names
            .iter()
            .filter_map(|name| self.feeds.get(*name).map(|sample| (*name, *sample)))
            .collect();
        out.family(&catalog::FEED_LAST_SUCCESS_TIMESTAMP_SECONDS);
        for (feed, sample) in &samples {
            if let Some(at) = sample.last_success_unix_secs {
                out.sample(
                    catalog::FEED_LAST_SUCCESS_TIMESTAMP_SECONDS.name,
                    &[("feed", feed)],
                    at,
                );
            }
        }
        out.family(&catalog::FEED_ENTRIES);
        for (feed, sample) in &samples {
            for (family, value) in [("ipv4", sample.prefixes_v4), ("ipv6", sample.prefixes_v6)] {
                out.sample(
                    catalog::FEED_ENTRIES.name,
                    &[("feed", feed), ("family", family)],
                    value,
                );
            }
        }
        out.family(&catalog::FEED_FAILURES_TOTAL);
        for (feed, sample) in &samples {
            out.sample(
                catalog::FEED_FAILURES_TOTAL.name,
                &[("feed", feed)],
                sample.failures,
            );
        }
    }

    pub fn acme_schedule(&self, domain: &str, next_attempt_unix_secs: Option<u64>, failures: u32) {
        self.acme_schedule.insert(
            domain.to_owned(),
            AcmeSchedule {
                next_attempt_unix_secs,
                failures,
            },
        );
    }

    #[must_use]
    pub fn open_connection(&'static self, protocol: Protocol) -> OpenConnection {
        self.connection_gauge(protocol)
            .fetch_add(1, Ordering::Relaxed);
        OpenConnection {
            metrics: self,
            protocol,
        }
    }

    const fn connection_gauge(&self, protocol: Protocol) -> &AtomicI64 {
        &self.connections[protocol as usize]
    }

    /// Series of domains no longer configured are kept but not shown.
    pub(crate) fn render(&self, out: &mut Exposition, domains: &[&str]) {
        let shown: Vec<(&str, Arc<DomainMetrics>)> = domains
            .iter()
            .filter_map(|domain| {
                let metrics = self.domains.get(*domain)?;
                Some((*domain, Arc::clone(&metrics)))
            })
            .collect();

        out.family(&catalog::REQUESTS_TOTAL);
        for (domain, metrics) in &shown {
            for (cell, action) in ACTIONS.iter().enumerate() {
                for (rule, count) in metrics.requests_by_rule(cell) {
                    out.sample(
                        catalog::REQUESTS_TOTAL.name,
                        &[
                            ("domain", domain),
                            ("action", action.as_str()),
                            ("rule", &rule),
                        ],
                        count,
                    );
                }
            }
        }

        for (family, pick) in [
            (
                &catalog::REQUEST_DURATION_SECONDS,
                (|metrics: &DomainMetrics| &metrics.request_duration)
                    as fn(&DomainMetrics) -> &Histogram,
            ),
            (
                &catalog::BACKEND_DURATION_SECONDS,
                |metrics: &DomainMetrics| &metrics.backend_duration,
            ),
        ] {
            out.family(family);
            for (domain, metrics) in &shown {
                let histogram = pick(metrics);
                if !histogram.is_empty() {
                    out.histogram(family.name, &[("domain", domain)], histogram);
                }
            }
        }

        out.family(&catalog::BACKEND_ERRORS_TOTAL);
        for (domain, metrics) in &shown {
            for (kind, count) in BackendErrorKind::ALL.iter().zip(&metrics.backend_errors) {
                let count = count.load(Ordering::Relaxed);
                if count > 0 {
                    out.sample(
                        catalog::BACKEND_ERRORS_TOTAL.name,
                        &[("domain", domain), ("kind", kind.as_str())],
                        count,
                    );
                }
            }
        }

        out.family(&catalog::BACKEND_REQUEST_LIMIT);
        for (domain, _) in &shown {
            out.sample(
                catalog::BACKEND_REQUEST_LIMIT.name,
                &[("domain", domain)],
                crate::adaptive::limit(domain).unwrap_or_default(),
            );
        }

        out.family(&catalog::CACHE_REQUESTS_TOTAL);
        for (domain, metrics) in &shown {
            for (result, count) in [
                ("hit", &metrics.cache_hits),
                ("miss", &metrics.cache_misses),
            ] {
                out.sample(
                    catalog::CACHE_REQUESTS_TOTAL.name,
                    &[("domain", domain), ("result", result)],
                    count.load(Ordering::Relaxed),
                );
            }
        }

        let cache_rules: Vec<_> = shown
            .iter()
            .map(|(domain, metrics)| (*domain, metrics.cache_rule_stats()))
            .collect();
        for (family, pick) in [
            (
                &catalog::CACHE_HITS_TOTAL,
                (|stats: &CacheRuleStats| stats.hits) as fn(&CacheRuleStats) -> u64,
            ),
            (&catalog::CACHE_MISSES_TOTAL, |stats: &CacheRuleStats| {
                stats.misses
            }),
            (&catalog::CACHE_STALE_TOTAL, |stats: &CacheRuleStats| {
                stats.stale
            }),
            (
                &catalog::CACHE_COLLAPSED_WAITERS_TOTAL,
                |stats: &CacheRuleStats| stats.collapsed,
            ),
            (
                &catalog::CACHE_BYTES_SERVED_TOTAL,
                |stats: &CacheRuleStats| stats.bytes_served,
            ),
        ] {
            out.family(family);
            for (domain, rules) in &cache_rules {
                for stats in rules {
                    out.sample(
                        family.name,
                        &[("domain", domain), ("rule", &stats.rule)],
                        pick(stats),
                    );
                }
            }
        }

        out.family(&catalog::HEADER_RULES_SKIPPED_TOTAL);
        for (domain, metrics) in &shown {
            let count = metrics.header_rules_skipped.load(Ordering::Relaxed);
            if count > 0 {
                out.sample(
                    catalog::HEADER_RULES_SKIPPED_TOTAL.name,
                    &[("domain", domain)],
                    count,
                );
            }
        }

        out.family(&catalog::WAF_OBSERVED_REQUESTS_TOTAL);
        for (domain, metrics) in &shown {
            for (rule, count) in metrics.observed_by_rule() {
                out.sample(
                    catalog::WAF_OBSERVED_REQUESTS_TOTAL.name,
                    &[("domain", domain), ("rule", &rule)],
                    count,
                );
            }
        }

        out.family(&catalog::ACTIVE_CONNECTIONS);
        for protocol in Protocol::ALL {
            out.sample(
                catalog::ACTIVE_CONNECTIONS.name,
                &[("protocol", protocol.as_str())],
                self.connection_gauge(protocol).load(Ordering::Relaxed),
            );
        }

        out.family(&catalog::CLIENT_TABLES_FULL_TOTAL);
        for table in ClientTable::ALL {
            out.sample(
                catalog::CLIENT_TABLES_FULL_TOTAL.name,
                &[("table", table.as_str())],
                self.clients_left_out(table),
            );
        }

        out.family(&catalog::TLS_HANDSHAKES_TOTAL);
        for (transport, counts) in ["tcp", "quic"].iter().zip(&self.handshakes) {
            for (key_exchange, count) in KeyExchange::ALL.iter().zip(counts) {
                let count = count.load(Ordering::Relaxed);
                if count > 0 {
                    out.sample(
                        catalog::TLS_HANDSHAKES_TOTAL.name,
                        &[
                            ("transport", transport),
                            ("key_exchange", key_exchange.as_str()),
                        ],
                        count,
                    );
                }
            }
        }

        out.family(&catalog::TELEMETRY_EVENTS_DROPPED_TOTAL);
        out.sample(
            catalog::TELEMETRY_EVENTS_DROPPED_TOTAL.name,
            &[],
            self.telemetry_dropped.load(Ordering::Relaxed),
        );

        out.family(&catalog::PANICS_TOTAL);
        out.sample(catalog::PANICS_TOTAL.name, &[], crate::supervise::panics());

        out.family(&catalog::EMERGENCY_BYPASS);
        out.sample(
            catalog::EMERGENCY_BYPASS.name,
            &[],
            u64::from(crate::emergency::bypassed()),
        );

        let export = crate::export::counters();
        if !export.is_empty() {
            out.family(&catalog::EXPORT_EVENTS_TOTAL);
            for (sink, sent, dropped) in &export {
                for (outcome, value) in [("sent", *sent), ("dropped", *dropped)] {
                    out.sample(
                        catalog::EXPORT_EVENTS_TOTAL.name,
                        &[("sink", sink.as_str()), ("outcome", outcome)],
                        value,
                    );
                }
            }
        }
    }

    pub(crate) fn render_acme(&self, out: &mut Exposition, domains: &[(&str, &str)]) {
        let attempts: Vec<_> = domains
            .iter()
            .filter_map(|(label, key)| self.acme.get(*key).map(|attempt| (*label, *attempt)))
            .collect();

        out.family(&catalog::ACME_LAST_RENEWAL_SUCCESS);
        for (domain, attempt) in &attempts {
            out.sample(
                catalog::ACME_LAST_RENEWAL_SUCCESS.name,
                &[("domain", domain)],
                u8::from(attempt.succeeded),
            );
        }
        out.family(&catalog::ACME_LAST_RENEWAL_TIMESTAMP_SECONDS);
        for (domain, attempt) in &attempts {
            out.sample(
                catalog::ACME_LAST_RENEWAL_TIMESTAMP_SECONDS.name,
                &[("domain", domain)],
                attempt.at_unix_secs,
            );
        }

        let schedules: Vec<_> = domains
            .iter()
            .filter_map(|(label, key)| {
                self.acme_schedule
                    .get(*key)
                    .map(|schedule| (*label, *schedule))
            })
            .collect();
        out.family(&catalog::ACME_NEXT_RENEWAL_TIMESTAMP_SECONDS);
        for (domain, schedule) in &schedules {
            if let Some(next) = schedule.next_attempt_unix_secs {
                out.sample(
                    catalog::ACME_NEXT_RENEWAL_TIMESTAMP_SECONDS.name,
                    &[("domain", domain)],
                    next,
                );
            }
        }
        out.family(&catalog::ACME_RENEWAL_FAILURES);
        for (domain, schedule) in &schedules {
            out.sample(
                catalog::ACME_RENEWAL_FAILURES.name,
                &[("domain", domain)],
                schedule.failures,
            );
        }
    }
}

/// Counts one open connection until dropped.
pub struct OpenConnection {
    metrics: &'static Metrics,
    protocol: Protocol,
}

impl OpenConnection {
    pub fn switch_to(&mut self, protocol: Protocol) {
        if protocol != self.protocol {
            self.metrics
                .connection_gauge(protocol)
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .connection_gauge(self.protocol)
                .fetch_sub(1, Ordering::Relaxed);
            self.protocol = protocol;
        }
    }
}

impl Drop for OpenConnection {
    fn drop(&mut self) {
        self.metrics
            .connection_gauge(self.protocol)
            .fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_per_thread_rule_memo_never_mixes_rules_actions_or_domains() {
        let (a, b) = (DomainMetrics::default(), DomainMetrics::default());
        for _ in 0..3 {
            a.record_request(WafAction::Drop, Some("bot"), None);
            a.record_request(WafAction::Drop, Some("bot"), None);
            a.record_request(WafAction::Challenge, Some("bot"), None);
            a.record_request(WafAction::Drop, Some("sqli"), None);
            b.record_request(WafAction::Drop, Some("bot"), None);
        }
        let drop = action_cell(WafAction::Drop);
        let challenge = action_cell(WafAction::Challenge);
        assert_eq!(
            a.requests_by_rule(drop),
            [("bot".to_string(), 6), ("sqli".to_string(), 3)]
        );
        assert_eq!(a.requests_by_rule(challenge), [("bot".to_string(), 3)]);
        assert_eq!(b.requests_by_rule(drop), [("bot".to_string(), 3)]);
    }

    #[test]
    fn counts_stay_exact_when_more_rules_rotate_than_the_memo_holds() {
        let (a, b) = (DomainMetrics::default(), DomainMetrics::default());
        let rules = ["r1", "r2", "r3", "r4", "r5", "r6"];
        for round in 0..10 {
            for (index, rule) in rules.iter().enumerate() {
                let action = if index % 2 == 0 {
                    WafAction::Drop
                } else {
                    WafAction::Challenge
                };
                a.record_request(action, Some(rule), None);
                if round % 2 == 0 {
                    b.record_request(action, Some(rule), None);
                }
            }
        }
        let count = |domain: &DomainMetrics, action, total: u64| {
            assert_eq!(
                domain.requests_by_rule(action_cell(action)),
                rules
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| (index % 2 == 0) == (action == WafAction::Drop))
                    .map(|(_, rule)| (rule.to_string(), total))
                    .collect::<Vec<_>>()
            );
        };
        count(&a, WafAction::Drop, 10);
        count(&a, WafAction::Challenge, 10);
        count(&b, WafAction::Drop, 5);
        count(&b, WafAction::Challenge, 5);
    }

    #[test]
    fn the_domain_series_match_the_golden_exposition() {
        let metrics = leaked();
        metrics.record_request("a.example", WafAction::Pass, None, None);
        metrics.record_request("a.example", WafAction::Pass, None, None);
        metrics.record_request(
            "a.example",
            WafAction::Drop,
            Some("path:x"),
            Some(Duration::from_millis(3)),
        );
        metrics
            .domain("a.example")
            .observe_backend(Duration::from_secs(60));
        metrics.backend_error("a.example", BackendErrorKind::ReadTimeout);
        metrics.record_cache("a.example", "zeta", true, false, 100);
        metrics.record_cache("a.example", "alpha", false, false, 0);
        metrics.cache_series("a.example", "alpha").collapsed();
        metrics.domain("a.example").header_rules_skipped(2);
        metrics.record_request("b.example", WafAction::Challenge, Some("antibot"), None);
        metrics.record_cache("b.example", "legacy", true, true, 50);
        metrics.record_request("gone.example", WafAction::Pass, None, None);

        let text = rendered(metrics, &["b.example", "a.example", "never.example"]);

        let end = text.find("# HELP ditchddos_active_connections").unwrap();
        assert_eq!(&text[..end], include_str!("testdata/domains.prom"));
    }

    fn leaked() -> &'static Metrics {
        Box::leak(Box::default())
    }

    fn rendered(metrics: &Metrics, domains: &[&str]) -> String {
        let mut out = Exposition::default();
        metrics.render(&mut out, domains);
        out.finish()
    }

    #[test]
    fn feeds_render_only_when_configured() {
        let metrics = leaked();
        metrics.record_feed("hetrixtools", Some(1_800_000_000), (102, 0), false);
        metrics.record_feed("hetrixtools", Some(1_800_000_000), (102, 0), true);
        metrics.record_feed("gone", None, (5, 5), true);

        let mut out = Exposition::default();
        metrics.render_feeds(&mut out, &["hetrixtools", "never-ran"]);
        let text = out.finish();

        for line in [
            "ditchddos_feed_last_success_timestamp_seconds{feed=\"hetrixtools\"} 1800000000\n",
            "ditchddos_feed_entries{feed=\"hetrixtools\",family=\"ipv4\"} 102\n",
            "ditchddos_feed_entries{feed=\"hetrixtools\",family=\"ipv6\"} 0\n",
            "ditchddos_feed_failures_total{feed=\"hetrixtools\"} 1\n",
        ] {
            assert!(text.contains(line), "{line} missing from {text}");
        }
        assert!(!text.contains("gone") && !text.contains("never-ran"));
    }

    #[test]
    fn requests_are_counted_by_domain_action_and_rule() {
        let metrics = leaked();
        for _ in 0..3 {
            metrics.record_request("a.example", WafAction::Pass, None, None);
        }
        metrics.record_request(
            "a.example",
            WafAction::Drop,
            Some("path:admin"),
            Some(Duration::from_millis(3)),
        );

        let text = rendered(metrics, &["a.example"]);

        assert!(text.contains(
            "ditchddos_requests_total{domain=\"a.example\",action=\"pass\",rule=\"none\"} 3\n"
        ));
        assert!(text.contains(
            "ditchddos_requests_total{domain=\"a.example\",action=\"drop\",rule=\"path:admin\"} 1\n"
        ));
        assert!(text.contains(
            "ditchddos_request_duration_seconds_bucket{domain=\"a.example\",le=\"0.001\"} 0\n"
        ));
        assert!(text.contains(
            "ditchddos_request_duration_seconds_bucket{domain=\"a.example\",le=\"0.005\"} 1\n"
        ));
        assert!(text.contains(
            "ditchddos_request_duration_seconds_bucket{domain=\"a.example\",le=\"+Inf\"} 1\n"
        ));
        assert!(
            text.contains("ditchddos_request_duration_seconds_count{domain=\"a.example\"} 1\n")
        );
        assert!(
            text.contains("ditchddos_request_duration_seconds_sum{domain=\"a.example\"} 0.003\n")
        );
    }

    #[test]
    fn domains_that_left_the_configuration_are_not_shown() {
        let metrics = leaked();
        metrics.record_request("gone.example", WafAction::Pass, None, None);
        metrics.record_cache("kept.example", "legacy", true, false, 0);

        let text = rendered(metrics, &["kept.example"]);

        assert!(!text.contains("gone.example"));
        assert!(text.contains(
            "ditchddos_cache_requests_total{domain=\"kept.example\",result=\"hit\"} 1\n"
        ));
    }

    #[test]
    fn slow_requests_land_in_the_overflow_bucket_only() {
        let metrics = leaked();
        metrics
            .domain("a.example")
            .observe_backend(Duration::from_secs(60));

        let text = rendered(metrics, &["a.example"]);

        assert!(text.contains(
            "ditchddos_backend_duration_seconds_bucket{domain=\"a.example\",le=\"10\"} 0\n"
        ));
        assert!(text.contains(
            "ditchddos_backend_duration_seconds_bucket{domain=\"a.example\",le=\"+Inf\"} 1\n"
        ));
    }

    #[test]
    fn backend_errors_show_only_the_kinds_that_happened() {
        let metrics = leaked();
        metrics.backend_error("a.example", BackendErrorKind::of(&ProxyError::ReadTimeout));
        metrics.backend_error("a.example", BackendErrorKind::Unavailable);
        metrics.backend_error("a.example", BackendErrorKind::Unavailable);

        let text = rendered(metrics, &["a.example"]);

        assert!(text.contains(
            "ditchddos_backend_errors_total{domain=\"a.example\",kind=\"read_timeout\"} 1\n"
        ));
        assert!(text.contains(
            "ditchddos_backend_errors_total{domain=\"a.example\",kind=\"unavailable\"} 2\n"
        ));
        assert!(!text.contains("kind=\"connect\""));
    }

    #[test]
    fn every_backend_error_kind_counts_under_its_own_label() {
        assert!(
            BackendErrorKind::ALL
                .iter()
                .enumerate()
                .all(|(index, kind)| *kind as usize == index)
        );
        let metrics = leaked();
        for (index, kind) in BackendErrorKind::ALL.iter().enumerate() {
            for _ in 0..=index {
                metrics.backend_error("a.example", *kind);
            }
        }

        let text = rendered(metrics, &["a.example"]);

        for (index, kind) in BackendErrorKind::ALL.iter().enumerate() {
            let line = format!(
                "ditchddos_backend_errors_total{{domain=\"a.example\",kind=\"{}\"}} {}\n",
                kind.as_str(),
                index + 1
            );
            assert!(text.contains(&line), "{line} missing from {text}");
        }
    }

    #[test]
    fn every_protocol_has_its_own_connection_gauge() {
        assert!(
            Protocol::ALL
                .iter()
                .enumerate()
                .all(|(index, protocol)| *protocol as usize == index)
        );
        let metrics = leaked();
        let open: Vec<_> = Protocol::ALL
            .iter()
            .enumerate()
            .flat_map(|(index, protocol)| (0..=index).map(|_| metrics.open_connection(*protocol)))
            .collect();
        for (index, protocol) in Protocol::ALL.iter().enumerate() {
            let expected = i64::try_from(index + 1).unwrap();
            assert_eq!(
                metrics.connection_gauge(*protocol).load(Ordering::Relaxed),
                expected
            );
        }
        drop(open);
    }

    #[test]
    fn a_connection_moves_between_protocols_and_leaves_when_dropped() {
        let metrics = leaked();
        let gauge = |protocol| metrics.connection_gauge(protocol).load(Ordering::Relaxed);

        let mut first = metrics.open_connection(Protocol::Http1);
        let second = metrics.open_connection(Protocol::Http3);
        assert_eq!((gauge(Protocol::Http1), gauge(Protocol::Http3)), (1, 1));

        first.switch_to(Protocol::Http2);
        assert_eq!((gauge(Protocol::Http1), gauge(Protocol::Http2)), (0, 1));

        drop(first);
        drop(second);
        assert!(Protocol::ALL.iter().all(|protocol| gauge(*protocol) == 0));
    }

    #[test]
    fn acme_results_are_labelled_with_the_configured_name() {
        let metrics = leaked();
        metrics.acme_attempt("a.example", false);
        metrics.acme_attempt("b.example", true);

        let mut out = Exposition::default();
        metrics.render_acme(&mut out, &[("A.example", "a.example")]);
        let text = out.finish();

        assert!(text.contains("ditchddos_acme_last_renewal_success{domain=\"A.example\"} 0\n"));
        assert!(!text.contains("b.example"));
    }

    #[test]
    fn the_renewal_schedule_shows_the_next_attempt_and_failures_in_a_row() {
        let metrics = leaked();
        metrics.acme_schedule("a.example", Some(1_800_000_000), 2);
        metrics.acme_schedule("manual.example", None, 0);

        let mut out = Exposition::default();
        metrics.render_acme(
            &mut out,
            &[
                ("A.example", "a.example"),
                ("manual.example", "manual.example"),
            ],
        );
        let text = out.finish();

        assert!(text.contains(
            "ditchddos_acme_next_renewal_timestamp_seconds{domain=\"A.example\"} 1800000000\n"
        ));
        assert!(!text.contains("ditchddos_acme_next_renewal_timestamp_seconds{domain=\"manual"));
        assert!(text.contains("ditchddos_acme_renewal_failures{domain=\"A.example\"} 2\n"));
        assert!(text.contains("ditchddos_acme_renewal_failures{domain=\"manual.example\"} 0\n"));
    }
}
