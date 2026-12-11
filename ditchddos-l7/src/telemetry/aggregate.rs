use super::event::RequestEvent;
use super::worker::LOG_BATCH_ROWS;
use crate::config::WafAction;
use crate::ipset::IpSetManager;
use crate::striped::Striped;
use dashmap::DashMap;
use std::collections::{HashMap, VecDeque};
use std::mem;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

/// What one node may hold of log rows waiting for the database, besides the row budget.
const MAX_BUFFERED_LOG_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub total_requests: u64,
    pub pass_count: u64,
    pub drop_count: u64,
    pub fulldrop_count: u64,
    pub challenge_count: u64,
    pub bytes_transferred: u64,
    /// Requests over TLS or QUIC, post-quantum ones included.
    pub tls_requests: u64,
    /// Requests over a connection whose key exchange was post-quantum (X25519MLKEM768).
    pub pq_requests: u64,
}

const PASS: usize = 0;
const DROP: usize = 1;
const FULLDROP: usize = 2;
const CHALLENGE: usize = 3;
const BYTES: usize = 4;
const TLS: usize = 5;
const PQ: usize = 6;

/// How a request reached the node, as far as its encryption goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Plaintext,
    Tls,
    PostQuantum,
}

impl Transport {
    pub(crate) fn of(connection: &crate::server::metadata::ConnectionMetadata) -> Self {
        if connection.is_post_quantum() {
            Self::PostQuantum
        } else if connection.is_encrypted() {
            Self::Tls
        } else {
            Self::Plaintext
        }
    }
}

/// One domain's counts since the last window. Requests count here on their own thread's stripe
/// instead of queueing an event each, and the pipeline takes the sums once per window.
#[derive(Debug)]
pub(crate) struct DomainTally {
    counts: Striped<7>,
    /// The configured name and never the `Host` header: a wildcard domain would otherwise let a
    /// client create a row per random subdomain.
    name: Box<str>,
}

impl DomainTally {
    pub(super) fn new(name: &str) -> Self {
        Self {
            counts: Striped::default(),
            name: name.into(),
        }
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn count(&self, action: WafAction) {
        let cell = match action {
            WafAction::Pass => PASS,
            WafAction::Drop => DROP,
            WafAction::FullDrop => FULLDROP,
            WafAction::Challenge => CHALLENGE,
        };
        self.counts.add(cell, 1);
    }

    pub(super) fn count_transport(&self, transport: Transport) {
        match transport {
            Transport::Plaintext => {}
            Transport::Tls => self.counts.add(TLS, 1),
            Transport::PostQuantum => {
                self.counts.add(TLS, 1);
                self.counts.add(PQ, 1);
            }
        }
    }

    pub(super) fn add_bytes(&self, bytes: u64) {
        self.counts.add(BYTES, bytes);
    }

    fn take(&self) -> Counters {
        let [
            pass_count,
            drop_count,
            fulldrop_count,
            challenge_count,
            bytes_transferred,
            tls_requests,
            pq_requests,
        ] = [PASS, DROP, FULLDROP, CHALLENGE, BYTES, TLS, PQ].map(|cell| self.counts.take(cell));
        Counters {
            total_requests: pass_count + drop_count + fulldrop_count + challenge_count,
            pass_count,
            drop_count,
            fulldrop_count,
            challenge_count,
            bytes_transferred,
            tls_requests,
            pq_requests,
        }
    }
}

/// Keyed by the configured domain name, which bounds it by the configuration.
#[derive(Debug, Default)]
pub(crate) struct Tallies(DashMap<String, Arc<DomainTally>>);

impl Tallies {
    pub(super) fn domain(&self, name: &str) -> Arc<DomainTally> {
        if let Some(tally) = self.0.get(name) {
            return Arc::clone(&tally);
        }
        Arc::clone(
            &self
                .0
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(DomainTally::new(name))),
        )
    }

    pub(super) fn take(&self) -> Vec<(String, Counters)> {
        self.0
            .iter()
            .filter_map(|entry| {
                let counters = entry.value().take();
                (counters != Counters::default()).then(|| (entry.key().clone(), counters))
            })
            .collect()
    }
}

impl Counters {
    pub(super) const fn merge(&mut self, other: Self) {
        self.total_requests += other.total_requests;
        self.pass_count += other.pass_count;
        self.drop_count += other.drop_count;
        self.fulldrop_count += other.fulldrop_count;
        self.challenge_count += other.challenge_count;
        self.bytes_transferred += other.bytes_transferred;
        self.tls_requests += other.tls_requests;
        self.pq_requests += other.pq_requests;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverallRow {
    pub domain: String,
    pub window_start: SystemTime,
    pub window_end: SystemTime,
    pub counters: Counters,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord {
    pub timestamp: SystemTime,
    pub domain: String,
    pub client_ip: IpAddr,
    /// The trusted proxy the request came through.
    pub proxy_ip: Option<IpAddr>,
    pub country_code: Option<String>,
    /// `AS<n>` of the most specific ASN set holding the client.
    pub asn: Option<String>,
    pub method: String,
    pub url_path: String,
    pub user_agent: Option<String>,
    pub ja4_hash: Option<String>,
    pub action_taken: WafAction,
    pub matched_rule_id: Option<String>,
    pub status_code: u16,
    /// `None` on a plaintext connection.
    pub key_exchange: Option<&'static str>,
}

/// Counters are the one thing kept through an outage: they cost one row per domain however long it
/// lasts, unlike logs. A retried row keeps its `window_start`, so it replaces a row whose commit
/// succeeded without the acknowledgement reaching us, and nothing is counted twice.
#[derive(Debug, Default)]
pub(super) struct UnsavedOverall(HashMap<String, OverallRow>);

impl UnsavedOverall {
    pub(super) fn merge(&mut self, rows: Vec<OverallRow>) {
        for row in rows {
            match self.0.get_mut(&row.domain) {
                Some(unsaved) => {
                    unsaved.window_end = row.window_end;
                    unsaved.counters.merge(row.counters);
                }
                None => {
                    self.0.insert(row.domain.clone(), row);
                }
            }
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn rows(&self) -> Vec<OverallRow> {
        self.0.values().cloned().collect()
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

impl LogRecord {
    fn weight(&self) -> usize {
        let text = |value: &Option<String>| value.as_ref().map_or(0, String::len);
        mem::size_of::<Self>()
            + self.domain.len()
            + self.method.len()
            + self.url_path.len()
            + text(&self.country_code)
            + text(&self.asn)
            + text(&self.user_agent)
            + text(&self.ja4_hash)
            + text(&self.matched_rule_id)
    }
}

/// Log rows shipped to the writer and not yet stored, which count against the same budget as the
/// buffered ones, so that a stalled database holds at most one budget of rows in all.
#[derive(Debug, Default)]
pub(super) struct LogsInFlight {
    rows: AtomicUsize,
    bytes: AtomicUsize,
}

impl LogsInFlight {
    pub(super) fn release(&self, rows: usize, bytes: usize) {
        self.rows.fetch_sub(rows, Ordering::Relaxed);
        self.bytes.fetch_sub(bytes, Ordering::Relaxed);
    }
}

/// A batch of log rows and the bytes they hold against the budget.
#[derive(Debug)]
pub(super) struct LogBatch {
    pub(super) rows: Vec<LogRecord>,
    pub(super) bytes: usize,
}

pub(super) struct Aggregator {
    ip_sets: Option<IpSetManager>,
    window_start: SystemTime,
    tallies: Arc<Tallies>,
    /// Each row with its [`LogRecord::weight`].
    logs: VecDeque<(LogRecord, usize)>,
    buffered_bytes: usize,
    max_buffered_logs: usize,
    max_buffered_bytes: usize,
    in_flight: Arc<LogsInFlight>,
    overflowed_logs: u64,
}

impl Aggregator {
    pub(super) fn new(
        ip_sets: Option<IpSetManager>,
        max_buffered_logs: usize,
        tallies: Arc<Tallies>,
    ) -> Self {
        Self {
            ip_sets,
            window_start: SystemTime::now(),
            tallies,
            logs: VecDeque::new(),
            buffered_bytes: 0,
            max_buffered_logs,
            max_buffered_bytes: MAX_BUFFERED_LOG_BYTES,
            in_flight: Arc::default(),
            overflowed_logs: 0,
        }
    }

    #[cfg(test)]
    pub(super) const fn with_byte_budget(mut self, bytes: usize) -> Self {
        self.max_buffered_bytes = bytes;
        self
    }

    pub(super) fn in_flight(&self) -> Arc<LogsInFlight> {
        Arc::clone(&self.in_flight)
    }

    fn over_budget(&self) -> bool {
        self.logs.len() + self.in_flight.rows.load(Ordering::Relaxed) >= self.max_buffered_logs
            || self.buffered_bytes + self.in_flight.bytes.load(Ordering::Relaxed)
                >= self.max_buffered_bytes
    }

    pub(super) fn apply(&mut self, event: RequestEvent) {
        let detail = event.detail;
        if self.over_budget() {
            self.overflowed_logs += 1;
            return;
        }

        let client_ip = detail.client_ip;
        let (country_code, asn) = self.ip_sets.as_ref().map_or((None, None), |sets| {
            let snapshot = sets.load();
            let lookup = snapshot.lookup(client_ip);
            (
                lookup.country().map(str::to_owned),
                lookup.asn().map(str::to_owned),
            )
        });

        let record = LogRecord {
            timestamp: detail.timestamp,
            domain: event.domain.name().to_owned(),
            client_ip,
            proxy_ip: detail.proxy_ip,
            country_code,
            asn,
            method: detail.method.as_str().to_owned(),
            url_path: detail.url_path,
            user_agent: detail.user_agent,
            ja4_hash: detail.connection.ja4().map(|ja4| ja4.as_str().to_owned()),
            action_taken: event.action,
            matched_rule_id: detail.matched_rule_id.map(|id| id.to_string()),
            status_code: event.status,
            key_exchange: detail.connection.key_exchange.map(|kx| kx.as_str()),
        };
        let weight = record.weight();
        self.buffered_bytes += weight;
        self.logs.push_back((record, weight));
    }

    pub(super) fn buffered_logs(&self) -> usize {
        self.logs.len()
    }

    /// The oldest rows, at most [`LOG_BATCH_ROWS`], now counted as in flight until released.
    pub(super) fn take_log_batch(&mut self) -> LogBatch {
        let count = self.logs.len().min(LOG_BATCH_ROWS);
        let mut bytes = 0;
        let rows: Vec<LogRecord> = self
            .logs
            .drain(..count)
            .map(|(row, weight)| {
                bytes += weight;
                row
            })
            .collect();
        self.buffered_bytes -= bytes;
        self.in_flight.rows.fetch_add(rows.len(), Ordering::Relaxed);
        self.in_flight.bytes.fetch_add(bytes, Ordering::Relaxed);
        LogBatch { rows, bytes }
    }

    pub(super) const fn take_overflowed_logs(&mut self) -> u64 {
        mem::replace(&mut self.overflowed_logs, 0)
    }

    pub(super) fn take_overall(&mut self, now: SystemTime) -> Vec<OverallRow> {
        let window_start = mem::replace(&mut self.window_start, now);
        self.tallies
            .take()
            .into_iter()
            .map(|(domain, counters)| OverallRow {
                domain,
                window_start,
                window_end: now,
                counters,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::event::{RequestDetail, RequestEvent};
    use super::super::test_support::domain_ref;
    use super::*;
    use crate::server::metadata::ConnectionMetadata;
    use crate::tls::{Ja4Fingerprint, TlsProtocolVersion};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    fn logged(connection: ConnectionMetadata) -> RequestEvent {
        RequestEvent {
            domain: domain_ref("a.example"),
            action: WafAction::FullDrop,
            status: 403,
            detail: Box::new(RequestDetail {
                timestamp: SystemTime::UNIX_EPOCH,
                client_ip: connection.client_ip(),
                proxy_ip: None,
                connection: Arc::new(connection),
                method: http::Method::GET,
                url_path: "/x".to_string(),
                user_agent: Some("agent".to_string()),
                matched_rule_id: Some("scanner".into()),
            }),
        }
    }

    fn peer(raw: &str) -> SocketAddr {
        raw.parse().expect("peer")
    }

    fn plaintext(raw: &str) -> ConnectionMetadata {
        ConnectionMetadata::plaintext(peer(raw), peer("127.0.0.1:443"))
    }

    fn row(start_secs: u64, end_secs: u64, requests: u64) -> OverallRow {
        OverallRow {
            domain: "a.example".to_string(),
            window_start: SystemTime::UNIX_EPOCH + Duration::from_secs(start_secs),
            window_end: SystemTime::UNIX_EPOCH + Duration::from_secs(end_secs),
            counters: Counters {
                total_requests: requests,
                ..Counters::default()
            },
        }
    }

    #[test]
    fn every_action_has_its_own_counter_and_all_count_towards_the_total() {
        let mut aggregator = Aggregator::new(None, 8, Arc::default());
        for action in [
            WafAction::Pass,
            WafAction::Pass,
            WafAction::Pass,
            WafAction::Pass,
            WafAction::Drop,
            WafAction::Drop,
            WafAction::Drop,
            WafAction::FullDrop,
            WafAction::FullDrop,
            WafAction::Challenge,
        ] {
            aggregator.tallies.domain("a.example").count(action);
        }
        aggregator.tallies.domain("a.example").add_bytes(100);
        aggregator.tallies.domain("a.example").add_bytes(23);

        let rows = aggregator.take_overall(SystemTime::now());

        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].counters,
            Counters {
                total_requests: 10,
                pass_count: 4,
                drop_count: 3,
                fulldrop_count: 2,
                challenge_count: 1,
                bytes_transferred: 123,
                ..Counters::default()
            }
        );
    }

    #[test]
    fn domains_are_counted_apart() {
        let mut aggregator = Aggregator::new(None, 8, Arc::default());
        aggregator
            .tallies
            .domain("a.example")
            .count(WafAction::Pass);
        aggregator
            .tallies
            .domain("b.example")
            .count(WafAction::Drop);

        let mut rows = aggregator.take_overall(SystemTime::now());
        rows.sort_by(|left, right| left.domain.cmp(&right.domain));

        assert_eq!(rows[0].domain, "a.example");
        assert_eq!(rows[0].counters.pass_count, 1);
        assert_eq!(rows[1].domain, "b.example");
        assert_eq!(rows[1].counters.drop_count, 1);
    }

    #[test]
    fn a_domain_seen_only_through_its_bytes_still_gets_a_row() {
        let mut aggregator = Aggregator::new(None, 8, Arc::default());
        aggregator.tallies.domain("a.example").add_bytes(7);

        let rows = aggregator.take_overall(SystemTime::now());

        assert_eq!(rows[0].counters.bytes_transferred, 7);
        assert_eq!(rows[0].counters.total_requests, 0);
    }

    #[test]
    fn windows_join_up_and_counters_restart() {
        let mut aggregator = Aggregator::new(None, 8, Arc::default());
        let first_end = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let second_end = SystemTime::UNIX_EPOCH + Duration::from_secs(20);

        aggregator
            .tallies
            .domain("a.example")
            .count(WafAction::Pass);
        let first = aggregator.take_overall(first_end);
        aggregator
            .tallies
            .domain("a.example")
            .count(WafAction::Pass);
        let second = aggregator.take_overall(second_end);

        assert_eq!(first[0].window_end, first_end);
        assert_eq!(second[0].window_start, first_end);
        assert_eq!(second[0].window_end, second_end);
        assert_eq!(second[0].counters.total_requests, 1);
    }

    #[test]
    fn an_idle_window_has_no_rows() {
        let mut aggregator = Aggregator::new(None, 8, Arc::default());

        assert!(aggregator.take_overall(SystemTime::now()).is_empty());
    }

    #[test]
    fn log_records_resolve_the_connection_off_the_request_path() {
        let mut aggregator = Aggregator::new(None, 8, Arc::default());
        let ja4 = Ja4Fingerprint::from("t13d1516h2_8daaf6152771_e5627efa2ab1".to_string());
        aggregator.apply(logged(ConnectionMetadata::tls(
            peer("[::ffff:192.0.2.9]:1000"),
            peer("127.0.0.1:443"),
            TlsProtocolVersion::Tls13,
            None,
            None,
            Some(ja4.clone()),
        )));

        let logs = aggregator.take_log_batch().rows;

        assert_eq!(
            logs,
            [LogRecord {
                timestamp: SystemTime::UNIX_EPOCH,
                domain: "a.example".to_string(),
                client_ip: "192.0.2.9".parse().expect("ip"),
                proxy_ip: None,
                country_code: None,
                asn: None,
                method: "GET".to_string(),
                url_path: "/x".to_string(),
                user_agent: Some("agent".to_string()),
                ja4_hash: Some(ja4.as_str().to_string()),
                action_taken: WafAction::FullDrop,
                matched_rule_id: Some("scanner".to_string()),
                status_code: 403,
                key_exchange: None,
            }]
        );
        assert_eq!(aggregator.buffered_logs(), 0);
    }

    #[test]
    fn plaintext_connections_log_no_ja4() {
        let mut aggregator = Aggregator::new(None, 8, Arc::default());
        aggregator.apply(logged(plaintext("198.51.100.1:1000")));

        assert_eq!(aggregator.take_log_batch().rows[0].ja4_hash, None);
    }

    #[test]
    fn the_log_buffer_is_bounded_but_counters_keep_counting() {
        let mut aggregator = Aggregator::new(None, 2, Arc::default());

        for _ in 0..5 {
            aggregator
                .tallies
                .domain("a.example")
                .count(WafAction::FullDrop);
            aggregator.apply(logged(plaintext("198.51.100.1:1000")));
        }

        assert_eq!(aggregator.buffered_logs(), 2);
        assert_eq!(aggregator.take_overflowed_logs(), 3);
        assert_eq!(aggregator.take_overflowed_logs(), 0);
        let rows = aggregator.take_overall(SystemTime::now());
        assert_eq!(rows[0].counters.total_requests, 5);
    }

    #[test]
    fn shipped_rows_and_bytes_count_against_the_budget_until_released() {
        let mut aggregator = Aggregator::new(None, 3, Arc::default());
        for _ in 0..3 {
            aggregator.apply(logged(plaintext("198.51.100.1:1000")));
        }
        let batch = aggregator.take_log_batch();
        assert_eq!(batch.rows.len(), 3);
        aggregator.apply(logged(plaintext("198.51.100.1:1000")));
        assert_eq!(
            aggregator.buffered_logs(),
            0,
            "the shipped rows still fill the budget"
        );

        aggregator
            .in_flight()
            .release(batch.rows.len(), batch.bytes);
        aggregator.apply(logged(plaintext("198.51.100.1:1000")));
        assert_eq!(aggregator.buffered_logs(), 1);
        assert_eq!(aggregator.take_overflowed_logs(), 1);
    }

    #[test]
    fn the_byte_budget_bounds_rows_before_the_row_budget_does() {
        let mut aggregator = Aggregator::new(None, 1000, Arc::default()).with_byte_budget(1);
        aggregator.apply(logged(plaintext("198.51.100.1:1000")));
        aggregator.apply(logged(plaintext("198.51.100.1:1000")));
        assert_eq!(aggregator.buffered_logs(), 1);
        assert_eq!(aggregator.take_overflowed_logs(), 1);
    }

    #[test]
    fn batches_never_exceed_the_batch_size() {
        let mut aggregator = Aggregator::new(None, LOG_BATCH_ROWS + 5, Arc::default());
        for _ in 0..LOG_BATCH_ROWS + 5 {
            aggregator.apply(logged(plaintext("198.51.100.1:1000")));
        }
        assert_eq!(aggregator.take_log_batch().rows.len(), LOG_BATCH_ROWS);
        assert_eq!(aggregator.take_log_batch().rows.len(), 5);
        assert_eq!(aggregator.buffered_logs(), 0);
    }

    #[test]
    fn unsaved_rows_keep_their_start_and_absorb_later_windows() {
        let mut unsaved = UnsavedOverall::default();

        unsaved.merge(vec![row(0, 10, 3)]);
        unsaved.merge(vec![row(10, 20, 4)]);

        assert_eq!(
            unsaved.rows(),
            [OverallRow {
                window_end: SystemTime::UNIX_EPOCH + Duration::from_secs(20),
                counters: Counters {
                    total_requests: 7,
                    ..Counters::default()
                },
                ..row(0, 0, 0)
            }]
        );
    }

    #[test]
    fn clearing_leaves_nothing_to_retry() {
        let mut unsaved = UnsavedOverall::default();
        unsaved.merge(vec![row(0, 10, 3)]);

        unsaved.clear();

        assert!(unsaved.is_empty());
    }
}
