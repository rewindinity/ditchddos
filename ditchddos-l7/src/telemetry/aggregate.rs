use super::event::{DomainRef, RequestEvent, TelemetryEvent};
use crate::config::WafAction;
use crate::ipset::IpSetManager;
use std::collections::HashMap;
use std::mem;
use std::net::IpAddr;
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub total_requests: u64,
    pub pass_count: u64,
    pub drop_count: u64,
    pub fulldrop_count: u64,
    pub challenge_count: u64,
    pub bytes_transferred: u64,
}

impl Counters {
    const fn count(&mut self, action: WafAction) {
        self.total_requests += 1;
        match action {
            WafAction::Pass => self.pass_count += 1,
            WafAction::Drop => self.drop_count += 1,
            WafAction::FullDrop => self.fulldrop_count += 1,
            WafAction::Challenge => self.challenge_count += 1,
        }
    }

    const fn merge(&mut self, other: Self) {
        self.total_requests += other.total_requests;
        self.pass_count += other.pass_count;
        self.drop_count += other.drop_count;
        self.fulldrop_count += other.fulldrop_count;
        self.challenge_count += other.challenge_count;
        self.bytes_transferred += other.bytes_transferred;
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

pub(super) struct Aggregator {
    ip_sets: Option<IpSetManager>,
    window_start: SystemTime,
    counters: HashMap<String, Counters>,
    logs: Vec<LogRecord>,
    max_buffered_logs: usize,
    overflowed_logs: u64,
}

impl Aggregator {
    pub(super) fn new(ip_sets: Option<IpSetManager>, max_buffered_logs: usize) -> Self {
        Self {
            ip_sets,
            window_start: SystemTime::now(),
            counters: HashMap::new(),
            logs: Vec::new(),
            max_buffered_logs,
            overflowed_logs: 0,
        }
    }

    pub(super) fn apply(&mut self, event: TelemetryEvent) {
        match event {
            TelemetryEvent::Bytes { domain, bytes } => {
                self.update(&domain, |counters| counters.bytes_transferred += bytes);
            }
            TelemetryEvent::Request(event) => {
                self.update(&event.domain, |counters| counters.count(event.action));
                self.buffer_log(event);
            }
        }
    }

    fn update(&mut self, domain: &DomainRef, change: impl FnOnce(&mut Counters)) {
        if let Some(counters) = self.counters.get_mut(domain.name()) {
            change(counters);
        } else {
            let mut counters = Counters::default();
            change(&mut counters);
            self.counters.insert(domain.name().to_owned(), counters);
        }
    }

    fn buffer_log(&mut self, event: RequestEvent) {
        let Some(detail) = event.detail else { return };
        if self.logs.len() >= self.max_buffered_logs {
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

        self.logs.push(LogRecord {
            timestamp: detail.timestamp,
            domain: event.domain.name().to_owned(),
            client_ip,
            proxy_ip: detail.proxy_ip,
            country_code,
            asn,
            method: detail.method,
            url_path: detail.url_path,
            user_agent: detail.user_agent,
            ja4_hash: detail.connection.ja4().map(|ja4| ja4.as_str().to_owned()),
            action_taken: event.action,
            matched_rule_id: detail.matched_rule_id.map(Into::into),
            status_code: event.status,
        });
    }

    pub(super) const fn buffered_logs(&self) -> usize {
        self.logs.len()
    }

    pub(super) fn take_logs(&mut self) -> Vec<LogRecord> {
        mem::take(&mut self.logs)
    }

    pub(super) const fn take_overflowed_logs(&mut self) -> u64 {
        mem::replace(&mut self.overflowed_logs, 0)
    }

    pub(super) fn take_overall(&mut self, now: SystemTime) -> Vec<OverallRow> {
        let window_start = mem::replace(&mut self.window_start, now);
        self.counters
            .drain()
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

    fn counted(domain: &str, action: WafAction) -> TelemetryEvent {
        TelemetryEvent::Request(RequestEvent {
            domain: domain_ref(domain),
            action,
            status: 200,
            detail: None,
        })
    }

    fn logged(connection: ConnectionMetadata) -> TelemetryEvent {
        TelemetryEvent::Request(RequestEvent {
            domain: domain_ref("a.example"),
            action: WafAction::FullDrop,
            status: 403,
            detail: Some(Box::new(RequestDetail {
                timestamp: SystemTime::UNIX_EPOCH,
                client_ip: connection.client_ip(),
                proxy_ip: None,
                connection: Arc::new(connection),
                method: "GET".to_string(),
                url_path: "/x".to_string(),
                user_agent: Some("agent".to_string()),
                matched_rule_id: Some("scanner".into()),
            })),
        })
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
        let mut aggregator = Aggregator::new(None, 8);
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
            aggregator.apply(counted("a.example", action));
        }
        aggregator.apply(TelemetryEvent::Bytes {
            domain: domain_ref("a.example"),
            bytes: 100,
        });
        aggregator.apply(TelemetryEvent::Bytes {
            domain: domain_ref("a.example"),
            bytes: 23,
        });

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
            }
        );
    }

    #[test]
    fn domains_are_counted_apart() {
        let mut aggregator = Aggregator::new(None, 8);
        aggregator.apply(counted("a.example", WafAction::Pass));
        aggregator.apply(counted("b.example", WafAction::Drop));

        let mut rows = aggregator.take_overall(SystemTime::now());
        rows.sort_by(|left, right| left.domain.cmp(&right.domain));

        assert_eq!(rows[0].domain, "a.example");
        assert_eq!(rows[0].counters.pass_count, 1);
        assert_eq!(rows[1].domain, "b.example");
        assert_eq!(rows[1].counters.drop_count, 1);
    }

    #[test]
    fn a_domain_seen_only_through_its_bytes_still_gets_a_row() {
        let mut aggregator = Aggregator::new(None, 8);
        aggregator.apply(TelemetryEvent::Bytes {
            domain: domain_ref("a.example"),
            bytes: 7,
        });

        let rows = aggregator.take_overall(SystemTime::now());

        assert_eq!(rows[0].counters.bytes_transferred, 7);
        assert_eq!(rows[0].counters.total_requests, 0);
    }

    #[test]
    fn windows_join_up_and_counters_restart() {
        let mut aggregator = Aggregator::new(None, 8);
        let first_end = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let second_end = SystemTime::UNIX_EPOCH + Duration::from_secs(20);

        aggregator.apply(counted("a.example", WafAction::Pass));
        let first = aggregator.take_overall(first_end);
        aggregator.apply(counted("a.example", WafAction::Pass));
        let second = aggregator.take_overall(second_end);

        assert_eq!(first[0].window_end, first_end);
        assert_eq!(second[0].window_start, first_end);
        assert_eq!(second[0].window_end, second_end);
        assert_eq!(second[0].counters.total_requests, 1);
    }

    #[test]
    fn an_idle_window_has_no_rows() {
        let mut aggregator = Aggregator::new(None, 8);

        assert!(aggregator.take_overall(SystemTime::now()).is_empty());
    }

    #[test]
    fn log_records_resolve_the_connection_off_the_request_path() {
        let mut aggregator = Aggregator::new(None, 8);
        let ja4 = Ja4Fingerprint::from("t13d1516h2_8daaf6152771_e5627efa2ab1".to_string());
        aggregator.apply(logged(ConnectionMetadata::tls(
            peer("[::ffff:192.0.2.9]:1000"),
            peer("127.0.0.1:443"),
            TlsProtocolVersion::Tls13,
            None,
            None,
            Some(ja4.clone()),
        )));

        let logs = aggregator.take_logs();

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
            }]
        );
        assert_eq!(aggregator.buffered_logs(), 0);
    }

    #[test]
    fn plaintext_connections_log_no_ja4() {
        let mut aggregator = Aggregator::new(None, 8);
        aggregator.apply(logged(plaintext("198.51.100.1:1000")));

        assert_eq!(aggregator.take_logs()[0].ja4_hash, None);
    }

    #[test]
    fn the_log_buffer_is_bounded_but_counters_keep_counting() {
        let mut aggregator = Aggregator::new(None, 2);

        for _ in 0..5 {
            aggregator.apply(logged(plaintext("198.51.100.1:1000")));
        }

        assert_eq!(aggregator.buffered_logs(), 2);
        assert_eq!(aggregator.take_overflowed_logs(), 3);
        assert_eq!(aggregator.take_overflowed_logs(), 0);
        let rows = aggregator.take_overall(SystemTime::now());
        assert_eq!(rows[0].counters.total_requests, 5);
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
