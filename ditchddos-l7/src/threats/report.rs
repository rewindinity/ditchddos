use super::ThreatStore;
use crate::config::ThreatsConfig;
use crate::proxy::pool::{ParsedBackendTarget, UpstreamPool};
use crate::server::handler::full_response_body;
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, USER_AGENT};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Limited};
use serde_json::json;
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::timeout;
use tracing::{info, warn};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_REPLY_BYTES: usize = 64 * 1024;
const MAX_REPORTS_PER_RUN: usize = 20;
const CLIENT_NAME: &str = concat!("DitchDDoS/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    AbuseIpDb,
    SniffCat,
}

impl Service {
    pub const ALL: [Self; 2] = [Self::AbuseIpDb, Self::SniffCat];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AbuseIpDb => "abuseipdb",
            Self::SniffCat => "sniffcat",
        }
    }

    const fn origin(self) -> &'static str {
        match self {
            Self::AbuseIpDb => "https://api.abuseipdb.com",
            Self::SniffCat => "https://sniffcat.com",
        }
    }

    const fn host(self) -> &'static str {
        match self {
            Self::AbuseIpDb => "api.abuseipdb.com",
            Self::SniffCat => "sniffcat.com",
        }
    }

    const fn path(self) -> &'static str {
        match self {
            Self::AbuseIpDb => "/api/v2/report",
            Self::SniffCat => "/api/v1/report",
        }
    }

    fn key(self, config: &ThreatsConfig) -> Option<&str> {
        match self {
            Self::AbuseIpDb => config.abuseipdb_api_key.as_deref(),
            Self::SniffCat => config.sniffcat_api_key.as_deref(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportOutcome {
    Sent,
    /// The service already has this address or limits this key, so it counts as handled until the
    /// cooldown passes.
    Duplicate,
    /// The service does not take this address, whatever the key. Handled until the cooldown passes,
    /// so that it does not hold up the others.
    NotTaken(String),
    /// The key or the service is at fault; the same request will fail again.
    Rejected(String),
    Failed(String),
}

/// Local, private and reserved addresses are refused by both services.
#[must_use]
pub fn reportable(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240)
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80
                || first == 0x2001 && ip.segments()[1] == 0x0db8)
        }
    }
}

/// Both services use the same abuse category numbers.
fn categories(reasons: &std::collections::BTreeMap<String, u64>) -> Vec<u8> {
    let mut ids = Vec::new();
    for reason in reasons.keys() {
        let reason = reason.to_ascii_lowercase();
        let id = if ["sqli", "xss", "lfi", "path", "traversal", "injection"]
            .iter()
            .any(|word| reason.contains(word))
        {
            21
        } else if ["bot", "scanner", "crawler", "agent", "ja4"]
            .iter()
            .any(|word| reason.contains(word))
        {
            19
        } else if reason.contains("scan") || reason.contains("404") {
            14
        } else {
            4
        };
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    if ids.is_empty() {
        ids.push(4);
    }
    ids.sort_unstable();
    ids
}

fn comment(record: &super::ThreatRecord) -> String {
    let reasons = record
        .reasons
        .iter()
        .map(|(reason, count)| format!("{reason} x{count}"))
        .collect::<Vec<_>>()
        .join(", ");
    let text = format!(
        "Banned by a DitchDDoS-protected server after {} violations: {reasons}",
        record.violations
    );
    text.chars().take(900).collect()
}

pub(super) struct Reporter {
    pool: UpstreamPool,
}

impl Reporter {
    pub(super) fn new() -> Self {
        Self {
            pool: UpstreamPool::default(),
        }
    }

    /// `protected` is never reported: a trusted proxy or an admin host can be recorded from a
    /// forged flood. Such a record is marked as handled, so it does not hold up the run.
    pub(super) async fn run_once(
        &self,
        store: &ThreatStore,
        config: &ThreatsConfig,
        protected: &[ip_network::IpNetwork],
        now: u64,
    ) {
        if !config.report_enabled || config.report_threshold == 0 {
            return;
        }
        for service in Service::ALL {
            let Some(key) = service.key(config) else {
                continue;
            };
            let due = store.due(
                service,
                config.report_threshold,
                config.report_cooldown_secs,
                now,
                MAX_REPORTS_PER_RUN,
            );
            for record in due {
                if protected.iter().any(|network| network.contains(record.ip)) {
                    store.mark_reported(record.ip, service, now);
                    continue;
                }
                match self.send(service, key, &record).await {
                    ReportOutcome::Sent => {
                        info!(ip = %record.ip, service = service.as_str(), "Reported a threat");
                        store.mark_reported(record.ip, service, now);
                    }
                    ReportOutcome::Duplicate => store.mark_reported(record.ip, service, now),
                    ReportOutcome::NotTaken(reason) => {
                        warn!(ip = %record.ip, service = service.as_str(), %reason, "The service does not take a report of this address");
                        store.mark_reported(record.ip, service, now);
                    }
                    ReportOutcome::Rejected(reason) => {
                        warn!(service = service.as_str(), %reason, "The report was refused; trying again later");
                        break;
                    }
                    ReportOutcome::Failed(reason) => {
                        warn!(ip = %record.ip, service = service.as_str(), %reason, "Failed to report a threat");
                        break;
                    }
                }
            }
        }
    }

    pub(super) async fn send(
        &self,
        service: Service,
        key: &str,
        record: &super::ThreatRecord,
    ) -> ReportOutcome {
        let categories = categories(&record.reasons);
        let body = match service {
            Service::AbuseIpDb => json!({
                "ip": record.ip.to_string(),
                "categories": categories.iter().map(u8::to_string).collect::<Vec<_>>().join(","),
                "comment": comment(record),
            }),
            Service::SniffCat => json!({
                "ip": record.ip.to_string(),
                "categories": categories,
                "comment": comment(record),
            }),
        };
        let Ok(body) = serde_json::to_vec(&body) else {
            return ReportOutcome::Failed("could not encode the report".into());
        };
        let Ok(target) = ParsedBackendTarget::parse(service.origin()) else {
            return ReportOutcome::Failed("invalid service address".into());
        };

        let exchange = async {
            loop {
                let (mut conn, reused) = self
                    .pool
                    .checkout_or_connect(&target.origin, Some(REQUEST_TIMEOUT))
                    .await
                    .map_err(|err| err.to_string())?;
                let mut request = Request::builder()
                    .method(Method::POST)
                    .uri(service.path())
                    .header(HOST, service.host())
                    .header(USER_AGENT, CLIENT_NAME)
                    .header(ACCEPT, "application/json")
                    .header(CONTENT_TYPE, "application/json")
                    .header(CONTENT_LENGTH, body.len());
                request = match service {
                    Service::AbuseIpDb => request.header("Key", key),
                    Service::SniffCat => request.header(AUTHORIZATION, format!("Bearer {key}")),
                };
                let request = request
                    .body(full_response_body(Bytes::from(body.clone())))
                    .map_err(|err| err.to_string())?;
                let Some(sender) = conn.sender_mut() else {
                    return Err("no connection".to_string());
                };
                let reply = match sender.send_request(request).await {
                    Ok(reply) => reply,
                    Err(_) if reused => continue,
                    Err(err) => return Err(err.to_string()),
                };
                let status = reply.status();
                Limited::new(reply.into_body(), MAX_REPLY_BYTES)
                    .collect()
                    .await
                    .map_err(|err| err.to_string())?;
                conn.return_to_pool();
                return Ok(status);
            }
        };
        match timeout(REQUEST_TIMEOUT, exchange).await {
            Ok(Ok(status)) => outcome(status),
            Ok(Err(err)) => ReportOutcome::Failed(err),
            Err(_) => ReportOutcome::Failed("the service did not answer in time".into()),
        }
    }
}

fn outcome(status: StatusCode) -> ReportOutcome {
    match status.as_u16() {
        200..=299 => ReportOutcome::Sent,
        // A repeat of the same address inside the service's own window.
        429 => ReportOutcome::Duplicate,
        code @ (400 | 413 | 422) => ReportOutcome::NotTaken(format!("HTTP {code}")),
        401 | 403 => ReportOutcome::Rejected("the API key was refused".into()),
        code => ReportOutcome::Failed(format!("HTTP {code}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_protected_address_is_marked_handled_and_never_sent() {
        let store = ThreatStore::in_memory();
        let ip: std::net::IpAddr = "203.0.113.50".parse().expect("ip");
        for _ in 0..3 {
            store.record(ip, "rate-limit", 1_000);
        }
        let config = ThreatsConfig {
            report_enabled: true,
            report_threshold: 1,
            abuseipdb_api_key: Some("key".to_string()),
            ..ThreatsConfig::default()
        };
        let protected = ["203.0.113.0/24".parse().expect("network")];
        Reporter::new()
            .run_once(&store, &config, &protected, 2_000)
            .await;
        assert!(
            store
                .due(
                    Service::AbuseIpDb,
                    1,
                    config.report_cooldown_secs,
                    2_000,
                    10
                )
                .is_empty()
        );
    }

    #[test]
    fn only_a_refused_address_lets_the_run_go_on() {
        let of = |code| outcome(StatusCode::from_u16(code).expect("status"));
        assert!(matches!(of(400), ReportOutcome::NotTaken(_)));
        assert!(matches!(of(422), ReportOutcome::NotTaken(_)));
        assert!(matches!(of(401), ReportOutcome::Rejected(_)));
        assert!(matches!(of(404), ReportOutcome::Failed(_)));
        assert!(matches!(of(503), ReportOutcome::Failed(_)));
    }

    #[test]
    fn local_and_reserved_addresses_are_never_reported() {
        for raw in [
            "10.0.0.1",
            "127.0.0.1",
            "192.168.1.5",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(!reportable(raw.parse().expect("ip")), "{raw}");
        }
        for raw in ["203.0.114.7", "8.8.8.8", "2606:4700::1111"] {
            assert!(reportable(raw.parse().expect("ip")), "{raw}");
        }
    }

    #[test]
    fn reasons_choose_abuse_categories() {
        let reasons = [("sqli:query".to_string(), 1), ("ratelimit".to_string(), 3)].into();
        assert_eq!(categories(&reasons), vec![4, 21]);
    }
}
