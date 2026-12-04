mod health;

use crate::config::{DomainConfig, DomainMode, MonitorVerifyMode};
use crate::ipset::IpSetManager;
use crate::proxy::{BackendProbe, ReverseProxy, extract_client_host, is_ws_upgrade_request};
use crate::server::handler::{ReqBody, RespBody, empty_response_body, full_response_body};
use crate::server::metadata::RequestContext;
use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, USER_AGENT};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;
use tracing::debug;

pub use health::{BackendHealth, HealthTracker};

/// Must be lowercase, because agents are lowercased before matching.
const KNOWN_MONITOR_AGENTS: &[&str] = &[
    "uptimerobot",
    "better uptime",
    "betteruptime",
    "betterstack",
    "hetrixtools",
    "pingdom",
    "statuscake",
    "site24x7",
    "freshping",
    "uptime-kuma",
    "uptimebot",
    "checkly",
];
const MAX_MONITOR_AGENT_LEN: usize = 256;

/// Backstop for `read_timeout_ms: 0`, which is unlimited: an unbounded probe would hang every
/// monitor waiting on the singleflight.
const MAX_PROBE_TIME: Duration = Duration::from_secs(30);

const HEALTHY_BODY: &[u8] = b"OK";
const UNHEALTHY_BODY: &[u8] = b"FAIL";

#[derive(Debug, Clone, Default)]
pub struct UptimeFastPath {
    ip_sets: Option<IpSetManager>,
    health: HealthTracker,
}

impl UptimeFastPath {
    #[must_use]
    pub fn new(ip_sets: IpSetManager) -> Self {
        Self {
            ip_sets: Some(ip_sets),
            health: HealthTracker::default(),
        }
    }

    /// Must run before the WAF: monitors are not browsers, so they would fail challenges and rate
    /// limits. Skipping the WAF is safe because the response exposes nothing but the health state.
    pub(crate) async fn respond_to_monitor(
        &self,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
        proxy: &ReverseProxy,
    ) -> Option<Response<RespBody>> {
        let domain = ctx.domain()?;
        let settings = &domain.uptime_monitor;

        let is_poll = matches!(*req.method(), Method::GET | Method::HEAD);
        if !settings.enabled || !is_poll || is_ws_upgrade_request(req) {
            return None;
        }

        let client_ip = ctx.client_ip();
        if !self.is_verified(settings.verify_mode, client_ip, req.headers()) {
            return None;
        }

        let ttl = Duration::from_secs(settings.cache_ttl_secs);
        let health = self
            .health
            .status(&domain.domain, ttl, || {
                probe_domain(domain, req, ctx, proxy)
            })
            .await;

        Some(minimal_response(health, *req.method() == Method::HEAD))
    }

    fn is_verified(&self, mode: MonitorVerifyMode, client_ip: IpAddr, headers: &HeaderMap) -> bool {
        let ip_matches = || {
            self.ip_sets
                .as_ref()
                .is_some_and(|sets| sets.load().lookup(client_ip).is_uptime_monitor())
        };
        let agent_matches = || headers.get(USER_AGENT).is_some_and(is_known_monitor_agent);

        match mode {
            MonitorVerifyMode::IpOnly => ip_matches(),
            MonitorVerifyMode::UaOnly => agent_matches(),
            MonitorVerifyMode::IpAndUa => ip_matches() && agent_matches(),
        }
    }
}

fn is_known_monitor_agent(user_agent: &HeaderValue) -> bool {
    let Ok(agent) = user_agent.to_str() else {
        return false;
    };
    if agent.len() > MAX_MONITOR_AGENT_LEN {
        return false;
    }

    let agent = agent.to_ascii_lowercase();
    KNOWN_MONITOR_AGENTS
        .iter()
        .any(|known| agent.contains(known))
}

fn probe_domain(
    domain: &DomainConfig,
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    proxy: &ReverseProxy,
) -> impl Future<Output = BackendHealth> + Send + 'static {
    let name = domain.domain.clone();
    let mode = domain.mode.clone();
    let probe = BackendProbe {
        path: domain.uptime_monitor.healthcheck_path.clone(),
        host: extract_client_host(req, ctx.host()).into_owned(),
        client: Some(ctx.client().clone()),
        client_encrypted: ctx.connection().is_encrypted(),
        limits: domain.limits.clone(),
    };
    let proxy = proxy.clone();

    async move { bounded_probe(is_domain_healthy(&name, &mode, &probe, &proxy)).await }
}

async fn bounded_probe(check: impl Future<Output = bool>) -> BackendHealth {
    match tokio::time::timeout(MAX_PROBE_TIME, check).await {
        Ok(true) => BackendHealth::Healthy,
        Ok(false) | Err(_) => BackendHealth::Unhealthy,
    }
}

/// 4xx counts as unhealthy, matching what the monitor would report if it polled the backend itself.
/// A group is healthy while any one backend answers, as it can still serve.
async fn is_domain_healthy(
    name: &str,
    mode: &DomainMode,
    probe: &BackendProbe,
    proxy: &ReverseProxy,
) -> bool {
    match mode {
        DomainMode::Proxy(config) => {
            let targets = match proxy.targets(name, config) {
                Ok(targets) => targets,
                Err(err) => {
                    debug!(%err, "Uptime healthcheck has no usable backend");
                    return false;
                }
            };
            for target in targets {
                match proxy.probe_backend(&target, probe).await {
                    Ok(status) if status.is_success() || status.is_redirection() => return true,
                    Ok(status) => {
                        debug!(origin = %target.origin.host, %status, "Uptime healthcheck failed")
                    }
                    Err(err) => {
                        debug!(origin = %target.origin.host, %err, "Uptime healthcheck failed")
                    }
                }
            }
            false
        }
        DomainMode::Static { root_dir } => tokio::fs::metadata(root_dir)
            .await
            .is_ok_and(|meta| meta.is_dir()),
    }
}

fn minimal_response(health: BackendHealth, is_head: bool) -> Response<RespBody> {
    let (status, content) = match health {
        BackendHealth::Healthy => (StatusCode::OK, HEALTHY_BODY),
        BackendHealth::Unhealthy => (StatusCode::BAD_GATEWAY, UNHEALTHY_BODY),
    };
    let body = if is_head {
        empty_response_body()
    } else {
        full_response_body(Bytes::from_static(content))
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    headers.insert(CONTENT_LENGTH, HeaderValue::from(content.len()));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(value: &str) -> HeaderValue {
        HeaderValue::from_str(value).expect("valid header value")
    }

    #[test]
    fn recognizes_published_monitor_agents_in_any_case() {
        for value in [
            "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
            "Better Stack Better Uptime Bot Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
            "Better Uptime Bot Mozilla/5.0",
            "HetrixTools Uptime Monitoring Bot. https://hetrix.tools/uptime-monitoring-bot.html",
            "Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)",
            "Mozilla/5.0 (compatible; StatusCake)",
            "Site24x7",
            "FreshpingBot/1.0 (+https://freshping.io/)",
            "Uptime-Kuma/1.23.11",
            "Mozilla/5.0 (compatible; Uptimebot/1.0; +http://www.uptime.com/uptimebot)",
            "Checkly/1.0 (https://www.checklyhq.com)",
            "UPTIMEROBOT",
        ] {
            assert!(is_known_monitor_agent(&agent(value)), "{value}");
        }
    }

    #[test]
    fn rejects_ordinary_browsers_tools_and_empty_agents() {
        for value in [
            "",
            "curl/8.5.0",
            "python-requests/2.31.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
            "Uptime",
        ] {
            assert!(!is_known_monitor_agent(&agent(value)), "{value}");
        }
    }

    #[test]
    fn matches_the_lowercase_substring_rule_for_every_known_agent() {
        let oracle = |value: &str| {
            let lower = value.to_ascii_lowercase();
            KNOWN_MONITOR_AGENTS
                .iter()
                .any(|known| lower.contains(known))
        };
        let mut values = vec![String::new(), "x".repeat(MAX_MONITOR_AGENT_LEN)];
        for known in KNOWN_MONITOR_AGENTS {
            let upper = known.to_ascii_uppercase();
            let mixed: String = known
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 2 == 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect();
            values.push(format!("Mozilla/5.0 ({mixed}/1.0)"));
            values.push(upper.clone());
            values.push(format!(
                "{}{}",
                "a".repeat(MAX_MONITOR_AGENT_LEN - known.len()),
                known
            ));
            values.push(known[..known.len() - 1].to_owned());
            values.push(format!("{} {}", &known[..1], &known[1..]));
            values.push(upper.replace(' ', "\t"));
        }
        for value in &values {
            assert_eq!(
                is_known_monitor_agent(&agent(value)),
                oracle(value),
                "{value}"
            );
        }
    }

    #[test]
    fn oversized_agent_is_rejected_even_when_it_contains_a_monitor_name() {
        let padded = format!("UptimeRobot {}", "x".repeat(MAX_MONITOR_AGENT_LEN));

        assert!(!is_known_monitor_agent(&agent(&padded)));
    }

    #[test]
    fn non_ascii_agent_is_rejected_without_panicking() {
        let value = HeaderValue::from_bytes(b"UptimeRobot \xff\xfe").expect("opaque bytes");

        assert!(!is_known_monitor_agent(&value));
    }

    #[tokio::test(start_paused = true)]
    async fn probe_with_no_deadline_of_its_own_is_cut_off_at_the_ceiling() {
        let started = tokio::time::Instant::now();

        let health = bounded_probe(std::future::pending()).await;

        assert_eq!(health, BackendHealth::Unhealthy);
        assert_eq!(started.elapsed(), MAX_PROBE_TIME);
    }

    #[tokio::test]
    async fn healthy_and_unhealthy_responses_match_the_plan() {
        use http_body_util::BodyExt;

        for (health, status, content) in [
            (BackendHealth::Healthy, StatusCode::OK, "OK"),
            (BackendHealth::Unhealthy, StatusCode::BAD_GATEWAY, "FAIL"),
        ] {
            let resp = minimal_response(health, false);
            assert_eq!(resp.status(), status);
            assert_eq!(resp.headers()[CONTENT_TYPE], "text/plain");
            assert_eq!(resp.headers()[CONTENT_LENGTH], content.len().to_string());
            assert_eq!(resp.headers()[CACHE_CONTROL], "no-store");

            let body = resp.into_body().collect().await.expect("body").to_bytes();
            assert_eq!(body, content);
        }
    }

    #[tokio::test]
    async fn head_response_keeps_status_and_length_but_has_no_body() {
        use http_body_util::BodyExt;

        let resp = minimal_response(BackendHealth::Unhealthy, true);

        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(resp.headers()[CONTENT_LENGTH], "4");
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        assert!(body.is_empty());
    }
}
