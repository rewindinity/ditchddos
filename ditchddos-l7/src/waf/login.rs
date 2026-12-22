//! Failed sign-ins by account and by client. The backend's answer tells a failure from a success,
//! so people who sign in are never counted, however many share an address.

use super::path::PathMatcher;
use super::policy::WafConfigError;
use super::rate_limit::{Limiter, hashed, rate_bucket, scope_id};
use super::{BanPreset, WafDecision, WafVerdict, body, lfi};
use crate::config::{AccountSource, DomainConfig, LoginEndpoint, LoginMode, RuleAction, WafAction};
use crate::metrics::ClientTable;
use crate::server::handler::ReqBody;
use base64::Engine as _;
use http::header::{AUTHORIZATION, LOCATION};
use http::{Request, Response, StatusCode};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_TRACKED: usize = 1 << 17;
/// A sign-in is small. An account past this counts as unreadable, so padding hides nothing.
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_ACCOUNTS: usize = 4;
const DEFAULT_BAN_SECS: u64 = 3600;

pub(crate) struct LoginTracker(Arc<Limiter>);

impl Default for LoginTracker {
    fn default() -> Self {
        Self(Limiter::new(MAX_TRACKED, ClientTable::Logins))
    }
}

pub(super) struct LoginPolicy {
    observe: bool,
    window: Duration,
    accounts: u32,
    clients: u32,
    account_limit: u64,
    account_verdict: WafVerdict,
    client_limit: u64,
    client_verdict: WafVerdict,
    endpoints: Vec<Endpoint>,
}

pub(super) struct Endpoint {
    matcher: PathMatcher,
    config: Arc<LoginEndpoint>,
}

fn verdict(rule: RuleAction) -> WafVerdict {
    let status = StatusCode::TOO_MANY_REQUESTS;
    match rule.action {
        WafAction::Pass => WafVerdict::Pass,
        WafAction::Challenge => WafVerdict::Challenge(rule.challenge),
        WafAction::Drop => WafVerdict::Drop { status },
        WafAction::FullDrop => WafVerdict::FullDrop {
            status,
            ban_secs: rule.ban_secs.unwrap_or(DEFAULT_BAN_SECS),
            preset: BanPreset::RateLimit,
        },
    }
}

impl LoginPolicy {
    pub(super) fn compile(domain: &DomainConfig, errors: &mut Vec<WafConfigError>) -> Option<Self> {
        let config = &domain.waf.login;
        if config.mode == LoginMode::Off {
            return None;
        }
        let mut endpoints = Vec::new();
        for endpoint in &config.endpoints {
            match PathMatcher::compile(&endpoint.match_type, &endpoint.path) {
                Ok(matcher) => endpoints.push(Endpoint {
                    matcher,
                    config: Arc::new(endpoint.clone()),
                }),
                Err(source) => errors.push(WafConfigError::InvalidRegex {
                    domain: domain.domain.clone(),
                    rule_id: format!("login:{}", endpoint.path),
                    source,
                }),
            }
        }
        // An address is one of many clients of a shared account, so an account never bans.
        let account_verdict = match verdict(config.account_action) {
            WafVerdict::FullDrop { status, .. } => WafVerdict::Drop { status },
            other => other,
        };
        Some(Self {
            observe: config.mode == LoginMode::Observe,
            window: Duration::from_secs(config.window_secs.max(1)),
            accounts: scope_id(format!("{}#login-accounts", domain.domain)),
            clients: scope_id(format!("{}#login-clients", domain.domain)),
            account_limit: config.account_failures,
            account_verdict,
            client_limit: config.client_failures,
            client_verdict: verdict(config.client_action),
            endpoints,
        })
    }

    pub(super) const fn observes(&self) -> bool {
        self.observe
    }

    pub(super) fn endpoint(&self, req: &Request<ReqBody>) -> Option<&Endpoint> {
        let path = super::RequestPath::parse(req.uri());
        self.endpoints.iter().find(|endpoint| {
            req.method()
                .as_str()
                .eq_ignore_ascii_case(&endpoint.config.method)
                && endpoint.matcher.matches(&path.normalized)
        })
    }
}

/// The accounts a sign-in names, usually one. Sent twice, a field counts for each value, since
/// which one the backend reads is unknown. An unreadable sign-in counts under the empty account,
/// apart from everyone whose sign-in can be read.
pub(super) async fn accounts(
    req: Request<ReqBody>,
    endpoint: &Endpoint,
    timeout: Duration,
) -> (Request<ReqBody>, Vec<String>) {
    let config = &endpoint.config;
    let (req, found) = match config.account_from {
        AccountSource::Basic => {
            let user = basic_user(&req);
            (req, user.into_iter().collect())
        }
        AccountSource::Body if config.account_field.trim().is_empty() => {
            return (req, Vec::new());
        }
        AccountSource::Body => {
            let (parts, body) = req.into_parts();
            let (prefix, body) = body::buffer_prefix(body, MAX_BODY_BYTES, timeout).await;
            let found = if prefix.len() < MAX_BODY_BYTES {
                body_values(&prefix, config.account_field.trim())
            } else {
                Vec::new()
            };
            (Request::from_parts(parts, body), found)
        }
    };
    let mut accounts: Vec<String> = found
        .iter()
        .map(|account| account.trim().to_lowercase())
        .filter(|account| !account.is_empty())
        .take(MAX_ACCOUNTS)
        .collect();
    accounts.sort_unstable();
    accounts.dedup();
    if accounts.is_empty() {
        accounts.push(String::new());
    }
    (req, accounts)
}

fn basic_user(req: &Request<ReqBody>) -> Option<String> {
    let raw = req.headers().get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let text = String::from_utf8_lossy(&decoded).into_owned();
    Some(
        text.split_once(':')
            .map_or(text.clone(), |(user, _)| user.to_owned()),
    )
}

/// The format is read from the body itself, as backends often parse JSON whatever the declared
/// content type.
fn body_values(body: &[u8], field: &str) -> Vec<String> {
    let trimmed = body.trim_ascii_start();
    if trimmed.starts_with(b"{") {
        return json_value(trimmed, field).into_iter().collect();
    }
    if trimmed.starts_with(b"--") {
        return multipart_values(trimmed, field);
    }
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            (form_decoded(name) == field).then(|| form_decoded(value))
        })
        .collect()
}

pub(crate) fn form_decoded(raw: &str) -> String {
    let spaced = raw.replace('+', " ");
    percent_encoding::percent_decode_str(&spaced)
        .decode_utf8_lossy()
        .into_owned()
}

fn json_value(body: &[u8], field: &str) -> Option<String> {
    let root: serde_json::Value = serde_json::from_slice(body).ok()?;
    let found = root.get(field).or_else(|| {
        field
            .split('.')
            .try_fold(&root, |value, part| value.get(part))
    })?;
    match found {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn multipart_values(body: &[u8], field: &str) -> Vec<String> {
    let Some(end) = lfi::find(body, b"\r\n") else {
        return Vec::new();
    };
    let boundary = &body[..end];
    let mut values = Vec::new();
    let mut rest = &body[end..];
    while let Some(head_end) = lfi::find(rest, b"\r\n\r\n") {
        let head = String::from_utf8_lossy(&rest[..head_end]).into_owned();
        let content = &rest[head_end + 4..];
        let length = lfi::find(content, boundary).unwrap_or(content.len());
        let named = head.split(';').any(|part| {
            part.trim()
                .strip_prefix("name=")
                .and_then(|name| name.split("\r\n").next())
                .is_some_and(|name| name.trim().trim_matches('"') == field)
        });
        if named {
            let value = content[..length]
                .strip_suffix(b"\r\n")
                .unwrap_or(&content[..length]);
            values.push(String::from_utf8_lossy(value).into_owned());
        }
        rest = content.get(length + boundary.len()..).unwrap_or_default();
    }
    values
}

/// One counted sign-in, waiting for the backend's answer.
pub(crate) struct LoginAttempt {
    tracker: Arc<LoginTracker>,
    endpoint: Arc<LoginEndpoint>,
    clients: Option<(u32, IpAddr)>,
    accounts: Vec<(u32, IpAddr)>,
    client_count: u64,
    account_count: u64,
}

impl LoginAttempt {
    pub(super) fn new(
        tracker: Arc<LoginTracker>,
        policy: &LoginPolicy,
        endpoint: &Endpoint,
        client: Option<IpAddr>,
        accounts: &[String],
    ) -> Self {
        let now = Instant::now();
        let limiter = &tracker.0;
        limiter.sweep_if_due(now);
        let clients = client
            .filter(|_| policy.client_limit > 0)
            .map(|ip| (policy.clients, rate_bucket(ip)));
        let accounts: Vec<(u32, IpAddr)> = accounts
            .iter()
            .filter(|_| policy.account_limit > 0)
            .map(|account| (policy.accounts, hashed(account.as_bytes())))
            .collect();
        let count = |(scope, key): (u32, IpAddr)| {
            limiter
                .record_in(scope, policy.window, key, now)
                .unwrap_or(0)
        };
        Self {
            client_count: clients.map_or(0, count),
            account_count: accounts.iter().copied().map(count).max().unwrap_or(0),
            clients,
            accounts,
            endpoint: Arc::clone(&endpoint.config),
            tracker,
        }
    }

    /// The stricter of what the client's and the account's failures call for.
    pub(super) fn judge(&self, policy: &LoginPolicy) -> Option<WafDecision> {
        let over = |count: u64, limit: u64, rule: &'static str, verdict: WafVerdict| {
            (limit > 0 && count > limit && verdict.stops_pipeline())
                .then(|| WafDecision::new(rule, verdict))
        };
        let client = over(
            self.client_count,
            policy.client_limit,
            "login:client",
            policy.client_verdict,
        );
        let account = over(
            self.account_count,
            policy.account_limit,
            "login:account",
            policy.account_verdict,
        );
        client
            .into_iter()
            .chain(account)
            .max_by_key(|decision| decision.verdict.severity())
    }

    /// A refused attempt told the guesser nothing, so it is not another failure.
    pub(super) fn refund(self) {
        for (scope, key) in self.clients.into_iter().chain(self.accounts) {
            self.tracker.0.refund(scope, key);
        }
    }

    /// `rejected` is an answer DitchDDoS made itself, which says nothing about the password.
    pub(crate) fn settle<B>(self, response: &Response<B>, rejected: bool) {
        let failed = !rejected
            && (self
                .endpoint
                .failure_statuses
                .contains(&response.status().as_u16())
                || (!self.endpoint.failure_location.is_empty()
                    && response
                        .headers()
                        .get(LOCATION)
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|location| {
                            location.contains(&self.endpoint.failure_location)
                        })));
        if !failed {
            self.refund();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_are_read_from_every_body_format() {
        assert_eq!(
            body_values(b"a=1&log=Bob%40x.pl&pwd=2", "log"),
            ["Bob@x.pl"]
        );
        assert_eq!(body_values(b"u=a&u=b", "u"), ["a", "b"]);
        assert_eq!(
            body_values(br#" {"user":{"email":"a@b"}}"#, "user.email"),
            ["a@b"]
        );
        assert_eq!(body_values(br#"{"user.email":7}"#, "user.email"), ["7"]);
        assert!(body_values(b"{broken", "user").is_empty());
        let multipart = b"--X\r\nContent-Disposition: form-data; name=\"pw\"\r\n\r\ns\r\n--X\r\nContent-Disposition: form-data; name=\"user\"\r\nContent-Type: text/plain\r\n\r\nbob\r\n--X--\r\n";
        assert_eq!(body_values(multipart, "user"), ["bob"]);
        assert!(body_values(b"--", "user").is_empty());
    }
}
