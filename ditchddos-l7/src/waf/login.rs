//! Failed sign-ins by account and by client. The backend's answer tells a failure from a success,
//! so people who sign in are never counted, however many share an address.

use super::json::{self, Token};
use super::path::PathMatcher;
use super::policy::WafConfigError;
use super::rate_limit::{Limiter, hashed, rate_bucket, scope_id};
use super::{BanPreset, WafDecision, WafVerdict, body, lfi};
use crate::config::{AccountSource, DomainConfig, LoginEndpoint, LoginMode, RuleAction, WafAction};
use crate::metrics::ClientTable;
use crate::server::handler::ReqBody;
use base64::Engine as _;
use http::header::{AUTHORIZATION, LOCATION};
use http::{HeaderMap, Request, Response, StatusCode};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_TRACKED: usize = 1 << 17;
/// A sign-in is small. An account past this counts as unreadable, so padding hides nothing.
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_ACCOUNTS: usize = 4;
const DEFAULT_BAN_SECS: u64 = 3600;

/// Accounts have a table of their own, since a client can make up any number of them.
pub(crate) struct LoginTracker {
    clients: Arc<Limiter>,
    accounts: Arc<Limiter>,
}

impl Default for LoginTracker {
    fn default() -> Self {
        Self::with_capacity(MAX_TRACKED)
    }
}

impl LoginTracker {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            clients: Limiter::new(capacity, ClientTable::Logins),
            accounts: Limiter::new(capacity, ClientTable::Logins),
        }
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
        let path = super::normalized_path(req.uri());
        self.endpoints.iter().find(|endpoint| {
            req.method()
                .as_str()
                .eq_ignore_ascii_case(&endpoint.config.method)
                && endpoint.matcher.matches(&path)
        })
    }
}

/// The accounts a sign-in names, usually one. Sent twice, a field counts for each value, since
/// which one the backend reads is unknown. A sign-in that cannot be read, or names more accounts
/// than are counted, counts under the empty account as well, apart from everyone else's.
pub(super) async fn accounts(
    req: Request<ReqBody>,
    endpoint: &Endpoint,
    timeout: Duration,
) -> (Request<ReqBody>, Vec<String>) {
    let config = &endpoint.config;
    let (req, found, readable) = match config.account_from {
        AccountSource::Basic => {
            let user = basic_user(&req);
            (req, user.into_iter().collect(), true)
        }
        AccountSource::Body if config.account_field.trim().is_empty() => {
            return (req, Vec::new());
        }
        AccountSource::Body => {
            let (parts, body) = req.into_parts();
            let held = body::buffer_prefix(body, MAX_BODY_BYTES, timeout).await;
            let (found, readable) = if held.stalled || held.prefix.len() >= MAX_BODY_BYTES {
                (Vec::new(), false)
            } else {
                body_values(&parts.headers, &held.prefix, config.account_field.trim())
            };
            (Request::from_parts(parts, held.body), found, readable)
        }
    };
    let mut accounts: Vec<String> = Vec::new();
    let mut complete = readable;
    for account in found {
        let account = account.trim().to_lowercase();
        if account.is_empty() || accounts.contains(&account) {
            continue;
        }
        if accounts.len() == MAX_ACCOUNTS {
            complete = false;
            break;
        }
        accounts.push(account);
    }
    if accounts.is_empty() || !complete {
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

/// Every value `field` has in any format the body could be read as, because backends differ in
/// whether they go by the declared type or by the body itself. `false` when it looks like JSON but
/// is not, so that a lenient parser may see what was not found.
fn body_values(headers: &HeaderMap, body: &[u8], field: &str) -> (Vec<String>, bool) {
    let mut values = Vec::new();
    let mut readable = true;
    let wanted = folded(field);
    let trimmed = body.trim_ascii_start();
    if matches!(trimmed.first(), Some(b'{' | b'[' | b'"' | 0xef)) {
        let mut at_field = |path: &str, value: &[u8]| {
            if folded(path) == wanted {
                values.push(String::from_utf8_lossy(value).into_owned());
            }
        };
        readable = json::scan(body, true, &mut |path, token| match token {
            Token::Name(_) => {}
            Token::Text(text) => at_field(path, &text),
            Token::Bare(b"null" | b"true" | b"false") => {}
            Token::Bare(number) => at_field(path, number),
        });
    }
    let declared = body::media_types(headers)
        .filter(|(essence, _)| essence.eq_ignore_ascii_case(b"multipart/form-data"))
        .flat_map(|(_, value)| super::boundaries(value))
        .map(|boundary| format!("--{boundary}").into_bytes());
    let first_line = trimmed.starts_with(b"--").then(|| {
        let end = trimmed.iter().position(|&byte| byte == b'\n');
        trimmed[..end.unwrap_or(trimmed.len())]
            .trim_ascii_end()
            .to_vec()
    });
    let mut delimiters: Vec<Vec<u8>> = Vec::new();
    for delimiter in declared.chain(first_line) {
        if !delimiters.contains(&delimiter) {
            delimiters.push(delimiter);
        }
    }
    for delimiter in &delimiters {
        for part in lfi::multipart_parts(body, delimiter) {
            if part.names().iter().any(|name| folded(name) == wanted) {
                values.push(String::from_utf8_lossy(part.value).into_owned());
                let decoded = part.decoded();
                values.extend(decoded.map(|text| String::from_utf8_lossy(&text).into_owned()));
            }
        }
    }
    values.extend(String::from_utf8_lossy(body).split('&').filter_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (folded(&form_decoded(name)) == wanted).then(|| form_decoded(value))
    }));
    (values, readable)
}

/// A field name as the loosest backends compare it: some decoders ignore case, and PHP drops
/// leading spaces and writes `.` and a space as `_`.
fn folded(name: &str) -> String {
    name.trim_start_matches(' ')
        .chars()
        .map(|c| match c {
            '.' | ' ' => '_',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

pub(crate) fn form_decoded(raw: &str) -> String {
    let spaced = raw.replace('+', " ");
    percent_encoding::percent_decode_str(&spaced)
        .decode_utf8_lossy()
        .into_owned()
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
        tracker.clients.sweep_if_due(now);
        tracker.accounts.sweep_if_due(now);
        let clients = client
            .filter(|_| policy.client_limit > 0)
            .map(|ip| (policy.clients, rate_bucket(ip)));
        let count = |limiter: &Limiter, (scope, key): (u32, IpAddr)| {
            limiter
                .record_in(scope, policy.window, key, now)
                .unwrap_or(0)
        };
        let client_count = clients.map_or(0, |key| count(&tracker.clients, key));
        // What the client's own limit refuses for certain never reaches the accounts it names. A
        // challenge may still be passed.
        let refused = !policy.observe
            && client_count > policy.client_limit
            && clients.is_some()
            && matches!(
                policy.client_verdict,
                WafVerdict::Drop { .. } | WafVerdict::FullDrop { .. }
            );
        let accounts: Vec<(u32, IpAddr)> = accounts
            .iter()
            .filter(|_| policy.account_limit > 0 && !refused)
            .map(|account| (policy.accounts, hashed(account.as_bytes())))
            .collect();
        let account_count = accounts
            .iter()
            .map(|key| count(&tracker.accounts, *key))
            .max()
            .unwrap_or(0);
        Self {
            client_count,
            account_count,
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
        if let Some((scope, key)) = self.clients {
            self.tracker.clients.refund(scope, key);
        }
        for (scope, key) in self.accounts {
            self.tracker.accounts.refund(scope, key);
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

    fn values(body: &[u8], field: &str) -> Vec<String> {
        body_values(&HeaderMap::new(), body, field).0
    }

    #[test]
    fn accounts_are_read_from_every_body_format() {
        assert_eq!(values(b"a=1&log=Bob%40x.pl&pwd=2", "log"), ["Bob@x.pl"]);
        assert_eq!(values(b"u=a&u=b", "u"), ["a", "b"]);
        assert_eq!(
            values(br#" {"user":{"email":"a@b"}}"#, "user.email"),
            ["a@b"]
        );
        assert_eq!(values(br#"{"user.email":7}"#, "user.email"), ["7"]);
        assert!(values(b"{broken", "user").is_empty());
        let multipart = b"--X\r\nContent-Disposition: form-data; name=\"pw\"\r\n\r\ns\r\n--X\r\nContent-Disposition: form-data; name=\"user\"\r\nContent-Type: text/plain\r\n\r\nbob\r\n--X--\r\n";
        assert_eq!(values(multipart, "user"), ["bob"]);
        assert!(values(b"--", "user").is_empty());
    }

    #[test]
    fn junk_beside_the_account_does_not_hide_it() {
        for body in [
            &b"log=junk&log=admin"[..],
            b"+log=admin&log=junk",
            b"LOG=admin&log=junk",
            br#"{"log":"junk","LOG":"admin"}"#,
            br#"{"log":"admin","log":"junk"}"#,
            br#"{"log":"junk","a":"&log=admin&pwd=x&z="}"#,
            b"--B\nContent-Disposition: form-data; name=log\n\nadmin\n--B--",
        ] {
            let found = values(body, "log");
            assert!(
                found.iter().any(|value| value == "admin"),
                "{}: {found:?}",
                String::from_utf8_lossy(body)
            );
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            "multipart/form-data; boundary=X".parse().unwrap(),
        );
        let preamble = b"log=junk&\r\n--X\r\nContent-Disposition: form-data; name=\"log\"\r\n\r\nadmin\r\n--X--\r\n";
        let (found, _) = body_values(&headers, preamble, "log");
        assert!(found.iter().any(|value| value == "admin"));
        let (_, readable) = body_values(&headers, b"{'log':'admin','x':\"&log=junk\"}", "log");
        assert!(!readable);
    }

    fn policy() -> LoginPolicy {
        let domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "login.example",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
            "waf": { "login": {
                "mode": "on", "account_failures": 10, "client_failures": 3,
                "client_action": "drop", "account_action": "drop",
                "endpoints": [{ "path": "/login", "account_from": "body", "account_field": "log" }],
            } },
        }))
        .expect("domain");
        let mut errors = Vec::new();
        let policy = LoginPolicy::compile(&domain, &mut errors).expect("policy");
        assert!(errors.is_empty());
        policy
    }

    #[tokio::test]
    async fn more_accounts_than_are_counted_count_together() {
        let policy = policy();
        let tracker = Arc::new(LoginTracker::default());
        let mut last = None;
        for n in 0..11 {
            let body = format!("log=a{n}&log=b{n}&log=c{n}&log=d{n}&log=admin");
            let req = Request::builder()
                .method("POST")
                .uri("/login")
                .body(crate::server::handler::full_response_body(body))
                .expect("request");
            let endpoint = policy.endpoint(&req).expect("endpoint");
            let (_, accounts) = accounts(req, endpoint, Duration::from_secs(1)).await;
            let ip = format!("198.51.100.{n}").parse().unwrap();
            let attempt =
                LoginAttempt::new(Arc::clone(&tracker), &policy, endpoint, Some(ip), &accounts);
            last = attempt.judge(&policy);
        }
        assert_eq!(last.expect("refused").rule_id, "login:account");
    }

    #[test]
    fn invented_accounts_of_a_refused_client_take_no_place() {
        let policy = policy();
        let tracker = Arc::new(LoginTracker::with_capacity(8));
        let attempt = |ip: &str, account: String| {
            LoginAttempt::new(
                Arc::clone(&tracker),
                &policy,
                &policy.endpoints[0],
                Some(ip.parse().unwrap()),
                &[account],
            )
        };
        for n in 0..100 {
            let attempt = attempt("198.51.100.1", format!("a{n}"));
            if attempt.judge(&policy).is_some() {
                attempt.refund();
            }
        }
        assert_eq!(tracker.accounts.tracked(), 3);
        for n in 0..100 {
            let _ = attempt(&format!("198.51.100.{}", 2 + n / 50), format!("b{n}"));
        }
        assert_eq!(tracker.accounts.tracked(), 8, "full");
        let refused = (0..4).any(|_| {
            attempt("203.0.113.9", "bob".into())
                .judge(&policy)
                .is_some_and(|decision| decision.rule_id == "login:client")
        });
        assert!(refused, "a new client is still counted");
    }
}
