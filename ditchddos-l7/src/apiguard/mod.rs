//! API protection: the contract of each API path, who may call it, and how often per caller.

pub mod jwt;
pub mod openapi;
pub mod schema;

use crate::config::{ApiAuth, ApiConfig, ApiEndpoint, ApiMode, DomainConfig, SubjectLimit};
use crate::server::handler::{ReqBody, RespBody, full_response_body};
use crate::server::metadata::RequestContext;
use crate::waf::{ResolvedPath, WafDecision, WafRequest, WafRule, WafVerdict};
use dashmap::DashMap;
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::Duration;

pub const RULE_PREFIX: &str = "api";
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// A larger body is parsed off the async workers, which every other request needs.
const INLINE_PARSE_BYTES: usize = 64 * 1024;
const MAX_LOGGED_PATH: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    UnknownEndpoint,
    MethodNotAllowed,
    BadRequest(String),
    Unauthorized(String),
    TooManyRequests,
}

impl Refusal {
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        match self {
            Self::UnknownEndpoint => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
        }
    }

    const fn rule(&self) -> &'static str {
        match self {
            Self::UnknownEndpoint => "api-unknown-endpoint",
            Self::MethodNotAllowed => "api-method",
            Self::BadRequest(_) => "api-invalid",
            Self::Unauthorized(_) => "api-auth",
            Self::TooManyRequests => "api-limit",
        }
    }

    fn reason(&self) -> String {
        match self {
            Self::UnknownEndpoint => "no such endpoint".to_string(),
            Self::MethodNotAllowed => "method not allowed".to_string(),
            Self::BadRequest(why) | Self::Unauthorized(why) => why.clone(),
            Self::TooManyRequests => "over the limit of this caller".to_string(),
        }
    }
}

/// The path templates by segment, so that a request is compared with those that share its first
/// segments only.
#[derive(Default)]
struct TemplateNode {
    literals: HashMap<Box<str>, TemplateNode>,
    /// Where a `{name}` segment leads.
    param: Option<Box<TemplateNode>>,
    /// Indexes of the endpoints whose template ends here.
    endpoints: Vec<usize>,
}

impl TemplateNode {
    fn insert(&mut self, template: &str, index: usize) {
        let mut node = self;
        for segment in template.trim_end_matches('/').split('/') {
            node = if segment.starts_with('{') && segment.ends_with('}') {
                node.param.get_or_insert_default()
            } else {
                node.literals.entry(segment.into()).or_default()
            };
        }
        node.endpoints.push(index);
    }

    fn visit(&self, mut rest: std::str::Split<'_, char>, found: &mut impl FnMut(usize)) {
        let Some(segment) = rest.next() else {
            self.endpoints.iter().copied().for_each(found);
            return;
        };
        if let Some(node) = self.literals.get(segment) {
            node.visit(rest.clone(), found);
        }
        if let Some(node) = self.param.as_ref().filter(|_| !segment.is_empty()) {
            node.visit(rest, found);
        }
    }
}

/// A domain's API settings as requests are checked against them, built once per configuration.
pub(crate) struct CompiledApi {
    templates: TemplateNode,
    checks_bodies: bool,
    key_header: Option<HeaderName>,
    /// Configured key digests to the caller they name. The first entry of a digest wins.
    keys: HashMap<[u8; 32], String>,
    /// The domain's id in the rate limiter, the same across configurations.
    scope: u32,
    hs256_key: Option<ring::hmac::Key>,
}

impl CompiledApi {
    pub(crate) fn new(domain: &DomainConfig) -> Self {
        let api = &domain.waf.api;
        let mut templates = TemplateNode::default();
        for (index, endpoint) in api.endpoints.iter().enumerate() {
            templates.insert(&endpoint.path, index);
        }
        let (key_header, keys) = match &api.auth {
            Some(ApiAuth::ApiKey { header, keys }) => {
                let mut digests = HashMap::new();
                for key in keys {
                    if let Some(digest) = decode_sha256(&key.sha256) {
                        digests
                            .entry(digest)
                            .or_insert_with(|| format!("key:{}", key.name));
                    }
                }
                (HeaderName::from_bytes(header.as_bytes()).ok(), digests)
            }
            _ => (None, HashMap::new()),
        };
        Self {
            templates,
            checks_bodies: api.endpoints.iter().any(|endpoint| endpoint.body.is_some()),
            key_header,
            keys,
            scope: crate::waf::scope_id(domain.domain.clone()),
            hs256_key: match &api.auth {
                Some(ApiAuth::Jwt {
                    hs256_secret: Some(secret),
                    ..
                }) => Some(ring::hmac::Key::new(
                    ring::hmac::HMAC_SHA256,
                    secret.as_bytes(),
                )),
                _ => None,
            },
        }
    }

    /// The endpoint `path` and `method` name. `Err` when the path is unknown or only takes other
    /// methods; `Ok(None)` when the domain lists no endpoints.
    fn endpoint<'a>(
        &self,
        api: &'a ApiConfig,
        method: &Method,
        path: &str,
    ) -> Result<Option<&'a ApiEndpoint>, Refusal> {
        if api.endpoints.is_empty() {
            return Ok(None);
        }
        let mut path_known = false;
        let mut first: Option<usize> = None;
        self.templates
            .visit(path.trim_end_matches('/').split('/'), &mut |index| {
                path_known = true;
                let allowed = api.endpoints[index]
                    .methods
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(method.as_str()));
                if allowed && first.is_none_or(|first| index < first) {
                    first = Some(index);
                }
            });
        match first {
            Some(index) => Ok(Some(&api.endpoints[index])),
            None if path_known => Err(Refusal::MethodNotAllowed),
            None => Err(Refusal::UnknownEndpoint),
        }
    }

    /// The endpoints a request must satisfy: the one its path names as sent, and the one it names
    /// once normalized if that is another, since the backend may serve either.
    fn endpoints<'a>(
        &self,
        api: &'a ApiConfig,
        method: &Method,
        raw: &str,
        path: &ResolvedPath<'_>,
    ) -> Result<[Option<&'a ApiEndpoint>; 2], Refusal> {
        let resolved = self.endpoint(api, method, &path.normalized);
        if raw == path.normalized {
            return Ok([resolved?, None]);
        }
        match (self.endpoint(api, method, raw), resolved) {
            (Ok(sent), Ok(resolved)) => {
                let same = sent.map(std::ptr::from_ref) == resolved.map(std::ptr::from_ref);
                Ok([sent, resolved.filter(|_| !same)])
            }
            // An id may hold an encoded slash, as in `/projects/group%2Fname`.
            (Ok(sent), Err(Refusal::UnknownEndpoint)) if !path.traversal && !path.over_encoded => {
                Ok([sent, None])
            }
            (Err(Refusal::UnknownEndpoint), Ok(resolved)) => Ok([None, resolved]),
            (_, Err(refusal)) | (Err(refusal), _) => Err(refusal),
        }
    }
}

fn decode_sha256(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.as_bytes();
    if hex.len() != 64 {
        return None;
    }
    let mut digest = [0; 32];
    let (pairs, _) = hex.as_chunks::<2>();
    for (byte, [high, low]) in digest.iter_mut().zip(pairs) {
        let nibble = |digit: u8| char::from(digit).to_digit(16);
        *byte = u8::try_from(nibble(*high)? << 4 | nibble(*low)?).ok()?;
    }
    Some(digest)
}

/// The value of a credential header. Two of them are refused, as the backend may read the one that
/// was not checked.
fn credential<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
    missing: &str,
) -> Result<&'a str, Refusal> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(Refusal::Unauthorized(format!(
            "more than one {name} header"
        )));
    }
    first
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| Refusal::Unauthorized(missing.to_string()))
}

/// The caller as the auth setting identifies it, or `None` without one.
fn authenticate(
    auth: &ApiAuth,
    compiled: &CompiledApi,
    headers: &HeaderMap,
    now: u64,
) -> Result<Option<String>, Refusal> {
    match auth {
        ApiAuth::ApiKey { .. } => {
            const MISSING: &str = "no API key";
            let header = compiled
                .key_header
                .as_ref()
                .ok_or_else(|| Refusal::Unauthorized(MISSING.to_string()))?;
            let given = credential(headers, header, MISSING)?;
            let digest: [u8; 32] = Sha256::digest(given.as_bytes()).into();
            compiled
                .keys
                .get(&digest)
                .map(|caller| Some(caller.clone()))
                .ok_or_else(|| Refusal::Unauthorized("unknown API key".to_string()))
        }
        ApiAuth::Jwt {
            hs256_secret: _,
            jwks_url,
            issuer,
            audience,
            leeway_secs,
            require_exp,
        } => {
            const MISSING: &str = "no bearer token";
            let token = credential(headers, &http::header::AUTHORIZATION, MISSING)?
                .strip_prefix("Bearer ")
                .ok_or_else(|| Refusal::Unauthorized(MISSING.to_string()))?;
            let subject = jwt::verify(
                token.trim(),
                &jwt::Expect {
                    hs256_key: compiled.hs256_key.as_ref(),
                    jwks_url: jwks_url.as_deref(),
                    issuer: issuer.as_deref(),
                    audience: audience.as_deref(),
                    leeway_secs: *leeway_secs,
                    require_exp: *require_exp,
                },
                now,
            )
            .map_err(Refusal::Unauthorized)?;
            Ok(Some(format!("jwt:{subject}")))
        }
    }
}

/// Who a request is counted for: the authenticated subject, else the address.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Caller {
    Ip(std::net::IpAddr),
    Named(String),
    /// Every caller that found the table full.
    Overflow,
}

/// Fixed windows per caller and domain. A domain whose callers fill its `max_subjects` forgets
/// those whose own window ended, at most once a second and off the request path, and meanwhile
/// counts every new caller of that domain under one shared key, so a flood of identities cannot
/// grow the table, nor push another domain's callers into its shared key.
#[derive(Default)]
struct Limiter {
    /// `(window, count, window_secs)`: the length is kept so a sweep judges each entry by its own.
    windows: DashMap<(u32, Caller), (u64, u64, u64), foldhash::fast::RandomState>,
    /// Entries in `windows` per domain, changed only while the entry's shard is held.
    subjects: DashMap<u32, usize, foldhash::fast::RandomState>,
    last_sweep: crate::waf::SweepClock,
}

static LIMITER: LazyLock<std::sync::Arc<Limiter>> = LazyLock::new(Default::default);

/// Past this many entries across all domains every new caller shares its domain's key, so that
/// floods on many domains at once stay bounded too.
const MAX_ENTRIES: usize = 1 << 20;

impl Limiter {
    fn over(
        self: &std::sync::Arc<Self>,
        scope: u32,
        caller: Caller,
        limit: SubjectLimit,
        now: u64,
    ) -> bool {
        let secs = limit.window_secs.max(1);
        let window = now / secs;
        let count = |entry: &mut (u64, u64, u64)| {
            if entry.0 != window {
                *entry = (window, 0, secs);
            }
            entry.2 = secs;
            entry.1 += 1;
            entry.1 > limit.requests
        };
        let mut key = (scope, caller);
        if let Some(mut entry) = self.windows.get_mut(&key) {
            return count(&mut entry);
        }
        let full = |limiter: &Self| {
            limiter.subjects(scope) >= limit.max_subjects || limiter.windows.len() >= MAX_ENTRIES
        };
        if full(self) {
            if self.last_sweep.claim(now, 1) {
                crate::waf::off_request(self, move |limiter| limiter.sweep(now));
            }
            if full(self) {
                key.1 = Caller::Overflow;
            }
        }
        match self.windows.entry(key) {
            dashmap::Entry::Occupied(mut entry) => count(entry.get_mut()),
            dashmap::Entry::Vacant(vacant) => {
                *self.subjects.entry(scope).or_insert(0) += 1;
                count(&mut vacant.insert((window, 0, secs)))
            }
        }
    }

    fn subjects(&self, scope: u32) -> usize {
        self.subjects.get(&scope).map_or(0, |count| *count)
    }

    fn sweep(&self, now: u64) {
        self.windows.retain(|(scope, _), (window, _, secs)| {
            let live = now / *secs == *window;
            if !live && let Some(mut count) = self.subjects.get_mut(scope) {
                *count = count.saturating_sub(1);
            }
            live
        });
        self.subjects.retain(|_, count| *count > 0);
    }
}

/// Everything but the body: endpoint, method, query, caller and limit.
fn check_head(
    domain: &DomainConfig,
    compiled: &CompiledApi,
    req: &Request<ReqBody>,
    path: &ResolvedPath<'_>,
    client: std::net::IpAddr,
    now: u64,
    counted: bool,
) -> Result<(), Refusal> {
    let api = &domain.waf.api;
    let endpoints = compiled.endpoints(api, req.method(), req.uri().path(), path)?;
    for endpoint in endpoints.into_iter().flatten() {
        let query = req.uri().query().unwrap_or_default();
        let given = |name: &str| {
            query
                .split('&')
                .any(|pair| pair.split('=').next() == Some(name))
        };
        if let Some(missing) = endpoint
            .required_query
            .iter()
            .find(|name| name.is_empty() || !given(name))
        {
            return Err(Refusal::BadRequest(format!(
                "query parameter `{missing}` is required"
            )));
        }
    }
    let subject = match &api.auth {
        Some(auth) => authenticate(auth, compiled, req.headers(), now)?,
        None => None,
    };
    if let Some(limit) = api.limit.filter(|_| counted) {
        let caller = subject.map_or_else(
            || Caller::Ip(crate::waf::rate_bucket(client)),
            Caller::Named,
        );
        if LIMITER.over(compiled.scope, caller, limit, now) {
            return Err(Refusal::TooManyRequests);
        }
    }
    Ok(())
}

fn report(ctx: &RequestContext, refusal: &Refusal, enforced: bool, path: &str) {
    if ctx.is_dry_run() {
        if !enforced {
            ctx.observed(refusal.rule());
        }
        return;
    }
    let domain = ctx.domain().map_or("", |domain| domain.domain.as_str());
    let path: String = path.chars().take(MAX_LOGGED_PATH).collect();
    let mut fields = serde_json::Map::new();
    fields.insert(
        "rule".into(),
        serde_json::Value::String(refusal.rule().into()),
    );
    fields.insert("path".into(), serde_json::Value::String(path.clone()));
    fields.insert("enforced".into(), serde_json::Value::Bool(enforced));
    crate::export::emit(
        crate::config::ExportEventKind::Request,
        crate::config::ExportSeverity::Notice,
        Some(domain),
        format!("API: {}", refusal.reason()),
        fields,
    );
    if !enforced {
        tracing::info!(domain, path, reason = %refusal.reason(), "API protection would refuse a request (log mode)");
    }
}

fn refusal_response(refusal: &Refusal) -> Response<RespBody> {
    let mut response = Response::new(full_response_body(format!("{}\n", refusal.reason())));
    *response.status_mut() = refusal.status();
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn decision(refusal: &Refusal) -> WafDecision {
    WafDecision::new(
        format!("{RULE_PREFIX}:{}", refusal.rule()),
        WafVerdict::Drop {
            status: refusal.status(),
        },
    )
}

/// Runs `f` with the domain's compiled API settings, compiling them here if the request carries
/// no runtime for its domain, so that no check is ever skipped.
fn with_compiled<R>(
    ctx: &RequestContext,
    domain: &DomainConfig,
    f: impl FnOnce(&CompiledApi) -> R,
) -> R {
    match ctx.domain_runtime() {
        Some(runtime) => f(runtime.api(domain)),
        None => f(&CompiledApi::new(domain)),
    }
}

/// The WAF layer, which runs before any body is read.
pub struct ApiFilter;

impl WafRule for ApiFilter {
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        let domain = request.ctx.domain()?;
        let api = &domain.waf.api;
        let path = request.req.uri().path();
        if !api.covers(path, &request.path.normalized) {
            return None;
        }
        let resolved = ResolvedPath {
            normalized: request.path.normalized.as_ref().into(),
            traversal: request.path.path_traversal,
            over_encoded: request.path.over_encoded,
        };
        let refusal = with_compiled(request.ctx, domain, |compiled| {
            check_head(
                domain,
                compiled,
                request.req,
                &resolved,
                request.client_ip,
                crate::challenge::unix_now(),
                !request.ctx.is_dry_run(),
            )
        })
        .err()?;
        let enforced = api.mode == ApiMode::Enforce;
        report(request.ctx, &refusal, enforced, path);
        enforced.then(|| decision(&refusal))
    }
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let mime = value.split(';').next().unwrap_or_default().trim();
            mime.eq_ignore_ascii_case("application/json") || mime.ends_with("+json")
        })
}

fn check_body<'a>(
    bytes: &[u8],
    mut schemas: impl Iterator<Item = &'a crate::config::BodySchema>,
) -> Result<(), String> {
    let schema::UniqueNames(value) =
        serde_json::from_slice(bytes).map_err(|err| format!("not JSON: {err}"))?;
    schemas.try_for_each(|schema| schema::validate(&value, schema))
}

/// Reads and checks the JSON body of an endpoint with a schema, then hands the request on with
/// the same bytes. Other requests pass untouched and unread, as do those of a paused WAF and those
/// `earlier` let past the whole WAF.
///
/// # Errors
/// In `enforce` mode, a body that is not JSON, too large, too slow or breaks the schema.
pub async fn inspect_body(
    req: Request<ReqBody>,
    ctx: &RequestContext,
    earlier: Option<&WafDecision>,
) -> Result<Request<ReqBody>, Box<(Response<RespBody>, WafDecision)>> {
    if crate::emergency::bypassed()
        || earlier.is_some_and(|decision| decision.verdict == WafVerdict::Bypass)
    {
        return Ok(req);
    }
    let Some(domain) = ctx.domain() else {
        return Ok(req);
    };
    let api = &domain.waf.api;
    if api.mode == ApiMode::Off || api.endpoints.is_empty() || domain.waf.paused {
        return Ok(req);
    }
    let schemas = with_compiled(ctx, domain, |compiled| {
        if !compiled.checks_bodies {
            return [None, None];
        }
        let (raw, path) = (req.uri().path(), ResolvedPath::of(req.uri()));
        if !api.covers(raw, &path.normalized) {
            return [None, None];
        }
        compiled
            .endpoints(api, req.method(), raw, &path)
            .unwrap_or_default()
            .map(|endpoint| endpoint.and_then(|endpoint| endpoint.body.as_ref()))
    });
    if schemas.iter().all(Option::is_none) {
        return Ok(req);
    }
    let enforced = api.mode == ApiMode::Enforce;
    let path = req.uri().path().to_owned();
    let (parts, body) = req.into_parts();
    let refuse = |refusal: Refusal, parts: http::request::Parts, bytes: bytes::Bytes| {
        report(ctx, &refusal, enforced, &path);
        if enforced {
            let response = refusal_response(&refusal);
            Err(Box::new((response, decision(&refusal))))
        } else {
            Ok(Request::from_parts(
                parts,
                Full::new(bytes).map_err(|never| match never {}).boxed(),
            ))
        }
    };
    let limit = usize::try_from(api.max_body_bytes).unwrap_or(usize::MAX);
    let collected = tokio::time::timeout(BODY_TIMEOUT, Limited::new(body, limit).collect()).await;
    let bytes = match collected {
        Ok(Ok(collected)) => collected.to_bytes(),
        _ => {
            // The body is gone, so even log mode cannot pass the request on whole.
            let refusal = Refusal::BadRequest("the body is too large or too slow".to_string());
            report(ctx, &refusal, true, &path);
            let response = refusal_response(&refusal);
            return Err(Box::new((response, decision(&refusal))));
        }
    };
    if !is_json(&parts.headers) && !bytes.is_empty() {
        return refuse(
            Refusal::BadRequest("the body must be JSON".to_string()),
            parts,
            bytes,
        );
    }
    let checked = if bytes.len() > INLINE_PARSE_BYTES {
        let (bytes, schemas) = (bytes.clone(), schemas.map(Option::<&_>::cloned));
        tokio::task::spawn_blocking(move || {
            check_body(&bytes, schemas.iter().filter_map(Option::as_ref))
        })
        .await
        .unwrap_or_else(|_| Err("the body could not be checked".to_string()))
    } else {
        check_body(&bytes, schemas.into_iter().flatten())
    };
    match checked {
        Ok(()) => Ok(Request::from_parts(
            parts,
            Full::new(bytes).map_err(|never| match never {}).boxed(),
        )),
        Err(why) => refuse(Refusal::BadRequest(why), parts, bytes),
    }
}

/// Fetches the JWKS of every API that names one, and again every ten minutes, so that the first
/// token after a start does not wait on it.
pub fn spawn_jwks_refresh(engine: crate::config::ConfigEngine) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(Duration::from_secs(600));
        loop {
            ticks.tick().await;
            let urls: std::collections::BTreeSet<String> = engine
                .snapshot()
                .domains
                .iter()
                .filter(|domain| domain.waf.api.mode != ApiMode::Off)
                .filter_map(|domain| match &domain.waf.api.auth {
                    Some(ApiAuth::Jwt {
                        jwks_url: Some(url),
                        ..
                    }) => Some(url.clone()),
                    _ => None,
                })
                .collect();
            for url in urls {
                if let Err(err) = jwt::refresh(&url).await {
                    tracing::warn!(url, %err, "Could not fetch the JWKS of an API");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ApiKeyEntry;

    fn api(value: serde_json::Value) -> DomainConfig {
        serde_json::from_value(serde_json::json!({
            "domain": "shop.example",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
            "waf": { "api": value },
        }))
        .expect("domain")
    }

    fn check_head(
        domain: &DomainConfig,
        compiled: &CompiledApi,
        req: &Request<ReqBody>,
        client: std::net::IpAddr,
        now: u64,
    ) -> Result<(), Refusal> {
        let path = ResolvedPath::of(req.uri());
        super::check_head(domain, compiled, req, &path, client, now, true)
    }

    fn get(method: &str, uri: &str, headers: &[(&str, &str)]) -> Request<ReqBody> {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder
            .body(crate::server::handler::empty_response_body())
            .expect("request")
    }

    fn hs256_token(secret: &str, payload: &str) -> String {
        use base64::Engine as _;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let signed = format!("{}.{}", b64(br#"{"alg":"HS256"}"#), b64(payload.as_bytes()));
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
        let tag = ring::hmac::sign(&key, signed.as_bytes());
        format!("{signed}.{}", b64(tag.as_ref()))
    }

    #[test]
    fn bearer_tokens_are_checked_with_the_domains_hs256_secret() {
        let secret = "an-hs256-secret-of-thirty-two-bytes!";
        let with = |auth: serde_json::Value| {
            let domain =
                api(serde_json::json!({ "mode": "enforce", "paths": ["/api/"], "auth": auth }));
            let compiled = CompiledApi::new(&domain);
            move |token: &str| {
                let bearer = format!("Bearer {token}");
                let req = get("GET", "/api/x", &[("authorization", &bearer)]);
                let auth = domain.waf.api.auth.as_ref().expect("auth");
                authenticate(auth, &compiled, req.headers(), 1_000)
            }
        };
        let payload = r#"{"sub":"k","exp":2000}"#;
        let check = with(serde_json::json!({ "type": "jwt", "hs256_secret": secret }));
        assert!(matches!(check(&hs256_token(secret, payload)), Ok(Some(name)) if name == "jwt:k"));
        assert!(matches!(
            check(&hs256_token("another-secret", payload)),
            Err(Refusal::Unauthorized(_))
        ));
        assert!(matches!(
            check(&hs256_token(secret, r#"{"sub":"k","exp":10}"#)),
            Err(Refusal::Unauthorized(_))
        ));
        assert!(matches!(check(""), Err(Refusal::Unauthorized(_))));

        let jwks_only =
            with(serde_json::json!({ "type": "jwt", "jwks_url": "https://keys.example/jwks" }));
        assert!(matches!(
            jwks_only(&hs256_token(secret, payload)),
            Err(Refusal::Unauthorized(message)) if message == "HS256 is not accepted here"
        ));

        let empty = with(serde_json::json!({ "type": "jwt", "hs256_secret": "" }));
        assert!(matches!(empty(&hs256_token("", payload)), Ok(Some(name)) if name == "jwt:k"));
    }

    #[test]
    fn endpoints_methods_and_query_follow_the_contract() {
        let domain = api(serde_json::json!({
            "mode": "enforce", "paths": ["/api/"],
            "endpoints": [
                { "path": "/api/orders", "methods": ["GET"], "required_query": ["page"] },
                { "path": "/api/orders/{id}", "methods": ["GET", "DELETE"] },
            ],
        }));
        let ip = "198.51.100.1".parse().unwrap();
        let check = |method, uri| {
            check_head(
                &domain,
                &CompiledApi::new(&domain),
                &get(method, uri, &[]),
                ip,
                0,
            )
        };
        assert_eq!(check("GET", "/api/orders?page=2"), Ok(()));
        assert_eq!(check("GET", "/api/orders/17"), Ok(()));
        assert_eq!(check("DELETE", "/api/orders/17/"), Ok(()));
        assert_eq!(
            check("POST", "/api/orders/17"),
            Err(Refusal::MethodNotAllowed)
        );
        assert_eq!(check("GET", "/api/users"), Err(Refusal::UnknownEndpoint));
        assert_eq!(
            check("GET", "/api/orders/"),
            Err(Refusal::BadRequest(
                "query parameter `page` is required".into()
            ))
        );
        assert_eq!(
            check("GET", "/api/orders//"),
            Err(Refusal::BadRequest(
                "query parameter `page` is required".into()
            ))
        );
    }

    #[derive(Clone, Copy)]
    enum Who {
        Ip(std::net::IpAddr),
        Named(&'static str),
    }

    fn limiter_over(
        limiter: &std::sync::Arc<Limiter>,
        scope: u32,
        who: Who,
        limit: SubjectLimit,
        now: u64,
    ) -> bool {
        let caller = match who {
            Who::Ip(ip) => Caller::Ip(ip),
            Who::Named(name) => Caller::Named(name.to_string()),
        };
        limiter.over(scope, caller, limit, now)
    }

    /// The string-keyed limiter this one replaced, with the sweep judging each entry by its own
    /// window length and each domain's `max_subjects` counting only that domain's callers.
    #[derive(Default)]
    struct OracleLimiter {
        windows: DashMap<(String, String), (u64, u64, u64)>,
    }

    impl OracleLimiter {
        fn subjects(&self, domain: &str) -> usize {
            self.windows
                .iter()
                .filter(|entry| entry.key().0 == domain)
                .count()
        }

        fn over(&self, domain: &str, subject: &str, limit: SubjectLimit, now: u64) -> bool {
            let secs = limit.window_secs.max(1);
            let window = now / secs;
            let mut key = (domain.to_owned(), subject.to_owned());
            if !self.windows.contains_key(&key) && self.subjects(domain) >= limit.max_subjects {
                self.windows
                    .retain(|_, (start, _, secs)| now / *secs == *start);
                if self.subjects(domain) >= limit.max_subjects {
                    key.1 = "(overflow)".to_string();
                }
            }
            let mut entry = self.windows.entry(key).or_insert((window, 0, secs));
            if entry.0 != window {
                *entry = (window, 0, secs);
            }
            entry.2 = secs;
            entry.1 += 1;
            entry.1 > limit.requests
        }
    }

    #[test]
    fn the_limiter_counts_like_one_table_of_domain_and_caller_strings() {
        let domains = ["a.example", "b.example", "c.example"];
        let callers = [
            Who::Ip("198.51.100.1".parse().unwrap()),
            Who::Ip("198.51.100.2".parse().unwrap()),
            Who::Ip("::ffff:198.51.100.1".parse().unwrap()),
            Who::Ip("2001:db8::1".parse().unwrap()),
            Who::Named("key:mobile"),
            Who::Named("key:web"),
            Who::Named("jwt:alice"),
            Who::Named("jwt:ip:198.51.100.1"),
        ];
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let scopes = domains.map(|domain| crate::waf::scope_id(domain.to_string()));
        let (mut overs, mut overflowed) = (0, false);
        for run in 0..40 {
            let limiter = std::sync::Arc::new(Limiter::default());
            let oracle = OracleLimiter::default();
            let limits: Vec<SubjectLimit> = domains
                .iter()
                .map(|_| SubjectLimit {
                    requests: 1 + next() % 4,
                    window_secs: [1, 10, 60][(next() % 3) as usize],
                    max_subjects: [2, 5, 100][(next() % 3) as usize],
                })
                .collect();
            let mut now = 1_000_000;
            for step in 0..300 {
                now += next() % 4;
                let index = (next() % domains.len() as u64) as usize;
                let who = callers[(next() % callers.len() as u64) as usize];
                let caller = match who {
                    Who::Ip(ip) => format!("ip:{ip}"),
                    Who::Named(name) => name.to_string(),
                };
                let expected = oracle.over(domains[index], &caller, limits[index], now);
                assert_eq!(
                    limiter_over(&limiter, scopes[index], who, limits[index], now),
                    expected,
                    "run {run}, step {step}: {} {caller}",
                    domains[index]
                );
                assert_eq!(
                    limiter.windows.len(),
                    oracle.windows.len(),
                    "run {run}, step {step}"
                );
                for (domain, scope) in domains.iter().zip(scopes) {
                    assert_eq!(
                        limiter.subjects(scope),
                        oracle.subjects(domain),
                        "run {run}, step {step}: {domain}"
                    );
                }
                overs += usize::from(expected);
                overflowed |= oracle
                    .windows
                    .iter()
                    .any(|entry| entry.key().1 == "(overflow)");
            }
        }
        assert!(
            overs > 100 && overflowed,
            "the sequence reaches the limits and the shared bucket"
        );
    }

    #[test]
    fn a_domain_flooded_with_callers_leaves_another_domain_its_own_subjects() {
        let limiter = std::sync::Arc::new(Limiter::default());
        let (flooded, quiet) = (
            crate::waf::scope_id("flooded.example".into()),
            crate::waf::scope_id("quiet.example".into()),
        );
        let big = SubjectLimit {
            requests: 1,
            window_secs: 60,
            max_subjects: 1_000,
        };
        let small = SubjectLimit {
            requests: 1,
            window_secs: 60,
            max_subjects: 3,
        };
        let now = 3_000_000;
        for n in 0..500 {
            let caller = Caller::Named(format!("key:flood-{n}"));
            assert!(!limiter.over(flooded, caller, big, now));
        }
        for caller in ["key:a", "key:b", "key:c"] {
            assert!(
                !limiter_over(&limiter, quiet, Who::Named(caller), small, now),
                "{caller} keeps its own window"
            );
        }
        assert!(
            !limiter.windows.contains_key(&(quiet, Caller::Overflow)),
            "nothing of the quiet domain shared a bucket"
        );
        assert_eq!(limiter.subjects(flooded), 500);
        assert_eq!(limiter.subjects(quiet), 3);
        assert!(
            !limiter_over(&limiter, quiet, Who::Named("key:d"), small, now),
            "a fourth caller goes to the shared bucket"
        );
        assert!(limiter.windows.contains_key(&(quiet, Caller::Overflow)));

        limiter.sweep(now + 60);
        assert!(limiter.windows.is_empty());
        assert!(limiter.subjects.is_empty(), "the counts follow the sweep");
    }

    #[test]
    fn a_sweep_keeps_the_live_windows_of_a_domain_with_another_window_length() {
        let limiter = std::sync::Arc::new(Limiter::default());
        let (minute, second) = (
            crate::waf::scope_id("minute.example".into()),
            crate::waf::scope_id("second.example".into()),
        );
        let per_second = SubjectLimit {
            requests: 1,
            window_secs: 1,
            max_subjects: 2,
        };
        let per_minute = SubjectLimit {
            requests: 1,
            window_secs: 60,
            max_subjects: 2,
        };
        let caller = Who::Ip("198.51.100.1".parse().unwrap());
        let now = 1_000_000;
        assert!(!limiter_over(&limiter, second, caller, per_second, now));
        assert!(limiter_over(&limiter, second, caller, per_second, now));
        assert!(!limiter_over(
            &limiter,
            minute,
            Who::Named("key:a"),
            per_minute,
            now
        ));
        assert!(!limiter_over(
            &limiter,
            minute,
            Who::Named("key:b"),
            per_minute,
            now
        ));
        assert!(
            limiter_over(&limiter, second, caller, per_second, now),
            "still over its limit"
        );
        assert!(
            !limiter_over(&limiter, second, caller, per_second, now + 1),
            "a new window"
        );
    }

    #[tokio::test]
    async fn a_full_table_is_swept_once_a_second_off_the_worker_meanwhile_new_callers_share_a_bucket()
     {
        let limiter = std::sync::Arc::new(Limiter::default());
        let scope = crate::waf::scope_id("full.example".into());
        let limit = SubjectLimit {
            requests: 1,
            window_secs: 1,
            max_subjects: 2,
        };
        let now = 2_000_000;
        assert!(!limiter_over(
            &limiter,
            scope,
            Who::Named("key:a"),
            limit,
            now
        ));
        assert!(!limiter_over(
            &limiter,
            scope,
            Who::Named("key:b"),
            limit,
            now
        ));
        assert!(!limiter_over(
            &limiter,
            scope,
            Who::Named("key:c"),
            limit,
            now + 1
        ));
        assert!(
            limiter_over(&limiter, scope, Who::Named("key:d"), limit, now + 1),
            "the shared bucket"
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while limiter.windows.len() > 1 {
            assert!(std::time::Instant::now() < deadline, "the sweep ran");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(limiter.windows.contains_key(&(scope, Caller::Overflow)));
        assert!(!limiter.last_sweep.claim(now + 1, 1), "one sweep a second");
        assert!(
            !limiter_over(&limiter, scope, Who::Named("key:e"), limit, now + 1),
            "room again"
        );
        assert!(
            limiter
                .windows
                .contains_key(&(scope, Caller::Named("key:e".into())))
        );
    }

    #[test]
    fn keys_identify_callers_and_limits_follow_them_across_addresses() {
        let key = "secret-key-1";
        let domain = api(serde_json::json!({
            "mode": "enforce", "paths": ["/api/"],
            "auth": { "type": "api_key", "keys": [ApiKeyEntry { name: "mobile".into(), sha256: crate::cluster::sha256_hex(key.as_bytes()) }] },
            "limit": { "requests": 3, "window_secs": 60 },
        }));
        assert!(matches!(
            check_head(
                &domain,
                &CompiledApi::new(&domain),
                &get("GET", "/api/x", &[]),
                "198.51.100.1".parse().unwrap(),
                6_000
            ),
            Err(Refusal::Unauthorized(_))
        ));
        assert!(matches!(
            check_head(
                &domain,
                &CompiledApi::new(&domain),
                &get("GET", "/api/x", &[("x-api-key", "wrong")]),
                "198.51.100.1".parse().unwrap(),
                6_000
            ),
            Err(Refusal::Unauthorized(_))
        ));
        let results: Vec<Result<(), Refusal>> = (1..=5u8)
            .map(|n| {
                let ip = format!("203.0.113.{n}").parse().unwrap();
                check_head(
                    &domain,
                    &CompiledApi::new(&domain),
                    &get("GET", "/api/x", &[("x-api-key", key)]),
                    ip,
                    6_000,
                )
            })
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 3);
        assert_eq!(results[3], Err(Refusal::TooManyRequests));
        assert_eq!(
            check_head(
                &domain,
                &CompiledApi::new(&domain),
                &get("GET", "/api/x", &[("x-api-key", key)]),
                "203.0.113.9".parse().unwrap(),
                6_060
            ),
            Ok(()),
            "a new window"
        );
    }

    #[test]
    fn only_api_paths_are_covered_and_off_covers_nothing() {
        let domain = api(serde_json::json!({ "paths": ["/api/"] }));
        let covers = |api: &ApiConfig, uri: &str| {
            let uri: http::Uri = uri.parse().expect("uri");
            api.covers(uri.path(), &ResolvedPath::of(&uri).normalized)
        };
        for uri in [
            "/api/v1",
            "/%61pi/v1",
            "//api/v1",
            "/./api/v1",
            "/x/../api/v1",
            "/API/v1",
            "/api;x/v1",
            "/api",
            "/api/../index.html",
        ] {
            assert!(covers(&domain.waf.api, uri), "{uri}");
        }
        for uri in ["/index.html", "/apis", "/x/api/v1", "/"] {
            assert!(!covers(&domain.waf.api, uri), "{uri}");
        }
        let off = api(serde_json::json!({ "mode": "off", "paths": ["/api/"] }));
        assert!(!covers(&off.waf.api, "/api/v1"));
    }

    #[test]
    fn the_contract_holds_for_the_path_as_sent_and_as_resolved() {
        let domain = api(serde_json::json!({
            "mode": "enforce", "paths": ["/api/"],
            "endpoints": [
                { "path": "/api/orders", "methods": ["GET"] },
                { "path": "/api/projects/{id}", "methods": ["GET"], "required_query": ["v"] },
                { "path": "/api/projects/{id}/members", "methods": ["GET"], "required_query": ["w"] },
            ],
        }));
        let compiled = CompiledApi::new(&domain);
        let check = |uri| {
            let ip = "198.51.100.1".parse().unwrap();
            check_head(&domain, &compiled, &get("GET", uri, &[]), ip, 0)
        };
        for uri in [
            "/api/orders",
            "/%61pi/%6frders",
            "//api//orders",
            "/api/projects/group%2Fname?v=1",
            "/api/projects/7%2Fmembers?v=1&w=1",
        ] {
            assert_eq!(check(uri), Ok(()), "{uri}");
        }
        assert!(
            matches!(
                check("/api/projects/7%2Fmembers?v=1"),
                Err(Refusal::BadRequest(_))
            ),
            "a backend that decodes the slash serves the second endpoint"
        );
        for uri in ["/%61pi/users", "/api/projects/%2e%2e%2fusers?v=1"] {
            assert_eq!(check(uri), Err(Refusal::UnknownEndpoint), "{uri}");
        }
    }

    #[test]
    fn one_ipv6_network_is_one_caller() {
        let domain = api(serde_json::json!({
            "mode": "enforce", "paths": ["/api/"],
            "limit": { "requests": 2, "window_secs": 60 },
        }));
        let compiled = CompiledApi {
            scope: crate::waf::scope_id("one-ipv6-network.example".into()),
            ..CompiledApi::new(&domain)
        };
        let results: Vec<_> = (1..=3)
            .map(|n| {
                let ip = format!("2001:db8:1:2::{n}").parse().unwrap();
                check_head(&domain, &compiled, &get("GET", "/api/x", &[]), ip, 6_000)
            })
            .collect();
        assert_eq!(results, [Ok(()), Ok(()), Err(Refusal::TooManyRequests)]);
    }

    #[test]
    fn a_second_credential_header_is_refused() {
        let key = "secret-key-1";
        let domain = api(serde_json::json!({
            "mode": "enforce", "paths": ["/api/"],
            "auth": { "type": "api_key", "keys": [{ "name": "a", "sha256": crate::cluster::sha256_hex(key.as_bytes()) }] },
        }));
        let compiled = CompiledApi::new(&domain);
        let ip = "198.51.100.1".parse().unwrap();
        let one = get("GET", "/api/x", &[("x-api-key", key)]);
        assert_eq!(check_head(&domain, &compiled, &one, ip, 0), Ok(()));
        let two = get("GET", "/api/x", &[("x-api-key", key), ("x-api-key", "b")]);
        assert!(matches!(
            check_head(&domain, &compiled, &two, ip, 0),
            Err(Refusal::Unauthorized(_))
        ));
    }

    mod head {
        use super::super::*;
        use crate::config::ApiKeyEntry;

        fn template_matches(template: &str, path: &str) -> bool {
            let mut wanted = template.trim_end_matches('/').split('/');
            let mut given = path.trim_end_matches('/').split('/');
            loop {
                match (wanted.next(), given.next()) {
                    (None, None) => return true,
                    (Some(want), Some(have)) => {
                        let param = want.starts_with('{') && want.ends_with('}');
                        if !(param && !have.is_empty()) && want != have {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
        }

        pub(super) fn endpoint<'a>(
            api: &'a ApiConfig,
            method: &Method,
            path: &str,
        ) -> Result<Option<&'a ApiEndpoint>, Refusal> {
            if api.endpoints.is_empty() {
                return Ok(None);
            }
            let mut path_known = false;
            for endpoint in &api.endpoints {
                if !template_matches(&endpoint.path, path) {
                    continue;
                }
                path_known = true;
                if endpoint
                    .methods
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(method.as_str()))
                {
                    return Ok(Some(endpoint));
                }
            }
            Err(if path_known {
                Refusal::MethodNotAllowed
            } else {
                Refusal::UnknownEndpoint
            })
        }

        pub(super) fn query_names(query: Option<&str>) -> Vec<&str> {
            query
                .unwrap_or_default()
                .split('&')
                .filter_map(|pair| pair.split('=').next())
                .filter(|name| !name.is_empty())
                .collect()
        }

        pub(super) fn api_key(
            header: &str,
            keys: &[ApiKeyEntry],
            headers: &HeaderMap,
        ) -> Result<Option<String>, Refusal> {
            let given = headers
                .get(header)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| Refusal::Unauthorized("no API key".to_string()))?;
            let digest = crate::cluster::sha256_hex(given.as_bytes());
            keys.iter()
                .find(|key| key.sha256.eq_ignore_ascii_case(&digest))
                .map(|key| Some(format!("key:{}", key.name)))
                .ok_or_else(|| Refusal::Unauthorized("unknown API key".to_string()))
        }
    }

    #[test]
    fn compiled_endpoints_and_keys_answer_as_the_settings_did() {
        let templates = [
            "/api/orders",
            "/api/orders/{id}",
            "/api/orders/{id}/",
            "/api/{a}/{b}",
            "/api/files/{name}.json",
            "/api/",
            "/api",
            "",
            "/",
            "/api/{}",
            "/api/x//y",
        ];
        let paths = [
            "/api/orders",
            "/api/orders/",
            "/api/orders/17",
            "/api/orders/17/",
            "/api/orders//",
            "/api/orders/{id}",
            "/api/orders/17/items",
            "/api/a/b",
            "/api/a/",
            "/api/a//",
            "/api/files/x.json",
            "/api/files/{name}.json",
            "/api/",
            "/api",
            "",
            "/",
            "//",
            "/api/x//y",
            "/api/x/y",
        ];
        let methods = [
            Method::GET,
            Method::DELETE,
            Method::POST,
            Method::from_bytes(b"get").unwrap(),
        ];
        for count in [0, 1, 3, templates.len()] {
            let endpoints: Vec<serde_json::Value> = templates[..count]
                .iter()
                .enumerate()
                .map(|(n, path)| serde_json::json!({ "path": path, "methods": if n % 2 == 0 { vec!["GET"] } else { vec!["delete", "GET"] } }))
                .collect();
            let domain = api(
                serde_json::json!({ "mode": "enforce", "paths": ["/"], "endpoints": endpoints }),
            );
            let compiled = CompiledApi::new(&domain);
            for path in paths {
                for method in &methods {
                    let old = head::endpoint(&domain.waf.api, method, path)
                        .map(|found| found.map(std::ptr::from_ref));
                    let new = compiled
                        .endpoint(&domain.waf.api, method, path)
                        .map(|found| found.map(std::ptr::from_ref));
                    assert_eq!(new, old, "{count} {method} {path:?}");
                }
            }
        }
        for query in [
            None,
            Some(""),
            Some("page"),
            Some("page=2"),
            Some("a=1&page"),
            Some("&page="),
            Some("pag=1"),
            Some("=page"),
            Some("page&&"),
            Some("x=page"),
        ] {
            for required in [vec![], vec!["page"], vec!["page", "a"], vec![""]] {
                let domain = api(
                    serde_json::json!({ "mode": "enforce", "paths": ["/"], "endpoints": [{ "path": "/q", "methods": ["GET"], "required_query": required }] }),
                );
                let uri = query.map_or_else(|| "/q".to_string(), |query| format!("/q?{query}"));
                let req = get("GET", &uri, &[]);
                let names = head::query_names(req.uri().query());
                let old = required
                    .iter()
                    .find(|name| !names.contains(name))
                    .map(|missing| {
                        Refusal::BadRequest(format!("query parameter `{missing}` is required"))
                    });
                let new = check_head(
                    &domain,
                    &CompiledApi::new(&domain),
                    &req,
                    "198.51.100.1".parse().unwrap(),
                    0,
                )
                .err();
                assert_eq!(new, old, "{query:?} {required:?}");
            }
        }
        let hex = |key: &str| crate::cluster::sha256_hex(key.as_bytes());
        let entries = |list: &[(&str, String)]| -> Vec<ApiKeyEntry> {
            list.iter()
                .map(|(name, sha256)| ApiKeyEntry {
                    name: (*name).into(),
                    sha256: sha256.clone(),
                })
                .collect()
        };
        let key_sets = [
            entries(&[("a", hex("alpha")), ("b", hex("beta"))]),
            entries(&[
                ("upper", hex("alpha").to_uppercase()),
                ("lower", hex("alpha")),
            ]),
            entries(&[("first", hex("dup")), ("second", hex("dup"))]),
            entries(&[
                ("short", hex("alpha")[..63].to_string()),
                ("spaced", format!(" {}", &hex("beta")[1..])),
                ("bad", "z".repeat(64)),
                ("ok", hex("gamma")),
            ]),
            entries(&[]),
        ];
        for header in ["x-api-key", "X-Api-Key", "authorization", "bad header", ""] {
            for keys in &key_sets {
                let domain = api(
                    serde_json::json!({ "mode": "enforce", "paths": ["/"], "auth": { "type": "api_key", "header": header, "keys": keys } }),
                );
                let compiled = CompiledApi::new(&domain);
                let auth = domain.waf.api.auth.as_ref().unwrap();
                for (name, value) in [
                    ("x-api-key", "alpha"),
                    ("x-api-key", "beta"),
                    ("x-api-key", "dup"),
                    ("x-api-key", "gamma"),
                    ("x-api-key", "nope"),
                    ("authorization", "alpha"),
                    ("other", "alpha"),
                ] {
                    let req = get("GET", "/", &[(name, value)]);
                    let old = head::api_key(header, keys, req.headers());
                    let new = authenticate(auth, &compiled, req.headers(), 0);
                    assert_eq!(new, old, "{header:?} {name} {value}");
                }
            }
        }
    }
}
