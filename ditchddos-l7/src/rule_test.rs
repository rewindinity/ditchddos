//! The rule test: what DitchDDoS would do with a request that nobody sent. The request runs through
//! the same code as a real one, but on a [`WafEngine`] of its own and as a dry run, so nothing is
//! counted, logged or banned.

use crate::access::LOGIN_PATH;
use crate::config::{
    AccessMode, ChallengeType, DitchConfig, DomainConfig, DomainMode, ExpectedAnswer, RuleTestCase,
};
use crate::ipset::IpSetManager;
use crate::server::handler::{
    ReqBody, extract_request_host, full_response_body, validate_transport_and_protocol_policy,
};
use crate::server::metadata::{ConnectionMetadata, RequestContext, TransportSecurity};
use crate::tls::{Ja4Fingerprint, TlsProtocolVersion};
use crate::waf::{
    BanRequest, BanSink, STANDARD_LAYERS, WafDecision, WafEngine, WafVerdict, normalized_path,
};
use http::{HeaderName, HeaderValue, Method, Request, StatusCode, Uri, Version};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) const MAX_REQUESTS: u32 = 5_000;
const MAX_URL: usize = 8 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY: usize = 64 * 1024;
/// Stands for a browser whose TLS fingerprint was not given, since a solved challenge is tied to one.
const BROWSER_JA4: &str = "t13d1717h2_5b57614c22b0_3cbfd9057e0d";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub(crate) enum HttpVersion {
    #[serde(rename = "1.1")]
    Http1,
    #[default]
    #[serde(rename = "2")]
    Http2,
    #[serde(rename = "3")]
    Http3,
}

const fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Query {
    pub(crate) client_ip: IpAddr,
    /// With scheme and host: `https://api.example.com/admin?x=1`.
    pub(crate) url: String,
    #[serde(default)]
    pub(crate) method: Option<String>,
    #[serde(default)]
    pub(crate) headers: Vec<(String, String)>,
    #[serde(default)]
    pub(crate) body: String,
    #[serde(default)]
    pub(crate) http_version: HttpVersion,
    #[serde(default)]
    pub(crate) ja4: Option<String>,
    /// How many times in a row the client sends it, to see the limits at work.
    #[serde(default = "one")]
    pub(crate) requests: u32,
    /// As if Under Attack mode were on for the domain; otherwise as it is now.
    #[serde(default)]
    pub(crate) under_attack: bool,
    /// The client solved the challenge it was first given.
    #[serde(default)]
    pub(crate) solved: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Action {
    /// Nothing matched, or what matched only observes.
    Pass,
    /// Let past every later check.
    Allow,
    Challenge,
    Drop,
    /// Dropped, and the address banned.
    Ban,
    Redirect,
    SignIn,
    /// Waits for a free place when the room is full.
    Queue,
}

impl Action {
    const fn stops(self) -> bool {
        !matches!(self, Self::Pass | Self::Allow | Self::Queue)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Step {
    pub(crate) layer: &'static str,
    pub(crate) action: Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ban_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) challenge: Option<ChallengeType>,
    /// Where a redirect or the backend is, or what a packet counter is called.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
    /// The clearance the client holds answers this challenge.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) solved: bool,
    /// An earlier step already settled it, so this is only what it would have said.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) skipped: bool,
    /// This step decided what the client gets.
    pub(crate) decided: bool,
}

impl Step {
    pub(crate) const fn new(layer: &'static str, action: Action) -> Self {
        Self {
            layer,
            action,
            rule: None,
            status: None,
            ban_secs: None,
            challenge: None,
            detail: None,
            solved: false,
            skipped: false,
            decided: false,
        }
    }

    fn of(layer: &'static str, decision: &WafDecision, active: ChallengeType) -> Self {
        let mut step = Self::new(layer, Action::Pass);
        step.rule = Some(decision.rule_id.to_string());
        match decision.verdict {
            WafVerdict::Pass => {}
            WafVerdict::Bypass => step.action = Action::Allow,
            WafVerdict::Drop { status } => {
                step.action = Action::Drop;
                step.status = Some(status.as_u16());
            }
            WafVerdict::FullDrop {
                status, ban_secs, ..
            } => {
                step.action = if ban_secs > 0 {
                    Action::Ban
                } else {
                    Action::Drop
                };
                step.status = Some(status.as_u16());
                step.ban_secs = (ban_secs > 0).then_some(ban_secs);
            }
            WafVerdict::Challenge(demand) => {
                step.action = Action::Challenge;
                step.status = Some(StatusCode::FORBIDDEN.as_u16());
                step.challenge = Some(demand.unwrap_or(active));
            }
        }
        step
    }
}

/// From this request on, the answer was another one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Change {
    pub(crate) request: u32,
    pub(crate) step: Step,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct Report {
    /// The configured name that took the request; without one it ends in a 404.
    pub(crate) domain: Option<String>,
    /// Not the address asked about when a trusted proxy named another.
    pub(crate) client_ip: IpAddr,
    pub(crate) country: Option<String>,
    pub(crate) asn: Option<String>,
    pub(crate) agent: Vec<String>,
    pub(crate) under_attack: bool,
    /// The WAF is off for the domain, or for the node by the emergency switch.
    pub(crate) paused: bool,
    /// What the last request got.
    pub(crate) outcome: Step,
    pub(crate) steps: Vec<Step>,
    /// Rules in observe mode that would have stopped it.
    pub(crate) observed: Vec<String>,
    /// Empty when every request got the same answer.
    pub(crate) changes: Vec<Change>,
}

impl Step {
    pub(crate) const fn answer(&self) -> ExpectedAnswer {
        match self.action {
            Action::Pass | Action::Allow | Action::Queue | Action::Redirect => ExpectedAnswer::Pass,
            Action::Challenge | Action::SignIn => ExpectedAnswer::Challenge,
            Action::Drop | Action::Ban => ExpectedAnswer::Block,
        }
    }
}

/// A request that was really sent, as [`crate::replay`] keeps it.
#[derive(Debug, Clone)]
pub(crate) struct Recorded {
    pub(crate) peer: SocketAddr,
    pub(crate) encrypted: bool,
    pub(crate) ja4: Option<String>,
    pub(crate) host: String,
    pub(crate) method: Method,
    pub(crate) uri: String,
    pub(crate) version: Version,
    pub(crate) headers: Vec<(HeaderName, Box<[u8]>)>,
    /// It carried a clearance, which itself is not kept.
    pub(crate) cleared: bool,
}

impl Recorded {
    pub(crate) fn size(&self) -> usize {
        size_of::<Self>()
            + self.host.len()
            + self.uri.len()
            + self.ja4.as_ref().map_or(0, String::len)
            + self
                .headers
                .iter()
                .map(|(_, value)| size_of::<(HeaderName, Box<[u8]>)>() + value.len())
                .sum::<usize>()
    }
}

/// Answers recorded requests by the rules of one domain.
pub(crate) struct Replayer {
    config: Arc<DitchConfig>,
    runtime: crate::server::runtime::RuntimeHandle,
    index: usize,
    engine: WafEngine,
    clients: crate::server::forwarded::ClientResolver,
}

impl Replayer {
    pub(crate) fn new(config: DitchConfig, index: usize, ip_sets: IpSetManager) -> Self {
        let config = Arc::new(config);
        Self {
            runtime: crate::server::runtime::RuntimeHandle::detached(
                crate::server::runtime::ConfigRuntime::new(&config),
            ),
            config,
            index,
            clients: crate::server::forwarded::ClientResolver::new(Some(ip_sets.clone())),
            engine: WafEngine::standard(ip_sets),
        }
    }

    fn context(&self, request: &Recorded, headers: &http::HeaderMap) -> Option<RequestContext> {
        let local = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), 443);
        let mut connection = ConnectionMetadata::plaintext(request.peer, local);
        if request.encrypted {
            let sni = Some(request.host.clone());
            let ja4 = request.ja4.clone().map(Ja4Fingerprint::from);
            connection.security = if request.version == Version::HTTP_3 {
                TransportSecurity::Quic {
                    sni,
                    alpn: None,
                    ja4,
                }
            } else {
                TransportSecurity::Tls {
                    version: TlsProtocolVersion::Tls13,
                    sni,
                    alpn: None,
                    ja4,
                }
            };
        }
        let connection = Arc::new(connection);
        let client = self
            .clients
            .resolve(&connection, headers, &self.config)
            .ok()?;
        Some(
            RequestContext::with_runtime(
                connection,
                self.runtime.clone(),
                request.host.clone(),
                Some(self.index),
            )
            .with_client(client)
            .into_dry_run(),
        )
    }

    fn headers(request: &Recorded) -> http::HeaderMap {
        request
            .headers
            .iter()
            .filter_map(|(name, value)| Some((name.clone(), HeaderValue::from_bytes(value).ok()?)))
            .collect()
    }

    /// The client's address, as these settings read it from the forwarding headers.
    pub(crate) fn client(&self, request: &Recorded) -> Option<IpAddr> {
        Some(self.context(request, &Self::headers(request))?.client_ip())
    }

    /// `None` when the request can no longer be told, such as one of a proxy with a broken header.
    pub(crate) async fn answer(&self, request: &Recorded) -> Option<Step> {
        let headers = Self::headers(request);
        let mut bench = Bench {
            engine: self.engine.clone(),
            banned: Arc::default(),
            ctx: self.context(request, &headers)?,
            method: request.method.clone(),
            uri: request.uri.parse().ok()?,
            version: request.version,
            headers,
            body: None,
        };
        let mut step = bench.answer().await;
        if request.cleared
            && let Some(tier) = step.challenge
            && let Some(pair) = bench.clearance(tier)
        {
            bench.headers.append(http::header::COOKIE, pair);
            step = bench.answer().await;
        }
        Some(step)
    }
}

impl Report {
    /// Puts what the node decides about the address before the request is read in front. The first
    /// of them that drops it is the outcome.
    pub(crate) fn put_first(&mut self, mut before: Vec<Step>) {
        if let Some(at) = before.iter().position(|step| step.action == Action::Drop) {
            before[at].decided = true;
            self.outcome = before[at].clone();
            for step in self.steps.iter_mut().chain(&mut before[at + 1..]) {
                step.decided = false;
                step.skipped = true;
            }
            self.changes.clear();
        }
        before.append(&mut self.steps);
        self.steps = before;
    }
}

#[derive(Debug, Default)]
struct NotedBan(AtomicBool);

impl BanSink for NotedBan {
    fn ban(&self, _request: BanRequest) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct Bench {
    engine: WafEngine,
    banned: Arc<NotedBan>,
    ctx: RequestContext,
    method: Method,
    uri: Uri,
    version: Version,
    headers: http::HeaderMap,
    /// `None` when nobody knows it, so nothing that reads it is asked.
    body: Option<bytes::Bytes>,
}

fn connection(query: &Query, uri: &Uri, encrypted: bool, ja4: Option<&str>) -> ConnectionMetadata {
    let port = if encrypted { 443 } else { 80 };
    let peer = SocketAddr::new(query.client_ip.to_canonical(), 40_000);
    let local = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), port);
    let sni = uri.host().map(str::to_owned);
    let ja4 = ja4.map(|raw| Ja4Fingerprint::from(raw.to_owned()));
    let mut connection = ConnectionMetadata::plaintext(peer, local);
    if encrypted {
        connection.security = if query.http_version == HttpVersion::Http3 {
            TransportSecurity::Quic {
                sni,
                alpn: None,
                ja4,
            }
        } else {
            TransportSecurity::Tls {
                version: TlsProtocolVersion::Tls13,
                sni,
                alpn: None,
                ja4,
            }
        };
    }
    connection
}

/// The answer to one request, as [`crate::server::handler`] would find it after the bans.
impl Bench {
    fn request(&self) -> Request<ReqBody> {
        let mut req = Request::new(full_response_body(self.body.clone().unwrap_or_default()));
        *req.method_mut() = self.method.clone();
        *req.uri_mut() = self.uri.clone();
        *req.version_mut() = self.version;
        *req.headers_mut() = self.headers.clone();
        req
    }

    /// The cookie a client gets for solving a challenge.
    fn clearance(&self, tier: ChallengeType) -> Option<HeaderValue> {
        let cookie = self
            .engine
            .issue_clearance(&self.request(), &self.ctx, tier)?;
        let pair = cookie.as_bytes().split(|&byte| byte == b';').next()?;
        HeaderValue::from_bytes(pair).ok()
    }

    async fn answer(&self) -> Step {
        let ctx = &self.ctx;
        let Some((index, domain)) = ctx.domain_index().zip(ctx.domain()) else {
            let mut step = Step::new("domain", Action::Drop);
            step.status = Some(StatusCode::NOT_FOUND.as_u16());
            return step;
        };
        let active = domain.challenge.active_type;
        let req = self.request();
        if let Some(status) = validate_transport_and_protocol_policy(&req, ctx, index) {
            let mut step = Step::new("protocol", Action::Drop);
            step.status = Some(status.as_u16());
            return step;
        }
        let checked = crate::proxy::body_limit::inspect_content_length(
            req.headers(),
            req.body(),
            domain.limits.max_request_body_size,
        );
        if let Err((status, _, rule)) = checked.length_or_refusal() {
            let mut step = Step::new("body", Action::Drop);
            step.status = Some(status.as_u16());
            step.rule = Some(rule.to_owned());
            return step;
        }

        let enforcement = self.engine.enforce(&req, ctx);
        let earlier = enforcement.decision;
        if let Some(response) = &enforcement.response {
            let mut step = earlier.as_ref().map_or_else(
                || Step::new("waf", Action::Drop),
                |decision| Step::of("waf", decision, active),
            );
            step.status = Some(response.status().as_u16());
            // Administrators, trusted proxies and requests another page caused are not banned.
            if step.action == Action::Ban && !self.banned.0.load(Ordering::Relaxed) {
                step.action = Action::Drop;
                step.ban_secs = None;
            }
            return step;
        }
        if domain.access.mode != AccessMode::Off
            && !domain.access.is_public(req.uri().path())
            && req.uri().path() != LOGIN_PATH
        {
            return Step::new("access", Action::SignIn);
        }
        if !domain.grpc.methods.is_empty()
            && crate::proxy::grpc::is_call(&req, domain)
            && !domain.grpc.names(req.uri().path())
        {
            let mut step = Step::new("grpc", Action::Drop);
            step.rule = Some(crate::proxy::grpc::METHOD_RULE_ID.to_owned());
            step.status = Some(StatusCode::NOT_FOUND.as_u16());
            return step;
        }
        if let Some(runtime) = ctx.domain_runtime()
            && !domain.redirects.is_empty()
            && let Some(response) = runtime.redirects(domain).answer(&req, ctx.host())
        {
            let mut step = Step::new("redirect", Action::Redirect);
            step.status = Some(response.status().as_u16());
            step.detail = response
                .headers()
                .get(http::header::LOCATION)
                .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned());
            return step;
        }
        if self.body.is_some()
            && let Some(step) = self.read_body(req, earlier.as_ref(), active).await
        {
            return step;
        }
        backend(domain, &self.uri)
    }

    async fn read_body(
        &self,
        req: Request<ReqBody>,
        earlier: Option<&WafDecision>,
        active: ChallengeType,
    ) -> Option<Step> {
        let (ctx, engine) = (&self.ctx, &self.engine);
        let of = |layer, decision: &WafDecision| Some(Step::of(layer, decision, active));
        let req = match engine.inspect_form_body(req, ctx, earlier).await {
            Ok(req) => req,
            Err(refused) => return of("body", &refused.1),
        };
        let req = match engine.inspect_crs_body(req, ctx, earlier).await {
            Ok(req) => req,
            Err(refused) => return of("body", &refused.1),
        };
        let req = match crate::apiguard::inspect_body(req, ctx, earlier).await {
            Ok(req) => req,
            Err(refused) => return of("body", &refused.1),
        };
        let req = match crate::graphql::inspect(req, ctx, earlier).await {
            Ok(req) => req,
            Err(refused) => return of("graphql", &refused.1),
        };
        match engine.check_login(req, ctx, earlier).await {
            // Never settled, it stays counted, as a wrong password does.
            Ok(_) => None,
            Err(refused) => of("login", &refused.1),
        }
    }
}

fn backend(domain: &DomainConfig, uri: &Uri) -> Step {
    let mut step = Step::new("backend", Action::Pass);
    step.detail = match &domain.mode {
        DomainMode::Proxy(proxy) => {
            let path = if proxy.routes.is_empty() {
                std::borrow::Cow::Borrowed("")
            } else {
                normalized_path(uri)
            };
            crate::proxy::Routing::backends(proxy, &path)
                .ok()
                .map(|backends| backends.join(", "))
        }
        DomainMode::Static { root_dir } => Some(root_dir.display().to_string()),
    };
    step
}

/// # Errors
/// The query does not describe a request, in words for the panel.
pub(crate) fn parse(query: &Query) -> Result<(Method, Uri, http::HeaderMap), String> {
    if query.url.len() > MAX_URL {
        return Err("the URL is too long".to_string());
    }
    let url = query.url.trim();
    let url = url.split_once('#').map_or(url, |(url, _)| url);
    let uri: Uri = url
        .parse()
        .map_err(|_| "the URL is not valid".to_string())?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.host().is_none_or(str::is_empty) {
        return Err("the URL starts with https:// or http:// and a host name".to_string());
    }
    let method = match query.method.as_deref() {
        None | Some("") => Method::GET,
        Some(raw) => raw
            .parse()
            .map_err(|_| "the method is not valid".to_string())?,
    };
    if query.requests == 0 || query.requests > MAX_REQUESTS {
        return Err(format!("requests is 1 to {MAX_REQUESTS}"));
    }
    if query.body.len() > MAX_BODY {
        return Err(format!("the body is over {MAX_BODY} bytes"));
    }
    let size = |(name, value): &(String, String)| name.len() + value.len();
    if query.headers.len() > MAX_HEADERS
        || query.headers.iter().map(size).sum::<usize>() > MAX_HEADER_BYTES
    {
        return Err("too many headers".to_string());
    }
    let mut headers = http::HeaderMap::new();
    for (name, value) in &query.headers {
        let name = HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|_| format!("`{name}` is not a header name"))?;
        let value = HeaderValue::from_str(value.trim())
            .map_err(|_| format!("the value of `{name}` is not valid"))?;
        headers.append(name, value);
    }
    Ok((method, uri, headers))
}

/// Runs the query. `config` is the one in force now, with Under Attack mode already applied.
///
/// # Errors
/// The query does not describe a request, in words for the panel.
pub(crate) async fn run(
    query: &Query,
    config: &Arc<DitchConfig>,
    ip_sets: IpSetManager,
) -> Result<Report, String> {
    let (method, uri, mut headers) = parse(query)?;
    let encrypted = uri.scheme_str() == Some("https");
    if !encrypted && query.http_version != HttpVersion::Http1 {
        return Err("without https a client only speaks HTTP/1.1".to_string());
    }
    if !headers.contains_key(http::header::HOST)
        && query.http_version == HttpVersion::Http1
        && let Some(authority) = uri.authority()
    {
        let host = HeaderValue::from_str(authority.as_str())
            .map_err(|_| "the host name is not valid".to_string())?;
        headers.insert(http::header::HOST, host);
    }
    let mut probe = Request::new(());
    *probe.uri_mut() = uri.clone();
    *probe.headers_mut() = headers.clone();
    let host = extract_request_host(&probe, encrypted).map_err(|why| why.trim().to_string())?;
    let host = crate::config::normalize_domain(host).into_owned();

    let index = config.find_domain(&host).and_then(|found| {
        config
            .domains
            .iter()
            .position(|domain| std::ptr::eq(domain, found))
    });
    let config = match index {
        Some(index)
            if query.under_attack && config.domains[index].waf.active_under_attack.is_none() =>
        {
            let now = crate::challenge::unix_now();
            Arc::new(crate::under_attack::as_if_on(config, index, now))
        }
        _ => Arc::clone(config),
    };

    let given = query
        .ja4
        .as_deref()
        .map(str::trim)
        .filter(|ja4| !ja4.is_empty());
    let ja4 = given.or(query.solved.then_some(BROWSER_JA4));
    let connection = Arc::new(connection(query, &uri, encrypted, ja4));
    let client = crate::server::forwarded::ClientResolver::new(Some(ip_sets.clone()))
        .resolve(&connection, &headers, &config)
        .map_err(|_| "the forwarding header is not readable".to_string())?;
    let context = || {
        RequestContext::new(
            Arc::clone(&connection),
            Arc::clone(&config),
            host.clone(),
            index,
        )
        .with_client(client.clone())
        .into_dry_run()
    };
    let engine = |banned: &Arc<NotedBan>| {
        WafEngine::standard(ip_sets.clone()).with_ban_sink(Arc::clone(banned) as Arc<dyn BanSink>)
    };
    let banned = Arc::new(NotedBan::default());
    let mut bench = Bench {
        engine: engine(&banned),
        banned,
        ctx: context(),
        method,
        uri,
        version: match query.http_version {
            HttpVersion::Http1 => Version::HTTP_11,
            HttpVersion::Http2 => Version::HTTP_2,
            HttpVersion::Http3 => Version::HTTP_3,
        },
        headers,
        body: Some(query.body.clone().into()),
    };

    if query.solved
        && let Some(tier) = bench.answer().await.challenge
        && let Some(pair) = bench.clearance(tier)
    {
        bench.headers.append(http::header::COOKIE, pair);
        bench.banned = Arc::default();
        bench.engine = engine(&bench.banned);
        bench.ctx = context();
    }

    let mut changes: Vec<Change> = Vec::new();
    let mut sent = 0;
    for request in 1..=query.requests {
        sent = request;
        let step = bench.answer().await;
        let is_new = changes.last().is_none_or(|last| last.step != step);
        if is_new {
            changes.push(Change { request, step });
        }
        // From here on the packets would be dropped.
        if bench.banned.0.load(Ordering::Relaxed) {
            break;
        }
        if request % 64 == 0 {
            tokio::task::yield_now().await;
        }
    }
    let outcome = changes
        .last()
        .map_or_else(|| Step::new("waf", Action::Pass), |last| last.step.clone());
    let (steps, outcome) = explain(&bench, engine(&Arc::default()), &context(), outcome, sent);

    let ctx = &bench.ctx;
    let sets = ip_sets.snapshot();
    let lookup = sets.lookup(ctx.client_ip());
    let agent = bench
        .headers
        .get(http::header::USER_AGENT)
        .map_or(&[][..], |agent| agent.as_bytes().trim_ascii());
    Ok(Report {
        domain: ctx.domain().map(|domain| domain.domain.clone()),
        client_ip: ctx.client_ip(),
        country: lookup.country().map(str::to_owned),
        asn: lookup.asn().map(str::to_owned),
        agent: sets.agents().explain(agent).into_keys().collect(),
        under_attack: ctx
            .domain()
            .is_some_and(|domain| domain.waf.active_under_attack.is_some()),
        paused: crate::emergency::bypassed()
            || ctx.domain().is_some_and(|domain| domain.waf.paused),
        observed: ctx.observations(),
        changes: if changes.len() > 1 {
            changes
        } else {
            Vec::new()
        },
        steps,
        outcome,
    })
}

/// How a saved test ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CaseResult {
    pub(crate) name: String,
    pub(crate) expect: ExpectedAnswer,
    /// `None` when the request cannot be made, for `error`.
    pub(crate) got: Option<ExpectedAnswer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
    pub(crate) holds: bool,
}

/// Runs saved tests against domain `index` of `config`, each as the first request of its client.
pub(crate) async fn run_cases(
    config: &Arc<DitchConfig>,
    index: usize,
    cases: &[RuleTestCase],
    ip_sets: IpSetManager,
) -> Vec<CaseResult> {
    let domain = &config.domains[index];
    let host = domain.domain.strip_prefix("*.").map_or_else(
        || domain.domain.clone(),
        |parent| format!("rule-test.{parent}"),
    );
    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        let query = Query {
            client_ip: case.client_ip,
            url: format!("https://{host}{}", case.path),
            method: case.method.clone(),
            headers: case.headers.clone(),
            body: case.body.clone(),
            http_version: if domain.protocols.http2 {
                HttpVersion::Http2
            } else {
                HttpVersion::Http1
            },
            ja4: None,
            requests: 1,
            under_attack: false,
            solved: false,
        };
        let (got, rule, error) = match run(&query, config, ip_sets.clone()).await {
            Ok(report) => (Some(report.outcome.answer()), report.outcome.rule, None),
            Err(why) => (None, None, Some(why)),
        };
        results.push(CaseResult {
            name: case.name.clone(),
            expect: case.expect,
            holds: got == Some(case.expect),
            got,
            rule,
            error,
        });
    }
    results
}

/// What every layer says by itself, so that a rule hidden behind an earlier one shows too, with the
/// one that decided marked.
fn explain(
    bench: &Bench,
    engine: WafEngine,
    ctx: &RequestContext,
    mut outcome: Step,
    sent: u32,
) -> (Vec<Step>, Step) {
    outcome.decided = true;
    let Some(domain) = ctx.domain() else {
        return (vec![outcome.clone()], outcome);
    };
    let mut steps = Vec::new();
    if !matches!(outcome.layer, "protocol") && !domain.waf.paused && !crate::emergency::bypassed() {
        let req = bench.request();
        // The rate limit alone remembers; the others say the same each time.
        let mut last = engine.each_rule(&req, ctx);
        for _ in 1..sent {
            last = engine.each_rule(&req, ctx);
            if last.iter().flatten().any(|(decision, _)| {
                Some(decision.rule_id.as_str()) == outcome.rule.as_deref()
                    && matches!(decision.verdict, WafVerdict::FullDrop { .. })
            }) {
                break;
            }
        }
        for (layer, said) in STANDARD_LAYERS.into_iter().zip(last) {
            steps.push(match said {
                Some((decision, solved)) => {
                    let mut step = Step::of(layer, &decision, domain.challenge.active_type);
                    step.solved = solved;
                    step
                }
                None => Step::new(layer, Action::Pass),
            });
        }
    }
    let decided = steps
        .iter_mut()
        .find(|step| outcome.layer == "waf" && step.rule.is_some() && step.rule == outcome.rule);
    if let Some(step) = decided {
        outcome.layer = step.layer;
        step.decided = true;
        // A ban may be spared, and the answer to a client is what counts.
        step.action = outcome.action;
        step.status = outcome.status;
        step.ban_secs = outcome.ban_secs;
    } else {
        if outcome.layer == "waf" {
            outcome.layer = match outcome.rule.as_deref().unwrap_or_default() {
                rule if rule.starts_with("under-attack") => "under_attack",
                rule if rule.starts_with("pentest:") => "pentest",
                rule if rule.starts_with("decoy") => "decoy",
                _ => "signatures",
            };
        }
        if outcome.layer != "backend" {
            steps.push(outcome.clone());
        }
    }
    let mut settled = false;
    for step in &mut steps {
        step.skipped = settled && !step.decided;
        settled |= step.decided || (step.action == Action::Allow && !step.skipped);
    }
    if !outcome.action.stops() {
        if crate::waiting_room::applies(domain, bench.request().uri()) && !settled {
            steps.push(Step::new("waiting_room", Action::Queue));
        }
        steps.push(outcome.clone());
    }
    (steps, outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FIREFOX: &str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";

    fn config(domain: serde_json::Value) -> Arc<DitchConfig> {
        let mut whole = json!({
            "domain": "api.example.com",
            "mode": { "type": "proxy", "backend_url": "http://user:pw@127.0.0.1:8080" },
        });
        whole
            .as_object_mut()
            .expect("object")
            .extend(domain.as_object().expect("object").clone());
        Arc::new(DitchConfig {
            server_secret_key: "rule-test-secret-0123456789abcdef".into(),
            domains: vec![serde_json::from_value(whole).expect("domain")],
            ..DitchConfig::default()
        })
    }

    async fn no_sets() -> IpSetManager {
        let base = tempfile::TempDir::new().expect("tempdir");
        let layout = crate::layout::DirectoryLayout::new(base.path());
        layout.ensure_directories().expect("directories");
        IpSetManager::load_from_layout(&layout).await.expect("sets")
    }

    async fn ask(config: &Arc<DitchConfig>, extra: serde_json::Value) -> Report {
        let mut query = json!({
            "client_ip": "1.2.3.4",
            "url": "https://api.example.com/admin",
            "headers": [
                ["user-agent", FIREFOX],
                ["accept", "text/html"],
                ["accept-language", "en"],
                ["accept-encoding", "gzip"],
            ],
        });
        query
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        let query: Query = serde_json::from_value(query).expect("query");
        run(&query, config, no_sets().await)
            .await
            .expect("a report")
    }

    fn step<'a>(report: &'a Report, layer: &str) -> &'a Step {
        report
            .steps
            .iter()
            .find(|step| step.layer == layer)
            .unwrap_or_else(|| panic!("no {layer} in {:?}", report.steps))
    }

    #[tokio::test]
    async fn every_standard_rule_has_a_name() {
        let engine = WafEngine::standard(no_sets().await);
        let config = config(json!({}));
        let peer = "1.2.3.4:4000".parse().expect("peer");
        let ctx = RequestContext::new(
            Arc::new(ConnectionMetadata::plaintext(peer, peer)),
            config,
            "api.example.com".into(),
            Some(0),
        )
        .into_dry_run();
        let req = Request::new(full_response_body(bytes::Bytes::new()));
        assert_eq!(engine.each_rule(&req, &ctx).len(), STANDARD_LAYERS.len());
    }

    #[tokio::test]
    async fn a_browser_gets_through_to_the_backend() {
        let report = ask(&config(json!({})), json!({})).await;
        assert_eq!(report.domain.as_deref(), Some("api.example.com"));
        assert_eq!(report.outcome.layer, "backend", "{report:?}");
        assert_eq!(
            report.outcome.detail.as_deref(),
            Some("http://127.0.0.1:8080"),
            "without the password"
        );
        assert!(report.changes.is_empty());
    }

    #[tokio::test]
    async fn the_step_that_decided_is_marked_and_later_ones_still_speak() {
        let config = config(json!({ "waf": { "ip_blacklist": ["1.2.3.0/24"] } }));
        let report = ask(
            &config,
            json!({ "url": "https://api.example.com/?f=../../../../etc/passwd" }),
        )
        .await;
        assert_eq!(report.outcome.layer, "network", "{report:?}");
        assert!(report.outcome.action.stops());
        assert!(step(&report, "network").decided);
        let path = step(&report, "path");
        assert!(path.skipped && path.rule.is_some(), "{path:?}");
        assert!(report.steps.iter().all(|step| step.layer != "backend"));
        assert_eq!(report.steps.iter().filter(|step| step.decided).count(), 1);
    }

    #[tokio::test]
    async fn an_allowed_address_skips_the_later_checks() {
        let config = config(json!({ "waf": { "ip_whitelist": ["1.2.3.4"] } }));
        let report = ask(
            &config,
            json!({ "headers": [["user-agent", "sqlmap/1.9"]] }),
        )
        .await;
        assert_eq!(report.outcome.layer, "backend", "{report:?}");
        assert_eq!(step(&report, "network").action, Action::Allow);
        assert!(step(&report, "bots").skipped);
    }

    #[tokio::test]
    async fn under_attack_mode_challenges_until_it_is_solved() {
        let config = config(json!({}));
        let first = ask(&config, json!({ "under_attack": true })).await;
        assert_eq!(first.outcome.action, Action::Challenge, "{first:?}");
        assert_eq!(first.outcome.layer, "under_attack");
        assert!(first.outcome.challenge.is_some() && first.under_attack);
        let solved = ask(&config, json!({ "under_attack": true, "solved": true })).await;
        assert_eq!(solved.outcome.layer, "backend", "{solved:?}");
    }

    #[tokio::test]
    async fn a_series_shows_where_the_rate_limit_steps_in() {
        let config = config(json!({ "waf": { "rate_limit": {
            "enabled": true, "window_secs": 60, "soft_limit_requests": 10, "hard_limit_requests": 10,
            "soft_limit_action": "drop", "hard_limit_ban_secs": 600,
        } } }));
        let once = ask(&config, json!({})).await;
        assert_eq!(once.outcome.layer, "backend");
        let many = ask(&config, json!({ "requests": 100 })).await;
        assert_eq!(many.outcome.layer, "rate", "{many:?}");
        assert_eq!(many.outcome.action, Action::Ban);
        assert_eq!(many.changes.len(), 2);
        assert_eq!(many.changes[1].request, 11);
        let again = ask(&config, json!({})).await;
        assert_eq!(again.outcome.layer, "backend", "each test starts afresh");
    }

    #[tokio::test]
    async fn an_unknown_name_ends_in_a_404() {
        let report = ask(
            &config(json!({})),
            json!({ "url": "https://other.example/" }),
        )
        .await;
        assert_eq!(report.domain, None);
        assert_eq!(report.outcome.status, Some(404));
        assert_eq!(report.steps.len(), 1);
    }

    #[tokio::test]
    async fn saved_tests_say_which_of_them_hold() {
        let config = config(json!({ "waf": { "ip_blacklist": ["1.2.3.0/24"] } }));
        let case = |name: &str, ip: &str, expect: &str| {
            serde_json::from_value::<RuleTestCase>(json!({
                "name": name, "expect": expect, "client_ip": ip, "path": "/admin?x=1",
                "headers": [["user-agent", FIREFOX], ["accept", "text/html"],
                    ["accept-language", "en"], ["accept-encoding", "gzip"]],
            }))
            .expect("case")
        };
        let cases = [
            case("office", "8.8.4.4", "pass"),
            case("blocked range", "1.2.3.9", "block"),
            case("wrong hope", "1.2.3.9", "pass"),
        ];
        let results = run_cases(&config, 0, &cases, no_sets().await).await;
        let held: Vec<bool> = results.iter().map(|result| result.holds).collect();
        assert_eq!(held, [true, true, false], "{results:?}");
        assert!(results[2].rule.is_some());
    }

    #[test]
    fn nonsense_is_refused() {
        let query = |extra: serde_json::Value| {
            let mut query = json!({ "client_ip": "1.2.3.4", "url": "https://a.example/" });
            query
                .as_object_mut()
                .expect("object")
                .extend(extra.as_object().expect("object").clone());
            parse(&serde_json::from_value(query).expect("query")).map(drop)
        };
        assert!(query(json!({})).is_ok());
        for bad in [
            json!({ "url": "/admin" }),
            json!({ "url": "ftp://a.example/" }),
            json!({ "requests": 0 }),
            json!({ "requests": MAX_REQUESTS + 1 }),
            json!({ "headers": [["a b", "c"]] }),
            json!({ "headers": [["a", "b\nc"]] }),
        ] {
            assert!(query(bad.clone()).is_err(), "{bad}");
        }
    }
}
