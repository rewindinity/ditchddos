pub mod body_limit;
pub(crate) mod grpc;
pub mod pool;
mod upstream;
pub mod websocket;

use crate::adaptive::{Admission, HeldBack};
use crate::config::{AccessMode, DomainConfig, DomainLimits, DomainMode, ProxyConfig};
use crate::error_pages::{RayId, mark_rejected};
use crate::metrics::{BackendErrorKind, DomainMetrics};
use crate::server::handler::{
    ReqBody, RequestHandler, RespBody, empty_response_body, plain_status_response,
};
use crate::server::metadata::{ClientAddress, RequestContext};
use body_limit::{
    BodyAbortReason, BodyAbortSignal, CheckedContentLength, ContentLengthVerdict,
    inspect_content_length, prepare_request_body,
};
use http::header::{
    CONNECTION, CONTENT_LENGTH, EXPECT, FORWARDED, HOST, HeaderMap, HeaderName, HeaderValue,
    PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING, UPGRADE, USER_AGENT,
};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body::Body;
use http_body_util::{BodyExt, Full};
use pool::{
    CheckedOutConn, Checkout, DEFAULT_POOL_IDLE_TIMEOUT, DEFAULT_POOL_MAX_IDLE_PER_ORIGIN,
    ParsedBackendTarget, TimeoutPhase, UpstreamPool, wrap_upstream_response_body,
};
use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tracing::debug;
use websocket::{PendingTunnel, WsConnectionTracker, is_websocket_upgrade};

pub use body_limit::{
    ContentLengthVerdict as BodyLengthVerdict,
    inspect_content_length as check_request_content_length,
};
pub use pool::{
    UpstreamOrigin as BackendOrigin, UpstreamPool as BackendPool, UpstreamScheme as BackendScheme,
    UpstreamTls as BackendTls,
};
use upstream::Upstreams;
pub use upstream::{BackendState, DomainUpstreams, UpstreamHealth, validate_upstream};
pub(crate) use upstream::{Routing, UpstreamSlot};
pub use websocket::{
    ClientWsFrameInspector as WsFrameInspector, WsConnectionGuard as ActiveWsGuard,
    WsConnectionTracker as ActiveWsTracker, WsFrameViolation as WebSocketFrameViolation,
    is_websocket_upgrade as is_ws_upgrade_request,
};

pub const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
pub const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
pub const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
pub const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

/// Headers origins commonly trust for the client's address, port or scheme, or for the path a proxy
/// took off. A trusted proxy in front sets them itself, so they pass from one; from anyone else
/// they are the client's word.
const CLIENT_ADDRESS_HEADERS: [&str; 9] = [
    "x-forwarded-prefix",
    "x-forwarded-port",
    "x-forwarded-scheme",
    "x-forwarded-ssl",
    "x-client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "x-cluster-client-ip",
    "fastly-client-ip",
];
/// Headers that make some frameworks route by another URL or host than the one the WAF judged.
/// Proxies relay them as the client sent them, so a trusted peer does not vouch for them.
const OVERRIDE_HEADERS: [&str; 3] = ["x-original-url", "x-rewrite-url", "x-original-host"];

/// The dashed headers [`apply_forwarding_headers`] writes itself.
const WRITTEN_HEADERS: [&str; 4] = [
    "x-forwarded-for",
    "x-real-ip",
    "x-forwarded-proto",
    "x-forwarded-host",
];

/// Whether the way to a backend overwrites or drops the request header `name`.
pub(crate) fn sets_or_removes(name: &str) -> bool {
    let fixed = [
        FORWARDED,
        X_FORWARDED_FOR,
        X_REAL_IP,
        X_FORWARDED_PROTO,
        X_FORWARDED_HOST,
        KEEP_ALIVE_HEADER,
        PROXY_CONNECTION_HEADER,
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        UPGRADE,
    ];
    fixed
        .iter()
        .any(|fixed| name.eq_ignore_ascii_case(fixed.as_str()))
        || CLIENT_ADDRESS_HEADERS
            .iter()
            .chain(&OVERRIDE_HEADERS)
            .any(|known| name.eq_ignore_ascii_case(known))
}

/// Refuses names that `pass_client_headers` cannot mean: every other header already passes, and
/// the forwarding headers DitchDDoS writes are never the client's.
pub fn check_passed_headers(names: &[String]) -> Result<(), String> {
    for name in names {
        let known = CLIENT_ADDRESS_HEADERS
            .iter()
            .chain(&OVERRIDE_HEADERS)
            .any(|known| known.eq_ignore_ascii_case(name.trim()));
        if !known {
            return Err(format!(
                "`{name}` is not one of {}",
                CLIENT_ADDRESS_HEADERS
                    .iter()
                    .chain(&OVERRIDE_HEADERS)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    Ok(())
}

const PROBE_USER_AGENT: &str = "DitchDDoS-Healthcheck";
const KEEP_ALIVE_HEADER: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION_HEADER: HeaderName = HeaderName::from_static("proxy-connection");

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("invalid backend URL `{url}`: {source}")]
    InvalidBackendUrl {
        url: String,
        #[source]
        source: http::uri::InvalidUri,
    },

    #[error("unsupported backend URL scheme `{scheme}`")]
    UnsupportedBackendScheme { scheme: String },

    #[error("backend URL `{url}` is missing host authority")]
    MissingBackendAuthority { url: String },

    #[error("invalid rewritten upstream URI: {source}")]
    InvalidTargetUri {
        #[source]
        source: http::uri::InvalidUri,
    },

    #[error("invalid upstream TLS SNI host `{host}`")]
    InvalidTlsServerName { host: String },

    #[error("failed to initialize upstream TLS client configuration: {0}")]
    UpstreamTlsConfig(String),

    #[error("timed out connecting to upstream backend")]
    ConnectTimeout,

    #[error("timed out reading response from upstream backend")]
    ReadTimeout,

    #[error("timed out writing request to upstream backend")]
    WriteTimeout,

    #[error("failed to connect to upstream backend: {0}")]
    ConnectIo(#[source] std::io::Error),

    #[error("upstream HTTP protocol error: {0}")]
    UpstreamHttp(#[source] hyper::Error),

    #[error("the backend does not offer HTTP/2, which gRPC needs")]
    NoHttp2,

    #[error("the node has no file descriptor left for another backend connection")]
    NoDescriptor,
}

pub struct ReverseProxyBuilder {
    max_idle_per_origin: usize,
    idle_timeout: Duration,
    upstream_tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl Default for ReverseProxyBuilder {
    fn default() -> Self {
        Self {
            max_idle_per_origin: DEFAULT_POOL_MAX_IDLE_PER_ORIGIN,
            idle_timeout: DEFAULT_POOL_IDLE_TIMEOUT,
            upstream_tls_config: None,
        }
    }
}

impl ReverseProxyBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn max_idle_per_origin(mut self, max_idle: usize) -> Self {
        self.max_idle_per_origin = max_idle;
        self
    }

    #[must_use]
    pub const fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    #[must_use]
    pub fn upstream_tls_config(mut self, tls_config: Arc<rustls::ClientConfig>) -> Self {
        self.upstream_tls_config = Some(tls_config);
        self
    }

    #[must_use]
    pub fn build(self) -> ReverseProxy {
        let mut pool = UpstreamPool::new(self.max_idle_per_origin, self.idle_timeout);
        if let Some(tls_cfg) = self.upstream_tls_config {
            pool = pool.with_tls_config(tls_cfg);
        }
        ReverseProxy {
            pool,
            ws_tracker: WsConnectionTracker::new(),
            upstreams: Arc::default(),
        }
    }
}

pub(crate) struct BackendProbe {
    pub(crate) path: String,
    pub(crate) host: String,
    /// Without a client, as for active health checks, no forwarding headers are sent.
    pub(crate) client: Option<ClientAddress>,
    pub(crate) client_encrypted: bool,
    pub(crate) limits: DomainLimits,
}

#[derive(Default, Clone)]
pub struct ReverseProxy {
    pool: UpstreamPool,
    ws_tracker: WsConnectionTracker,
    upstreams: Arc<Upstreams>,
}

impl ReverseProxy {
    #[must_use]
    pub fn upstream_health(&self) -> UpstreamHealth {
        UpstreamHealth(Arc::clone(&self.upstreams))
    }
}

impl std::fmt::Debug for ReverseProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReverseProxy")
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

impl ReverseProxy {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn builder() -> ReverseProxyBuilder {
        ReverseProxyBuilder::new()
    }

    #[must_use]
    pub const fn pool(&self) -> &UpstreamPool {
        &self.pool
    }

    #[must_use]
    pub const fn ws_tracker(&self) -> &WsConnectionTracker {
        &self.ws_tracker
    }

    /// The backends of a domain, built once per configuration.
    fn routing<'a>(
        &self,
        domain: &DomainConfig,
        proxy: &ProxyConfig,
        runtime: &'a crate::server::runtime::DomainRuntime,
    ) -> Result<Cow<'a, Arc<Routing>>, ProxyError> {
        if let Some(routing) = runtime.upstreams.get(&self.upstreams) {
            return Ok(Cow::Borrowed(routing));
        }
        let built = self.upstreams.routing(&domain.domain, proxy)?;
        runtime.upstreams.set(&self.upstreams, Arc::clone(&built));
        Ok(Cow::Owned(built))
    }

    pub async fn forward(
        &self,
        mut req: Request<ReqBody>,
        ctx: &RequestContext,
    ) -> Response<RespBody> {
        let Some((domain_cfg, runtime)) = ctx.domain().zip(ctx.domain_runtime()) else {
            return plain_status_response(StatusCode::NOT_FOUND, "Domain not configured\n");
        };
        let stats = runtime.metrics(domain_cfg);

        let proxy_cfg = match &domain_cfg.mode {
            DomainMode::Proxy(proxy_cfg) => proxy_cfg,
            DomainMode::Static { root_dir } => {
                return crate::static_host::StaticFileServer::new()
                    .serve(&req, domain_cfg, root_dir, ctx.client_ip())
                    .await;
            }
        };

        let routing = match self.routing(domain_cfg, proxy_cfg, runtime) {
            Ok(routing) => routing,
            Err(err) => return backend_failed(stats, &err),
        };
        let picked = if proxy_cfg.routes.is_empty() {
            routing.pick("")
        } else {
            routing.pick(&crate::waf::normalized_path(req.uri()))
        };
        let group = picked.group;
        if let Some(strip) = picked.strip
            && let Some(uri) = strip_route_prefix(req.uri(), strip)
        {
            *req.uri_mut() = uri;
        }
        self.upstreams
            .check_health(group, &self.pool, ctx.host(), &domain_cfg.limits);
        let client_ip = ctx.client_ip();
        let Some(first) = group.pick(client_ip, None) else {
            stats.backend_error(BackendErrorKind::Unavailable);
            return bad_gateway_response();
        };

        // Until the backend agrees to a tunnel, an upgrade is a request like any other.
        let tunnel = if is_websocket_upgrade(&req) {
            match PendingTunnel::prepare(&mut req, ctx, domain_cfg, &self.ws_tracker) {
                Ok(tunnel) => Some(Box::new(tunnel)),
                Err(refused) => return *refused,
            }
        } else {
            None
        };

        let Some(mut share) = group.admit_client(client_ip) else {
            stats.backend_error(BackendErrorKind::ClientLimit);
            return busy_response();
        };

        let limits = &domain_cfg.limits;
        let req_version = req.version();
        let has_unread_stream = !req.body().is_end_stream();

        let verdict = match req.extensions().get::<CheckedContentLength>() {
            Some(checked)
                if checked
                    .0
                    .is_none_or(|len| len <= limits.max_request_body_size)
                    && req.body().size_hint().lower() <= limits.max_request_body_size =>
            {
                ContentLengthVerdict::Valid(checked.0)
            }
            _ => inspect_content_length(req.headers(), req.body(), limits.max_request_body_size),
        };
        let declared_len = match verdict.length_or_refusal() {
            Ok(len) => len,
            Err((status, message, _)) => {
                return early_rejection_response(status, message, req_version, has_unread_stream);
            }
        };

        let connect_timeout = duration_from_ms(limits.connect_timeout_ms);
        let read_timeout = duration_from_ms(limits.read_timeout_ms);
        let write_timeout = duration_from_ms(limits.write_timeout_ms);

        let admission = req.extensions().get::<Admission>().copied();
        let client_host = client_host_value(&req, ctx.host());
        let (mut parts, raw_body) = req.into_parts();
        let client_uri = parts.uri.clone();

        let prepared = match prepare_request_body(
            raw_body,
            declared_len,
            limits.max_request_body_size,
            write_timeout,
            crate::proxy::body_limit::BodyPace::of(limits),
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(abort) => return abort_reason_response(abort, req_version),
        };

        let (upstream_body, exact_len, abort_signal, replay_bytes) = prepared.into_parts();

        parts.version = Version::HTTP_11;
        strip_request_hop_by_hop_headers(&mut parts.headers, tunnel.is_some(), domain_cfg);
        set_upstream_host(&mut parts.headers, client_host.as_ref());
        configure_upstream_framing_headers(&mut parts.headers, &parts.method, exact_len);
        apply_forwarding_headers(
            &mut parts.headers,
            ctx.client(),
            ctx.connection().is_encrypted(),
            client_host,
            &proxy_cfg.pass_client_headers,
        );
        crate::edge::rewrite_request(&mut parts);

        // Nothing has reached a backend that failed to connect, so an idempotent request moves on.
        let may_fail_over = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
        let idempotent =
            may_fail_over || matches!(parts.method, Method::PUT | Method::DELETE | Method::TRACE);
        let started = Instant::now();
        let checkout = Checkout {
            connect_timeout,
            http2: proxy_cfg.http2,
            max_idle: proxy_cfg.keepalive_connections,
            client: Some(crate::net::client_bucket(client_ip)),
        };
        let slot_wait = connect_timeout.unwrap_or(DEFAULT_SLOT_WAIT);
        let mut member = first;
        let mut failed_over = false;
        let mut passed_full = false;
        let Some(attempt) = crate::adaptive::begin(ctx, admission) else {
            let mut held_back = busy_response();
            held_back.extensions_mut().insert(HeldBack);
            return held_back;
        };
        let (mut conn, was_reused, active) = loop {
            let backend = group.member(member);
            parts.uri = match backend.target.build_origin_form_uri(&client_uri) {
                Ok(uri) => uri,
                Err(err) => return backend_failed(stats, &err),
            };
            let active = match share.acquire(member, slot_wait).await {
                Ok(slot) => slot,
                Err(back) => {
                    share = back;
                    stats.backend_error(BackendErrorKind::Saturated);
                    if !passed_full && let Some(next) = group.pick(client_ip, Some(member)) {
                        passed_full = true;
                        member = next;
                        continue;
                    }
                    return busy_response();
                }
            };
            let connections = backend.connections(&self.pool);
            let connected = if tunnel.is_some() {
                self.pool
                    .connect_upgradable(connections, connect_timeout)
                    .await
                    .map(|conn| (conn, false))
            } else {
                self.pool.checkout(connections, checkout).await
            };
            match connected {
                Ok((conn, reused)) => break (conn, reused, active),
                Err(err) => {
                    group.report(member, false);
                    stats.backend_error(BackendErrorKind::of(&err));
                    if may_fail_over
                        && !failed_over
                        && let Some(next) = group.pick(client_ip, Some(member))
                    {
                        debug!(%err, "Failing over to another backend");
                        failed_over = true;
                        member = next;
                        share = active.release();
                        continue;
                    }
                    attempt.answered(false);
                    return map_proxy_error_response(&err);
                }
            }
        };
        let backend = group.member(member);
        let retry_parts = (was_reused && replay_bytes.is_some()).then(|| parts.clone());
        if conn.is_h2() {
            shape_for_http2(&mut parts);
        }

        let upstream_req = Request::from_parts(parts, upstream_body);
        let first_attempt = send_with_deadlines(
            &mut conn,
            upstream_req,
            limits.read_timeout_ms,
            limits.write_timeout_ms,
            read_timeout,
            abort_signal.as_ref(),
        )
        .await;

        // A pooled connection the backend closed fails the next request. Hyper reports it as
        // canceled only when none of it was written; past that the backend may have acted on it.
        let sent = match first_attempt {
            Err(SendOutcomeError::Proxy(ProxyError::UpstreamHttp(err)))
                if was_reused && replay_bytes.is_some() && (idempotent || err.is_canceled()) =>
            {
                drop(conn);
                let (Some(fresh_parts), Some(bytes)) = (retry_parts, replay_bytes) else {
                    return bad_gateway_response();
                };
                match self
                    .pool
                    .connect_h1(
                        backend.connections(&self.pool),
                        connect_timeout,
                        checkout.max_idle,
                    )
                    .await
                {
                    Ok(mut fresh_conn) => {
                        let retry_body = Full::new(bytes).map_err(|never| match never {}).boxed();
                        let retry_req = Request::from_parts(fresh_parts, retry_body);
                        send_with_deadlines(
                            &mut fresh_conn,
                            retry_req,
                            limits.read_timeout_ms,
                            limits.write_timeout_ms,
                            read_timeout,
                            None,
                        )
                        .await
                        .map(|resp| (resp, fresh_conn))
                    }
                    Err(err) => Err(SendOutcomeError::Proxy(err)),
                }
            }
            other => other.map(|resp| (resp, conn)),
        };

        let (upstream_resp, active_conn) = match sent {
            Ok(pair) => pair,
            Err(SendOutcomeError::BodyAborted(reason)) => {
                return abort_reason_response(reason, req_version);
            }
            Err(SendOutcomeError::Proxy(err)) => {
                attempt.answered(false);
                group.report(member, false);
                return backend_failed(stats, &err);
            }
        };
        stats.observe_backend(started.elapsed());
        let healthy = !upstream_resp.status().is_server_error();
        if !healthy {
            stats.backend_error(BackendErrorKind::ServerError);
        }
        group.report(member, healthy);
        attempt.answered(healthy);

        if let Some(sig) = &abort_signal
            && let Some(reason) = sig.reason()
        {
            drop(active_conn);
            return abort_reason_response(reason, req_version);
        }

        let ws_guard = match tunnel {
            Some(tunnel) if upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS => {
                return tunnel.open(upstream_resp, active_conn, active.into_tunnel());
            }
            other => other.map(|tunnel| tunnel.declined()),
        };

        let (mut resp_parts, incoming) = upstream_resp.into_parts();
        let allow_keepalive = resp_parts.version == Version::HTTP_11
            && !headers_contain_token(&resp_parts.headers, &CONNECTION, "close");
        strip_hop_by_hop_headers(&mut resp_parts.headers);
        if resp_parts.version == Version::HTTP_2 {
            resp_parts.version = Version::HTTP_11;
        }

        let resp_body = wrap_upstream_response_body(
            incoming,
            active_conn,
            allow_keepalive,
            read_timeout,
            (active, ws_guard),
        );
        Response::from_parts(resp_parts, resp_body)
    }

    /// Always dials a new connection. A pooled socket the backend has already closed would report a
    /// false outage, and a working one would hide that the backend stopped accepting connections.
    pub(crate) async fn probe_backend(
        &self,
        target: &ParsedBackendTarget,
        probe: &BackendProbe,
    ) -> Result<StatusCode, ProxyError> {
        probe_target(&self.pool, target, probe).await
    }

    pub(crate) fn targets(
        &self,
        domain: &str,
        config: &ProxyConfig,
    ) -> Result<Vec<ParsedBackendTarget>, ProxyError> {
        let routing = self.upstreams.routing(domain, config)?;
        Ok(routing
            .groups()
            .flat_map(|group| group.members())
            .map(|member| member.target.clone())
            .collect())
    }
}

/// What a decoded path must escape again before it goes into a URI.
const PATH_ESCAPES: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// The request's URI with a route's prefix taken off the path, keeping the query. The prefix was
/// matched against the normalized path, so a raw path that does not start with it (one that spells
/// the prefix with escapes) or that goes on without a slash is forwarded as its normalized form,
/// escaped again: a decoded `%3F` or `%23` must not become the query or fragment the backend reads.
fn strip_route_prefix(uri: &http::Uri, strip: usize) -> Option<http::Uri> {
    let raw = uri.path();
    let normalized = crate::waf::normalized_path(uri);
    let prefix = normalized.get(..strip)?;
    let rest = raw
        .strip_prefix(prefix)
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        .map_or_else(
            || {
                percent_encoding::utf8_percent_encode(&normalized[strip..], PATH_ESCAPES)
                    .to_string()
            },
            str::to_string,
        );
    let path = if rest.is_empty() {
        "/".to_string()
    } else {
        rest
    };
    let target = match uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path,
    };
    target.parse().ok()
}

pub(crate) async fn probe_target(
    pool: &UpstreamPool,
    target: &ParsedBackendTarget,
    probe: &BackendProbe,
) -> Result<StatusCode, ProxyError> {
    let path: Uri = format!("/{}", probe.path.trim_start_matches('/'))
        .parse()
        .map_err(|source| ProxyError::InvalidTargetUri { source })?;

    let mut req = Request::new(empty_response_body());
    *req.uri_mut() = target.build_origin_form_uri(&path)?;
    let headers = req.headers_mut();
    if let Ok(host) = HeaderValue::from_str(&probe.host) {
        headers.insert(HOST, host);
    }
    headers.insert(USER_AGENT, HeaderValue::from_static(PROBE_USER_AGENT));
    if let Some(client) = &probe.client {
        apply_forwarding_headers(
            headers,
            client,
            probe.client_encrypted,
            HeaderValue::from_str(&probe.host).ok(),
            &[],
        );
    }

    let limits = &probe.limits;
    let mut conn = pool
        .connect_fresh_http1(&target.origin, duration_from_ms(limits.connect_timeout_ms))
        .await?;

    let sent = send_with_deadlines(
        &mut conn,
        req,
        limits.read_timeout_ms,
        limits.write_timeout_ms,
        duration_from_ms(limits.read_timeout_ms),
        None,
    )
    .await;

    match sent {
        Ok(resp) => Ok(resp.status()),
        Err(SendOutcomeError::Proxy(err)) => Err(err),
        Err(SendOutcomeError::BodyAborted(_)) => Err(ProxyError::WriteTimeout),
    }
}

impl RequestHandler for ReverseProxy {
    fn handle<'a>(
        &'a self,
        req: Request<ReqBody>,
        ctx: RequestContext,
    ) -> Pin<Box<dyn Future<Output = Response<RespBody>> + Send + 'a>> {
        Box::pin(async move { self.forward(req, &ctx).await })
    }
}

enum SendOutcomeError {
    BodyAborted(BodyAbortReason),
    Proxy(ProxyError),
}

async fn send_with_deadlines(
    conn: &mut CheckedOutConn,
    req: Request<ReqBody>,
    read_timeout_ms: u64,
    write_timeout_ms: u64,
    read_timeout: Option<Duration>,
    abort_signal: Option<&Arc<BodyAbortSignal>>,
) -> Result<Response<hyper::body::Incoming>, SendOutcomeError> {
    // One HTTP/2 connection carries many requests, so only the per-request deadlines apply.
    if !conn.is_h2() {
        conn.budget.activate(read_timeout_ms, write_timeout_ms);
    }
    conn.upload = abort_signal.cloned();
    let budget = Arc::clone(&conn.budget);

    let send_fut = async {
        match conn.send(req).await {
            Some(sent) => Ok(sent),
            None => Err(SendOutcomeError::Proxy(ProxyError::ConnectTimeout)),
        }
    };

    let raw_result = match (read_timeout, abort_signal) {
        (Some(timeout), Some(signal)) => {
            tokio::select! {
                biased;
                reason = signal.wait() => return Err(SendOutcomeError::BodyAborted(reason)),
                timed = tokio::time::timeout(timeout, send_fut) => match timed {
                    Ok(res) => res?,
                    Err(_) => return Err(SendOutcomeError::Proxy(ProxyError::ReadTimeout)),
                }
            }
        }
        (None, Some(signal)) => {
            tokio::select! {
                biased;
                reason = signal.wait() => return Err(SendOutcomeError::BodyAborted(reason)),
                res = send_fut => res?,
            }
        }
        (Some(timeout), None) => match tokio::time::timeout(timeout, send_fut).await {
            Ok(res) => res?,
            Err(_) => return Err(SendOutcomeError::Proxy(ProxyError::ReadTimeout)),
        },
        (None, None) => send_fut.await?,
    };

    match raw_result {
        Ok(resp) => Ok(resp),
        Err(err) => {
            if let Some(signal) = abort_signal
                && let Some(reason) = signal.reason()
            {
                return Err(SendOutcomeError::BodyAborted(reason));
            }
            match budget.timed_out() {
                Some(TimeoutPhase::Read) => Err(SendOutcomeError::Proxy(ProxyError::ReadTimeout)),
                Some(TimeoutPhase::Write) => Err(SendOutcomeError::Proxy(ProxyError::WriteTimeout)),
                None => Err(SendOutcomeError::Proxy(ProxyError::UpstreamHttp(err))),
            }
        }
    }
}

fn configure_upstream_framing_headers(
    headers: &mut HeaderMap,
    method: &Method,
    exact_len: Option<u64>,
) {
    match exact_len {
        Some(len) => {
            if len > 0
                || headers.contains_key(CONTENT_LENGTH)
                || matches!(*method, Method::POST | Method::PUT | Method::PATCH)
            {
                headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
            } else {
                headers.remove(CONTENT_LENGTH);
            }
        }
        None => {
            headers.remove(CONTENT_LENGTH);
            headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        }
    }
}

/// `X-Forwarded-For` carries only the hops `trusted_proxies` vouched for, ending with the peer, so
/// whatever a client wrote further left never reaches the backend. A client's own `Forwarded` is
/// dropped for the same reason, and so are the other proxy headers unless `passed` names them.
/// Backends that turn headers into CGI variables read `X_Real_IP` as `X-Real-IP`, and no proxy
/// writes that spelling, so it goes even from a trusted one.
pub(crate) fn apply_forwarding_headers(
    headers: &mut HeaderMap,
    client: &ClientAddress,
    is_encrypted: bool,
    client_host: Option<HeaderValue>,
    passed: &[String],
) {
    headers.remove(FORWARDED);
    let trusted_peer = client.sender_trusted;
    let is_passed = |name: &str| {
        passed
            .iter()
            .any(|kept| kept.trim().eq_ignore_ascii_case(name))
    };
    for name in CLIENT_ADDRESS_HEADERS {
        if !trusted_peer && !is_passed(name) {
            headers.remove(name);
        }
    }
    for name in OVERRIDE_HEADERS {
        if !is_passed(name) {
            headers.remove(name);
        }
    }
    let respelled: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            let name = name.as_str();
            name.contains('_')
                && (WRITTEN_HEADERS.iter().any(|known| respells(name, known))
                    || CLIENT_ADDRESS_HEADERS
                        .iter()
                        .chain(&OVERRIDE_HEADERS)
                        .any(|known| respells(name, known) && !is_passed(known)))
        })
        .cloned()
        .collect();
    for name in respelled {
        headers.remove(name);
    }
    if let Ok(real_ip) = HeaderValue::from_str(&client.ip.to_string()) {
        let forwarded_for = if client.hops.is_empty() {
            Some(real_ip.clone())
        } else {
            let hops = client
                .hops
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            HeaderValue::from_str(&hops).ok()
        };
        if let Some(forwarded_for) = forwarded_for {
            headers.insert(X_FORWARDED_FOR, forwarded_for);
        }
        headers.insert(X_REAL_IP, real_ip);
    }
    headers.insert(
        X_FORWARDED_PROTO,
        HeaderValue::from_static(if is_encrypted { "https" } else { "http" }),
    );
    if let Some(host) = client_host {
        headers.insert(X_FORWARDED_HOST, host);
    }
}

/// Whether `name` is `dashed` with underscores for some of its dashes.
fn respells(name: &str, dashed: &str) -> bool {
    name.len() == dashed.len()
        && name
            .bytes()
            .zip(dashed.bytes())
            .all(|(a, b)| a == b || (a == b'_' && b == b'-'))
}

/// [`extract_client_host`] as a header value, sharing the request's own `Host` bytes when it can.
pub(crate) fn client_host_value<B>(req: &Request<B>, routed_host: &str) -> Option<HeaderValue> {
    if let Some(value) = req.headers().get(HOST)
        && let Ok(raw) = value.to_str()
        && raw.trim().len() == raw.len()
        && names_host(raw, routed_host)
        && matches!(canonical_host(raw, routed_host), Cow::Borrowed(_))
    {
        return Some(value.clone());
    }
    HeaderValue::from_str(&extract_client_host(req, routed_host)).ok()
}

/// Replaces whatever `Host` headers the client sent, however many.
pub(crate) fn set_upstream_host(headers: &mut HeaderMap, host: Option<&HeaderValue>) {
    match host {
        Some(host) => headers.insert(HOST, host.clone()),
        None => headers.remove(HOST),
    };
}

pub(crate) fn strip_host_port(raw: &str) -> Option<&str> {
    if let Some(rest) = raw.strip_prefix('[') {
        let end_bracket = rest.find(']')?;
        return Some(&raw[..=end_bracket + 1]);
    }

    match raw.rsplit_once(':') {
        Some((host_part, port_part))
            if !host_part.contains(':') && port_part.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some(host_part)
        }
        _ => Some(raw),
    }
}

fn names_host(raw: &str, routed_host: &str) -> bool {
    !raw.is_empty()
        && strip_host_port(raw)
            .is_some_and(|host| crate::config::normalize_domain(host) == routed_host)
}

/// HTTP/2 names the target in `:scheme` and `:authority`, taken from the URI, instead of `Host`.
fn shape_for_http2(parts: &mut http::request::Parts) {
    parts.version = Version::HTTP_2;
    parts.headers.remove(TRANSFER_ENCODING);
    let authority = parts
        .headers
        .get(HOST)
        .and_then(|host| http::uri::Authority::try_from(host.as_bytes()).ok());
    let Some(authority) = authority else {
        return;
    };
    let mut uri = std::mem::take(&mut parts.uri).into_parts();
    uri.scheme = Some(http::uri::Scheme::HTTPS);
    uri.authority = Some(authority);
    if uri.path_and_query.is_none() {
        uri.path_and_query = Some(http::uri::PathAndQuery::from_static("/"));
    }
    if let Ok(uri) = Uri::from_parts(uri) {
        parts.uri = uri;
        parts.headers.remove(HOST);
    }
}

/// The host a backend is told, which must name the domain whose policy was applied: the origin may
/// serve a stricter vhost under any other name. It is the routed host in its normal spelling, with
/// the client's port if it gave one, so the cache key covers every spelling a backend can see.
pub(crate) fn extract_client_host<'a, B>(
    req: &'a Request<B>,
    routed_host: &'a str,
) -> Cow<'a, str> {
    if let Some(raw_host) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) {
        let trimmed = raw_host.trim();
        if names_host(trimmed, routed_host) {
            return canonical_host(trimmed, routed_host);
        }
    }
    if let Some(authority) = req.uri().authority()
        && names_host(authority.as_str(), routed_host)
    {
        return canonical_host(authority.as_str(), routed_host);
    }
    Cow::Borrowed(routed_host)
}

/// `raw` must name `routed_host`; only its port is kept.
fn canonical_host<'a>(raw: &'a str, routed_host: &str) -> Cow<'a, str> {
    let host = strip_host_port(raw).unwrap_or(raw);
    if host == routed_host {
        return Cow::Borrowed(raw);
    }
    Cow::Owned(format!("{routed_host}{}", &raw[host.len()..]))
}

/// For responses; requests go through [`strip_request_hop_by_hop_headers`].
pub(crate) fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    remove_connection_nominated_headers(headers, false, None);
    headers.remove(CONNECTION);
    headers.remove(UPGRADE);
    remove_fixed_hop_by_hop_headers(headers);
}

/// The client cannot nominate away the header that the access gate wrote. For a WebSocket
/// `upgrade` the handshake headers are written anew. It carries no body, and a backend that
/// switched protocols must not take the tunnel's first bytes for one.
pub(crate) fn strip_request_hop_by_hop_headers(
    headers: &mut HeaderMap,
    upgrade: bool,
    domain: &crate::config::DomainConfig,
) {
    let gate_header =
        (domain.access.mode != AccessMode::Off).then_some(domain.access.user_header.as_str());
    remove_connection_nominated_headers(headers, upgrade, gate_header);
    if upgrade {
        headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
        headers.remove(CONTENT_LENGTH);
        headers.remove(EXPECT);
    } else {
        headers.remove(CONNECTION);
        headers.remove(UPGRADE);
    }
    remove_fixed_hop_by_hop_headers(headers);
}

fn remove_fixed_hop_by_hop_headers(headers: &mut HeaderMap) {
    headers.remove(&KEEP_ALIVE_HEADER);
    headers.remove(&PROXY_CONNECTION_HEADER);
    headers.remove(PROXY_AUTHENTICATE);
    headers.remove(PROXY_AUTHORIZATION);
    headers.remove(TE);
    headers.remove(TRAILER);
    headers.remove(TRANSFER_ENCODING);
}

/// A client nominates its own headers, so tokens past this many cost CPU and change nothing it
/// could not have sent unnominated. `kept` is a header the edge added, not the client.
const MAX_CONNECTION_TOKENS: usize = 32;

fn remove_connection_nominated_headers(
    headers: &mut HeaderMap,
    preserve_upgrade: bool,
    kept: Option<&str>,
) {
    let mut nominated: Vec<HeaderName> = Vec::new();
    let tokens = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|val| val.to_str().ok())
        .flat_map(|raw| raw.split(','))
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .take(MAX_CONNECTION_TOKENS);
    for trimmed in tokens {
        if trimmed.eq_ignore_ascii_case("host")
            || trimmed.eq_ignore_ascii_case("content-length")
            || kept.is_some_and(|kept| trimmed.eq_ignore_ascii_case(kept))
            || (preserve_upgrade
                && (trimmed.eq_ignore_ascii_case("upgrade")
                    || trimmed
                        .get(..14)
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sec-websocket-"))))
            || !headers.contains_key(trimmed)
            || nominated
                .iter()
                .any(|name| name.as_str().eq_ignore_ascii_case(trimmed))
        {
            continue;
        }
        if let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) {
            nominated.push(name);
        }
    }
    for name in nominated {
        headers.remove(name);
    }
}

pub(crate) fn headers_contain_token(
    headers: &HeaderMap,
    header_name: &HeaderName,
    expected_ascii_token: &str,
) -> bool {
    headers
        .get_all(header_name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case(expected_ascii_token))
}

pub(crate) fn early_rejection_response(
    status: StatusCode,
    message: &'static str,
    req_version: Version,
    close_http1_stream: bool,
) -> Response<RespBody> {
    let mut resp = plain_status_response(status, message);
    if close_http1_stream && matches!(req_version, Version::HTTP_10 | Version::HTTP_11) {
        resp.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

fn abort_reason_response(reason: BodyAbortReason, req_version: Version) -> Response<RespBody> {
    match reason {
        BodyAbortReason::PayloadTooLarge => early_rejection_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Payload Too Large\n",
            req_version,
            true,
        ),
        BodyAbortReason::ClientReadTimeout => early_rejection_response(
            StatusCode::REQUEST_TIMEOUT,
            "Request body read timed out\n",
            req_version,
            true,
        ),
        BodyAbortReason::ClientStreamError => early_rejection_response(
            StatusCode::BAD_REQUEST,
            "Client request stream error\n",
            req_version,
            true,
        ),
    }
}

/// How long a request waits for `max_requests_per_backend` when `connect_timeout_ms` is unlimited.
const DEFAULT_SLOT_WAIT: Duration = Duration::from_secs(5);

fn busy_response() -> Response<RespBody> {
    let mut resp = plain_status_response(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable\n");
    resp.headers_mut()
        .insert(http::header::RETRY_AFTER, HeaderValue::from_static("1"));
    mark_rejected(resp, RayId::generate())
}

fn bad_gateway_response() -> Response<RespBody> {
    mark_rejected(
        plain_status_response(StatusCode::BAD_GATEWAY, "Bad Gateway\n"),
        RayId::generate(),
    )
}

fn backend_failed(stats: &DomainMetrics, err: &ProxyError) -> Response<RespBody> {
    stats.backend_error(BackendErrorKind::of(err));
    map_proxy_error_response(err)
}

pub(crate) fn map_proxy_error_response(err: &ProxyError) -> Response<RespBody> {
    let resp = match err {
        ProxyError::ConnectTimeout | ProxyError::ReadTimeout | ProxyError::WriteTimeout => {
            plain_status_response(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout\n")
        }
        ProxyError::NoDescriptor => {
            plain_status_response(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable\n")
        }
        ProxyError::InvalidBackendUrl { .. }
        | ProxyError::UnsupportedBackendScheme { .. }
        | ProxyError::MissingBackendAuthority { .. }
        | ProxyError::InvalidTargetUri { .. }
        | ProxyError::InvalidTlsServerName { .. }
        | ProxyError::UpstreamTlsConfig(_)
        | ProxyError::ConnectIo(_)
        | ProxyError::NoHttp2
        | ProxyError::UpstreamHttp(_) => {
            plain_status_response(StatusCode::BAD_GATEWAY, "Bad Gateway\n")
        }
    };

    let ray_id = RayId::generate();
    debug!(%ray_id, %err, "Backend request failed");
    mark_rejected(resp, ray_id)
}

const fn duration_from_ms(ms: u64) -> Option<Duration> {
    if ms == 0 {
        None
    } else {
        Some(Duration::from_millis(ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::metadata::ConnectionMetadata;

    #[test]
    fn a_backend_is_only_told_the_host_that_was_routed() {
        let request = |uri: &str, hosts: &[&'static str]| {
            let mut req = Request::builder().uri(uri).body(()).expect("request");
            for host in hosts {
                req.headers_mut()
                    .append(HOST, HeaderValue::from_static(host));
            }
            req
        };
        let told = |req: &Request<()>| {
            let mut headers = req.headers().clone();
            set_upstream_host(&mut headers, client_host_value(req, "a.example").as_ref());
            headers
                .get_all(HOST)
                .iter()
                .map(|host| host.to_str().expect("host").to_owned())
                .collect::<Vec<_>>()
        };

        assert_eq!(
            told(&request("/", &["A.Example.:8443"])),
            ["a.example:8443"]
        );
        assert_eq!(told(&request("/", &["b.example"])), ["a.example"]);
        assert_eq!(
            told(&request("/", &["b.example", "a.example"])),
            ["a.example"]
        );
        assert_eq!(
            told(&request("https://a.example:8443/", &["b.example"])),
            ["a.example:8443"]
        );
        assert_eq!(told(&request("https://b.example/", &[])), ["a.example"]);
        assert_eq!(
            extract_client_host(&request("/", &["b.example"]), "a.example"),
            "a.example"
        );
        assert_eq!(told(&request("/", &["A.Example."])), ["a.example"]);
        assert_eq!(told(&request("/", &["A.EXAMPLE:8443"])), ["a.example:8443"]);
    }

    #[test]
    fn hop_by_hop_headers_go_and_forwarding_headers_name_the_client() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("victim.example.com"));
        headers.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, x-forwarded-for, x-secret-hop"),
        );
        headers.insert(X_FORWARDED_FOR, HeaderValue::from_static("10.0.0.1"));
        headers.insert(FORWARDED, HeaderValue::from_static("for=10.0.0.1"));
        headers.insert("x-secret-hop", HeaderValue::from_static("strip-me"));

        strip_hop_by_hop_headers(&mut headers);
        assert!(headers.get("x-secret-hop").is_none());
        assert_eq!(
            headers.get(HOST).and_then(|v| v.to_str().ok()),
            Some("victim.example.com")
        );

        let peer = ConnectionMetadata::plaintext(
            "198.51.100.77:1000".parse().expect("peer"),
            "127.0.0.1:443".parse().expect("local"),
        );
        apply_forwarding_headers(
            &mut headers,
            &ClientAddress::direct(&peer),
            true,
            Some(HeaderValue::from_static("victim.example.com")),
            &[],
        );
        assert!(headers.get(FORWARDED).is_none());

        assert_eq!(
            headers.get(&X_FORWARDED_FOR).and_then(|v| v.to_str().ok()),
            Some("198.51.100.77")
        );
        assert_eq!(
            headers.get(&X_REAL_IP).and_then(|v| v.to_str().ok()),
            Some("198.51.100.77")
        );
        assert_eq!(
            headers
                .get(&X_FORWARDED_PROTO)
                .and_then(|v| v.to_str().ok()),
            Some("https")
        );
        assert_eq!(
            headers.get(&X_FORWARDED_HOST).and_then(|v| v.to_str().ok()),
            Some("victim.example.com")
        );
    }

    #[test]
    fn client_addresses_are_written_in_their_display_form() {
        let written = |ip: &str, hops: &[&str]| {
            let mut headers = HeaderMap::new();
            let client = ClientAddress {
                ip: ip.parse().expect("ip"),
                proxy: None,
                is_trusted_proxy: false,
                sender_trusted: true,
                hops: hops.iter().map(|hop| hop.parse().expect("hop")).collect(),
            };
            apply_forwarding_headers(&mut headers, &client, false, None, &[]);
            let text = |name| {
                headers
                    .get(name)
                    .map(|v: &HeaderValue| v.to_str().expect("ascii").to_owned())
            };
            (text(&X_REAL_IP), text(&X_FORWARDED_FOR))
        };
        let longest = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";

        for (ip, shown) in [
            ("192.0.2.1", "192.0.2.1"),
            ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
            ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
            (longest, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("::", "::"),
        ] {
            assert_eq!(
                written(ip, &[]),
                (Some(shown.to_owned()), Some(shown.to_owned()))
            );
        }
        assert_eq!(
            written(
                "203.0.113.9",
                &["203.0.113.9", "2001:db8::7", "198.51.100.77"]
            ),
            (
                Some("203.0.113.9".to_owned()),
                Some("203.0.113.9, 2001:db8::7, 198.51.100.77".to_owned())
            )
        );
        assert_eq!(
            written("2001:db8::9", &["2001:db8::9", longest])
                .1
                .as_deref(),
            Some("2001:db8::9, ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
        );
    }

    #[test]
    fn client_proxy_headers_pass_only_from_trusted_peers_or_when_a_domain_allows_them() {
        let sent = || {
            let mut headers = HeaderMap::new();
            for name in CLIENT_ADDRESS_HEADERS.iter().chain(&OVERRIDE_HEADERS) {
                headers.insert(*name, HeaderValue::from_static("spoofed"));
            }
            headers
        };
        let peer = ConnectionMetadata::plaintext(
            "198.51.100.77:1000".parse().expect("peer"),
            "127.0.0.1:443".parse().expect("local"),
        );
        let direct = ClientAddress::direct(&peer);
        let behind_proxy = ClientAddress {
            ip: "203.0.113.9".parse().expect("client"),
            proxy: Some("198.51.100.77".parse().expect("proxy")),
            is_trusted_proxy: false,
            sender_trusted: true,
            hops: Vec::new(),
        };
        let behind_balancer = ClientAddress {
            sender_trusted: false,
            ..behind_proxy.clone()
        };
        let kept = |client: &ClientAddress, passed: &[String]| {
            let mut headers = sent();
            apply_forwarding_headers(&mut headers, client, true, None, passed);
            CLIENT_ADDRESS_HEADERS
                .iter()
                .chain(&OVERRIDE_HEADERS)
                .filter(|name| headers.contains_key(**name))
                .copied()
                .collect::<Vec<_>>()
        };

        assert!(kept(&direct, &[]).is_empty());
        assert_eq!(kept(&behind_proxy, &[]), CLIENT_ADDRESS_HEADERS);
        assert!(kept(&behind_balancer, &[]).is_empty());
        assert_eq!(
            kept(
                &direct,
                &["True-Client-IP".to_string(), " x-original-url ".to_string()]
            ),
            ["true-client-ip", "x-original-url"]
        );

        assert_eq!(
            check_passed_headers(&["CF-Connecting-IP".to_string()]),
            Ok(())
        );
        assert!(check_passed_headers(&["x-real-ip".to_string()]).is_err());
    }

    #[test]
    fn underscore_spellings_of_proxy_headers_never_pass_as_the_dashed_ones() {
        let peer = ConnectionMetadata::plaintext(
            "198.51.100.77:1000".parse().expect("peer"),
            "127.0.0.1:443".parse().expect("local"),
        );
        let direct = ClientAddress::direct(&peer);
        let kept = |client: &ClientAddress, passed: &[String]| {
            let mut headers = HeaderMap::new();
            for name in [
                "x_forwarded_for",
                "x_real-ip",
                "x_forwarded_host",
                "x_client_ip",
                "x_original_url",
                "my_own_header",
            ] {
                headers.insert(name, HeaderValue::from_static("spoofed"));
            }
            apply_forwarding_headers(&mut headers, client, true, None, passed);
            let mut names: Vec<_> = headers
                .keys()
                .map(|name| name.as_str().to_owned())
                .filter(|name| name.contains('_'))
                .collect();
            names.sort();
            names
        };
        assert_eq!(kept(&direct, &[]), ["my_own_header"]);
        let trusted = ClientAddress {
            sender_trusted: true,
            ..direct.clone()
        };
        assert_eq!(kept(&trusted, &[]), ["my_own_header"]);
        assert_eq!(
            kept(&direct, &["X-Original-URL".to_string()]),
            ["my_own_header", "x_original_url"]
        );
    }

    #[tokio::test]
    async fn forward_refuses_a_length_past_the_limit_or_unreadable() {
        use crate::config::{
            ChallengeConfig, CorsConfig, DitchConfig, DomainConfig, DomainWafConfig,
            ErrorPageConfig, HeadersConfig, OptimizationConfig, ProtocolConfig, TlsCertConfig,
            UptimeMonitorConfig,
        };
        let mut config = DitchConfig::default();
        config.domains.push(DomainConfig {
            access: Default::default(),
            domain: "app.example.com".to_string(),
            mode: DomainMode::proxy("http://127.0.0.1:9".to_string()),
            protocols: ProtocolConfig::default(),
            tls: TlsCertConfig::default(),
            limits: DomainLimits {
                max_request_body_size: 10,
                ..DomainLimits::default()
            },
            optimization: OptimizationConfig::default(),
            uptime_monitor: UptimeMonitorConfig::default(),
            waf: DomainWafConfig::default(),
            error_pages: ErrorPageConfig::default(),
            challenge: ChallengeConfig::default(),
            cors: CorsConfig::default(),
            headers: HeadersConfig::default(),
            redirects: Vec::new(),
            waiting_room: Default::default(),
            grpc: Default::default(),
            rule_tests: Vec::new(),
        });
        let ctx = RequestContext::new(
            Arc::new(ConnectionMetadata::plaintext(
                "198.51.100.7:4000".parse().expect("peer"),
                "127.0.0.1:80".parse().expect("local"),
            )),
            Arc::new(config),
            "app.example.com".to_string(),
            Some(0),
        );
        let proxy = ReverseProxy::new();
        let request = |length: Option<&str>, checked: Option<Option<u64>>, version| {
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/")
                .version(version);
            if let Some(length) = length {
                req = req.header(CONTENT_LENGTH, length);
            }
            let mut req = req
                .body(
                    Full::new(bytes::Bytes::from_static(b"0123456789abcdef"))
                        .map_err(|e| match e {})
                        .boxed(),
                )
                .expect("request");
            if let Some(checked) = checked {
                req.extensions_mut().insert(CheckedContentLength(checked));
            }
            req
        };

        let cases = [
            (
                Some("100"),
                None,
                Version::HTTP_11,
                StatusCode::PAYLOAD_TOO_LARGE,
                "Payload Too Large\n",
                true,
            ),
            (
                Some("abc"),
                None,
                Version::HTTP_11,
                StatusCode::BAD_REQUEST,
                "Invalid Content-Length header\n",
                true,
            ),
            (
                None,
                Some(None),
                Version::HTTP_11,
                StatusCode::PAYLOAD_TOO_LARGE,
                "Payload Too Large\n",
                true,
            ),
            (
                Some("16"),
                Some(Some(16)),
                Version::HTTP_2,
                StatusCode::PAYLOAD_TOO_LARGE,
                "Payload Too Large\n",
                false,
            ),
        ];
        for (length, checked, version, status, message, closes) in cases {
            let resp = proxy.forward(request(length, checked, version), &ctx).await;
            assert_eq!(resp.status(), status, "{length:?} {checked:?}");
            assert_eq!(
                resp.headers().get(CONNECTION).is_some_and(|v| v == "close"),
                closes,
                "{length:?} {checked:?}"
            );
            let body = resp.into_body().collect().await.expect("body").to_bytes();
            assert_eq!(body, message.as_bytes());
        }
    }

    #[test]
    fn content_length_smuggling_and_overflow_checks() {
        let empty = empty_response_body();
        let mut conflicting = HeaderMap::new();
        conflicting.append(CONTENT_LENGTH, HeaderValue::from_static("10"));
        conflicting.append(CONTENT_LENGTH, HeaderValue::from_static("20"));
        assert_eq!(
            inspect_content_length(&conflicting, &empty, 1024),
            ContentLengthVerdict::Invalid
        );

        let mut huge = HeaderMap::new();
        huge.insert(CONTENT_LENGTH, HeaderValue::from_static("5368709121"));
        assert_eq!(
            inspect_content_length(&huge, &empty, 5 * 1024 * 1024 * 1024),
            ContentLengthVerdict::TooLarge {
                declared: 5_368_709_121,
                limit: 5 * 1024 * 1024 * 1024
            }
        );
    }

    #[test]
    fn backend_target_rewrites_base_path_and_query_accurately() {
        let target =
            ParsedBackendTarget::parse("http://127.0.0.1:8080/api/v1/").expect("parse target");
        let incoming: http::Uri = "https://edge.example.com/users/42?expand=roles"
            .parse()
            .expect("uri");
        let rewritten = target.build_origin_form_uri(&incoming).expect("rewrite");
        assert_eq!(rewritten.to_string(), "/api/v1/users/42?expand=roles");
    }
}

#[cfg(test)]
mod route_prefix_tests {
    use super::strip_route_prefix;

    #[test]
    fn a_stripped_prefix_keeps_the_rest_and_the_query() {
        let strip = |uri: &str, len| {
            strip_route_prefix(&uri.parse().expect("uri"), len)
                .expect("stripped")
                .to_string()
        };
        assert_eq!(strip("/api/users?page=2", 4), "/users?page=2");
        assert_eq!(strip("/api", 4), "/");
        assert_eq!(strip("/api/", 4), "/");
        assert_eq!(strip("/%61pi/users", 4), "/users");
        assert_eq!(
            strip("/%61pi/admin%3Fx=1%23f?q=2", 4),
            "/admin%3Fx=1%23f?q=2"
        );
        assert_eq!(strip("/%61pi/a%20b%25c", 4), "/a%20b%25c");
        assert_eq!(strip("/api;v=1/users", 4), "/users");
        assert_eq!(strip("/api%2fusers", 4), "/users");
    }
}
