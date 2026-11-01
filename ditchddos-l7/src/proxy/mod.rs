pub mod body_limit;
pub mod pool;
pub mod websocket;

use crate::config::{DomainLimits, DomainMode};
use crate::error_pages::{RayId, mark_rejected};
use crate::server::handler::{
    ReqBody, RequestHandler, RespBody, empty_response_body, plain_status_response,
};
use crate::server::metadata::RequestContext;
use body_limit::{
    BodyAbortReason, BodyAbortSignal, ContentLengthVerdict, inspect_content_length,
    prepare_request_body,
};
use http::header::{
    CONNECTION, CONTENT_LENGTH, HOST, HeaderMap, HeaderName, HeaderValue, PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING, UPGRADE, USER_AGENT,
};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body::Body;
use http_body_util::{BodyExt, Full};
use pool::{
    CheckedOutConn, DEFAULT_POOL_IDLE_TIMEOUT, DEFAULT_POOL_MAX_IDLE_PER_ORIGIN,
    ParsedBackendTarget, TimeoutPhase, UpstreamPool, wrap_upstream_response_body,
};
use std::borrow::Cow;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tracing::debug;
use websocket::{WsConnectionTracker, handle_websocket_upgrade, is_websocket_upgrade};

pub use body_limit::{
    ContentLengthVerdict as BodyLengthVerdict,
    inspect_content_length as check_request_content_length,
};
pub use pool::{
    UpstreamOrigin as BackendOrigin, UpstreamPool as BackendPool, UpstreamScheme as BackendScheme,
};
pub use websocket::{
    ClientWsFrameInspector as WsFrameInspector, WsConnectionGuard as ActiveWsGuard,
    WsConnectionTracker as ActiveWsTracker, WsFrameViolation as WebSocketFrameViolation,
    is_websocket_upgrade as is_ws_upgrade_request,
};

pub const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
pub const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
pub const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
pub const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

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
        }
    }
}

pub(crate) struct BackendProbe {
    pub(crate) path: String,
    pub(crate) host: String,
    pub(crate) client_ip: IpAddr,
    pub(crate) client_encrypted: bool,
    pub(crate) limits: DomainLimits,
}

#[derive(Debug, Default, Clone)]
pub struct ReverseProxy {
    pool: UpstreamPool,
    ws_tracker: WsConnectionTracker,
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

    pub async fn forward(&self, req: Request<ReqBody>, ctx: RequestContext) -> Response<RespBody> {
        let Some(domain_cfg) = ctx.domain() else {
            return plain_status_response(StatusCode::NOT_FOUND, "Domain not configured\n");
        };

        let backend_url = match &domain_cfg.mode {
            DomainMode::Proxy { backend_url } => backend_url.as_str(),
            DomainMode::Static { root_dir } => {
                return crate::static_host::StaticFileServer::new()
                    .serve(&req, domain_cfg, root_dir)
                    .await;
            }
        };

        let target = match ParsedBackendTarget::parse(backend_url) {
            Ok(parsed) => parsed,
            Err(err) => return map_proxy_error_response(&err),
        };

        if is_websocket_upgrade(&req) {
            return handle_websocket_upgrade(
                req,
                &ctx,
                domain_cfg,
                &target,
                &self.pool,
                &self.ws_tracker,
            )
            .await;
        }

        let limits = &domain_cfg.limits;
        let req_version = req.version();
        let has_unread_stream = !req.body().is_end_stream();

        let declared_len =
            match inspect_content_length(req.headers(), req.body(), limits.max_request_body_size) {
                ContentLengthVerdict::Valid(len) => len,
                ContentLengthVerdict::TooLarge { .. } => {
                    return early_rejection_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Payload Too Large\n",
                        req_version,
                        has_unread_stream,
                    );
                }
                ContentLengthVerdict::Invalid => {
                    return early_rejection_response(
                        StatusCode::BAD_REQUEST,
                        "Invalid Content-Length header\n",
                        req_version,
                        has_unread_stream,
                    );
                }
            };

        let target_uri = match target.build_origin_form_uri(req.uri()) {
            Ok(uri) => uri,
            Err(err) => return map_proxy_error_response(&err),
        };

        let connect_timeout = duration_from_ms(limits.connect_timeout_ms);
        let read_timeout = duration_from_ms(limits.read_timeout_ms);
        let write_timeout = duration_from_ms(limits.write_timeout_ms);

        let client_host = extract_client_host(&req, ctx.host()).into_owned();
        let (mut parts, raw_body) = req.into_parts();

        let prepared = match prepare_request_body(
            raw_body,
            declared_len,
            limits.max_request_body_size,
            write_timeout,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(abort) => return abort_reason_response(abort, req_version),
        };

        let (upstream_body, exact_len, abort_signal, replay_bytes) = prepared.into_parts();

        parts.uri = target_uri;
        parts.version = Version::HTTP_11;

        let prior_xff = collect_untrusted_free_xff(&parts.headers);
        strip_hop_by_hop_headers(&mut parts.headers);
        if !parts.headers.contains_key(HOST)
            && let Ok(hv) = HeaderValue::from_str(&client_host)
        {
            parts.headers.insert(HOST, hv);
        }
        configure_upstream_framing_headers(&mut parts.headers, &parts.method, exact_len);
        apply_forwarding_headers(
            &mut parts.headers,
            prior_xff.as_deref(),
            ctx.connection().peer_addr.ip(),
            ctx.connection().is_encrypted(),
            &client_host,
        );

        let retry_parts = replay_bytes.as_ref().map(|_| parts.clone());

        let (mut conn, was_reused) = match self
            .pool
            .checkout_or_connect(&target.origin, connect_timeout)
            .await
        {
            Ok(pair) => pair,
            Err(err) => return map_proxy_error_response(&err),
        };

        let upstream_req = Request::from_parts(parts, upstream_body);
        let first_attempt = send_with_deadlines(
            &mut conn,
            upstream_req,
            limits.read_timeout_ms,
            limits.write_timeout_ms,
            read_timeout,
            abort_signal.as_deref(),
        )
        .await;

        let (upstream_resp, active_conn) = match first_attempt {
            Ok(resp) => (resp, conn),
            Err(SendOutcomeError::BodyAborted(reason)) => {
                drop(conn);
                return abort_reason_response(reason, req_version);
            }
            Err(SendOutcomeError::Proxy(ProxyError::UpstreamHttp(_)))
                if was_reused && replay_bytes.is_some() =>
            {
                drop(conn);
                let (Some(fresh_parts), Some(bytes)) = (retry_parts, replay_bytes) else {
                    return bad_gateway_response();
                };
                let mut fresh_conn = match self
                    .pool
                    .connect_fresh_http1(&target.origin, connect_timeout)
                    .await
                {
                    Ok(c) => c,
                    Err(err) => return map_proxy_error_response(&err),
                };
                let retry_body = Full::new(bytes).map_err(|never| match never {}).boxed();
                let retry_req = Request::from_parts(fresh_parts, retry_body);
                match send_with_deadlines(
                    &mut fresh_conn,
                    retry_req,
                    limits.read_timeout_ms,
                    limits.write_timeout_ms,
                    read_timeout,
                    None,
                )
                .await
                {
                    Ok(resp) => (resp, fresh_conn),
                    Err(SendOutcomeError::BodyAborted(reason)) => {
                        return abort_reason_response(reason, req_version);
                    }
                    Err(SendOutcomeError::Proxy(err)) => return map_proxy_error_response(&err),
                }
            }
            Err(SendOutcomeError::Proxy(err)) => {
                drop(conn);
                return map_proxy_error_response(&err);
            }
        };

        if let Some(sig) = &abort_signal
            && let Some(reason) = sig.reason()
        {
            drop(active_conn);
            return abort_reason_response(reason, req_version);
        }

        let (mut resp_parts, incoming) = upstream_resp.into_parts();
        let allow_keepalive = resp_parts.version == Version::HTTP_11
            && !headers_contain_token(&resp_parts.headers, &CONNECTION, "close");
        strip_hop_by_hop_headers(&mut resp_parts.headers);

        let resp_body =
            wrap_upstream_response_body(incoming, active_conn, allow_keepalive, read_timeout);
        Response::from_parts(resp_parts, resp_body)
    }

    /// Always dials a new connection. A pooled socket the backend has already closed would report a
    /// false outage, and a working one would hide that the backend stopped accepting connections.
    pub(crate) async fn probe_backend(
        &self,
        backend_url: &str,
        probe: &BackendProbe,
    ) -> Result<StatusCode, ProxyError> {
        let target = ParsedBackendTarget::parse(backend_url)?;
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
        apply_forwarding_headers(
            headers,
            None,
            probe.client_ip,
            probe.client_encrypted,
            &probe.host,
        );

        let limits = &probe.limits;
        let mut conn = self
            .pool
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
}

impl RequestHandler for ReverseProxy {
    fn handle<'a>(
        &'a self,
        req: Request<ReqBody>,
        ctx: RequestContext,
    ) -> Pin<Box<dyn Future<Output = Response<RespBody>> + Send + 'a>> {
        Box::pin(self.forward(req, ctx))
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
    abort_signal: Option<&BodyAbortSignal>,
) -> Result<Response<hyper::body::Incoming>, SendOutcomeError> {
    conn.budget.activate(read_timeout_ms, write_timeout_ms);
    let budget = Arc::clone(&conn.budget);

    let Some(sender) = conn.sender_mut() else {
        return Err(SendOutcomeError::Proxy(ProxyError::ConnectTimeout));
    };

    let send_fut = sender.send_request(req);

    let raw_result = match (read_timeout, abort_signal) {
        (Some(timeout), Some(signal)) => {
            tokio::select! {
                biased;
                reason = signal.wait() => return Err(SendOutcomeError::BodyAborted(reason)),
                timed = tokio::time::timeout(timeout, send_fut) => match timed {
                    Ok(res) => res,
                    Err(_) => return Err(SendOutcomeError::Proxy(ProxyError::ReadTimeout)),
                }
            }
        }
        (None, Some(signal)) => {
            tokio::select! {
                biased;
                reason = signal.wait() => return Err(SendOutcomeError::BodyAborted(reason)),
                res = send_fut => res,
            }
        }
        (Some(timeout), None) => match tokio::time::timeout(timeout, send_fut).await {
            Ok(res) => res,
            Err(_) => return Err(SendOutcomeError::Proxy(ProxyError::ReadTimeout)),
        },
        (None, None) => send_fut.await,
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

/// Ignores incoming `X-Forwarded-For` if the client listed it in `Connection` (RFC 9110 §7.6.1 smuggling defense).
pub(crate) fn collect_untrusted_free_xff(headers: &HeaderMap) -> Option<String> {
    if headers_contain_token(headers, &CONNECTION, "x-forwarded-for") {
        return None;
    }

    let mut joined = String::new();
    for val in headers.get_all(&X_FORWARDED_FOR) {
        if let Ok(s) = val.to_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                if !joined.is_empty() {
                    joined.push_str(", ");
                }
                joined.push_str(trimmed);
            }
        }
    }

    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

pub(crate) fn apply_forwarding_headers(
    headers: &mut HeaderMap,
    prior_xff: Option<&str>,
    client_ip: IpAddr,
    is_encrypted: bool,
    client_host: &str,
) {
    let ip_str = client_ip.to_string();
    let xff_value = match prior_xff {
        Some(existing) if !existing.is_empty() => format!("{existing}, {ip_str}"),
        _ => ip_str.clone(),
    };

    if let Ok(hv) = HeaderValue::from_str(&xff_value) {
        headers.insert(X_FORWARDED_FOR, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&ip_str) {
        headers.insert(X_REAL_IP, hv);
    }
    headers.insert(
        X_FORWARDED_PROTO,
        HeaderValue::from_static(if is_encrypted { "https" } else { "http" }),
    );
    if let Ok(hv) = HeaderValue::from_str(client_host) {
        headers.insert(X_FORWARDED_HOST, hv);
    }
}

pub(crate) fn extract_client_host<'a, B>(
    req: &'a Request<B>,
    fallback_host: &'a str,
) -> Cow<'a, str> {
    if let Some(raw_host) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) {
        let trimmed = raw_host.trim();
        if !trimmed.is_empty() {
            return Cow::Borrowed(trimmed);
        }
    }
    if let Some(authority) = req.uri().authority() {
        return Cow::Borrowed(authority.as_str());
    }
    Cow::Borrowed(fallback_host)
}

pub(crate) fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    remove_connection_nominated_headers(headers, false);
    headers.remove(CONNECTION);
    headers.remove(&KEEP_ALIVE_HEADER);
    headers.remove(&PROXY_CONNECTION_HEADER);
    headers.remove(PROXY_AUTHENTICATE);
    headers.remove(PROXY_AUTHORIZATION);
    headers.remove(TE);
    headers.remove(TRAILER);
    headers.remove(TRANSFER_ENCODING);
    headers.remove(UPGRADE);
}

pub(crate) fn strip_hop_by_hop_headers_preserving_upgrade(headers: &mut HeaderMap) {
    remove_connection_nominated_headers(headers, true);
    headers.remove(&KEEP_ALIVE_HEADER);
    headers.remove(&PROXY_CONNECTION_HEADER);
    headers.remove(PROXY_AUTHENTICATE);
    headers.remove(PROXY_AUTHORIZATION);
    headers.remove(TE);
    headers.remove(TRAILER);
    headers.remove(TRANSFER_ENCODING);
}

fn remove_connection_nominated_headers(headers: &mut HeaderMap, preserve_upgrade: bool) {
    let mut nominated = Vec::new();
    for val in headers.get_all(CONNECTION) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for token in raw.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("host")
                || trimmed.eq_ignore_ascii_case("content-length")
                || (preserve_upgrade
                    && (trimmed.eq_ignore_ascii_case("upgrade")
                        || trimmed.to_ascii_lowercase().starts_with("sec-websocket-")))
            {
                continue;
            }
            if let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) {
                nominated.push(name);
            }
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

fn bad_gateway_response() -> Response<RespBody> {
    mark_rejected(
        plain_status_response(StatusCode::BAD_GATEWAY, "Bad Gateway\n"),
        RayId::generate(),
    )
}

pub(crate) fn map_proxy_error_response(err: &ProxyError) -> Response<RespBody> {
    let resp = match err {
        ProxyError::ConnectTimeout | ProxyError::ReadTimeout | ProxyError::WriteTimeout => {
            plain_status_response(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout\n")
        }
        ProxyError::InvalidBackendUrl { .. }
        | ProxyError::UnsupportedBackendScheme { .. }
        | ProxyError::MissingBackendAuthority { .. }
        | ProxyError::InvalidTargetUri { .. }
        | ProxyError::InvalidTlsServerName { .. }
        | ProxyError::UpstreamTlsConfig(_)
        | ProxyError::ConnectIo(_)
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

    #[test]
    fn connection_nominated_xff_smuggling_is_neutralized() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("victim.example.com"));
        headers.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, x-forwarded-for, x-secret-hop"),
        );
        headers.insert(X_FORWARDED_FOR, HeaderValue::from_static("10.0.0.1"));
        headers.insert("x-secret-hop", HeaderValue::from_static("strip-me"));

        let prior_xff = collect_untrusted_free_xff(&headers);
        assert!(prior_xff.is_none());

        strip_hop_by_hop_headers(&mut headers);
        assert!(headers.get("x-secret-hop").is_none());
        assert_eq!(
            headers.get(HOST).and_then(|v| v.to_str().ok()),
            Some("victim.example.com")
        );

        let peer_ip: IpAddr = "198.51.100.77".parse().expect("ip");
        apply_forwarding_headers(
            &mut headers,
            prior_xff.as_deref(),
            peer_ip,
            true,
            "victim.example.com",
        );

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
