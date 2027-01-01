//! gRPC calls. Unlike other requests they stream in both directions at once and may be silent for
//! minutes, so nothing of them is read ahead, and one clock runs for both directions.

use super::pool::GrpcStream;
use super::websocket::{TUNNEL_RECHECK, TunnelCheck};
use super::{
    BackendErrorKind, DEFAULT_SLOT_WAIT, ProxyError, ReverseProxy, apply_forwarding_headers,
    backend_failed, bad_gateway_response, busy_response, client_host_value, duration_from_ms,
    map_proxy_error_response, set_upstream_host, strip_hop_by_hop_headers,
    strip_request_hop_by_hop_headers,
};
use crate::config::{DomainConfig, DomainMode, GrpcConfig};
use crate::server::handler::{BodyError, ReqBody, RespBody, empty_response_body};
use crate::server::metadata::RequestContext;
use crate::waf::{WafDecision, WafVerdict};
use bytes::{Buf, Bytes};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use futures_util::task::AtomicWaker;
use http::header::{CONTENT_TYPE, HOST, HeaderName, HeaderValue, TE};
use http::uri::{Authority, Scheme};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::time::Instant;

pub(crate) const METHOD_RULE_ID: &str = "grpc:method";
pub(crate) const CALLS_RULE_ID: &str = "grpc:calls";
const GRPC_STATUS: HeaderName = HeaderName::from_static("grpc-status");
const GRPC_MESSAGE: HeaderName = HeaderName::from_static("grpc-message");

/// The status codes of gRPC that are answered here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Code {
    DeadlineExceeded = 4,
    PermissionDenied = 7,
    ResourceExhausted = 8,
    Unimplemented = 12,
    Internal = 13,
    Unavailable = 14,
    Unauthenticated = 16,
}

impl Code {
    fn of(status: StatusCode) -> (Self, &'static str) {
        match status.as_u16() {
            401 => (Self::Unauthenticated, "sign in first"),
            404 => (Self::Unimplemented, "no such service here"),
            408 | 504 => (Self::DeadlineExceeded, "the backend did not answer in time"),
            413 | 429 => (Self::ResourceExhausted, "too many or too large requests"),
            502 | 503 => (Self::Unavailable, "the backend is not available"),
            400..=499 => (Self::PermissionDenied, "refused by the protection"),
            _ => (Self::Internal, "the request failed"),
        }
    }

    fn write(self, message: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::with_capacity(2);
        headers.insert(GRPC_STATUS, HeaderValue::from(self as u16));
        headers.insert(GRPC_MESSAGE, HeaderValue::from_static(message));
        headers
    }
}

/// Servers differ in which of several types they read and whether its case matters, so any will do.
fn names_grpc(headers: &HeaderMap) -> bool {
    const GRPC: &[u8] = b"application/grpc";
    headers.get_all(CONTENT_TYPE).iter().any(|value| {
        value
            .as_bytes()
            .split_at_checked(GRPC.len())
            .is_some_and(|(kind, rest)| {
                kind.eq_ignore_ascii_case(GRPC)
                    && matches!(rest.first(), None | Some(b'+' | b';' | b' ' | b'\t'))
            })
    })
}

/// Whether the request is a gRPC call to a domain that takes them. gRPC-Web is not: it is made to
/// pass proxies as plain HTTP.
pub(crate) fn is_call<B>(req: &Request<B>, domain: &DomainConfig) -> bool {
    domain.grpc.enabled
        && matches!(domain.mode, DomainMode::Proxy(_))
        && *req.method() == Method::POST
        && matches!(req.version(), Version::HTTP_2 | Version::HTTP_3)
        && names_grpc(req.headers())
}

/// A call to a method the administrator named, which no browser makes.
pub(crate) fn is_known_call<B>(req: &Request<B>, domain: &DomainConfig) -> bool {
    is_call(req, domain) && domain.grpc.names(req.uri().path())
}

/// A request for a method that is not listed. One that only looks like a call, over HTTP/1.1 for
/// example, counts as well: the ordinary proxy would hand it to a backend that takes it for one.
pub(crate) fn is_unlisted<B>(req: &Request<B>, domain: &DomainConfig) -> bool {
    domain.grpc.enabled
        && !domain.grpc.methods.is_empty()
        && matches!(domain.mode, DomainMode::Proxy(_))
        && names_grpc(req.headers())
        && !domain.grpc.names(req.uri().path())
}

/// Turns a refusal into one a gRPC client understands: HTTP 200 with the reason in `grpc-status`.
pub(crate) fn as_grpc_error(response: &Response<RespBody>) -> Response<RespBody> {
    let (code, message) = Code::of(response.status());
    let mut answer = Response::new(empty_response_body());
    *answer.headers_mut() = code.write(message);
    answer
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    answer
}

type Refused = Box<(Response<RespBody>, WafDecision)>;

fn refuse(rule: &'static str, status: StatusCode) -> Refused {
    let response = super::plain_status_response(status, "Refused\n");
    Box::new((
        response,
        WafDecision::new(rule, WafVerdict::Drop { status }),
    ))
}

static CALLS: LazyLock<DashMap<(u64, IpAddr), u32>> = LazyLock::new(DashMap::new);

/// One open call of a client.
pub(crate) struct OpenCall((u64, IpAddr));

impl Drop for OpenCall {
    fn drop(&mut self) {
        if let Entry::Occupied(mut held) = CALLS.entry(self.0) {
            if *held.get() <= 1 {
                held.remove();
            } else {
                *held.get_mut() -= 1;
            }
        }
    }
}

/// Checks a request against the domain's gRPC settings. `None` if it is not a call.
///
/// # Errors
/// A method that is not listed, or more open calls than one client gets.
pub(crate) fn admit(
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    domain: &DomainConfig,
) -> Result<Option<OpenCall>, Refused> {
    if is_unlisted(req, domain) {
        return Err(refuse(METHOD_RULE_ID, StatusCode::NOT_FOUND));
    }
    if !is_call(req, domain) {
        return Ok(None);
    }
    let key = (
        crate::adaptive::hash(domain.domain.as_bytes()),
        crate::net::client_bucket(ctx.client_ip()),
    );
    let mut held = CALLS.entry(key).or_insert(0);
    if *held >= domain.grpc.max_calls_per_client {
        drop(held);
        return Err(refuse(CALLS_RULE_ID, StatusCode::TOO_MANY_REQUESTS));
    }
    *held += 1;
    drop(held);
    Ok(Some(OpenCall(key)))
}

/// Shared by the two directions of a call.
struct Clock {
    started: Instant,
    idle: Duration,
    last_ms: AtomicU64,
    too_large: AtomicBool,
    /// The upload broke off on the client's side, which says nothing about the backend.
    client_failed: AtomicBool,
    over: AtomicBool,
    upload: AtomicWaker,
}

impl Clock {
    fn new(idle: Duration) -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            idle,
            last_ms: AtomicU64::new(0),
            too_large: AtomicBool::new(false),
            client_failed: AtomicBool::new(false),
            over: AtomicBool::new(false),
            upload: AtomicWaker::new(),
        })
    }

    fn touch(&self) {
        let now = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.fetch_max(now, Ordering::Relaxed);
    }

    fn ends(&self) -> Instant {
        self.started + Duration::from_millis(self.last_ms.load(Ordering::Relaxed)) + self.idle
    }
}

/// Why a call is cut short.
#[derive(Debug, Clone, Copy)]
enum Cut {
    Idle,
    Revoked,
}

type Watch = Pin<Box<dyn Future<Output = Cut> + Send + Sync>>;

/// Runs until the call was silent for too long or its client may no longer have it.
async fn watch(clock: Arc<Clock>, still_allowed: Option<TunnelCheck>) -> Cut {
    let mut check_at = Instant::now() + TUNNEL_RECHECK;
    loop {
        let now = Instant::now();
        let ends = clock.ends();
        if ends <= now {
            return Cut::Idle;
        }
        let mut next = ends;
        if let Some(still_allowed) = &still_allowed {
            if check_at <= now {
                if !(still_allowed.0)() {
                    return Cut::Revoked;
                }
                check_at = now + TUNNEL_RECHECK;
            }
            next = ends.min(check_at);
        }
        tokio::time::sleep_until(next).await;
    }
}

/// Ends the upload when dropped. Without it a client that leaves its side open would keep the
/// backend's stream after the call is over.
struct EndsUpload(Arc<Clock>);

impl Drop for EndsUpload {
    fn drop(&mut self) {
        self.0.over.store(true, Ordering::Release);
        self.0.upload.wake();
    }
}

/// What a call occupies for as long as either of its directions is open.
struct Held {
    stream: GrpcStream,
    _open: OpenCall,
}

/// Follows the length-prefixed messages of a call across however the bytes arrive.
#[derive(Debug)]
struct Messages {
    max: u32,
    header: [u8; 5],
    filled: usize,
    left: u32,
}

impl Messages {
    const fn new(max: u32) -> Self {
        Self {
            max,
            header: [0; 5],
            filled: 0,
            left: 0,
        }
    }

    /// `false` once a message announces more than it may hold.
    fn follow(&mut self, mut data: &[u8]) -> bool {
        while !data.is_empty() {
            if self.left > 0 {
                let part = data.len().min(self.left as usize);
                #[allow(clippy::cast_possible_truncation)]
                let taken = part as u32;
                self.left -= taken;
                data.advance(part);
                continue;
            }
            self.header[self.filled] = data[0];
            self.filled += 1;
            data.advance(1);
            if self.filled == self.header.len() {
                self.filled = 0;
                let [_, a, b, c, d] = self.header;
                self.left = u32::from_be_bytes([a, b, c, d]);
                if self.left > self.max {
                    return false;
                }
            }
        }
        true
    }
}

/// What the client sends.
struct Upload {
    inner: ReqBody,
    messages: Messages,
    clock: Arc<Clock>,
    _held: Arc<Held>,
}

impl Body for Upload {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        self.clock.upload.register(cx.waker());
        if self.clock.over.load(Ordering::Acquire) {
            // An error resets the stream; a plain end would pass for a complete request.
            return Poll::Ready(Some(Err(BodyError::ClientReadTimeout)));
        }
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                self.clock.touch();
                if let Some(data) = frame.data_ref()
                    && !self.messages.follow(data)
                {
                    self.clock.too_large.store(true, Ordering::Release);
                    return Poll::Ready(Some(Err(BodyError::PayloadTooLarge)));
                }
            }
            Poll::Ready(Some(Err(_))) => self.clock.client_failed.store(true, Ordering::Release),
            _ => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// What the backend answers. A call that is cut short ends with a gRPC status, not in the middle.
struct Download<G> {
    inner: hyper::body::Incoming,
    clock: Arc<Clock>,
    watch: Watch,
    ended: bool,
    /// Gives back the stream, the backend slot and the client's share.
    guard: Option<G>,
}

impl<G: Send + Unpin> Download<G> {
    fn cut(&mut self, code: Code, message: &'static str) -> Frame<Bytes> {
        self.ended = true;
        self.guard = None;
        Frame::trailers(code.write(message))
    }

    fn cut_for(&mut self, cut: Cut) -> Frame<Bytes> {
        match cut {
            Cut::Idle => self.cut(Code::DeadlineExceeded, "nothing was sent for too long"),
            Cut::Revoked => self.cut(Code::Unavailable, "the call may not go on"),
        }
    }
}

impl<G: Send + Unpin> Body for Download<G> {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let this = &mut *self;
        if this.ended {
            return Poll::Ready(None);
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.clock.touch();
                // A backend that never pauses must not keep a client that may no longer be here.
                match this.watch.as_mut().poll(cx) {
                    Poll::Ready(cut) => Poll::Ready(Some(Ok(this.cut_for(cut)))),
                    Poll::Pending => Poll::Ready(Some(Ok(frame))),
                }
            }
            Poll::Ready(None) => {
                this.ended = true;
                this.guard = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                tracing::debug!(%err, "A gRPC call broke off");
                let cut = if this.clock.too_large.load(Ordering::Acquire) {
                    this.cut(Code::ResourceExhausted, "a message is too large")
                } else {
                    this.cut(Code::Unavailable, "the backend ended the call")
                };
                Poll::Ready(Some(Ok(cut)))
            }
            Poll::Pending => {
                let cut = ready!(this.watch.as_mut().poll(cx));
                Poll::Ready(Some(Ok(this.cut_for(cut))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.ended || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// gRPC servers check `:scheme` and `:authority`.
fn shape(parts: &mut http::request::Parts, encrypted: bool) {
    parts.version = Version::HTTP_2;
    let authority = parts
        .headers
        .remove(HOST)
        .and_then(|host| Authority::try_from(host.as_bytes()).ok());
    let mut uri = std::mem::take(&mut parts.uri).into_parts();
    uri.scheme = Some(if encrypted {
        Scheme::HTTPS
    } else {
        Scheme::HTTP
    });
    uri.authority = Some(authority.unwrap_or_else(|| Authority::from_static("localhost")));
    if let Ok(uri) = Uri::from_parts(uri) {
        parts.uri = uri;
    }
    parts
        .headers
        .insert(TE, HeaderValue::from_static("trailers"));
}

impl ReverseProxy {
    /// Passes a call [`admit`] let through on to the backend.
    pub(crate) async fn forward_call(
        &self,
        mut req: Request<ReqBody>,
        ctx: &RequestContext,
        open: OpenCall,
    ) -> Response<RespBody> {
        let Some((domain, runtime)) = ctx.domain().zip(ctx.domain_runtime()) else {
            return bad_gateway_response();
        };
        let DomainMode::Proxy(proxy) = &domain.mode else {
            return bad_gateway_response();
        };
        let stats = runtime.metrics(domain);
        let routing = match self.routing(domain, proxy, runtime) {
            Ok(routing) => routing,
            Err(err) => return backend_failed(stats, &err),
        };
        // A stripped prefix would change the name of the method, so routes only choose a backend.
        let group = routing.pick(&crate::waf::normalized_path(req.uri())).group;
        self.upstreams
            .check_health(group, &self.pool, ctx.host(), &domain.limits);
        let client = ctx.client_ip();
        let Some(mut member) = group.pick(client, None) else {
            stats.backend_error(BackendErrorKind::Unavailable);
            return bad_gateway_response();
        };
        let Some(mut share) = group.admit_client(client) else {
            stats.backend_error(BackendErrorKind::ClientLimit);
            return busy_response();
        };

        let GrpcConfig {
            max_message_bytes,
            idle_timeout_secs,
            ..
        } = domain.grpc;
        let clock = Clock::new(Duration::from_secs(idle_timeout_secs));
        let client_host = client_host_value(&req, ctx.host());
        let still_allowed = req.extensions_mut().remove::<TunnelCheck>();
        let (mut parts, body) = req.into_parts();
        let client_uri = parts.uri.clone();
        strip_request_hop_by_hop_headers(&mut parts.headers, false, domain);
        set_upstream_host(&mut parts.headers, client_host.as_ref());
        apply_forwarding_headers(
            &mut parts.headers,
            ctx.client(),
            ctx.connection().is_encrypted(),
            client_host,
            &proxy.pass_client_headers,
        );
        crate::edge::rewrite_request(&mut parts);

        let connect_timeout = duration_from_ms(domain.limits.connect_timeout_ms);
        let mut failed_over = false;
        let (stream, slot) = loop {
            let backend = group.member(member);
            let slot = match share
                .acquire(member, connect_timeout.unwrap_or(DEFAULT_SLOT_WAIT))
                .await
            {
                Ok(slot) => slot,
                Err(_) => {
                    stats.backend_error(BackendErrorKind::Saturated);
                    return busy_response();
                }
            };
            let connections = backend.connections(&self.pool);
            match self.pool.grpc_stream(connections, connect_timeout).await {
                Ok(stream) => break (stream, slot),
                Err(err) => {
                    group.report(member, false);
                    stats.backend_error(BackendErrorKind::of(&err));
                    // Nothing was sent yet, so any call may go to another backend.
                    let next = group.pick(client, Some(member)).filter(|_| !failed_over);
                    let Some(next) = next else {
                        return map_proxy_error_response(&err);
                    };
                    failed_over = true;
                    member = next;
                    share = slot.release();
                }
            }
        };
        parts.uri = match group
            .member(member)
            .target
            .build_origin_form_uri(&client_uri)
        {
            Ok(uri) => uri,
            Err(err) => return backend_failed(stats, &err),
        };
        shape(&mut parts, stream.is_encrypted());
        let held = Arc::new(Held {
            stream,
            _open: open,
        });
        let ends_upload = EndsUpload(Arc::clone(&clock));
        let upload = Upload {
            inner: body,
            messages: Messages::new(max_message_bytes),
            clock: Arc::clone(&clock),
            _held: Arc::clone(&held),
        };

        let started = std::time::Instant::now();
        let mut watch: Watch = Box::pin(watch(Arc::clone(&clock), still_allowed));
        let sent = tokio::select! {
            sent = held.stream.send(Request::from_parts(parts, upload.boxed())) => {
                sent.map_err(ProxyError::UpstreamHttp)
            }
            cut = &mut watch => {
                if matches!(cut, Cut::Revoked) {
                    return busy_response();
                }
                // A backend that vanished without a word would hold every later call as well.
                held.stream.discard();
                // Silence is no proof of that: a stream may have nothing to say, and a client may
                // hold back what the backend waits for.
                return backend_failed(stats, &ProxyError::ReadTimeout);
            }
        };
        let response = match sent {
            Ok(response) => response,
            Err(_) if clock.too_large.load(Ordering::Acquire) => {
                return crate::error_pages::mark_rejected(
                    super::plain_status_response(StatusCode::PAYLOAD_TOO_LARGE, "Too large\n"),
                    crate::error_pages::RayId::generate(),
                );
            }
            Err(_) if clock.client_failed.load(Ordering::Acquire) => {
                return crate::error_pages::mark_rejected(
                    super::plain_status_response(
                        StatusCode::BAD_REQUEST,
                        "Client request stream error\n",
                    ),
                    crate::error_pages::RayId::generate(),
                );
            }
            Err(err) => {
                group.report(member, false);
                return backend_failed(stats, &err);
            }
        };
        stats.observe_backend(started.elapsed());
        let healthy = !response.status().is_server_error();
        if !healthy {
            stats.backend_error(BackendErrorKind::ServerError);
        }
        group.report(member, healthy);

        let (mut parts, inner) = response.into_parts();
        strip_hop_by_hop_headers(&mut parts.headers);
        parts.version = Version::HTTP_11;
        let body = if inner.is_end_stream() {
            empty_response_body()
        } else {
            clock.touch();
            Download {
                inner,
                watch,
                clock,
                ended: false,
                guard: Some((ends_upload, held, slot)),
            }
            .boxed()
        };
        Response::from_parts(parts, body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(length: u32) -> Vec<u8> {
        let mut bytes = vec![0];
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.resize(5 + length as usize, 7);
        bytes
    }

    #[test]
    fn messages_are_measured_however_they_are_split() {
        let mut call = message(10);
        call.extend(message(0));
        call.extend(message(16));
        for step in 1..call.len() {
            let mut messages = Messages::new(16);
            assert!(
                call.chunks(step).all(|part| messages.follow(part)),
                "{step}"
            );
            assert_eq!((messages.left, messages.filled), (0, 0));
            assert!(!messages.follow(&message(17)));
        }
    }

    #[test]
    fn only_grpc_itself_counts_as_a_call() {
        let named = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, value.parse().expect("a value"));
            names_grpc(&headers)
        };
        assert!(named("application/grpc") && named("application/grpc+proto"));
        assert!(named("Application/gRPC;charset=utf-8"));
        assert!(!named("application/grpc-web+proto") && !named("application/json"));
        let mut headers = HeaderMap::new();
        headers.append(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        headers.append(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
        assert!(names_grpc(&headers));
    }

    #[test]
    fn methods_are_named_whole() {
        let config = GrpcConfig {
            methods: vec!["shop.v1.Orders".into(), "shop.v1.Users/Get".into()],
            ..GrpcConfig::default()
        };
        assert_eq!(config.validate("d"), Ok(()));
        assert!(config.names("/shop.v1.Orders/Create") && config.names("/shop.v1.Users/Get"));
        for other in [
            "/shop.v1.Users/Delete",
            "/shop.v1.Order/Get",
            "/shop.v1.Users/Get/x",
            "/shop.v1.Orders/../shop.v1.Users/Delete",
            "/",
            "x",
        ] {
            assert!(!config.names(other), "{other}");
        }
        for bad in ["", "/shop.v1.Orders", "a b", "a/b/c"] {
            let config = GrpcConfig {
                methods: vec![bad.into()],
                ..GrpcConfig::default()
            };
            assert!(config.validate("d").is_err(), "{bad}");
        }
    }
}
