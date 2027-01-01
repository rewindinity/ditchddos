use super::h3_limit::{LimitedConnection, LimitedRecv};
use crate::config::{ConfigEngine, DitchConfig, QuicLimits};
use crate::metrics::{KeyExchange, Protocol, metrics};
use crate::server::connection::{MAX_SEND_PIECE, PaceMeter, SendLimits};
use crate::server::handler::{BodyError, ReqBody, dispatch_request};
use crate::server::limits::{HandshakeGuard, Pressure};
use crate::server::metadata::ConnectionMetadata;
use crate::server::tcp::{Listening, wait_for_shutdown};
use crate::tls::{NegotiatedAlpn, QuicHandshakeMetadata};
use bytes::{Buf, Bytes};
use h3::server::RequestStream;
use http::header::{CONNECTION, HeaderName, TRANSFER_ENCODING, UPGRADE};
use http::{Request, Response, Version};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use quinn::VarInt;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{debug, trace};

const KEEP_ALIVE_HEADER: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION_HEADER: HeaderName = HeaderName::from_static("proxy-connection");

const MIN_UNI_STREAMS: u32 = 3;
const H3_EXCESSIVE_LOAD: u32 = 0x107;

/// What a client may have sent on one connection that nothing has read yet. h3 never reads the
/// QPACK streams, so without this each of them could hold a whole stream window. One stream keeps
/// quinn's own 1.25 MB, and twice HTTP/2's window fits two such uploads.
const RECEIVE_WINDOW: u32 = 2 * 1024 * 1024;
/// What one connection may hold for a client until it is acknowledged, so also the most one round
/// trip carries: a large download at 100 ms measured 226 Mbit/s. Linux lets a TCP socket's send
/// buffer grow as far.
const SEND_WINDOW: u64 = 4 * 1024 * 1024;

/// Bounds the memory one connection can take; quinn's receive window is unlimited by default.
/// HTTP/3 has no use for datagrams here, and nothing would ever read them.
pub(crate) fn bound_memory(transport: &mut quinn::TransportConfig) {
    transport
        .receive_window(VarInt::from_u32(RECEIVE_WINDOW))
        .send_window(SEND_WINDOW)
        .datagram_receive_buffer_size(None);
}

/// How long the last frames to a client that takes nothing may hold up a close.
const GRACEFUL_CLOSE: Duration = Duration::from_secs(1);

/// The requests in flight on one connection and when the last one ended.
struct Requests {
    opened: Instant,
    in_flight: AtomicUsize,
    /// Milliseconds after `opened`.
    last_ended: AtomicU64,
}

impl Requests {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            opened: Instant::now(),
            in_flight: AtomicUsize::new(0),
            last_ended: AtomicU64::new(0),
        })
    }

    fn begin(self: &Arc<Self>) -> InFlight {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        InFlight(Arc::clone(self))
    }

    /// Since when no request has been in flight, or `None` while one is.
    fn idle_since(&self) -> Option<Instant> {
        (self.in_flight.load(Ordering::Acquire) == 0)
            .then(|| self.opened + Duration::from_millis(self.last_ended.load(Ordering::Acquire)))
    }
}

struct InFlight(Arc<Requests>);

impl Drop for InFlight {
    fn drop(&mut self) {
        // At least 1: 0 means that no request has ended.
        let ended = u64::try_from(self.0.opened.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        self.0.last_ended.fetch_max(ended, Ordering::AcqRel);
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Resolves once the connection has had no request in flight for `limit`, or for half of it while
/// open connections are near the budget. A response ends for us when quinn has taken it, so a
/// client still receiving one is given until no part of it has been sent for a quarter of `limit`.
async fn idle_too_long(
    connection: quinn::Connection,
    requests: Arc<Requests>,
    pressure: Arc<Pressure>,
    limit: Duration,
) {
    if limit.is_zero() {
        return std::future::pending().await;
    }
    let mut sent = None;
    loop {
        let Some(since) = requests.idle_since() else {
            sent = None;
            tokio::time::sleep(limit / 2).await;
            continue;
        };
        let allowed = if pressure.is_on() { limit / 2 } else { limit };
        if since.elapsed() < allowed {
            // Woken halfway too, to notice pressure that has begun since.
            let half = since + limit / 2;
            let next = if half > Instant::now() {
                half
            } else {
                since + allowed
            };
            sent = None;
            tokio::time::sleep_until(next).await;
            continue;
        }
        let now_sent = connection.stats().frame_tx.stream;
        if since == requests.opened || sent == Some(now_sent) {
            return;
        }
        sent = Some(now_sent);
        tokio::time::sleep(limit / 4).await;
    }
}

/// `MAX_STREAMS` can only grow, so the handshake offers the lowest count any domain allows and
/// [`serve_quic_connection`] raises it once SNI names the domain.
fn initial_bidi_streams(config: &DitchConfig) -> u32 {
    config
        .domains
        .iter()
        .filter_map(|domain| domain.limits.max_concurrent_streams)
        .fold(config.listeners.quic.max_concurrent_bidi_streams, u32::min)
}

fn bidi_streams_for(engine: &ConfigEngine, config: &Arc<DitchConfig>, sni: Option<&str>) -> u32 {
    sni.and_then(|sni| engine.find_domain(config, sni))
        .and_then(|domain| domain.limits.max_concurrent_streams)
        .unwrap_or(config.listeners.quic.max_concurrent_bidi_streams)
}

fn transport_config(limits: &QuicLimits, bidi_streams: u32) -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    bound_memory(&mut transport);
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(bidi_streams))
        .max_concurrent_uni_streams(VarInt::from_u32(
            limits.max_concurrent_uni_streams.max(MIN_UNI_STREAMS),
        ))
        .max_idle_timeout(
            (limits.idle_timeout_secs > 0)
                .then(|| {
                    Duration::from_secs(limits.idle_timeout_secs)
                        .try_into()
                        .ok()
                })
                .flatten(),
        );
    Arc::new(transport)
}

#[must_use]
pub(crate) fn server_config(
    mut base: quinn::ServerConfig,
    config: &DitchConfig,
) -> quinn::ServerConfig {
    base.transport_config(transport_config(
        &config.listeners.quic,
        initial_bidi_streams(config),
    ));
    base
}

pub(crate) async fn run_h3_udp_listener(
    endpoint: quinn::Endpoint,
    base_config: quinn::ServerConfig,
    shared: Arc<Listening>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let local_fallback = endpoint.local_addr().ok();
    let mut config_changes = shared.config_engine.subscribe();
    let transport = |config: &DitchConfig| (config.listeners.quic, initial_bidi_streams(config));
    let mut applied = transport(&shared.config_engine.load());

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                debug!("Shutting down HTTP/3 QUIC UDP listener");
                endpoint.close(0u32.into(), b"server shutting down");
                break;
            }
            Ok(()) = config_changes.changed() => {
                let config = shared.config_engine.snapshot();
                let wanted = transport(&config);
                if wanted != applied {
                    endpoint.set_server_config(Some(server_config(base_config.clone(), &config)));
                    applied = wanted;
                }
            }
            maybe_incoming = endpoint.accept() => {
                let Some(incoming) = maybe_incoming else {
                    break;
                };

                let peer_addr = crate::net::canonical(incoming.remote_address());
                let config = shared.config_engine.snapshot();
                let limits = &config.listeners;
                let trusted = shared.resolver.is_trusted(&config, peer_addr.ip());
                if shared.limiter.quic_is_full(limits)
                    || (!trusted && !shared.limiter.has_room(peer_addr.ip(), limits))
                {
                    trace!(%peer_addr, "Refusing a QUIC connection over the connection limits");
                    incoming.refuse();
                    continue;
                }
                let threshold = limits.quic.retry_above_handshakes;
                if threshold > 0 && shared.limiter.handshakes() >= threshold && incoming.may_retry() {
                    let _ = incoming.retry();
                    continue;
                }

                drop(config);
                let handshake = shared.limiter.begin_handshake();
                let local_addr = local_fallback.unwrap_or(peer_addr);
                let shared = shared.clone();
                let mut conn_shutdown = shutdown_rx.clone();

                tokio::spawn(async move {
                    serve_quic_connection(
                        incoming,
                        handshake,
                        peer_addr,
                        local_addr,
                        shared,
                        &mut conn_shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

async fn serve_quic_connection(
    incoming: quinn::Incoming,
    handshake: HandshakeGuard,
    peer_addr: std::net::SocketAddr,
    local_addr: std::net::SocketAddr,
    shared: Arc<Listening>,
    conn_shutdown: &mut watch::Receiver<bool>,
) {
    let quic_conn = match tokio::time::timeout(shared.handshake_timeout, incoming).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => {
            debug!(%peer_addr, error = %err, "QUIC TLS 1.3 handshake failed or rejected");
            return;
        }
        Err(_) => {
            debug!(%peer_addr, "QUIC TLS 1.3 handshake timed out");
            return;
        }
    };
    drop(handshake);

    let config = shared.config_engine.snapshot();
    let mut slot = match shared.limiter.admit_quic(
        peer_addr.ip(),
        &config.listeners,
        shared.resolver.is_trusted(&config, peer_addr.ip()),
    ) {
        Ok(slot) => slot,
        Err(refusal) => {
            trace!(%peer_addr, ?refusal, "Closing a QUIC connection over the connection limits");
            quic_conn.close(VarInt::from_u32(H3_EXCESSIVE_LOAD), b"too many connections");
            return;
        }
    };

    let _open = metrics().open_connection(Protocol::Http3);

    let (sni, alpn, ja4, key_exchange) = match quic_conn
        .handshake_data()
        .and_then(|any| any.downcast::<QuicHandshakeMetadata>().ok())
    {
        Some(meta) => {
            let key_exchange = meta.key_exchange.map(KeyExchange::from_group);
            if let Some(key_exchange) = key_exchange {
                metrics().tls_handshake(true, key_exchange);
            }
            (
                meta.server_name,
                meta.protocol.as_deref().map(NegotiatedAlpn::from_bytes),
                meta.ja4,
                key_exchange,
            )
        }
        None => (None, Some(NegotiatedAlpn::Http3), None, None),
    };

    let head_limit = config.listeners.http2.max_header_list_size;
    let idle_limit = Duration::from_secs(config.listeners.http2.idle_timeout_secs);
    let streams = bidi_streams_for(&shared.config_engine, &config, sni.as_deref());
    if streams > initial_bidi_streams(&config) {
        quic_conn.set_max_concurrent_bi_streams(VarInt::from_u32(streams));
    }
    drop(config);

    let conn_meta = Arc::new(
        ConnectionMetadata::quic(peer_addr, local_addr, sni, alpn, ja4)
            .with_key_exchange(key_exchange),
    );
    let handshake_domain = conn_meta.sni().and_then(|sni| {
        let config = shared.config_engine.load();
        shared
            .config_engine
            .find_domain(&config, &crate::config::normalize_domain(sni))
            .map(|domain| domain.domain.clone())
    });
    let live_guard = crate::server::live::registry().open(
        &conn_meta,
        handshake_domain,
        crate::server::live::Counters::Quic(quic_conn.clone()),
    );
    let live = live_guard.connection();
    slot.hold(live_guard);

    // The same head limit as HTTP/2: decoded by h3 itself, and on the encoded frame, with room
    // for QPACK's overhead, before h3 buffers it.
    let limited = LimitedConnection::new(quic_conn.clone(), u64::from(head_limit) * 2);
    let mut builder = h3::server::builder();
    builder.max_field_section_size(u64::from(head_limit));
    // h3 opens its own streams first, which waits for as long as the client allows it none.
    let built = tokio::time::timeout(shared.handshake_timeout, builder.build(limited)).await;
    let mut h3_conn: h3::server::Connection<LimitedConnection, Bytes> = match built {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => {
            debug!(%peer_addr, error = ?err, "Failed to initialize HTTP/3 connection");
            return;
        }
        Err(_) => {
            debug!(%peer_addr, "Timed out opening the HTTP/3 control streams");
            quic_conn.close(VarInt::from_u32(H3_EXCESSIVE_LOAD), b"no streams allowed");
            return;
        }
    };

    let requests = Requests::new();
    let idle = idle_too_long(
        quic_conn,
        Arc::clone(&requests),
        slot.pressure(),
        idle_limit,
    );
    tokio::pin!(idle);

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(conn_shutdown) => {
                let _ = tokio::time::timeout(GRACEFUL_CLOSE, h3_conn.shutdown(0)).await;
                break;
            }
            () = &mut idle => {
                trace!(%peer_addr, "Closing an idle HTTP/3 connection");
                let _ = tokio::time::timeout(GRACEFUL_CLOSE, h3_conn.shutdown(0)).await;
                break;
            }
            accepted = h3_conn.accept() => {
                match accepted {
                    Ok(Some(resolver)) => {
                        let meta = Arc::clone(&conn_meta);
                        let shared = shared.clone();
                        let live = Arc::clone(&live);
                        let in_flight = requests.begin();

                        tokio::spawn(async move {
                            let _in_flight = in_flight;
                            if let Err(err) = handle_h3_request(resolver, meta, live, shared).await {
                                trace!(%peer_addr, error = ?err, "HTTP/3 request stream ended with error");
                            }
                        });
                    }
                    Ok(None) => break,
                    Err(err) => {
                        trace!(%peer_addr, error = ?err, "HTTP/3 connection accept loop ended");
                        break;
                    }
                }
            }
        }
    }
}

async fn handle_h3_request(
    resolver: h3::server::RequestResolver<LimitedConnection, Bytes>,
    conn_meta: Arc<ConnectionMetadata>,
    live: Arc<crate::server::live::LiveConnection>,
    shared: Arc<Listening>,
) -> Result<(), h3::error::StreamError> {
    let _request = live.begin_quic_request();
    let header_timeout = Duration::from_secs(
        shared
            .config_engine
            .load()
            .listeners
            .http1
            .header_read_timeout_secs
            .max(1),
    );
    // Dropping the resolver resets the stream.
    let Ok(resolved) = tokio::time::timeout(header_timeout, resolver.resolve_request()).await
    else {
        trace!("Dropping an HTTP/3 stream whose request head did not arrive in time");
        return Ok(());
    };
    let (req_head, stream) = resolved?;
    let (mut send_stream, recv_stream) = stream.split();

    let (mut parts, ()) = req_head.into_parts();
    parts.version = Version::HTTP_3;

    let body: ReqBody = H3RecvBody::new(recv_stream).boxed();
    let req = Request::from_parts(parts, body);

    let (response, limits) = dispatch_request(req, conn_meta, &live, &shared).await;

    let (mut resp_parts, resp_body) = response.into_parts();
    resp_parts.version = Version::HTTP_3;
    strip_forbidden_h3_headers(&mut resp_parts.headers);

    let send = send_response(&mut send_stream, resp_parts, resp_body, limits);
    let sent = match limits.lifetime {
        Some(lifetime) => tokio::time::timeout(lifetime, send).await.ok(),
        None => Some(send.await),
    };
    match sent {
        Some(Ok(Sent::Whole)) => Ok(()),
        Some(Ok(Sent::BodyFailed)) => {
            send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            Ok(())
        }
        Some(Ok(Sent::Stalled)) | None => {
            trace!(
                "Resetting an HTTP/3 stream whose client stopped taking it or that ran too long"
            );
            send_stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            Ok(())
        }
        Some(Err(err)) => Err(err),
    }
}

enum Sent {
    Whole,
    BodyFailed,
    Stalled,
}

/// Each write may wait `stall` for the client's flow control, which a stream that is never read
/// would otherwise hold open with its backend connection.
async fn send_response(
    stream: &mut RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    parts: http::response::Parts,
    mut body: crate::server::handler::RespBody,
    limits: SendLimits,
) -> Result<Sent, h3::error::StreamError> {
    let stall = limits.stall;
    let mut meter = limits.pace.map(PaceMeter::new);
    let mut within_paced = async |piece: Bytes, stream: &mut RequestStream<_, Bytes>| {
        let (started, len) = (tokio::time::Instant::now(), piece.len() as u64);
        let written = within(stall, stream.send_data(piece)).await;
        let too_slow = matches!(written, Some(Ok(())))
            && meter
                .as_mut()
                .is_some_and(|meter| !meter.record(started, len));
        if too_slow { None } else { written }
    };
    async fn within<T>(
        stall: Option<Duration>,
        write: impl Future<Output = Result<T, h3::error::StreamError>>,
    ) -> Option<Result<T, h3::error::StreamError>> {
        match stall {
            Some(stall) => tokio::time::timeout(stall, write).await.ok(),
            None => Some(write.await),
        }
    }

    let Some(written) = within(stall, stream.send_response(Response::from_parts(parts, ()))).await
    else {
        return Ok(Sent::Stalled);
    };
    written?;

    while let Some(frame_res) = body.frame().await {
        let written = match frame_res {
            Ok(frame) => match frame.into_data() {
                Ok(data) if data.is_empty() => continue,
                Ok(mut data) => {
                    while data.len() > MAX_SEND_PIECE {
                        let piece = data.split_to(MAX_SEND_PIECE);
                        let Some(written) = within_paced(piece, stream).await else {
                            return Ok(Sent::Stalled);
                        };
                        written?;
                    }
                    within_paced(data, stream).await
                }
                Err(other_frame) => match other_frame.into_trailers() {
                    Ok(trailers) => within(stall, stream.send_trailers(trailers)).await,
                    Err(_) => continue,
                },
            },
            Err(err) => {
                debug!(error = %err, "Resetting HTTP/3 stream after upstream response body error");
                return Ok(Sent::BodyFailed);
            }
        };
        let Some(written) = written else {
            return Ok(Sent::Stalled);
        };
        written?;
    }

    match within(stall, stream.finish()).await {
        Some(finished) => finished.map(|()| Sent::Whole),
        None => Ok(Sent::Stalled),
    }
}

/// RFC 9114 §4.2 forbids connection-specific HTTP/1.x headers in HTTP/3.
fn strip_forbidden_h3_headers(headers: &mut http::HeaderMap) {
    headers.remove(CONNECTION);
    headers.remove(TRANSFER_ENCODING);
    headers.remove(UPGRADE);
    headers.remove(&KEEP_ALIVE_HEADER);
    headers.remove(&PROXY_CONNECTION_HEADER);
}

enum H3RecvPhase {
    Data,
    Trailers,
    Done,
}

struct H3RecvBody {
    recv: RequestStream<LimitedRecv, Bytes>,
    phase: H3RecvPhase,
}

impl H3RecvBody {
    const fn new(recv: RequestStream<LimitedRecv, Bytes>) -> Self {
        Self {
            recv,
            phase: H3RecvPhase::Data,
        }
    }
}

impl Body for H3RecvBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        loop {
            match self.phase {
                H3RecvPhase::Data => match self.recv.poll_recv_data(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(Some(mut chunk))) => {
                        let bytes = chunk.copy_to_bytes(chunk.remaining());
                        return Poll::Ready(Some(Ok(Frame::data(bytes))));
                    }
                    Poll::Ready(Ok(None)) => {
                        self.phase = H3RecvPhase::Trailers;
                    }
                    Poll::Ready(Err(err)) => {
                        self.phase = H3RecvPhase::Done;
                        return Poll::Ready(Some(Err(BodyError::H3(err))));
                    }
                },
                H3RecvPhase::Trailers => match self.recv.poll_recv_trailers(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(Some(trailers))) => {
                        self.phase = H3RecvPhase::Done;
                        return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                    }
                    Poll::Ready(Ok(None)) => {
                        self.phase = H3RecvPhase::Done;
                        return Poll::Ready(None);
                    }
                    Poll::Ready(Err(err)) => {
                        self.phase = H3RecvPhase::Done;
                        return Poll::Ready(Some(Err(BodyError::H3(err))));
                    }
                },
                H3RecvPhase::Done => return Poll::Ready(None),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.phase, H3RecvPhase::Done)
    }
}
