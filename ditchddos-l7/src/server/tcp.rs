use crate::config::{
    ConfigEngine, DitchConfig, Http1Limits, Http2Limits, ListenerConfig, ProxyProtocolMode,
};
use crate::metrics::{KeyExchange, metrics};
use crate::server::connection::{Activity, ConnIo, track};
use crate::server::forwarded::ClientResolver;
use crate::server::h2_fingerprint::Http2Fingerprint;
use crate::server::handler::{BodyError, ReqBody, RequestHandler, RespBody, dispatch_request};
use crate::server::limits::{ConnectionLimiter, ConnectionSlot};
use crate::server::live::{Counters, LiveConnection, registry};
use crate::server::metadata::ConnectionMetadata;
use crate::server::proxy_protocol::{Rewind, read_header};
use crate::tls::{
    AcmeChallengeStore, Ja4Transport, NegotiatedAlpn, RecordingStream, TlsPolicyMatrix,
    TlsProtocolVersion, parse_client_hello_records,
};
use http::header::{CONNECTION, HeaderValue};
use http::{Request, Response, StatusCode, Version};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, trace};

/// How long a connection closed for idling or a stalled head may take to send a GOAWAY.
const GRACEFUL_CLOSE: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub(crate) struct Listening {
    pub(crate) config_engine: ConfigEngine,
    pub(crate) acme_challenges: Arc<AcmeChallengeStore>,
    pub(crate) handler: Arc<dyn RequestHandler>,
    pub(crate) limiter: Arc<ConnectionLimiter>,
    pub(crate) resolver: Arc<ClientResolver>,
    pub(crate) alt_svc: HeaderValue,
    pub(crate) handshake_timeout: Duration,
    pub(crate) send_rate_window: Duration,
    pub(crate) under_attack: crate::under_attack::UnderAttack,
    pub(crate) runtimes: Arc<crate::server::runtime::RuntimeCache>,
}

/// What every request of a TCP connection needs, behind one reference count of its own: the
/// listener's is written by every core.
struct Served {
    shared: Arc<Listening>,
    meta: Arc<ConnectionMetadata>,
    activity: Arc<Activity>,
    live: Arc<LiveConnection>,
    max_requests: u64,
}

async fn serve_request(
    served: Arc<Served>,
    req: Request<Incoming>,
) -> Result<Response<RespBody>, Infallible> {
    let max_requests = served.max_requests;
    let (number, in_flight) = served.activity.begin_request();
    let http1 = req.version() <= Version::HTTP_11;
    let req: Request<ReqBody> = req.map(|incoming| incoming.map_err(BodyError::Hyper).boxed());
    let (mut resp, limits) =
        dispatch_request(req, Arc::clone(&served.meta), &served.live, &served.shared).await;

    if http1
        && max_requests > 0
        && number >= max_requests
        && resp.status() != StatusCode::SWITCHING_PROTOCOLS
    {
        resp.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    Ok(track(resp, in_flight, limits))
}

/// Room for the longest URI `http` accepts (64 KiB) and ordinary headers. hyper's default of about
/// 400 KiB lets a client make the server parse that much per request head.
const H1_MAX_HEAD_BYTES: usize = 80 * 1024;

/// What one HTTP/2 connection may stage for a client that stops reading, split across its
/// streams; hyper's default is 400 KiB for each stream.
const H2_CONNECTION_SEND_BUDGET: usize = 2 * 1024 * 1024;
const H2_MIN_STREAM_SEND_BUF: usize = 16 * 1024;

fn h2_stream_send_buf(streams: u32) -> usize {
    (H2_CONNECTION_SEND_BUDGET / streams.max(1) as usize).max(H2_MIN_STREAM_SEND_BUF)
}

macro_rules! limit_http1 {
    ($builder:expr) => {
        $builder
            .timer(TokioTimer::new())
            .header_read_timeout(None)
            .keep_alive(true)
            .max_buf_size(H1_MAX_HEAD_BYTES)
            .preserve_header_case(true)
    };
}

macro_rules! limit_http2 {
    ($builder:expr, $limits:expr, $streams:expr) => {
        $builder
            .timer(TokioTimer::new())
            .max_concurrent_streams($streams)
            .max_send_buf_size(h2_stream_send_buf($streams))
            .max_pending_accept_reset_streams($limits.max_pending_accept_reset_streams)
            .max_local_error_reset_streams($limits.max_local_error_reset_streams)
            .max_header_list_size($limits.max_header_list_size)
    };
}

/// Header and idle deadlines come from [`Activity`], so hyper's own header timer, which also runs
/// while a connection idles, stays off.
macro_rules! drive {
    ($conn:expr, $activity:expr, $limits:expr, $shutdown:expr, $peer:expr, $fd:expr) => {{
        let conn = $conn;
        tokio::pin!(conn);
        tokio::select! {
            res = conn.as_mut() => {
                if let Err(err) = res {
                    trace!(peer = %$peer, error = %err, "Connection closed with error");
                }
            }
            reason = $activity.expired($limits.http1, $limits.http2) => {
                trace!(peer = %$peer, reason, "Closing a connection");
                if crate::server::connection::resets_on_close(reason) {
                    crate::server::connection::reset_on_close($fd);
                }
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(GRACEFUL_CLOSE, conn).await;
            }
            () = wait_for_shutdown($shutdown) => {
                conn.as_mut().graceful_shutdown();
                let _ = conn.await;
            }
        }
    }};
}

/// The limits a connection keeps for its lifetime, copied so that it holds no configuration.
#[derive(Clone, Copy)]
struct HttpLimits {
    http1: Http1Limits,
    http2: Http2Limits,
}

impl HttpLimits {
    const fn of(listeners: &ListenerConfig) -> Self {
        Self {
            http1: listeners.http1,
            http2: listeners.http2,
        }
    }
}

/// A connection admitted under the limits, with the client a PROXY header may name still to read.
struct Admitted {
    slot: ConnectionSlot,
    expects_proxy_header: Option<ProxyProtocolMode>,
}

/// Refused sockets are reset rather than closed, so that a flood leaves no `TIME_WAIT` behind.
fn admit(
    shared: &Listening,
    stream: &TcpStream,
    peer_addr: SocketAddr,
    config: &Arc<DitchConfig>,
    proxy_protocol: ProxyProtocolMode,
) -> Option<Admitted> {
    let trusted = shared.resolver.is_trusted(config, peer_addr.ip());
    match shared
        .limiter
        .admit_tcp(peer_addr.ip(), &config.listeners, trusted)
    {
        Ok(slot) => Some(Admitted {
            slot,
            expects_proxy_header: (trusted && proxy_protocol != ProxyProtocolMode::Off)
                .then_some(proxy_protocol),
        }),
        Err(refusal) => {
            trace!(%peer_addr, ?refusal, "Refusing a TCP connection over the connection limits");
            let _ = stream.set_zero_linger();
            None
        }
    }
}

/// Reads the PROXY header a trusted proxy must send before anything else. It comes before TLS, so
/// JA4 is still computed from the client's own ClientHello.
async fn accept_proxy_header(
    mut stream: TcpStream,
    admitted: &mut Admitted,
    peer_addr: SocketAddr,
    limits: &ListenerConfig,
    deadline: Instant,
) -> Option<(Rewind<TcpStream>, Option<SocketAddr>)> {
    let Some(mode) = admitted.expects_proxy_header else {
        return Some((Rewind::new(stream, Vec::new()), None));
    };
    match read_header(&mut stream, mode, deadline).await {
        Ok((client, rest)) => {
            if let Some(client) = client
                && let Err(refusal) = admitted.slot.claim_client(client.ip(), limits)
            {
                trace!(%peer_addr, %client, ?refusal, "Refusing a proxied client over the per-IP limit");
                return None;
            }
            Some((Rewind::new(stream, rest), client))
        }
        Err(err) => {
            debug!(%peer_addr, %err, "Closing a connection from a trusted proxy without a valid PROXY header");
            None
        }
    }
}

pub(crate) async fn run_http_tcp_listener(
    listener: TcpListener,
    shared: Arc<Listening>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let local_fallback = listener.local_addr().ok();
    let mut accept_errors = crate::net::AcceptErrors::default();

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                debug!("Shutting down plaintext HTTP TCP listener");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok((stream, peer)) => (stream, crate::net::canonical(peer)),
                    Err(err) => {
                        accept_errors.handle(&err, "http").await;
                        continue;
                    }
                };
                let config = shared.config_engine.snapshot();
                let mode = config.listeners.proxy_protocol.http;
                let Some(mut admitted) = admit(&shared, &stream, peer_addr, &config, mode) else {
                    continue;
                };

                let _ = stream.set_nodelay(true);
                let local_addr = stream.local_addr().ok().map(crate::net::canonical).or(local_fallback).unwrap_or(peer_addr);
                let shared = shared.clone();
                let mut conn_shutdown = shutdown_rx.clone();

                tokio::spawn(async move {
                    let fd = std::os::fd::AsRawFd::as_raw_fd(&stream);
                    let deadline = Instant::now() + shared.handshake_timeout;
                    let Some((stream, client)) =
                        accept_proxy_header(stream, &mut admitted, peer_addr, &config.listeners, deadline).await
                    else {
                        return;
                    };
                    let limits = HttpLimits::of(&config.listeners);
                    drop(config);
                    let mut slot = admitted.slot;
                    let http2_fingerprint = Arc::<Http2Fingerprint>::default();
                    let conn_meta = Arc::new(
                        ConnectionMetadata::plaintext(peer_addr, local_addr)
                            .with_proxied_client(client)
                            .with_http2_fingerprint(Arc::clone(&http2_fingerprint)),
                    );
                    let activity = Activity::watching(false, Some(slot.pressure()));
                    let live_guard = registry().open(&conn_meta, None, Counters::Tcp(Arc::clone(&activity)));
                    let live = live_guard.connection();
                    slot.hold(live_guard);
                    let io = ConnIo::new(stream, peer_addr, Arc::clone(&activity), true, &limits.http2, slot)
                        .fingerprinting(http2_fingerprint);
                    let served = Arc::new(Served {
                        shared,
                        meta: conn_meta,
                        activity: Arc::clone(&activity),
                        live,
                        max_requests: limits.http1.max_requests_per_connection,
                    });
                    let svc = service_fn(move |req| serve_request(Arc::clone(&served), req));

                    let mut builder = AutoConnBuilder::new(TokioExecutor::new());
                    limit_http1!(builder.http1());
                    limit_http2!(builder.http2(), limits.http2, limits.http2.max_concurrent_streams);
                    drive!(
                        builder.serve_connection_with_upgrades(TokioIo::new(io), svc),
                        activity,
                        limits,
                        &mut conn_shutdown,
                        peer_addr,
                        fd
                    );
                });
            }
        }
    }
}

pub(crate) async fn run_https_tcp_listener(
    listener: TcpListener,
    policy_matrix: TlsPolicyMatrix,
    shared: Arc<Listening>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let local_fallback = listener.local_addr().ok();
    let mut accept_errors = crate::net::AcceptErrors::default();

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                debug!("Shutting down HTTPS TLS TCP listener");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok((stream, peer)) => (stream, crate::net::canonical(peer)),
                    Err(err) => {
                        accept_errors.handle(&err, "https").await;
                        continue;
                    }
                };
                let config = shared.config_engine.snapshot();
                let mode = config.listeners.proxy_protocol.https;
                let Some(admitted) = admit(&shared, &stream, peer_addr, &config, mode) else {
                    continue;
                };
                drop(config);

                let _ = stream.set_nodelay(true);
                let local_addr = stream.local_addr().ok().map(crate::net::canonical).or(local_fallback).unwrap_or(peer_addr);
                let matrix = policy_matrix.clone();
                let shared = shared.clone();
                let mut conn_shutdown = shutdown_rx.clone();

                tokio::spawn(async move {
                    serve_https_connection(
                        stream,
                        admitted,
                        peer_addr,
                        local_addr,
                        matrix,
                        shared,
                        &mut conn_shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

fn stream_limit(
    limits: &Http2Limits,
    engine: &crate::config::ConfigEngine,
    config: &Arc<crate::config::DitchConfig>,
    domain: &str,
) -> u32 {
    engine
        .find_domain(config, domain)
        .and_then(|domain| domain.limits.max_concurrent_streams)
        .unwrap_or(limits.max_concurrent_streams)
}

async fn serve_https_connection(
    stream: TcpStream,
    mut admitted: Admitted,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    policy_matrix: TlsPolicyMatrix,
    shared: Arc<Listening>,
    conn_shutdown: &mut watch::Receiver<bool>,
) {
    let fd = std::os::fd::AsRawFd::as_raw_fd(&stream);
    let deadline = Instant::now() + shared.handshake_timeout;
    let config = shared.config_engine.snapshot();
    let Some((stream, client)) = accept_proxy_header(
        stream,
        &mut admitted,
        peer_addr,
        &config.listeners,
        deadline,
    )
    .await
    else {
        return;
    };
    drop(config);
    let mut slot = admitted.slot;
    let recording_io = RecordingStream::new(stream);
    let lazy_acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), recording_io);

    let mut start = match tokio::time::timeout_at(deadline, lazy_acceptor).await {
        Ok(Ok(start)) => start,
        Ok(Err(err)) => {
            debug!(%peer_addr, error = %err, "Failed to read TLS ClientHello");
            return;
        }
        Err(_) => {
            debug!(%peer_addr, "Timed out reading TLS ClientHello");
            return;
        }
    };

    let raw_hello_bytes = start.io.stop_recording_and_take();
    let parsed_hello = parse_client_hello_records(&raw_hello_bytes).ok();

    let sni = start
        .client_hello()
        .server_name()
        .map(str::to_owned)
        .or_else(|| parsed_hello.as_ref().and_then(|h| h.sni.clone()));

    let (selected_cfg, domain, authorities) = match policy_matrix
        .select_with_authorities(sni.as_deref(), parsed_hello.as_ref())
    {
        Ok(selected) => selected,
        Err(rejection) => {
            debug!(%peer_addr, ?rejection, "Rejecting TLS ClientHello due to per-domain policy");
            let _ = tokio::time::timeout_at(
                deadline,
                start.into_stream(policy_matrix.rejecting_tcp_config()),
            )
            .await;
            return;
        }
    };

    let tls_stream = match tokio::time::timeout_at(deadline, start.into_stream(selected_cfg)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            debug!(%peer_addr, sni = ?sni, error = %err, "TLS handshake rejected or failed");
            return;
        }
        Err(_) => {
            debug!(%peer_addr, sni = ?sni, "TLS handshake timed out");
            return;
        }
    };

    let (_, tls_session) = tls_stream.get_ref();
    let Some(tls_version) = tls_session
        .protocol_version()
        .and_then(TlsProtocolVersion::from_rustls)
    else {
        debug!(%peer_addr, "Unsupported negotiated TLS protocol version");
        return;
    };

    let key_exchange = tls_session
        .negotiated_key_exchange_group()
        .map(|group| KeyExchange::from_group(u16::from(group.name())));
    if let Some(key_exchange) = key_exchange {
        metrics().tls_handshake(false, key_exchange);
    }
    let alpn = tls_session.alpn_protocol().map(NegotiatedAlpn::from_bytes);
    // Only a completed handshake keeps its fingerprint, so a rejected or failed one never pays for it.
    let ja4 = parsed_hello
        .as_ref()
        .map(|hello| hello.compute_ja4(Ja4Transport::Tcp));
    let http2_fingerprint = Arc::<Http2Fingerprint>::default();
    let config = shared.config_engine.snapshot();
    let client_certificate = tls_session
        .peer_certificates()
        .and_then(|chain| chain.first())
        .zip(authorities)
        .and_then(|(leaf, ca_pem)| {
            crate::access::ClientIdentity::read(leaf, domain.clone(), ca_pem)
        });
    let conn_meta = Arc::new(
        ConnectionMetadata::tls(peer_addr, local_addr, tls_version, sni, alpn.clone(), ja4)
            .with_proxied_client(client)
            .with_key_exchange(key_exchange)
            .with_http2_fingerprint(Arc::clone(&http2_fingerprint))
            .with_client_certificate(client_certificate),
    );

    let limits = HttpLimits::of(&config.listeners);
    let http2 = match alpn {
        Some(NegotiatedAlpn::Http2) => true,
        Some(NegotiatedAlpn::Http11) | None => false,
        Some(NegotiatedAlpn::Http3 | NegotiatedAlpn::Other(_)) => {
            debug!(%peer_addr, "Closing TCP TLS connection with unsupported negotiated ALPN");
            return;
        }
    };
    let activity = Activity::watching(http2, Some(slot.pressure()));
    let live_guard = registry().open(
        &conn_meta,
        Some(domain.clone()),
        Counters::Tcp(Arc::clone(&activity)),
    );
    let live = live_guard.connection();
    slot.hold(live_guard);
    let io = TokioIo::new(
        ConnIo::new(
            tls_stream,
            peer_addr,
            Arc::clone(&activity),
            http2,
            &limits.http2,
            slot,
        )
        .fingerprinting(http2_fingerprint),
    );
    let streams = stream_limit(&limits.http2, &shared.config_engine, &config, &domain);
    let served = Arc::new(Served {
        shared,
        meta: conn_meta,
        activity: Arc::clone(&activity),
        live,
        max_requests: limits.http1.max_requests_per_connection,
    });
    let svc = service_fn(move |req| serve_request(Arc::clone(&served), req));

    if http2 {
        drop(config);
        let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        limit_http2!(builder, limits.http2, streams);
        drive!(
            builder.serve_connection(io, svc),
            activity,
            limits,
            conn_shutdown,
            peer_addr,
            fd
        );
    } else {
        drop(config);
        let mut builder = hyper::server::conn::http1::Builder::new();
        limit_http1!(builder);
        drive!(
            builder.serve_connection(io, svc).with_upgrades(),
            activity,
            limits,
            conn_shutdown,
            peer_addr,
            fd
        );
    }
}

pub(crate) async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}
