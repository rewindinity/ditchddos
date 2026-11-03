use crate::config::{ConfigEngine, Http2Limits, ListenerConfig};
use crate::server::connection::{Activity, ConnIo, track};
use crate::server::handler::{BodyError, ReqBody, RequestHandler, RespBody, dispatch_request};
use crate::server::limits::{ConnectionLimiter, ConnectionSlot};
use crate::server::metadata::ConnectionMetadata;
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
use tracing::{debug, trace, warn};

/// How long a connection closed for idling or a stalled head may take to send a GOAWAY.
const GRACEFUL_CLOSE: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub(crate) struct Listening {
    pub(crate) config_engine: ConfigEngine,
    pub(crate) acme_challenges: Arc<AcmeChallengeStore>,
    pub(crate) handler: Arc<dyn RequestHandler>,
    pub(crate) limiter: Arc<ConnectionLimiter>,
    pub(crate) quic_port: u16,
}

pub(crate) async fn serve_request(
    shared: Listening,
    meta: Arc<ConnectionMetadata>,
    activity: Arc<Activity>,
    max_requests: u64,
    req: Request<Incoming>,
) -> Result<Response<RespBody>, Infallible> {
    let (number, in_flight) = activity.begin_request();
    let http1 = req.version() <= Version::HTTP_11;
    let req: Request<ReqBody> = req.map(|incoming| incoming.map_err(BodyError::Hyper).boxed());
    let mut resp = dispatch_request(
        req,
        meta,
        &shared.config_engine,
        shared.acme_challenges.as_ref(),
        shared.handler.as_ref(),
        shared.quic_port,
    )
    .await;

    if http1
        && max_requests > 0
        && number >= max_requests
        && resp.status() != StatusCode::SWITCHING_PROTOCOLS
    {
        resp.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    Ok(track(resp, in_flight))
}

macro_rules! limit_http2 {
    ($builder:expr, $limits:expr, $streams:expr) => {
        $builder
            .timer(TokioTimer::new())
            .max_concurrent_streams($streams)
            .max_pending_accept_reset_streams($limits.max_pending_accept_reset_streams)
            .max_local_error_reset_streams($limits.max_local_error_reset_streams)
            .max_header_list_size($limits.max_header_list_size)
    };
}

/// Header and idle deadlines come from [`Activity`], so hyper's own header timer, which also runs
/// while a connection idles, stays off.
macro_rules! drive {
    ($conn:expr, $activity:expr, $limits:expr, $shutdown:expr, $peer:expr) => {{
        let conn = $conn;
        tokio::pin!(conn);
        tokio::select! {
            res = conn.as_mut() => {
                if let Err(err) = res {
                    trace!(peer = %$peer, error = %err, "Connection closed with error");
                }
            }
            () = $activity.expired($limits.http1, $limits.http2) => {
                trace!(peer = %$peer, "Closing a connection that idled or stalled in a request head");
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

/// Refused sockets are reset rather than closed, so that a flood leaves no `TIME_WAIT` behind.
fn admit(
    shared: &Listening,
    stream: &TcpStream,
    peer_addr: SocketAddr,
    limits: &ListenerConfig,
) -> Option<ConnectionSlot> {
    match shared.limiter.admit_tcp(peer_addr.ip(), limits) {
        Ok(slot) => Some(slot),
        Err(refusal) => {
            trace!(%peer_addr, ?refusal, "Refusing a TCP connection over the connection limits");
            let _ = stream.set_zero_linger();
            None
        }
    }
}

pub(crate) async fn run_http_tcp_listener(
    listener: TcpListener,
    shared: Listening,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let local_fallback = listener.local_addr().ok();

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                debug!("Shutting down plaintext HTTP TCP listener");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "Transient error accepting plaintext HTTP TCP connection");
                        continue;
                    }
                };
                let limits = shared.config_engine.load().listeners.clone();
                let Some(slot) = admit(&shared, &stream, peer_addr, &limits) else {
                    continue;
                };

                let _ = stream.set_nodelay(true);
                let local_addr = stream.local_addr().ok().or(local_fallback).unwrap_or(peer_addr);
                let conn_meta = Arc::new(ConnectionMetadata::plaintext(peer_addr, local_addr));
                let shared = shared.clone();
                let mut conn_shutdown = shutdown_rx.clone();

                tokio::spawn(async move {
                    let activity = Activity::new(false);
                    let io = ConnIo::new(stream, peer_addr, Arc::clone(&activity), true, &limits.http2, slot);
                    let max_requests = limits.http1.max_requests_per_connection;
                    let svc_activity = Arc::clone(&activity);
                    let svc = service_fn(move |req| {
                        serve_request(shared.clone(), Arc::clone(&conn_meta), Arc::clone(&svc_activity), max_requests, req)
                    });

                    let mut builder = AutoConnBuilder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(None)
                        .preserve_header_case(true);
                    limit_http2!(builder.http2(), limits.http2, limits.http2.max_concurrent_streams);
                    drive!(
                        builder.serve_connection_with_upgrades(TokioIo::new(io), svc),
                        activity,
                        limits,
                        &mut conn_shutdown,
                        peer_addr
                    );
                });
            }
        }
    }
}

pub(crate) async fn run_https_tcp_listener(
    listener: TcpListener,
    policy_matrix: TlsPolicyMatrix,
    shared: Listening,
    handshake_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let local_fallback = listener.local_addr().ok();

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                debug!("Shutting down HTTPS TLS TCP listener");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "Transient error accepting HTTPS TCP connection");
                        continue;
                    }
                };
                let limits = shared.config_engine.load().listeners.clone();
                let Some(slot) = admit(&shared, &stream, peer_addr, &limits) else {
                    continue;
                };

                let _ = stream.set_nodelay(true);
                let local_addr = stream.local_addr().ok().or(local_fallback).unwrap_or(peer_addr);
                let matrix = policy_matrix.clone();
                let shared = shared.clone();
                let mut conn_shutdown = shutdown_rx.clone();

                tokio::spawn(async move {
                    serve_https_connection(
                        stream,
                        slot,
                        peer_addr,
                        local_addr,
                        matrix,
                        shared,
                        handshake_timeout,
                        &mut conn_shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

fn stream_limit(limits: &Http2Limits, config: &crate::config::DitchConfig, domain: &str) -> u32 {
    config
        .find_domain(domain)
        .and_then(|domain| domain.limits.max_concurrent_streams)
        .unwrap_or(limits.max_concurrent_streams)
}

#[allow(clippy::too_many_arguments)]
async fn serve_https_connection(
    stream: TcpStream,
    slot: ConnectionSlot,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    policy_matrix: TlsPolicyMatrix,
    shared: Listening,
    handshake_timeout: Duration,
    conn_shutdown: &mut watch::Receiver<bool>,
) {
    let deadline = Instant::now() + handshake_timeout;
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
    let ja4 = parsed_hello
        .as_ref()
        .map(|hello| hello.compute_ja4(Ja4Transport::Tcp));

    let sni = start
        .client_hello()
        .server_name()
        .map(str::to_owned)
        .or_else(|| parsed_hello.as_ref().and_then(|h| h.sni.clone()));

    let (selected_cfg, domain) = match policy_matrix
        .select_tcp_server_config(sni.as_deref(), parsed_hello.as_ref())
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

    let alpn = tls_session.alpn_protocol().map(NegotiatedAlpn::from_bytes);
    let conn_meta = Arc::new(ConnectionMetadata::tls(
        peer_addr,
        local_addr,
        tls_version,
        sni,
        alpn.clone(),
        ja4,
    ));

    let config = shared.config_engine.snapshot();
    let limits = config.listeners.clone();
    let http2 = match alpn {
        Some(NegotiatedAlpn::Http2) => true,
        Some(NegotiatedAlpn::Http11) | None => false,
        Some(NegotiatedAlpn::Http3 | NegotiatedAlpn::Other(_)) => {
            debug!(%peer_addr, "Closing TCP TLS connection with unsupported negotiated ALPN");
            return;
        }
    };
    let activity = Activity::new(http2);
    let io = TokioIo::new(ConnIo::new(
        tls_stream,
        peer_addr,
        Arc::clone(&activity),
        http2,
        &limits.http2,
        slot,
    ));
    let max_requests = limits.http1.max_requests_per_connection;
    let svc_activity = Arc::clone(&activity);
    let svc = service_fn(move |req| {
        serve_request(
            shared.clone(),
            Arc::clone(&conn_meta),
            Arc::clone(&svc_activity),
            max_requests,
            req,
        )
    });

    if http2 {
        let streams = stream_limit(&limits.http2, &config, &domain);
        drop(config);
        let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        limit_http2!(builder, limits.http2, streams);
        drive!(
            builder.serve_connection(io, svc),
            activity,
            limits,
            conn_shutdown,
            peer_addr
        );
    } else {
        drop(config);
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(None)
            .keep_alive(true)
            .preserve_header_case(true);
        drive!(
            builder.serve_connection(io, svc).with_upgrades(),
            activity,
            limits,
            conn_shutdown,
            peer_addr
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
