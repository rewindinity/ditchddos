use crate::config::ConfigEngine;
use crate::server::handler::{BodyError, ReqBody, RequestHandler, dispatch_request};
use crate::server::metadata::ConnectionMetadata;
use crate::tls::{
    AcmeChallengeStore, Ja4Transport, NegotiatedAlpn, RecordingStream, TlsPolicyMatrix,
    TlsProtocolVersion, parse_client_hello_records,
};
use http::Request;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, trace, warn};

pub(crate) async fn run_http_tcp_listener(
    listener: TcpListener,
    config_engine: ConfigEngine,
    acme_challenges: Arc<AcmeChallengeStore>,
    handler: Arc<dyn RequestHandler>,
    quic_port: u16,
    header_read_timeout: Duration,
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

                let _ = stream.set_nodelay(true);
                let local_addr = stream.local_addr().ok().or(local_fallback).unwrap_or(peer_addr);
                let conn_meta = Arc::new(ConnectionMetadata::plaintext(peer_addr, local_addr));
                let cfg_engine = config_engine.clone();
                let challenges = Arc::clone(&acme_challenges);
                let req_handler = Arc::clone(&handler);
                let mut conn_shutdown = shutdown_rx.clone();

                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let meta = Arc::clone(&conn_meta);
                        let cfg = cfg_engine.clone();
                        let acme = Arc::clone(&challenges);
                        let h = Arc::clone(&req_handler);
                        async move {
                            let mapped_req: Request<ReqBody> =
                                req.map(|incoming| incoming.map_err(BodyError::Hyper).boxed());
                            let resp = dispatch_request(
                                mapped_req,
                                meta,
                                &cfg,
                                acme.as_ref(),
                                h.as_ref(),
                                quic_port,
                            )
                            .await;
                            Ok::<_, Infallible>(resp)
                        }
                    });

                    let mut builder = AutoConnBuilder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(header_read_timeout)
                        .preserve_header_case(true);
                    let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), svc);
                    tokio::pin!(conn);

                    tokio::select! {
                        res = conn.as_mut() => {
                            if let Err(err) = res {
                                trace!(%peer_addr, error = %err, "Plaintext HTTP connection closed with error");
                            }
                        }
                        _ = wait_for_shutdown(&mut conn_shutdown) => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
            }
        }
    }
}

pub(crate) async fn run_https_tcp_listener(
    listener: TcpListener,
    policy_matrix: TlsPolicyMatrix,
    acme_challenges: Arc<AcmeChallengeStore>,
    handler: Arc<dyn RequestHandler>,
    quic_port: u16,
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

                let _ = stream.set_nodelay(true);
                let local_addr = stream.local_addr().ok().or(local_fallback).unwrap_or(peer_addr);
                let matrix = policy_matrix.clone();
                let challenges = Arc::clone(&acme_challenges);
                let req_handler = Arc::clone(&handler);
                let mut conn_shutdown = shutdown_rx.clone();

                tokio::spawn(async move {
                    serve_https_connection(
                        stream,
                        peer_addr,
                        local_addr,
                        matrix,
                        challenges,
                        req_handler,
                        quic_port,
                        handshake_timeout,
                        &mut conn_shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_https_connection(
    stream: TcpStream,
    peer_addr: std::net::SocketAddr,
    local_addr: std::net::SocketAddr,
    policy_matrix: TlsPolicyMatrix,
    acme_challenges: Arc<AcmeChallengeStore>,
    handler: Arc<dyn RequestHandler>,
    quic_port: u16,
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

    let selected_cfg = match policy_matrix
        .select_tcp_server_config(sni.as_deref(), parsed_hello.as_ref())
    {
        Ok((cfg, _domain)) => cfg,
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

    let cfg_engine = policy_matrix.config_engine().clone();
    let svc = service_fn(move |req: Request<Incoming>| {
        let meta = Arc::clone(&conn_meta);
        let cfg = cfg_engine.clone();
        let acme = Arc::clone(&acme_challenges);
        let h = Arc::clone(&handler);
        async move {
            let mapped_req: Request<ReqBody> =
                req.map(|incoming| incoming.map_err(BodyError::Hyper).boxed());
            let resp =
                dispatch_request(mapped_req, meta, &cfg, acme.as_ref(), h.as_ref(), quic_port)
                    .await;
            Ok::<_, Infallible>(resp)
        }
    });

    match alpn {
        Some(NegotiatedAlpn::Http2) => {
            let builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
            let conn = builder.serve_connection(TokioIo::new(tls_stream), svc);
            tokio::pin!(conn);

            tokio::select! {
                res = conn.as_mut() => {
                    if let Err(err) = res {
                        trace!(%peer_addr, error = %err, "HTTPS H2 connection closed with error");
                    }
                }
                _ = wait_for_shutdown(conn_shutdown) => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        }
        Some(NegotiatedAlpn::Http11) | None => {
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(handshake_timeout)
                .keep_alive(true)
                .preserve_header_case(true);
            let conn = builder
                .serve_connection(TokioIo::new(tls_stream), svc)
                .with_upgrades();
            tokio::pin!(conn);

            tokio::select! {
                res = conn.as_mut() => {
                    if let Err(err) = res {
                        trace!(%peer_addr, error = %err, "HTTPS H1 connection closed with error");
                    }
                }
                _ = wait_for_shutdown(conn_shutdown) => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        }
        Some(NegotiatedAlpn::Http3 | NegotiatedAlpn::Other(_)) => {
            debug!(%peer_addr, "Closing TCP TLS connection with unsupported negotiated ALPN");
        }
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
