use crate::config::ConfigEngine;
use crate::server::handler::{BodyError, ReqBody, RequestHandler, dispatch_request};
use crate::server::metadata::ConnectionMetadata;
use crate::server::tcp::wait_for_shutdown;
use crate::tls::{AcmeChallengeStore, NegotiatedAlpn, QuicHandshakeMetadata};
use bytes::{Buf, Bytes};
use h3::server::RequestStream;
use http::header::{CONNECTION, HeaderName, TRANSFER_ENCODING, UPGRADE};
use http::{Request, Response, Version};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, trace};

const KEEP_ALIVE_HEADER: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION_HEADER: HeaderName = HeaderName::from_static("proxy-connection");

pub(crate) async fn run_h3_udp_listener(
    endpoint: quinn::Endpoint,
    config_engine: ConfigEngine,
    acme_challenges: Arc<AcmeChallengeStore>,
    handler: Arc<dyn RequestHandler>,
    quic_port: u16,
    handshake_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let local_fallback = endpoint.local_addr().ok();

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                debug!("Shutting down HTTP/3 QUIC UDP listener");
                endpoint.close(0u32.into(), b"server shutting down");
                break;
            }
            maybe_incoming = endpoint.accept() => {
                let Some(incoming) = maybe_incoming else {
                    break;
                };

                let peer_addr = incoming.remote_address();
                let local_addr = local_fallback.unwrap_or(peer_addr);
                let cfg_engine = config_engine.clone();
                let challenges = Arc::clone(&acme_challenges);
                let req_handler = Arc::clone(&handler);
                let mut conn_shutdown = shutdown_rx.clone();

                tokio::spawn(async move {
                    serve_quic_connection(
                        incoming,
                        peer_addr,
                        local_addr,
                        cfg_engine,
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
async fn serve_quic_connection(
    incoming: quinn::Incoming,
    peer_addr: std::net::SocketAddr,
    local_addr: std::net::SocketAddr,
    config_engine: ConfigEngine,
    acme_challenges: Arc<AcmeChallengeStore>,
    handler: Arc<dyn RequestHandler>,
    quic_port: u16,
    handshake_timeout: Duration,
    conn_shutdown: &mut watch::Receiver<bool>,
) {
    let quic_conn = match tokio::time::timeout(handshake_timeout, incoming).await {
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

    let (sni, alpn, ja4) = match quic_conn
        .handshake_data()
        .and_then(|any| any.downcast::<QuicHandshakeMetadata>().ok())
    {
        Some(meta) => (
            meta.server_name,
            meta.protocol.as_deref().map(NegotiatedAlpn::from_bytes),
            meta.ja4,
        ),
        None => (None, Some(NegotiatedAlpn::Http3), None),
    };

    let conn_meta = Arc::new(ConnectionMetadata::quic(
        peer_addr, local_addr, sni, alpn, ja4,
    ));

    let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
        match h3::server::Connection::new(h3_quinn::Connection::new(quic_conn)).await {
            Ok(conn) => conn,
            Err(err) => {
                debug!(%peer_addr, error = ?err, "Failed to initialize HTTP/3 connection");
                return;
            }
        };

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(conn_shutdown) => {
                let _ = h3_conn.shutdown(0).await;
                break;
            }
            accepted = h3_conn.accept() => {
                match accepted {
                    Ok(Some(resolver)) => {
                        let meta = Arc::clone(&conn_meta);
                        let cfg = config_engine.clone();
                        let acme = Arc::clone(&acme_challenges);
                        let h = Arc::clone(&handler);

                        tokio::spawn(async move {
                            if let Err(err) =
                                handle_h3_request(resolver, meta, cfg, acme, h, quic_port).await
                            {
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
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    conn_meta: Arc<ConnectionMetadata>,
    config_engine: ConfigEngine,
    acme_challenges: Arc<AcmeChallengeStore>,
    handler: Arc<dyn RequestHandler>,
    quic_port: u16,
) -> Result<(), h3::error::StreamError> {
    let (req_head, stream) = resolver.resolve_request().await?;
    let (mut send_stream, recv_stream) = stream.split();

    let (mut parts, ()) = req_head.into_parts();
    parts.version = Version::HTTP_3;

    let body: ReqBody = H3RecvBody::new(recv_stream).boxed();
    let req = Request::from_parts(parts, body);

    let response = dispatch_request(
        req,
        conn_meta,
        &config_engine,
        acme_challenges.as_ref(),
        handler.as_ref(),
        quic_port,
    )
    .await;

    let (mut resp_parts, mut resp_body) = response.into_parts();
    resp_parts.version = Version::HTTP_3;
    strip_forbidden_h3_headers(&mut resp_parts.headers);

    send_stream
        .send_response(Response::from_parts(resp_parts, ()))
        .await?;

    while let Some(frame_res) = resp_body.frame().await {
        match frame_res {
            Ok(frame) => match frame.into_data() {
                Ok(data) => {
                    if !data.is_empty() {
                        send_stream.send_data(data).await?;
                    }
                }
                Err(other_frame) => {
                    if let Ok(trailers) = other_frame.into_trailers() {
                        send_stream.send_trailers(trailers).await?;
                    }
                }
            },
            Err(err) => {
                debug!(error = %err, "Resetting HTTP/3 stream after upstream response body error");
                send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                return Ok(());
            }
        }
    }

    send_stream.finish().await?;
    Ok(())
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
    recv: RequestStream<h3_quinn::RecvStream, Bytes>,
    phase: H3RecvPhase,
}

impl H3RecvBody {
    const fn new(recv: RequestStream<h3_quinn::RecvStream, Bytes>) -> Self {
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
