//! HTTP/3 for an admin listener. Its handlers take hyper's `Incoming` bodies, which only hyper can
//! build, so each QUIC connection is bridged to an in-process HTTP/2 connection that serves the
//! same handler the TCP listener runs.

use super::admin::{
    AdminLimits, Admission, ApiResponse, MAX_HEADER_LIST_BYTES, Slot, Slots, serve_http,
};
use super::h3_limit::{LimitedConnection, LimitedRecv};
use bytes::{Buf, Bytes};
use h3::server::RequestStream;
use http::header::{CONNECTION, TRANSFER_ENCODING, UPGRADE};
use http::{Request, Response, StatusCode, Version};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, trace};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one write may wait for the client's flow control.
const WRITE_STALL: Duration = Duration::from_secs(30);
const BRIDGE_BUFFER: usize = 256 * 1024;

pub(crate) async fn run_admin_h3_listener<H, F>(
    endpoint: quinn::Endpoint,
    limits: AdminLimits,
    admission: Option<Arc<dyn Admission>>,
    mut shutdown: watch::Receiver<bool>,
    handler: H,
) where
    H: Fn(Request<Incoming>, SocketAddr) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = ApiResponse> + Send + 'static,
{
    let slots = Arc::new(Slots::new(limits));
    loop {
        let incoming = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                endpoint.close(0u32.into(), b"shutting down");
                break;
            }
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => break,
            },
        };
        let peer = crate::net::canonical(incoming.remote_address());
        let ip = peer.ip();
        if admission
            .as_ref()
            .is_some_and(|admission| !admission.allows(ip))
        {
            incoming.ignore();
            continue;
        }
        // A Retry proves the address before any handshake work, so a spoofed source cannot make
        // the panel answer someone else.
        if !incoming.remote_address_validated() {
            let _ = incoming.retry();
            continue;
        }
        let known = ip.is_loopback()
            || admission
                .as_ref()
                .is_some_and(|admission| admission.is_known(ip));
        let Some(slot) = slots.take(ip, known) else {
            incoming.refuse();
            continue;
        };
        let (shutdown, handler) = (shutdown.clone(), handler.clone());
        tokio::spawn(async move {
            let slot = Arc::new(slot);
            serve_connection(incoming, peer, limits, shutdown, handler, &slot).await;
        });
    }
}

async fn serve_connection<H, F>(
    incoming: quinn::Incoming,
    peer: SocketAddr,
    limits: AdminLimits,
    mut shutdown: watch::Receiver<bool>,
    handler: H,
    slot: &Arc<Slot>,
) where
    H: Fn(Request<Incoming>, SocketAddr) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = ApiResponse> + Send + 'static,
{
    let connection = match tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(err)) => {
            debug!(%peer, %err, "Admin QUIC handshake failed");
            return;
        }
        Err(_) => {
            debug!(%peer, "Admin QUIC handshake timed out");
            return;
        }
    };
    // As on the public listener: checked on the encoded frame, with room for QPACK's overhead,
    // before h3 buffers it.
    let limited = LimitedConnection::new(connection.clone(), u64::from(MAX_HEADER_LIST_BYTES) * 2);
    let mut builder = h3::server::builder();
    builder.max_field_section_size(u64::from(MAX_HEADER_LIST_BYTES));
    let built = tokio::time::timeout(HANDSHAKE_TIMEOUT, builder.build(limited)).await;
    let mut h3: h3::server::Connection<LimitedConnection, Bytes> = match built {
        Ok(Ok(h3)) => h3,
        Ok(Err(err)) => {
            debug!(%peer, error = ?err, "Failed to start an admin HTTP/3 connection");
            return;
        }
        Err(_) => {
            debug!(%peer, "Timed out opening the admin HTTP/3 control streams");
            connection.close(0u32.into(), b"no streams allowed");
            return;
        }
    };

    let (client, server) = tokio::io::duplex(BRIDGE_BUFFER);
    let serving = serve_http(server, peer, limits, true, shutdown.clone(), handler);
    let slot = Arc::clone(slot);
    tokio::spawn(async move {
        // Requests still at work outlive the connection.
        let _slot = slot;
        serving.await;
    });
    let sender = match hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .max_header_list_size(MAX_HEADER_LIST_BYTES)
        .handshake(TokioIo::new(client))
        .await
    {
        Ok((sender, bridge)) => {
            tokio::spawn(async move {
                let _ = bridge.await;
            });
            sender
        }
        Err(err) => {
            debug!(%peer, %err, "Failed to bridge an admin HTTP/3 connection");
            return;
        }
    };

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                let _ = h3.shutdown(0).await;
                break;
            }
            accepted = h3.accept() => match accepted {
                Ok(Some(resolver)) => {
                    let sender = sender.clone();
                    tokio::spawn(async move {
                        if let Err(err) = forward(resolver, sender).await {
                            trace!(%peer, error = ?err, "Admin HTTP/3 stream ended with an error");
                        }
                    });
                }
                Ok(None) => break,
                Err(err) => {
                    trace!(%peer, error = ?err, "Admin HTTP/3 connection ended");
                    break;
                }
            },
        }
    }
}

async fn within<T>(
    write: impl Future<Output = Result<T, h3::error::StreamError>>,
) -> Option<Result<T, h3::error::StreamError>> {
    tokio::time::timeout(WRITE_STALL, write).await.ok()
}

async fn forward(
    resolver: h3::server::RequestResolver<LimitedConnection, Bytes>,
    mut sender: SendRequest<RequestBody>,
) -> Result<(), h3::error::StreamError> {
    let Ok(resolved) = tokio::time::timeout(HEAD_TIMEOUT, resolver.resolve_request()).await else {
        return Ok(());
    };
    let (head, stream) = resolved?;
    let (mut send, recv) = stream.split();
    let (mut parts, ()) = head.into_parts();
    parts.version = Version::HTTP_2;
    let request = Request::from_parts(
        parts,
        RequestBody {
            recv,
            phase: Phase::Data,
        },
    );

    let response = match sender.send_request(request).await {
        Ok(response) => response,
        Err(err) => {
            debug!(%err, "The admin HTTP/3 bridge refused a request");
            let mut failed = Response::new(());
            *failed.status_mut() = StatusCode::BAD_GATEWAY;
            if within(send.send_response(failed)).await.is_some() {
                let _ = within(send.finish()).await;
            }
            return Ok(());
        }
    };
    let (mut parts, mut body) = response.into_parts();
    parts.version = Version::HTTP_3;
    for name in [CONNECTION, TRANSFER_ENCODING, UPGRADE] {
        parts.headers.remove(name);
    }
    let Some(sent) = within(send.send_response(Response::from_parts(parts, ()))).await else {
        send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        return Ok(());
    };
    sent?;

    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return Ok(());
        };
        let written = match frame.into_data() {
            Ok(data) if data.is_empty() => continue,
            Ok(data) => within(send.send_data(data)).await,
            Err(frame) => match frame.into_trailers() {
                Ok(trailers) => within(send.send_trailers(trailers)).await,
                Err(_) => continue,
            },
        };
        let Some(written) = written else {
            send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            return Ok(());
        };
        written?;
    }
    match within(send.finish()).await {
        Some(finished) => finished,
        None => {
            send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            Ok(())
        }
    }
}

enum Phase {
    Data,
    Trailers,
    Done,
}

pub(crate) struct RequestBody {
    recv: RequestStream<LimitedRecv, Bytes>,
    phase: Phase,
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = h3::error::StreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        loop {
            match self.phase {
                Phase::Data => match self.recv.poll_recv_data(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(Some(mut chunk))) => {
                        let bytes = chunk.copy_to_bytes(chunk.remaining());
                        return Poll::Ready(Some(Ok(Frame::data(bytes))));
                    }
                    Poll::Ready(Ok(None)) => self.phase = Phase::Trailers,
                    Poll::Ready(Err(err)) => {
                        self.phase = Phase::Done;
                        return Poll::Ready(Some(Err(err)));
                    }
                },
                Phase::Trailers => {
                    let polled = self.recv.poll_recv_trailers(cx);
                    if polled.is_ready() {
                        self.phase = Phase::Done;
                    }
                    return match polled {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Ok(Some(trailers))) => {
                            Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                        }
                        Poll::Ready(Ok(None)) => Poll::Ready(None),
                        Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
                    };
                }
                Phase::Done => return Poll::Ready(None),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.phase, Phase::Done)
    }
}
