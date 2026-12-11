use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::debug;

// These ports sit outside the WAF, so they have to protect themselves from whoever can reach them.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(120);
/// One browser tab rarely has more than a dozen requests in flight; the rest only hold memory.
pub(crate) const H2_MAX_STREAMS: u32 = 64;
pub(crate) const MAX_HEADER_LIST_BYTES: u32 = 64 * 1024;
const H2_PING_INTERVAL: Duration = Duration::from_secs(30);
const H2_PING_TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) type ApiResponse = Response<Full<Bytes>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorReply {
    pub error: String,
}

/// A request that will not be carried out, with what to tell the caller.
pub(crate) struct Refusal(pub(crate) StatusCode, pub(crate) String);

impl Refusal {
    pub(crate) fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self(status, message.into())
    }

    pub(crate) fn internal(err: impl ToString) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
    }

    pub(crate) fn unprocessable(err: impl ToString) -> Self {
        Self(StatusCode::UNPROCESSABLE_ENTITY, err.to_string())
    }

    pub(crate) fn bad_request(err: impl ToString) -> Self {
        Self(StatusCode::BAD_REQUEST, err.to_string())
    }

    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }
}

impl From<crate::cluster::SyncedFileError> for Refusal {
    fn from(err: crate::cluster::SyncedFileError) -> Self {
        use crate::cluster::SyncedFileError as Error;

        let status = match err {
            Error::InvalidName { .. } | Error::SymlinkInPath { .. } => StatusCode::BAD_REQUEST,
            Error::SameSet { .. } => StatusCode::CONFLICT,
            Error::InvalidContent { .. }
            | Error::TooManyPrefixes { .. }
            | Error::NodeBudget { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            Error::TooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Error::Io { .. } => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self(status, err.to_string())
    }
}

pub(crate) fn json_response(status: StatusCode, body: &impl Serialize) -> ApiResponse {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let mut response = Response::new(Full::new(Bytes::from(bytes)));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

pub(crate) fn reply(outcome: Result<impl Serialize, Refusal>) -> ApiResponse {
    match outcome {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(Refusal(status, error)) => json_response(status, &ErrorReply { error }),
    }
}

pub(crate) async fn read_body(body: Incoming, limit: usize) -> Result<Bytes, Refusal> {
    use crate::proxy::body_limit::{BodyPace, CollectError, collect_paced};
    match collect_paced(body, limit, BodyPace::DEFAULT, BODY_TIMEOUT).await {
        Ok(bytes) => Ok(bytes),
        Err(CollectError::TooLarge) => Err(Refusal::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("body exceeds {limit} bytes"),
        )),
        Err(CollectError::Stream) => Err(Refusal::bad_request("the body could not be read")),
        Err(CollectError::TimedOut) => Err(Refusal::new(
            StatusCode::REQUEST_TIMEOUT,
            "timed out reading the body",
        )),
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct AdminLimits {
    pub(crate) max_connections: usize,
    pub(crate) keep_alive: bool,
    /// Per IPv4 address or IPv6 client prefix. Known peers are not held to it. `0` is unlimited.
    pub(crate) per_address: usize,
    /// Of `max_connections`, how many only known peers may take, so that holding every other
    /// slot cannot keep them out.
    pub(crate) reserved: usize,
}

impl AdminLimits {
    pub(crate) const fn shared(max_connections: usize, keep_alive: bool) -> Self {
        Self {
            max_connections,
            keep_alive,
            per_address: 0,
            reserved: 0,
        }
    }
}

/// Who may connect, decided at accept before any TLS work.
pub(crate) trait Admission: Send + Sync + 'static {
    fn allows(&self, peer: IpAddr) -> bool;
    /// May use the reserved slots and is not held to the per-address cap.
    fn is_known(&self, peer: IpAddr) -> bool;
}

pub(super) struct Slots {
    limits: AdminLimits,
    state: Mutex<SlotState>,
}

#[derive(Default)]
struct SlotState {
    open: usize,
    by_address: HashMap<IpAddr, usize>,
}

pub(super) struct Slot {
    slots: Arc<Slots>,
    address: Option<IpAddr>,
}

impl Slots {
    pub(super) fn new(limits: AdminLimits) -> Self {
        Self {
            limits,
            state: Mutex::default(),
        }
    }

    pub(super) fn take(self: &Arc<Self>, peer: IpAddr, known: bool) -> Option<Slot> {
        let limits = self.limits;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ceiling = if known {
            limits.max_connections
        } else {
            limits.max_connections.saturating_sub(limits.reserved)
        };
        if state.open >= ceiling {
            return None;
        }
        let address = (!known && limits.per_address > 0).then(|| crate::net::client_bucket(peer));
        if let Some(address) = address {
            let held = state.by_address.entry(address).or_default();
            if *held >= limits.per_address {
                return None;
            }
            *held += 1;
        }
        state.open += 1;
        Some(Slot {
            slots: Arc::clone(self),
            address,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self
            .slots
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.open -= 1;
        if let Some(address) = self.address
            && let Some(held) = state.by_address.get_mut(&address)
        {
            *held -= 1;
            if *held == 0 {
                state.by_address.remove(&address);
            }
        }
    }
}

pub(crate) async fn run_admin_listener<H, F>(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    limits: AdminLimits,
    admission: Option<Arc<dyn Admission>>,
    mut shutdown: watch::Receiver<bool>,
    handler: H,
) where
    H: Fn(Request<Incoming>, SocketAddr) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = ApiResponse> + Send + 'static,
{
    let slots = Arc::new(Slots::new(limits));
    let mut accept_errors = crate::net::AcceptErrors::default();

    loop {
        let (stream, peer) = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(err) => {
                    accept_errors.handle(&err, "admin").await;
                    continue;
                }
            },
        };
        let ip = peer.ip().to_canonical();
        if admission
            .as_ref()
            .is_some_and(|admission| !admission.allows(ip))
        {
            continue;
        }
        let known = ip.is_loopback()
            || admission
                .as_ref()
                .is_some_and(|admission| admission.is_known(ip));
        let Some(slot) = slots.take(ip, known) else {
            continue;
        };

        let (acceptor, shutdown, handler) = (acceptor.clone(), shutdown.clone(), handler.clone());
        tokio::spawn(async move {
            let _slot = slot;
            serve_stream(stream, peer, acceptor, limits, shutdown, handler).await;
        });
    }
}

async fn serve_stream<H, F>(
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: Option<TlsAcceptor>,
    limits: AdminLimits,
    shutdown: watch::Receiver<bool>,
    handler: H,
) where
    H: Fn(Request<Incoming>, SocketAddr) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = ApiResponse> + Send + 'static,
{
    let _ = stream.set_nodelay(true);
    let Some(acceptor) = acceptor else {
        return serve_http(stream, peer, limits, false, shutdown, handler).await;
    };

    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(tls)) => {
            // Only listeners whose acceptor offers `h2` can end up here with it.
            let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            serve_http(tls, peer, limits, h2, shutdown, handler).await;
        }
        Ok(Err(err)) => debug!(%err, "Admin TLS handshake failed"),
        Err(_) => debug!("Admin TLS handshake timed out"),
    }
}

pub(crate) async fn serve_http<I, H, F>(
    io: I,
    peer: SocketAddr,
    limits: AdminLimits,
    h2: bool,
    mut shutdown: watch::Receiver<bool>,
    handler: H,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Fn(Request<Incoming>, SocketAddr) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = ApiResponse> + Send + 'static,
{
    let service = service_fn(move |req| {
        let response = handler(req, peer);
        async move { Ok::<_, Infallible>(response.await) }
    });
    macro_rules! drive {
        ($connection:expr) => {{
            let connection = $connection;
            tokio::pin!(connection);
            tokio::select! {
                _ = connection.as_mut() => {}
                _ = shutdown.changed() => {
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
        }};
    }
    if h2 {
        drive!(
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .max_concurrent_streams(H2_MAX_STREAMS)
                .max_header_list_size(MAX_HEADER_LIST_BYTES)
                .max_pending_accept_reset_streams(Some(20))
                .keep_alive_interval(Some(H2_PING_INTERVAL))
                .keep_alive_timeout(H2_PING_TIMEOUT)
                .serve_connection(TokioIo::new(io), service)
        );
    } else {
        drive!(
            hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .keep_alive(limits.keep_alive)
                .serve_connection(TokioIo::new(io), service)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slots(max_connections: usize, per_address: usize, reserved: usize) -> Arc<Slots> {
        Arc::new(Slots {
            limits: AdminLimits {
                max_connections,
                keep_alive: true,
                per_address,
                reserved,
            },
            state: Mutex::default(),
        })
    }

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("ip")
    }

    #[test]
    fn one_address_holds_at_most_its_share() {
        let slots = slots(100, 2, 0);
        let held = [
            slots.take(ip("2001:db8::1"), false).expect("first"),
            slots.take(ip("2001:db8::2"), false).expect("same /64"),
        ];

        assert!(slots.take(ip("2001:db8::3"), false).is_none());
        assert!(slots.take(ip("192.0.2.1"), false).is_some());
        drop(held);
        assert!(slots.take(ip("2001:db8::3"), false).is_some());
    }

    #[test]
    fn strangers_filling_every_open_slot_leave_the_reserve_to_known_peers() {
        let slots = slots(4, 1, 2);
        let _strangers: Vec<_> = ["192.0.2.1", "192.0.2.2"]
            .into_iter()
            .map(|peer| slots.take(ip(peer), false).expect("open slot"))
            .collect();

        assert!(slots.take(ip("192.0.2.3"), false).is_none());
        let known = [
            slots.take(ip("198.51.100.1"), true).expect("reserved"),
            slots
                .take(ip("198.51.100.1"), true)
                .expect("no per-address cap"),
        ];
        assert!(slots.take(ip("198.51.100.1"), true).is_none());
        drop(known);
        assert_eq!(slots.state.lock().expect("lock").open, 2);
    }
}
