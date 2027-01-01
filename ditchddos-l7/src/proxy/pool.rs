use crate::proxy::ProxyError;
use crate::proxy::body_limit::BodyAbortSignal;
use crate::server::handler::{BodyError, ReqBody, RespBody};
use crate::tls::{AcceptAnyServerCert, crypto_provider, system_root_store};
use arc_swap::ArcSwapOption;
use bytes::Bytes;
use http::Uri;
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::client::conn::http2::SendRequest as H2SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::Sleep;
use tokio_rustls::TlsConnector;

pub const DEFAULT_POOL_MAX_IDLE_PER_ORIGIN: usize = 64;
pub const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const H2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
const H2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// A stream can then hold at most this much of the shared connection's window unread, and the
/// connection window covers many such streams, so a few clients that stop reading cannot starve
/// the others.
const H2_STREAM_WINDOW: u32 = 256 * 1024;
const H2_CONNECTION_WINDOW: u32 = H2_STREAM_WINDOW * 256;
/// Streams one client bucket may hold on a shared HTTP/2 connection. Past it, the client's
/// requests go over HTTP/1.1 connections of their own.
const H2_STREAMS_PER_CLIENT: usize = 32;
/// Streams all clients together may hold on the shared connection: half of 100, the smallest
/// `SETTINGS_MAX_CONCURRENT_STREAMS` origins commonly send (nginx 128), so buckets that each stay
/// within their share cannot fill the peer's slots and queue everyone else behind unread streams.
/// Past it, requests go over HTTP/1.1.
const H2_SHARED_STREAMS: usize = 50;
/// Servers allow at least this many by default. The connection window is wide enough for all of
/// them, so one client that does not read holds up nobody else.
const GRPC_STREAMS_PER_CONNECTION: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpstreamScheme {
    Http,
    Https,
}

impl UpstreamScheme {
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// Part of the pool key, so connections made under different verification never mix.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpstreamTls {
    pub verify: bool,
    pub ca_path: Option<PathBuf>,
    pub sni: Option<String>,
}

impl Default for UpstreamTls {
    fn default() -> Self {
        Self {
            verify: true,
            ca_path: None,
            sni: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpstreamOrigin {
    pub scheme: UpstreamScheme,
    pub host: String,
    pub port: u16,
    pub tls: UpstreamTls,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedBackendTarget {
    pub origin: UpstreamOrigin,
    pub base_path: String,
}

impl ParsedBackendTarget {
    pub(crate) fn parse(backend_url: &str) -> Result<Self, ProxyError> {
        let uri: Uri =
            backend_url
                .trim()
                .parse()
                .map_err(|source| ProxyError::InvalidBackendUrl {
                    url: backend_url.to_string(),
                    source,
                })?;

        let scheme = match uri.scheme_str() {
            Some(s) if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("ws") => {
                UpstreamScheme::Http
            }
            Some(s) if s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("wss") => {
                UpstreamScheme::Https
            }
            Some(other) => {
                return Err(ProxyError::UnsupportedBackendScheme {
                    scheme: other.to_string(),
                });
            }
            None => {
                return Err(ProxyError::MissingBackendAuthority {
                    url: backend_url.to_string(),
                });
            }
        };

        let authority = uri
            .authority()
            .ok_or_else(|| ProxyError::MissingBackendAuthority {
                url: backend_url.to_string(),
            })?;

        let raw_host = authority.host();
        let host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_ascii_lowercase();
        if host.is_empty() {
            return Err(ProxyError::MissingBackendAuthority {
                url: backend_url.to_string(),
            });
        }

        let port = authority
            .port_u16()
            .unwrap_or_else(|| scheme.default_port());
        let base_path = uri.path().trim_end_matches('/').to_string();

        Ok(Self {
            origin: UpstreamOrigin {
                scheme,
                host,
                port,
                tls: UpstreamTls::default(),
            },
            base_path,
        })
    }

    #[must_use]
    pub(crate) fn with_tls(mut self, tls: UpstreamTls) -> Self {
        if self.origin.scheme == UpstreamScheme::Https {
            self.origin.tls = tls;
        }
        self
    }

    pub(crate) fn build_origin_form_uri(&self, incoming_uri: &Uri) -> Result<Uri, ProxyError> {
        if incoming_uri.path() == "*" && self.base_path.is_empty() && incoming_uri.query().is_none()
        {
            return Ok(Uri::from_static("*"));
        }

        let raw_path = incoming_uri.path();
        if self.base_path.is_empty()
            && raw_path.starts_with('/')
            && let Some(path_and_query) = incoming_uri.path_and_query()
        {
            return Ok(Uri::from(path_and_query.clone()));
        }
        let normalized_path: &str = if raw_path.starts_with('/') {
            raw_path
        } else {
            "/"
        };

        let combined_path: Cow<'_, str> = if self.base_path.is_empty() {
            Cow::Borrowed(normalized_path)
        } else if normalized_path == "/" {
            Cow::Borrowed(self.base_path.as_str())
        } else {
            Cow::Owned(format!("{}{}", self.base_path, normalized_path))
        };

        let target_str: Cow<'_, str> = match incoming_uri.query() {
            Some(query) => Cow::Owned(format!("{combined_path}?{query}")),
            None => combined_path,
        };

        target_str
            .parse::<Uri>()
            .map_err(|source| ProxyError::InvalidTargetUri { source })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimeoutPhase {
    Read,
    Write,
}

impl TimeoutPhase {
    const fn to_code(self) -> u8 {
        match self {
            Self::Read => 1,
            Self::Write => 2,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Read),
            2 => Some(Self::Write),
            _ => None,
        }
    }
}

/// Shared per-connection timeout state. Deactivated (`0`) while sitting idle in the Keep-Alive pool
/// so Hyper's background EOF watcher does not close idle pooled sockets prematurely.
#[derive(Debug, Default)]
pub(crate) struct IoTimeoutBudget {
    read_timeout_ms: AtomicU64,
    write_timeout_ms: AtomicU64,
    timed_out: AtomicU8,
}

impl IoTimeoutBudget {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn activate(&self, read_timeout_ms: u64, write_timeout_ms: u64) {
        self.timed_out.store(0, Ordering::Release);
        self.read_timeout_ms
            .store(read_timeout_ms, Ordering::Release);
        self.write_timeout_ms
            .store(write_timeout_ms, Ordering::Release);
    }

    pub(crate) fn deactivate(&self) {
        self.read_timeout_ms.store(0, Ordering::Release);
        self.write_timeout_ms.store(0, Ordering::Release);
    }

    #[must_use]
    pub(crate) fn timed_out(&self) -> Option<TimeoutPhase> {
        TimeoutPhase::from_code(self.timed_out.load(Ordering::Acquire))
    }

    fn record_timeout(&self, phase: TimeoutPhase) {
        let _ = self.timed_out.compare_exchange(
            0,
            phase.to_code(),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    fn read_ms(&self) -> u64 {
        self.read_timeout_ms.load(Ordering::Acquire)
    }

    fn write_ms(&self) -> u64 {
        self.write_timeout_ms.load(Ordering::Acquire)
    }
}

enum UpstreamIo {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

/// Holds a permit of the node's descriptor budget for as long as the socket is open.
pub(crate) struct UpstreamStream {
    io: UpstreamIo,
    _descriptor: tokio::sync::OwnedSemaphorePermit,
}

impl UpstreamStream {
    fn negotiated_h2(&self) -> bool {
        match &self.io {
            UpstreamIo::Plain(_) => false,
            UpstreamIo::Tls(stream) => stream.get_ref().1.alpn_protocol() == Some(b"h2"),
        }
    }
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.io {
            UpstreamIo::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamIo::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.io {
            UpstreamIo::Plain(s) => Pin::new(s).poll_write(cx, buf),
            UpstreamIo::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.io {
            UpstreamIo::Plain(s) => Pin::new(s).poll_flush(cx),
            UpstreamIo::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.io {
            UpstreamIo::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamIo::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub(crate) struct TimeoutIo<S> {
    inner: S,
    budget: Arc<IoTimeoutBudget>,
    read_sleep: Deadline,
    write_sleep: Deadline,
}

impl<S: Unpin> TimeoutIo<S> {
    #[must_use]
    pub(crate) fn new(inner: S, budget: Arc<IoTimeoutBudget>) -> Self {
        Self {
            inner,
            budget,
            read_sleep: Deadline::default(),
            write_sleep: Deadline::default(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TimeoutIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(res) => {
                this.read_sleep.disarm();
                Poll::Ready(res)
            }
            Poll::Pending => {
                let timeout_ms = this.budget.read_ms();
                if timeout_ms == 0 {
                    this.read_sleep.disarm();
                    return Poll::Pending;
                }
                if this
                    .read_sleep
                    .expired(cx, Duration::from_millis(timeout_ms))
                {
                    this.budget.record_timeout(TimeoutPhase::Read);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "upstream read timeout exceeded",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TimeoutIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(res) => {
                this.write_sleep.disarm();
                Poll::Ready(res)
            }
            Poll::Pending => poll_write_deadline(&mut this.write_sleep, &this.budget, cx),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(res) => {
                this.write_sleep.disarm();
                Poll::Ready(res)
            }
            Poll::Pending => poll_write_deadline(&mut this.write_sleep, &this.budget, cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.write_sleep.disarm();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// One timer per direction, re-armed in place, so that a wait after progress costs no new
/// allocation.
#[derive(Default)]
struct Deadline {
    sleep: Option<Pin<Box<Sleep>>>,
    armed: bool,
}

impl Deadline {
    const fn disarm(&mut self) {
        self.armed = false;
    }

    fn expired(&mut self, cx: &mut Context<'_>, after: Duration) -> bool {
        if !self.armed {
            let deadline = tokio::time::Instant::now() + after;
            match &mut self.sleep {
                Some(sleep) => sleep.as_mut().reset(deadline),
                None => self.sleep = Some(Box::pin(tokio::time::sleep_until(deadline))),
            }
            self.armed = true;
        }
        let fired = self
            .sleep
            .as_mut()
            .is_some_and(|sleep| sleep.as_mut().poll(cx).is_ready());
        if fired {
            self.armed = false;
        }
        fired
    }
}

fn poll_write_deadline<T>(
    write_sleep: &mut Deadline,
    budget: &IoTimeoutBudget,
    cx: &mut Context<'_>,
) -> Poll<io::Result<T>> {
    let timeout_ms = budget.write_ms();
    if timeout_ms == 0 {
        write_sleep.disarm();
        return Poll::Pending;
    }
    if write_sleep.expired(cx, Duration::from_millis(timeout_ms)) {
        budget.record_timeout(TimeoutPhase::Write);
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "upstream write timeout exceeded",
        )));
    }
    Poll::Pending
}

struct IdleConn {
    sender: SendRequest<ReqBody>,
    conn_task: JoinHandle<()>,
    budget: Arc<IoTimeoutBudget>,
    idle_since: Instant,
}

impl IdleConn {
    fn usable(&self, now: Instant, idle_timeout: Duration) -> bool {
        now.duration_since(self.idle_since) < idle_timeout
            && !self.conn_task.is_finished()
            && !self.sender.is_closed()
    }
}

struct SharedH2 {
    sender: H2SendRequest<ReqBody>,
    /// Milliseconds since `EPOCH`, so requests can mark it without a lock.
    last_used_ms: AtomicU64,
}

static EPOCH: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

fn millis(at: Instant) -> u64 {
    u64::try_from(at.saturating_duration_since(*EPOCH).as_millis()).unwrap_or(u64::MAX)
}

impl SharedH2 {
    fn new(sender: H2SendRequest<ReqBody>) -> Arc<Self> {
        Arc::new(Self {
            sender,
            last_used_ms: AtomicU64::new(millis(Instant::now())),
        })
    }

    fn alive(&self, now_ms: u64, idle_timeout: Duration) -> bool {
        let idle_ms = now_ms.saturating_sub(self.last_used_ms.load(Ordering::Relaxed));
        !self.sender.is_closed() && u128::from(idle_ms) < idle_timeout.as_millis()
    }
}

/// One client's stream on the shared HTTP/2 connection, given back when the response ends.
struct H2Share {
    origin: Arc<OriginPool>,
    client: IpAddr,
}

impl Drop for H2Share {
    fn drop(&mut self) {
        let mut shares = self.origin.h2_shares();
        if let Some(held) = shares.clients.get_mut(&self.client) {
            *held -= 1;
            if *held == 0 {
                shares.clients.remove(&self.client);
            }
            shares.total -= 1;
        }
    }
}

#[derive(Default)]
struct H2Shares {
    clients: HashMap<IpAddr, usize>,
    total: usize,
}

/// The connections to one origin: idle HTTP/1.1 sockets and at most one multiplexed HTTP/2
/// connection.
pub struct OriginPool {
    origin: UpstreamOrigin,
    idle: Mutex<VecDeque<IdleConn>>,
    h2: ArcSwapOption<SharedH2>,
    h2_shares: Mutex<H2Shares>,
    /// Held while dialing an origin known to speak HTTP/2, so a burst opens one connection.
    h2_dial: tokio::sync::Mutex<()>,
    speaks_h2: AtomicBool,
    /// Apart from `h2`: gRPC servers close connections that ping as often as that one does.
    grpc: Mutex<Vec<Arc<GrpcConn>>>,
    grpc_dial: tokio::sync::Mutex<()>,
}

/// An HTTP/2 connection for gRPC calls.
struct GrpcConn {
    sender: H2SendRequest<ReqBody>,
    streams: AtomicUsize,
    idle_since_ms: AtomicU64,
}

/// One call on a [`GrpcConn`], given back when dropped.
pub(crate) struct GrpcStream {
    origin: Arc<OriginPool>,
    conn: Arc<GrpcConn>,
}

impl GrpcStream {
    pub(crate) fn is_encrypted(&self) -> bool {
        self.origin.origin.scheme == UpstreamScheme::Https
    }

    pub(crate) async fn send(
        &self,
        req: http::Request<ReqBody>,
    ) -> hyper::Result<http::Response<Incoming>> {
        self.conn.sender.clone().send_request(req).await
    }

    /// Later calls open another connection.
    pub(crate) fn discard(&self) {
        self.origin
            .grpc()
            .retain(|conn| !Arc::ptr_eq(conn, &self.conn));
    }
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        self.conn
            .idle_since_ms
            .store(millis(Instant::now()), Ordering::Relaxed);
        self.conn.streams.fetch_sub(1, Ordering::AcqRel);
    }
}

impl OriginPool {
    fn new(origin: UpstreamOrigin) -> Self {
        Self {
            origin,
            idle: Mutex::new(VecDeque::new()),
            h2: ArcSwapOption::empty(),
            h2_shares: Mutex::default(),
            h2_dial: tokio::sync::Mutex::new(()),
            speaks_h2: AtomicBool::new(false),
            grpc: Mutex::default(),
            grpc_dial: tokio::sync::Mutex::new(()),
        }
    }

    fn grpc(&self) -> std::sync::MutexGuard<'_, Vec<Arc<GrpcConn>>> {
        self.grpc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Room on an open gRPC connection, on the busiest one that has any, so that others can idle
    /// out.
    fn open_grpc(self: &Arc<Self>, idle_timeout: Duration) -> Option<GrpcStream> {
        let now = millis(Instant::now());
        let mut conns = self.grpc();
        conns.retain(|conn| {
            let idle = now.saturating_sub(conn.idle_since_ms.load(Ordering::Relaxed));
            !conn.sender.is_closed()
                && (conn.streams.load(Ordering::Acquire) > 0
                    || u128::from(idle) < idle_timeout.as_millis())
        });
        let conn = conns
            .iter()
            .filter(|conn| conn.streams.load(Ordering::Acquire) < GRPC_STREAMS_PER_CONNECTION)
            .max_by_key(|conn| conn.streams.load(Ordering::Acquire))?;
        conn.streams.fetch_add(1, Ordering::AcqRel);
        Some(GrpcStream {
            origin: Arc::clone(self),
            conn: Arc::clone(conn),
        })
    }

    fn idle(&self) -> std::sync::MutexGuard<'_, VecDeque<IdleConn>> {
        self.idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn h2_shares(&self) -> std::sync::MutexGuard<'_, H2Shares> {
        self.h2_shares
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `None` when the client already holds its share of the shared connection, or all clients
    /// together hold the connection's.
    fn take_h2_share(self: &Arc<Self>, client: IpAddr) -> Option<H2Share> {
        let mut shares = self.h2_shares();
        if shares.total >= H2_SHARED_STREAMS {
            return None;
        }
        let held = shares.clients.entry(client).or_default();
        if *held >= H2_STREAMS_PER_CLIENT {
            return None;
        }
        *held += 1;
        shares.total += 1;
        Some(H2Share {
            origin: Arc::clone(self),
            client,
        })
    }

    fn drop_stale_front(deque: &mut VecDeque<IdleConn>, now: Instant, idle_timeout: Duration) {
        while let Some(front) = deque.front() {
            if front.usable(now, idle_timeout) {
                break;
            }
            if let Some(stale) = deque.pop_front() {
                stale.conn_task.abort();
            }
        }
    }

    fn pop_fresh_idle(&self, idle_timeout: Duration) -> Option<IdleConn> {
        let mut deque = self.idle();
        let now = Instant::now();
        Self::drop_stale_front(&mut deque, now, idle_timeout);

        // LIFO reuse picks the warmest socket least likely to have hit backend idle FIN.
        while let Some(candidate) = deque.pop_back() {
            if candidate.usable(now, idle_timeout) {
                return Some(candidate);
            }
            candidate.conn_task.abort();
        }
        None
    }

    fn shared_h2(&self, idle_timeout: Duration) -> Option<H2SendRequest<ReqBody>> {
        let current = self.h2.load();
        let shared = current.as_ref()?;
        let now = millis(Instant::now());
        if shared.alive(now, idle_timeout) {
            shared.last_used_ms.store(now, Ordering::Relaxed);
            return Some(shared.sender.clone());
        }
        // Only the connection judged here: one dialed meanwhile stays.
        self.h2.compare_and_swap(&*current, None);
        None
    }

    /// Whether anything still refers to this origin or it holds a live connection.
    fn in_use(self: &Arc<Self>, idle_timeout: Duration) -> bool {
        if Arc::strong_count(self) > 1 {
            return true;
        }
        let now = Instant::now();
        let mut deque = self.idle();
        Self::drop_stale_front(&mut deque, now, idle_timeout);
        !deque.is_empty()
            || self.shared_h2_alive(now, idle_timeout)
            || self.grpc().iter().any(|conn| !conn.sender.is_closed())
    }

    fn shared_h2_alive(&self, now: Instant, idle_timeout: Duration) -> bool {
        self.h2
            .load()
            .as_ref()
            .is_some_and(|shared| shared.alive(millis(now), idle_timeout))
    }
}

/// How one checkout may use its origin.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Checkout {
    pub(crate) connect_timeout: Option<Duration>,
    pub(crate) http2: bool,
    pub(crate) max_idle: usize,
    /// The client bucket the request is for, which bounds its share of a shared connection.
    pub(crate) client: Option<IpAddr>,
}

type OriginMap = Mutex<HashMap<UpstreamOrigin, Arc<OriginPool>>>;
/// A failed build is kept for a while too, so that a bad `ca_path` is not read again per request.
type TlsConfigMap = Mutex<
    HashMap<(Option<UpstreamTls>, bool), (Result<Arc<rustls::ClientConfig>, String>, Instant)>,
>;
const TLS_FAILURE_KEPT: Duration = Duration::from_secs(30);
const DESCRIPTOR_WAIT: Duration = Duration::from_secs(30);
/// An idle connection is ready at once. One that is not still has work of its own, and whoever
/// waited for it would be held up for as long as that takes.
const READY_WAIT: Duration = Duration::from_millis(100);
const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;

/// Keep-Alive connection pool supporting `http://` and `https://` upstreams with per-request
/// deadlines. HTTPS origins that pick `h2` share one multiplexed connection.
#[derive(Clone)]
pub struct UpstreamPool {
    origins: Arc<OriginMap>,
    max_idle_per_origin: usize,
    idle_timeout: Duration,
    custom_tls_config: Option<Arc<rustls::ClientConfig>>,
    tls_configs: Arc<TlsConfigMap>,
    connections_created: Arc<AtomicU64>,
    outbound_policy: bool,
}

impl std::fmt::Debug for UpstreamPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamPool")
            .field("max_idle_per_origin", &self.max_idle_per_origin)
            .field("idle_timeout", &self.idle_timeout)
            .field(
                "connections_created",
                &self.connections_created.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl Default for UpstreamPool {
    fn default() -> Self {
        Self::new(DEFAULT_POOL_MAX_IDLE_PER_ORIGIN, DEFAULT_POOL_IDLE_TIMEOUT)
    }
}

impl UpstreamPool {
    #[must_use]
    pub fn new(max_idle_per_origin: usize, idle_timeout: Duration) -> Self {
        Self {
            origins: Arc::default(),
            max_idle_per_origin,
            idle_timeout,
            custom_tls_config: None,
            tls_configs: Arc::default(),
            connections_created: Arc::new(AtomicU64::new(0)),
            outbound_policy: false,
        }
    }

    /// For destinations an API token may choose, see [`crate::net::connect_tcp_outbound`].
    #[must_use]
    pub fn with_outbound_policy(mut self) -> Self {
        self.outbound_policy = true;
        self
    }

    #[must_use]
    pub fn with_tls_config(mut self, tls_config: Arc<rustls::ClientConfig>) -> Self {
        self.custom_tls_config = Some(tls_config);
        self
    }

    #[must_use]
    pub fn connections_created(&self) -> u64 {
        self.connections_created.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn idle_count(&self, origin: &UpstreamOrigin) -> usize {
        let origins = self
            .origins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        origins.get(origin).map_or(0, |pool| pool.idle().len())
    }

    /// The pool of `origin`, which callers on a hot path keep instead of looking it up again.
    #[must_use]
    pub fn origin(&self, origin: &UpstreamOrigin) -> Arc<OriginPool> {
        let mut origins = self
            .origins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pool) = origins.get(origin) {
            return Arc::clone(pool);
        }
        origins.retain(|_, pool| pool.in_use(self.idle_timeout));
        let pool = Arc::new(OriginPool::new(origin.clone()));
        origins.insert(origin.clone(), Arc::clone(&pool));
        pool
    }

    pub(crate) async fn checkout_or_connect(
        &self,
        origin: &UpstreamOrigin,
        connect_timeout: Option<Duration>,
    ) -> Result<(CheckedOutConn, bool), ProxyError> {
        let checkout = Checkout {
            connect_timeout,
            http2: false,
            max_idle: self.max_idle_per_origin,
            client: None,
        };
        self.checkout(&self.origin(origin), checkout).await
    }

    pub(crate) async fn checkout(
        &self,
        origin: &Arc<OriginPool>,
        checkout: Checkout,
    ) -> Result<(CheckedOutConn, bool), ProxyError> {
        let mut http2 = checkout.http2 && origin.origin.scheme == UpstreamScheme::Https;
        let mut share = None;
        if http2 && let Some(client) = checkout.client {
            share = origin.take_h2_share(client);
            http2 = share.is_some();
        }
        if http2 && let Some(sender) = origin.shared_h2(self.idle_timeout) {
            return Ok((self.checked_out_h2(origin, sender, share), true));
        }

        // One deadline for all of them, so a run of stuck connections costs one wait.
        let ready_by = tokio::time::Instant::now() + READY_WAIT;
        while let Some(mut candidate) = origin.pop_fresh_idle(self.idle_timeout) {
            let ready = tokio::time::timeout_at(ready_by, candidate.sender.ready()).await;
            if matches!(ready, Ok(Ok(()))) {
                let checked = CheckedOutConn {
                    origin: Arc::clone(origin),
                    max_idle: checkout.max_idle,
                    idle_timeout: self.idle_timeout,
                    link: Link::H1 {
                        sender: Some(candidate.sender),
                        conn_task: Some(candidate.conn_task),
                    },
                    budget: candidate.budget,
                    upload: None,
                };
                return Ok((checked, true));
            }
            candidate.conn_task.abort();
        }

        if !http2 {
            let conn = self
                .connect_h1(origin, checkout.connect_timeout, checkout.max_idle)
                .await?;
            return Ok((conn, false));
        }

        let mut connect_timeout = checkout.connect_timeout;
        let _dialing = if origin.speaks_h2.load(Ordering::Relaxed) {
            // Waiting for another request's dial counts toward the connect timeout, or requests
            // to an origin that does not answer would dial one after another.
            let asked = Instant::now();
            let wait = connect_timeout.unwrap_or(DESCRIPTOR_WAIT);
            let guard = tokio::time::timeout(wait, origin.h2_dial.lock())
                .await
                .map_err(|_| ProxyError::ConnectTimeout)?;
            connect_timeout = connect_timeout.map(|limit| limit.saturating_sub(asked.elapsed()));
            if let Some(sender) = origin.shared_h2(self.idle_timeout) {
                return Ok((self.checked_out_h2(origin, sender, share), true));
            }
            Some(guard)
        } else {
            None
        };

        let stream = self.dial(&origin.origin, connect_timeout, true).await?;
        if !stream.negotiated_h2() {
            origin.speaks_h2.store(false, Ordering::Relaxed);
            let conn = self
                .handshake_h1(origin, stream, connect_timeout, checkout.max_idle, false)
                .await?;
            return Ok((conn, false));
        }

        let handshake = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .initial_stream_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONNECTION_WINDOW)
            .keep_alive_interval(H2_KEEP_ALIVE_INTERVAL)
            .keep_alive_timeout(H2_KEEP_ALIVE_TIMEOUT)
            .handshake(TokioIo::new(stream));
        let (sender, conn) = match connect_timeout {
            Some(timeout) => tokio::time::timeout(timeout, handshake)
                .await
                .map_err(|_| ProxyError::ConnectTimeout)?
                .map_err(ProxyError::UpstreamHttp)?,
            None => handshake.await.map_err(ProxyError::UpstreamHttp)?,
        };
        self.connections_created.fetch_add(1, Ordering::AcqRel);
        tokio::spawn(async move {
            let _ = conn.await;
        });
        origin.speaks_h2.store(true, Ordering::Relaxed);
        origin.h2.store(Some(SharedH2::new(sender.clone())));
        Ok((self.checked_out_h2(origin, sender, share), false))
    }

    fn checked_out_h2(
        &self,
        origin: &Arc<OriginPool>,
        sender: H2SendRequest<ReqBody>,
        share: Option<H2Share>,
    ) -> CheckedOutConn {
        CheckedOutConn {
            origin: Arc::clone(origin),
            max_idle: 0,
            idle_timeout: self.idle_timeout,
            link: Link::H2 {
                sender,
                _share: share,
            },
            budget: Arc::new(IoTimeoutBudget::new()),
            upload: None,
        }
    }

    /// A stream for one gRPC call. Plain-text backends are spoken to in HTTP/2 from the first byte.
    pub(crate) async fn grpc_stream(
        &self,
        origin: &Arc<OriginPool>,
        connect_timeout: Option<Duration>,
    ) -> Result<GrpcStream, ProxyError> {
        if let Some(stream) = origin.open_grpc(self.idle_timeout) {
            return Ok(stream);
        }
        let dial = async {
            // A burst of calls shares the connection the first of them opens.
            let _dialing = origin.grpc_dial.lock().await;
            if let Some(stream) = origin.open_grpc(self.idle_timeout) {
                return Ok(stream);
            }
            let stream = self.dial(&origin.origin, connect_timeout, true).await?;
            if origin.origin.scheme == UpstreamScheme::Https && !stream.negotiated_h2() {
                return Err(ProxyError::NoHttp2);
            }
            let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .initial_stream_window_size(H2_STREAM_WINDOW)
                .initial_connection_window_size(H2_CONNECTION_WINDOW)
                .handshake(TokioIo::new(stream))
                .await
                .map_err(ProxyError::UpstreamHttp)?;
            self.connections_created.fetch_add(1, Ordering::AcqRel);
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let conn = Arc::new(GrpcConn {
                sender,
                streams: AtomicUsize::new(1),
                idle_since_ms: AtomicU64::new(millis(Instant::now())),
            });
            origin.grpc().push(Arc::clone(&conn));
            Ok(GrpcStream {
                origin: Arc::clone(origin),
                conn,
            })
        };
        tokio::time::timeout(connect_timeout.unwrap_or(DESCRIPTOR_WAIT), dial)
            .await
            .map_err(|_| ProxyError::ConnectTimeout)?
    }

    pub(crate) async fn connect_fresh_http1(
        &self,
        origin: &UpstreamOrigin,
        connect_timeout: Option<Duration>,
    ) -> Result<CheckedOutConn, ProxyError> {
        self.connect_h1(
            &self.origin(origin),
            connect_timeout,
            self.max_idle_per_origin,
        )
        .await
    }

    pub(crate) async fn connect_h1(
        &self,
        origin: &Arc<OriginPool>,
        connect_timeout: Option<Duration>,
        max_idle: usize,
    ) -> Result<CheckedOutConn, ProxyError> {
        let stream = self.dial(&origin.origin, connect_timeout, false).await?;
        self.handshake_h1(origin, stream, connect_timeout, max_idle, false)
            .await
    }

    /// A connection of its own for a request that may become a WebSocket tunnel. It never goes to
    /// the pool.
    pub(crate) async fn connect_upgradable(
        &self,
        origin: &Arc<OriginPool>,
        connect_timeout: Option<Duration>,
    ) -> Result<CheckedOutConn, ProxyError> {
        let stream = self.dial(&origin.origin, connect_timeout, false).await?;
        self.handshake_h1(origin, stream, connect_timeout, 0, true)
            .await
    }

    async fn handshake_h1(
        &self,
        origin: &Arc<OriginPool>,
        stream: UpstreamStream,
        connect_timeout: Option<Duration>,
        max_idle: usize,
        upgradable: bool,
    ) -> Result<CheckedOutConn, ProxyError> {
        let budget = Arc::new(IoTimeoutBudget::new());
        let timeout_io = TimeoutIo::new(stream, Arc::clone(&budget));

        let handshake_fut = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(timeout_io));

        let (sender, conn) = match connect_timeout {
            Some(timeout) => tokio::time::timeout(timeout, handshake_fut)
                .await
                .map_err(|_| ProxyError::ConnectTimeout)?
                .map_err(ProxyError::UpstreamHttp)?,
            None => handshake_fut.await.map_err(ProxyError::UpstreamHttp)?,
        };

        self.connections_created.fetch_add(1, Ordering::AcqRel);
        let conn_task = if upgradable {
            tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            })
        } else {
            tokio::spawn(async move {
                let _ = conn.await;
            })
        };

        Ok(CheckedOutConn {
            origin: Arc::clone(origin),
            max_idle,
            idle_timeout: self.idle_timeout,
            link: Link::H1 {
                sender: Some(sender),
                conn_task: Some(conn_task),
            },
            budget,
            upload: None,
        })
    }

    async fn dial(
        &self,
        origin: &UpstreamOrigin,
        connect_timeout: Option<Duration>,
        http2: bool,
    ) -> Result<UpstreamStream, ProxyError> {
        let tls_cfg = match origin.scheme {
            UpstreamScheme::Http => None,
            UpstreamScheme::Https => Some(self.resolve_tls_config(&origin.tls, http2).await?),
        };

        let dial_fut = async {
            let descriptor = Arc::clone(crate::server::descriptors())
                .acquire_owned()
                .await
                .map_err(|_| ProxyError::NoDescriptor)?;
            let stream = |io| UpstreamStream {
                io,
                _descriptor: descriptor,
            };
            let tcp = if self.outbound_policy {
                crate::net::connect_tcp_outbound(&origin.host, origin.port).await
            } else {
                crate::net::connect_tcp_cached(&origin.host, origin.port).await
            }
            .map_err(ProxyError::ConnectIo)?;
            if tcp.peer_addr().is_ok_and(crate::net::is_admin_listener) {
                return Err(ProxyError::ConnectIo(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "the backend is this node's panel, cluster or metrics listener",
                )));
            }
            let _ = tcp.set_nodelay(true);

            match tls_cfg {
                None => Ok(stream(UpstreamIo::Plain(tcp))),
                Some(cfg) => {
                    let name = origin.tls.sni.as_ref().unwrap_or(&origin.host);
                    let sni = ServerName::try_from(name.clone())
                        .map_err(|_| ProxyError::InvalidTlsServerName { host: name.clone() })?;
                    let connector = TlsConnector::from(cfg);
                    let tls_stream = connector
                        .connect(sni, tcp)
                        .await
                        .map_err(ProxyError::ConnectIo)?;
                    Ok(stream(UpstreamIo::Tls(Box::new(tls_stream))))
                }
            }
        };

        // Waiting for a descriptor counts toward the connect timeout, and is bounded without one.
        tokio::time::timeout(connect_timeout.unwrap_or(DESCRIPTOR_WAIT), dial_fut)
            .await
            .map_err(|_| ProxyError::ConnectTimeout)?
    }

    /// Built on the blocking pool and outside the shared lock, since a CA file is read from disk.
    async fn resolve_tls_config(
        &self,
        tls: &UpstreamTls,
        http2: bool,
    ) -> Result<Arc<rustls::ClientConfig>, ProxyError> {
        let default = tls.verify && tls.ca_path.is_none();
        let key = ((!default).then(|| tls.clone()), http2);
        let cached = || {
            self.tls_configs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if let Some((built, at)) = cached().get(&key)
            && (built.is_ok() || at.elapsed() < TLS_FAILURE_KEPT)
        {
            return built.clone().map_err(ProxyError::UpstreamTlsConfig);
        }
        let (custom, wanted) = (self.custom_tls_config.clone(), tls.clone());
        let built = tokio::task::spawn_blocking(move || {
            let mut config = match (custom, default) {
                (Some(custom), true) => Ok(rustls::ClientConfig::clone(&custom)),
                (_, true) => build_default_upstream_tls_config(),
                (_, false) => build_upstream_tls_config(&wanted),
            }?;
            config.alpn_protocols = if http2 {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            } else {
                vec![b"http/1.1".to_vec()]
            };
            Ok(Arc::new(config))
        })
        .await
        .unwrap_or_else(|err| Err(err.to_string()));
        cached().insert(key, (built.clone(), Instant::now()));
        built.map_err(ProxyError::UpstreamTlsConfig)
    }
}

/// Only a regular file of bounded size, since the path comes from the configuration and a device
/// or pipe there would block or never end.
pub(crate) fn read_ca_file(path: &std::path::Path) -> Result<Vec<u8>, String> {
    crate::cluster::files::read_regular_file(path, MAX_CA_FILE_BYTES)
        .map_err(|err| format!("{}: {err}", path.display()))
}

/// A CA file is read once per process; changing it takes a restart.
fn build_upstream_tls_config(tls: &UpstreamTls) -> Result<rustls::ClientConfig, String> {
    let builder = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    Ok(if tls.verify {
        let mut roots = RootCertStore::empty();
        if let Some(path) = &tls.ca_path {
            let pem = read_ca_file(path)?;
            for cert in CertificateDer::pem_slice_iter(&pem) {
                roots
                    .add(cert.map_err(|err| format!("{}: {err}", path.display()))?)
                    .map_err(|err| format!("{}: {err}", path.display()))?;
            }
            if roots.is_empty() {
                return Err(format!("{}: no certificates", path.display()));
            }
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
            .with_no_client_auth()
    })
}

fn build_default_upstream_tls_config() -> Result<rustls::ClientConfig, String> {
    Ok(
        rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(system_root_store())
            .with_no_client_auth(),
    )
}

enum Link {
    H1 {
        sender: Option<SendRequest<ReqBody>>,
        conn_task: Option<JoinHandle<()>>,
    },
    H2 {
        sender: H2SendRequest<ReqBody>,
        _share: Option<H2Share>,
    },
}

/// RAII checkout guard: aborts the background HTTP/1.1 connection task on drop unless explicitly
/// returned to the pool after a clean end-of-stream. An HTTP/2 checkout is one stream of the
/// shared connection and has nothing to return.
pub(crate) struct CheckedOutConn {
    origin: Arc<OriginPool>,
    max_idle: usize,
    idle_timeout: Duration,
    link: Link,
    pub(crate) budget: Arc<IoTimeoutBudget>,
    /// The request body, when it is streamed to the backend while the client still sends it.
    pub(crate) upload: Option<Arc<BodyAbortSignal>>,
}

impl CheckedOutConn {
    pub(crate) fn sender_mut(&mut self) -> Option<&mut SendRequest<ReqBody>> {
        match &mut self.link {
            Link::H1 { sender, .. } => sender.as_mut(),
            Link::H2 { .. } => None,
        }
    }

    pub(crate) const fn is_h2(&self) -> bool {
        matches!(self.link, Link::H2 { .. })
    }

    /// `None` when the connection is already gone.
    pub(crate) async fn send(
        &mut self,
        req: http::Request<ReqBody>,
    ) -> Option<hyper::Result<http::Response<Incoming>>> {
        match &mut self.link {
            Link::H1 { sender, .. } => Some(sender.as_mut()?.send_request(req).await),
            Link::H2 { sender, .. } => Some(sender.send_request(req).await),
        }
    }

    /// Ends the exchange after the whole response. A backend may answer before it has read the
    /// request, and until the rest of the upload is through, the connection serves nobody else and
    /// still counts as `guard` says.
    fn finish<G: Send + 'static>(self, guard: G) {
        let Some(upload) = self
            .upload
            .as_ref()
            .filter(|upload| !upload.has_ended())
            .map(Arc::clone)
        else {
            self.return_to_pool();
            return;
        };
        // The backend has nothing left to say, so only the upload's own pace limits it.
        self.budget.read_timeout_ms.store(0, Ordering::Release);
        tokio::spawn(async move {
            let _guard = guard;
            upload.ended().await;
            self.return_to_pool();
        });
    }

    pub(crate) fn return_to_pool(mut self) {
        let Link::H1 { sender, conn_task } = &mut self.link else {
            return;
        };
        if self.max_idle == 0 || self.budget.timed_out().is_some() {
            return;
        }

        let Some(conn_task) = conn_task.take() else {
            return;
        };
        if conn_task.is_finished() {
            return;
        }

        let Some(sender) = sender.take() else {
            conn_task.abort();
            return;
        };
        if sender.is_closed() {
            conn_task.abort();
            return;
        }

        self.budget.deactivate();

        let now = Instant::now();
        let mut deque = self.origin.idle();
        OriginPool::drop_stale_front(&mut deque, now, self.idle_timeout);

        while deque.len() >= self.max_idle {
            if let Some(evicted) = deque.pop_front() {
                evicted.conn_task.abort();
            }
        }

        deque.push_back(IdleConn {
            sender,
            conn_task,
            budget: Arc::clone(&self.budget),
            idle_since: now,
        });
    }
}

impl Drop for CheckedOutConn {
    fn drop(&mut self) {
        if let Link::H1 { conn_task, .. } = &mut self.link
            && let Some(conn_task) = conn_task.take()
        {
            conn_task.abort();
        }
    }
}

/// `guard` lives until the body is dropped, which hyper does once it has sent the last byte, or
/// until the request's upload ends if that is later.
pub(crate) fn wrap_upstream_response_body<G: Send + Sync + Unpin + 'static>(
    incoming: Incoming,
    conn: CheckedOutConn,
    allow_keepalive: bool,
    read_timeout: Option<Duration>,
    guard: G,
) -> RespBody {
    if incoming.is_end_stream() {
        if allow_keepalive || conn.is_h2() {
            conn.finish(guard);
        }
        return crate::server::handler::empty_response_body();
    }

    TrackedUpstreamBody {
        incoming,
        conn: Mutex::new(Some(conn)),
        allow_keepalive,
        read_timeout,
        frame_sleep: Deadline::default(),
        guard: Some(guard),
    }
    .boxed()
}

struct TrackedUpstreamBody<G> {
    incoming: Incoming,
    /// Wrapped in `Mutex` so `TrackedUpstreamBody` satisfies `BoxBody`'s `Sync` bound;
    /// accessed via `get_mut()` inside `poll_frame` without atomic lock overhead.
    conn: Mutex<Option<CheckedOutConn>>,
    allow_keepalive: bool,
    read_timeout: Option<Duration>,
    frame_sleep: Deadline,
    guard: Option<G>,
}

impl<G: Send + 'static> TrackedUpstreamBody<G> {
    fn finish_cleanly(&mut self) {
        if let Ok(slot) = self.conn.get_mut()
            && let Some(conn) = slot.take()
            && (self.allow_keepalive || conn.is_h2())
        {
            if conn.upload.is_none() {
                conn.return_to_pool();
            } else {
                conn.finish(self.guard.take());
            }
        }
    }

    fn take_and_abort(&mut self) -> Option<TimeoutPhase> {
        let Ok(slot) = self.conn.get_mut() else {
            return None;
        };
        let conn = slot.take()?;
        conn.budget.timed_out()
    }
}

impl<G: Send + Unpin + 'static> Body for TrackedUpstreamBody<G> {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.incoming).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.frame_sleep.disarm();
                if this.incoming.is_end_stream() {
                    this.finish_cleanly();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                this.frame_sleep.disarm();
                this.finish_cleanly();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                this.frame_sleep.disarm();
                let phase = this.take_and_abort();
                if matches!(phase, Some(TimeoutPhase::Read)) {
                    Poll::Ready(Some(Err(BodyError::UpstreamReadTimeout)))
                } else {
                    Poll::Ready(Some(Err(BodyError::Upstream(err))))
                }
            }
            Poll::Pending => {
                if let Some(timeout) = this.read_timeout
                    && this.frame_sleep.expired(cx, timeout)
                {
                    let _ = this.take_and_abort();
                    return Poll::Ready(Some(Err(BodyError::UpstreamReadTimeout)));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.incoming.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.incoming.size_hint()
    }
}

#[cfg(test)]
mod share_tests {
    use super::*;

    async fn h2_sender() -> H2SendRequest<ReqBody> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(
            hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(
                TokioIo::new(server_io),
                hyper::service::service_fn(|_req| async {
                    Ok::<_, std::convert::Infallible>(http::Response::new(http_body_util::Empty::<
                        Bytes,
                    >::new(
                    )))
                }),
            ),
        );
        let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(client_io))
            .await
            .expect("handshake");
        tokio::spawn(conn);
        sender
    }

    #[tokio::test]
    async fn the_shared_connection_is_reused_until_idle_and_a_stale_judgement_keeps_a_newer_one() {
        let origin = OriginPool::new(UpstreamOrigin {
            scheme: UpstreamScheme::Https,
            host: "backend.example".to_string(),
            port: 443,
            tls: UpstreamTls::default(),
        });
        let idle = Duration::from_secs(60);
        assert!(origin.shared_h2(idle).is_none(), "nothing dialed yet");

        origin.h2.store(Some(SharedH2::new(h2_sender().await)));
        assert!(origin.shared_h2(idle).is_some());
        assert!(origin.shared_h2_alive(Instant::now(), idle));

        let old = origin.h2.load_full().expect("stored");
        old.last_used_ms.store(0, Ordering::Relaxed);
        let expired = Instant::now() + idle;
        assert!(!origin.shared_h2_alive(expired, idle));
        assert!(
            origin.shared_h2(Duration::ZERO).is_none(),
            "an idle connection is not reused"
        );
        assert!(origin.h2.load().is_none(), "and is forgotten");

        origin.h2.store(Some(Arc::clone(&old)));
        let seen = origin.h2.load();
        let newer = SharedH2::new(h2_sender().await);
        origin.h2.store(Some(Arc::clone(&newer)));
        origin.h2.compare_and_swap(&*seen, None);
        assert!(
            origin
                .h2
                .load()
                .as_ref()
                .is_some_and(|now| Arc::ptr_eq(now, &newer)),
            "clearing what was seen leaves a newer connection"
        );
        assert!(origin.shared_h2(idle).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_another_dial_counts_toward_the_connect_timeout() {
        let pool = UpstreamPool::default();
        let origin = pool.origin(&UpstreamOrigin {
            scheme: UpstreamScheme::Https,
            host: "backend.example".to_string(),
            port: 443,
            tls: UpstreamTls::default(),
        });
        origin.speaks_h2.store(true, Ordering::Relaxed);
        let _dialing = origin.h2_dial.lock().await;
        let checkout = Checkout {
            connect_timeout: Some(Duration::from_secs(3)),
            http2: true,
            max_idle: 1,
            client: None,
        };
        let refused =
            tokio::time::timeout(Duration::from_secs(4), pool.checkout(&origin, checkout))
                .await
                .expect("bounded by the connect timeout");
        assert!(matches!(refused, Err(ProxyError::ConnectTimeout)));
    }

    #[test]
    fn a_client_holds_a_bounded_share_of_a_shared_connection_until_its_streams_end() {
        let origin = Arc::new(OriginPool::new(UpstreamOrigin {
            scheme: UpstreamScheme::Https,
            host: "backend.example".to_string(),
            port: 443,
            tls: UpstreamTls::default(),
        }));
        let client: IpAddr = "203.0.113.7".parse().expect("ip");
        let other: IpAddr = "198.51.100.1".parse().expect("ip");

        let held: Vec<H2Share> = (0..H2_STREAMS_PER_CLIENT)
            .map(|_| origin.take_h2_share(client).expect("within the share"))
            .collect();
        assert!(origin.take_h2_share(client).is_none());
        assert!(
            origin.take_h2_share(other).is_some(),
            "others are unaffected"
        );

        drop(held);
        assert!(origin.take_h2_share(client).is_some());
        assert!(
            origin.h2_shares().clients.len() <= 1,
            "released clients leave the table"
        );
    }

    #[tokio::test]
    async fn an_http2_exchange_counts_until_its_upload_ends_too() {
        use futures_util::{StreamExt, stream};

        let origin = Arc::new(OriginPool::new(UpstreamOrigin {
            scheme: UpstreamScheme::Https,
            host: "backend.example".to_string(),
            port: 443,
            tls: UpstreamTls::default(),
        }));
        let mut sender = h2_sender().await;
        let empty = http_body_util::Empty::new().map_err(|never| match never {});
        let answer = sender
            .send_request(http::Request::new(empty.boxed()))
            .await
            .expect("answer");

        let first = http_body::Frame::data(Bytes::from(vec![0; 1 << 20]));
        let unfinished = stream::iter([Ok(first)]).chain(stream::pending());
        let body = BodyExt::boxed(http_body_util::StreamBody::new(unfinished));
        let prepared =
            crate::proxy::body_limit::prepare_request_body(body, None, 1 << 30, None, None)
                .await
                .expect("prepared");
        let (body, _, upload, _) = prepared.into_parts();

        let client: IpAddr = "203.0.113.7".parse().expect("ip");
        let conn = CheckedOutConn {
            origin: Arc::clone(&origin),
            max_idle: 0,
            idle_timeout: Duration::from_secs(60),
            link: Link::H2 {
                sender,
                _share: origin.take_h2_share(client),
            },
            budget: Arc::new(IoTimeoutBudget::new()),
            upload,
        };
        let response = wrap_upstream_response_body(answer.into_body(), conn, false, None, ());
        response.collect().await.expect("whole answer");
        assert_eq!(origin.h2_shares().total, 1, "the upload still runs");
        drop(body);
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(origin.h2_shares().total, 0);
    }

    #[test]
    fn clients_together_hold_at_most_the_shared_connections_share() {
        let origin = Arc::new(OriginPool::new(UpstreamOrigin {
            scheme: UpstreamScheme::Https,
            host: "backend.example".to_string(),
            port: 443,
            tls: UpstreamTls::default(),
        }));
        let held: Vec<H2Share> = (0..H2_SHARED_STREAMS)
            .map(|n| {
                let client = IpAddr::from([2001, 0xdb8, 0, n as u16, 0, 0, 0, 1]);
                origin.take_h2_share(client).expect("within the total")
            })
            .collect();
        let late: IpAddr = "198.51.100.1".parse().expect("ip");
        assert!(origin.take_h2_share(late).is_none());

        drop(held);
        assert_eq!(origin.h2_shares().total, 0);
        assert!(origin.take_h2_share(late).is_some());
    }
}

#[cfg(test)]
mod ca_file_tests {
    use super::*;

    #[test]
    fn only_a_bounded_regular_file_is_read_as_a_ca_bundle() {
        assert!(read_ca_file(std::path::Path::new("/dev/zero")).is_err());
        assert!(read_ca_file(std::path::Path::new("/nonexistent/ca.pem")).is_err());
        let dir = tempfile::tempdir().expect("dir");
        let big = dir.path().join("big.pem");
        std::fs::write(&big, vec![b'a'; MAX_CA_FILE_BYTES as usize + 1]).expect("write");
        assert!(read_ca_file(&big).is_err());
        let fine = dir.path().join("ca.pem");
        std::fs::write(&fine, b"-----BEGIN CERTIFICATE-----\n").expect("write");
        assert_eq!(read_ca_file(&fine).expect("read").len(), 28);
    }
}
