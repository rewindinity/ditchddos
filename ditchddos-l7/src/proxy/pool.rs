use crate::proxy::ProxyError;
use crate::server::handler::{BodyError, ReqBody, RespBody};
use crate::tls::ring_crypto_provider;
use bytes::Bytes;
use http::Uri;
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::Sleep;
use tokio_rustls::TlsConnector;

pub const DEFAULT_POOL_MAX_IDLE_PER_ORIGIN: usize = 64;
pub const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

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

pub(crate) enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub(crate) struct TimeoutIo<S> {
    inner: S,
    budget: Arc<IoTimeoutBudget>,
    read_sleep: Option<Pin<Box<Sleep>>>,
    write_sleep: Option<Pin<Box<Sleep>>>,
}

impl<S: Unpin> TimeoutIo<S> {
    #[must_use]
    pub(crate) fn new(inner: S, budget: Arc<IoTimeoutBudget>) -> Self {
        Self {
            inner,
            budget,
            read_sleep: None,
            write_sleep: None,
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
                this.read_sleep = None;
                Poll::Ready(res)
            }
            Poll::Pending => {
                let timeout_ms = this.budget.read_ms();
                if timeout_ms == 0 {
                    this.read_sleep = None;
                    return Poll::Pending;
                }
                let sleep = this.read_sleep.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(Duration::from_millis(timeout_ms)))
                });
                if sleep.as_mut().poll(cx).is_ready() {
                    this.read_sleep = None;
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
                this.write_sleep = None;
                Poll::Ready(res)
            }
            Poll::Pending => poll_write_deadline(&mut this.write_sleep, &this.budget, cx),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(res) => {
                this.write_sleep = None;
                Poll::Ready(res)
            }
            Poll::Pending => poll_write_deadline(&mut this.write_sleep, &this.budget, cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.write_sleep = None;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn poll_write_deadline<T>(
    write_sleep: &mut Option<Pin<Box<Sleep>>>,
    budget: &IoTimeoutBudget,
    cx: &mut Context<'_>,
) -> Poll<io::Result<T>> {
    let timeout_ms = budget.write_ms();
    if timeout_ms == 0 {
        *write_sleep = None;
        return Poll::Pending;
    }
    let sleep = write_sleep
        .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(timeout_ms))));
    if sleep.as_mut().poll(cx).is_ready() {
        *write_sleep = None;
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

type IdleMap = Mutex<HashMap<UpstreamOrigin, VecDeque<IdleConn>>>;

/// Keep-Alive HTTP/1.1 connection pool supporting `http://` and `https://` upstreams with per-request deadlines.
#[derive(Clone)]
pub struct UpstreamPool {
    idle: Arc<IdleMap>,
    max_idle_per_origin: usize,
    idle_timeout: Duration,
    custom_tls_config: Option<Arc<rustls::ClientConfig>>,
    default_tls_config: Arc<OnceLock<Result<Arc<rustls::ClientConfig>, String>>>,
    tls_configs: Arc<Mutex<HashMap<UpstreamTls, Arc<rustls::ClientConfig>>>>,
    connections_created: Arc<AtomicU64>,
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
            idle: Arc::new(Mutex::new(HashMap::new())),
            max_idle_per_origin,
            idle_timeout,
            custom_tls_config: None,
            default_tls_config: Arc::new(OnceLock::new()),
            tls_configs: Arc::default(),
            connections_created: Arc::new(AtomicU64::new(0)),
        }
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
        let Ok(guard) = self.idle.lock() else {
            return 0;
        };
        guard.get(origin).map_or(0, VecDeque::len)
    }

    pub(crate) async fn checkout_or_connect(
        &self,
        origin: &UpstreamOrigin,
        connect_timeout: Option<Duration>,
    ) -> Result<(CheckedOutConn, bool), ProxyError> {
        while let Some(mut candidate) = self.pop_fresh_idle(origin) {
            if candidate.sender.ready().await.is_ok() {
                let checked = CheckedOutConn {
                    origin: origin.clone(),
                    idle_pool: Arc::clone(&self.idle),
                    max_idle_per_origin: self.max_idle_per_origin,
                    idle_timeout: self.idle_timeout,
                    sender: Some(candidate.sender),
                    conn_task: Some(candidate.conn_task),
                    budget: candidate.budget,
                };
                return Ok((checked, true));
            }
            candidate.conn_task.abort();
        }

        let conn = self.connect_fresh_http1(origin, connect_timeout).await?;
        Ok((conn, false))
    }

    pub(crate) async fn connect_fresh_http1(
        &self,
        origin: &UpstreamOrigin,
        connect_timeout: Option<Duration>,
    ) -> Result<CheckedOutConn, ProxyError> {
        let stream = self.dial_stream(origin, connect_timeout).await?;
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
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        Ok(CheckedOutConn {
            origin: origin.clone(),
            idle_pool: Arc::clone(&self.idle),
            max_idle_per_origin: self.max_idle_per_origin,
            idle_timeout: self.idle_timeout,
            sender: Some(sender),
            conn_task: Some(conn_task),
            budget,
        })
    }

    pub(crate) async fn dial_stream(
        &self,
        origin: &UpstreamOrigin,
        connect_timeout: Option<Duration>,
    ) -> Result<UpstreamStream, ProxyError> {
        let tls_cfg = match origin.scheme {
            UpstreamScheme::Http => None,
            UpstreamScheme::Https => Some(self.resolve_tls_config(&origin.tls)?),
        };

        let dial_fut = async {
            let tcp = TcpStream::connect((origin.host.as_str(), origin.port))
                .await
                .map_err(ProxyError::ConnectIo)?;
            let _ = tcp.set_nodelay(true);

            match tls_cfg {
                None => Ok(UpstreamStream::Plain(tcp)),
                Some(cfg) => {
                    let name = origin.tls.sni.as_ref().unwrap_or(&origin.host);
                    let sni = ServerName::try_from(name.clone())
                        .map_err(|_| ProxyError::InvalidTlsServerName { host: name.clone() })?;
                    let connector = TlsConnector::from(cfg);
                    let tls_stream = connector
                        .connect(sni, tcp)
                        .await
                        .map_err(ProxyError::ConnectIo)?;
                    Ok(UpstreamStream::Tls(Box::new(tls_stream)))
                }
            }
        };

        match connect_timeout {
            Some(timeout) => tokio::time::timeout(timeout, dial_fut)
                .await
                .map_err(|_| ProxyError::ConnectTimeout)?,
            None => dial_fut.await,
        }
    }

    fn resolve_tls_config(
        &self,
        tls: &UpstreamTls,
    ) -> Result<Arc<rustls::ClientConfig>, ProxyError> {
        if tls.verify && tls.ca_path.is_none() {
            return self.default_or_custom_tls_config();
        }
        let mut configs = self
            .tls_configs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(config) = configs.get(tls) {
            return Ok(Arc::clone(config));
        }
        let config = build_upstream_tls_config(tls).map_err(ProxyError::UpstreamTlsConfig)?;
        configs.insert(tls.clone(), Arc::clone(&config));
        Ok(config)
    }

    fn default_or_custom_tls_config(&self) -> Result<Arc<rustls::ClientConfig>, ProxyError> {
        if let Some(custom) = &self.custom_tls_config {
            return Ok(Arc::clone(custom));
        }

        let cached = self
            .default_tls_config
            .get_or_init(build_default_upstream_tls_config);
        match cached {
            Ok(cfg) => Ok(Arc::clone(cfg)),
            Err(msg) => Err(ProxyError::UpstreamTlsConfig(msg.clone())),
        }
    }

    fn pop_fresh_idle(&self, origin: &UpstreamOrigin) -> Option<IdleConn> {
        let Ok(mut guard) = self.idle.lock() else {
            return None;
        };
        let deque = guard.get_mut(origin)?;
        let now = Instant::now();

        while let Some(front) = deque.front() {
            if now.duration_since(front.idle_since) >= self.idle_timeout
                || front.conn_task.is_finished()
                || front.sender.is_closed()
            {
                if let Some(stale) = deque.pop_front() {
                    stale.conn_task.abort();
                }
            } else {
                break;
            }
        }

        // LIFO reuse picks the warmest socket least likely to have hit backend idle FIN.
        while let Some(candidate) = deque.pop_back() {
            if now.duration_since(candidate.idle_since) < self.idle_timeout
                && !candidate.conn_task.is_finished()
                && !candidate.sender.is_closed()
            {
                if deque.is_empty() {
                    guard.remove(origin);
                }
                return Some(candidate);
            }
            candidate.conn_task.abort();
        }

        guard.remove(origin);
        None
    }
}

/// A CA file is read once per process; changing it takes a restart.
fn build_upstream_tls_config(tls: &UpstreamTls) -> Result<Arc<rustls::ClientConfig>, String> {
    let builder = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let mut cfg = if tls.verify {
        let mut roots = RootCertStore::empty();
        if let Some(path) = &tls.ca_path {
            let pem = std::fs::read(path).map_err(|err| format!("{}: {err}", path.display()))?;
            for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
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
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate))
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// `verify_tls: false`: the operator vouches for the network path to the backend.
#[derive(Debug)]
struct AcceptAnyCertificate;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &ring_crypto_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring_crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        ring_crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_default_upstream_tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    }

    let mut cfg = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// RAII checkout guard: aborts the background HTTP/1.1 connection task on drop unless explicitly
/// returned to the pool after a clean end-of-stream.
pub(crate) struct CheckedOutConn {
    origin: UpstreamOrigin,
    idle_pool: Arc<IdleMap>,
    max_idle_per_origin: usize,
    idle_timeout: Duration,
    sender: Option<SendRequest<ReqBody>>,
    conn_task: Option<JoinHandle<()>>,
    pub(crate) budget: Arc<IoTimeoutBudget>,
}

impl CheckedOutConn {
    pub(crate) fn sender_mut(&mut self) -> Option<&mut SendRequest<ReqBody>> {
        self.sender.as_mut()
    }

    pub(crate) fn return_to_pool(mut self) {
        if self.max_idle_per_origin == 0 || self.budget.timed_out().is_some() {
            return;
        }

        let Some(conn_task) = self.conn_task.take() else {
            return;
        };
        if conn_task.is_finished() {
            return;
        }

        let Some(sender) = self.sender.take() else {
            conn_task.abort();
            return;
        };
        if sender.is_closed() {
            conn_task.abort();
            return;
        }

        self.budget.deactivate();

        let Ok(mut guard) = self.idle_pool.lock() else {
            conn_task.abort();
            return;
        };

        let now = Instant::now();
        let deque = guard.entry(self.origin.clone()).or_default();
        while let Some(front) = deque.front() {
            if now.duration_since(front.idle_since) >= self.idle_timeout
                || front.conn_task.is_finished()
                || front.sender.is_closed()
            {
                if let Some(stale) = deque.pop_front() {
                    stale.conn_task.abort();
                }
            } else {
                break;
            }
        }

        while deque.len() >= self.max_idle_per_origin {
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
        if let Some(conn_task) = self.conn_task.take() {
            conn_task.abort();
        }
    }
}

pub(crate) fn wrap_upstream_response_body(
    incoming: Incoming,
    conn: CheckedOutConn,
    allow_keepalive: bool,
    read_timeout: Option<Duration>,
) -> RespBody {
    if incoming.is_end_stream() {
        if allow_keepalive {
            conn.return_to_pool();
        }
        return crate::server::handler::empty_response_body();
    }

    TrackedUpstreamBody {
        incoming,
        conn: Mutex::new(Some(conn)),
        allow_keepalive,
        read_timeout,
        frame_sleep: None,
    }
    .boxed()
}

struct TrackedUpstreamBody {
    incoming: Incoming,
    /// Wrapped in `Mutex` so `TrackedUpstreamBody` satisfies `BoxBody`'s `Sync` bound;
    /// accessed via `get_mut()` inside `poll_frame` without atomic lock overhead.
    conn: Mutex<Option<CheckedOutConn>>,
    allow_keepalive: bool,
    read_timeout: Option<Duration>,
    frame_sleep: Option<Pin<Box<Sleep>>>,
}

impl TrackedUpstreamBody {
    fn finish_cleanly(&mut self) {
        if let Ok(slot) = self.conn.get_mut()
            && let Some(conn) = slot.take()
            && self.allow_keepalive
        {
            conn.return_to_pool();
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

impl Body for TrackedUpstreamBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.incoming).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.frame_sleep = None;
                if this.incoming.is_end_stream() {
                    this.finish_cleanly();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                this.frame_sleep = None;
                this.finish_cleanly();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                this.frame_sleep = None;
                let phase = this.take_and_abort();
                if matches!(phase, Some(TimeoutPhase::Read)) {
                    Poll::Ready(Some(Err(BodyError::UpstreamReadTimeout)))
                } else {
                    Poll::Ready(Some(Err(BodyError::Upstream(err))))
                }
            }
            Poll::Pending => {
                if let Some(timeout) = this.read_timeout {
                    let sleep = this
                        .frame_sleep
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                    if sleep.as_mut().poll(cx).is_ready() {
                        this.frame_sleep = None;
                        let _ = this.take_and_abort();
                        return Poll::Ready(Some(Err(BodyError::UpstreamReadTimeout)));
                    }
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
