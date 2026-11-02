use super::ClusterError;
use super::files::{FileKind, SyncedFileError, SyncedFiles};
use super::tls::server_config;
use super::wire::{
    API_PREFIX, ConfigReply, ErrorReply, FlushReply, NodeState, UnbanReply, config_fingerprint,
};
use crate::RuntimeContext;
use crate::config::{ConfigEngine, DitchConfig, MIN_CLUSTER_API_KEY_BYTES, TlsCertConfig};
use crate::config::{DomainConfig, normalize_domain};
use crate::error_pages::ErrorPages;
use crate::ipset::IpSetManager;
use crate::layout::DirectoryLayout;
use crate::server::L7Server;
use crate::tls::{AcmeManager, CertRegistry};
use crate::waf::{BanPreset, WafEngine};
use crate::xdp::{BanList, XdpControl};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use ring::hmac;
use serde::Serialize;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

// This port sits outside the WAF, so it has to protect itself from whoever can reach it.
const MAX_CONNECTIONS: usize = 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CONFIG_BYTES: usize = 16 * 1024 * 1024;

const DEFAULT_BAN_LIMIT: usize = 10_000;
const MAX_BAN_LIMIT: usize = 100_000;

type ApiResponse = Response<Full<Bytes>>;

#[derive(Clone)]
pub struct WorkerApiContext {
    pub engine: ConfigEngine,
    pub layout: DirectoryLayout,
    pub ip_sets: IpSetManager,
    pub error_pages: ErrorPages,
    pub certs: Arc<CertRegistry>,
    pub acme: Option<Arc<AcmeManager>>,
    pub xdp: Arc<dyn XdpControl>,
    pub xdp_active: bool,
}

impl WorkerApiContext {
    #[must_use]
    pub fn from_runtime(runtime: &RuntimeContext, server: &L7Server) -> Self {
        Self {
            engine: runtime.config_engine.clone(),
            layout: runtime.layout.clone(),
            ip_sets: runtime.ip_sets.clone(),
            error_pages: runtime.error_pages.clone(),
            certs: Arc::clone(server.cert_registry()),
            acme: server.acme_manager().cloned(),
            xdp: Arc::new(runtime.bans.clone()),
            xdp_active: runtime.xdp_active,
        }
    }
}

#[derive(Serialize)]
struct Done {}

struct ApiState {
    context: WorkerApiContext,
    files: SyncedFiles,
    /// A panel works through a batch of requests, and those must not interleave with a reload.
    mutations: Mutex<()>,
    reload_pending: AtomicBool,
}

pub struct WorkerApi {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl WorkerApi {
    /// Without an API key there is nothing to authenticate against, so no port is opened: the node
    /// then serves traffic and cannot be managed. Any other unusable setting is an error, as
    /// silently running without the API would look like a network problem from the panel.
    pub async fn start(context: WorkerApiContext) -> Result<Option<Self>, ClusterError> {
        let config = context.engine.snapshot();
        let cluster = &config.cluster;
        let Some(api_key) = cluster.api_key.as_deref() else {
            warn!("Cluster API disabled: `cluster.api_key` is not set");
            return Ok(None);
        };
        if api_key.len() < MIN_CLUSTER_API_KEY_BYTES {
            return Err(ClusterError::WeakApiKey);
        }

        let requested: SocketAddr =
            cluster
                .api_bind
                .parse()
                .map_err(|source| ClusterError::InvalidBindAddress {
                    address: cluster.api_bind.clone(),
                    source,
                })?;
        let acceptor = match &cluster.tls {
            Some(tls) => Some(TlsAcceptor::from(Arc::new(server_config(
                tls,
                context.layout.base_dir(),
            )?))),
            // This channel carries `server_secret_key` and every Turnstile secret.
            None if !requested.ip().is_loopback() => {
                return Err(ClusterError::PlaintextBind { addr: requested });
            }
            None => None,
        };

        let listener = TcpListener::bind(requested)
            .await
            .map_err(|source| ClusterError::Bind {
                addr: requested,
                source,
            })?;
        let addr = listener.local_addr().map_err(|source| ClusterError::Bind {
            addr: requested,
            source,
        })?;

        let state = Arc::new(ApiState {
            files: SyncedFiles::new(context.layout.clone()),
            context,
            mutations: Mutex::new(()),
            reload_pending: AtomicBool::new(false),
        });
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(accept_loop(listener, acceptor, state, shutdown_rx));

        info!(%addr, "Cluster API listening");
        Ok(Some(Self {
            addr,
            shutdown,
            task,
        }))
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    state: Arc<ApiState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));

    loop {
        let stream = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(err) => {
                    debug!(%err, "Failed to accept a cluster API connection");
                    continue;
                }
            },
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            continue;
        };

        let (acceptor, state, shutdown) = (acceptor.clone(), Arc::clone(&state), shutdown.clone());
        tokio::spawn(async move {
            let _permit = permit;
            serve_stream(stream, acceptor, state, shutdown).await;
        });
    }
}

async fn serve_stream(
    stream: TcpStream,
    acceptor: Option<TlsAcceptor>,
    state: Arc<ApiState>,
    shutdown: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let Some(acceptor) = acceptor else {
        return serve_http(stream, state, shutdown).await;
    };

    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(tls)) => serve_http(tls, state, shutdown).await,
        Ok(Err(err)) => debug!(%err, "Cluster API TLS handshake failed"),
        Err(_) => debug!("Cluster API TLS handshake timed out"),
    }
}

async fn serve_http<I>(io: I, state: Arc<ApiState>, mut shutdown: watch::Receiver<bool>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req| {
        let state = Arc::clone(&state);
        async move { Ok::<_, Infallible>(state.handle(req).await) }
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .keep_alive(false)
        .serve_connection(TokioIo::new(io), service);
    tokio::pin!(connection);

    tokio::select! {
        _ = connection.as_mut() => {}
        _ = shutdown.changed() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
    }
}

/// The comparison goes through HMAC so that it takes the same time wherever the bytes differ.
fn key_matches(expected: &str, presented: &[u8]) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, expected.as_bytes());
    let tag = hmac::sign(&key, expected.as_bytes());
    hmac::verify(&key, presented, tag.as_ref()).is_ok()
}

fn is_authorized(config: &DitchConfig, req: &Request<Incoming>) -> bool {
    let Some(expected) = config.cluster.api_key.as_deref() else {
        return false;
    };
    req.headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|presented| key_matches(expected, presented))
}

/// A request this node will not carry out, with what to tell the panel.
struct Refusal(StatusCode, String);

impl Refusal {
    fn internal(err: impl ToString) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
    }

    fn unprocessable(err: impl ToString) -> Self {
        Self(StatusCode::UNPROCESSABLE_ENTITY, err.to_string())
    }
}

impl From<SyncedFileError> for Refusal {
    fn from(err: SyncedFileError) -> Self {
        let status = match err {
            SyncedFileError::InvalidName { .. } | SyncedFileError::SymlinkInPath { .. } => {
                StatusCode::BAD_REQUEST
            }
            SyncedFileError::InvalidContent { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            SyncedFileError::TooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            SyncedFileError::Io { .. } => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self(status, err.to_string())
    }
}

fn json_response(status: StatusCode, body: &impl Serialize) -> ApiResponse {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let mut response = Response::new(Full::new(Bytes::from(bytes)));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

fn reply(outcome: Result<impl Serialize, Refusal>) -> ApiResponse {
    match outcome {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(Refusal(status, error)) => json_response(status, &ErrorReply { error }),
    }
}

async fn read_body(body: Incoming, limit: usize) -> Result<Bytes, Refusal> {
    let collect = Limited::new(body, limit).collect();
    match tokio::time::timeout(BODY_TIMEOUT, collect).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(err)) if err.downcast_ref::<LengthLimitError>().is_some() => Err(Refusal(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("body exceeds {limit} bytes"),
        )),
        Ok(Err(err)) => Err(Refusal(StatusCode::BAD_REQUEST, err.to_string())),
        Err(_) => Err(Refusal(
            StatusCode::REQUEST_TIMEOUT,
            "timed out reading the body".to_string(),
        )),
    }
}

fn file_target(kind: &str, name: &str) -> Result<(FileKind, String), Refusal> {
    let Some(kind) = FileKind::parse(kind) else {
        return Err(Refusal(
            StatusCode::NOT_FOUND,
            "unknown file kind".to_string(),
        ));
    };
    if !kind.accepts_name(name) {
        return Err(Refusal(
            StatusCode::BAD_REQUEST,
            "invalid file name".to_string(),
        ));
    }
    Ok((kind, name.to_owned()))
}

fn missing_certificates(config: &DitchConfig, certs: &CertRegistry) -> Vec<String> {
    let lacks_certificate = |domain: &&DomainConfig| {
        matches!(domain.tls, TlsCertConfig::Custom { .. })
            && certs.get_exact(&normalize_domain(&domain.domain)).is_none()
    };
    config
        .domains
        .iter()
        .filter(lacks_certificate)
        .map(|domain| domain.domain.clone())
        .collect()
}

impl ApiState {
    async fn handle(&self, req: Request<Incoming>) -> ApiResponse {
        // Ahead of everything else, so that an unauthenticated client cannot make this node read a
        // body or touch the disk.
        if !is_authorized(&self.context.engine.load(), &req) {
            return reply(Err::<(), _>(Refusal(
                StatusCode::UNAUTHORIZED,
                "invalid API key".to_string(),
            )));
        }

        let path = req.uri().path().to_owned();
        let route = path.strip_prefix(API_PREFIX).unwrap_or_default();
        let method = req.method().clone();
        let segments: Vec<&str> = route.trim_start_matches('/').splitn(3, '/').collect();

        match (&method, segments.as_slice()) {
            (&Method::GET, ["state"]) => reply(self.state().await),
            (&Method::PUT, ["config"]) => reply(self.put_config(req.into_body()).await),
            (&Method::POST, ["reload"]) => reply(self.reload().await),
            (&Method::PUT, ["files", kind, name]) => {
                reply(self.put_file(kind, name, req.into_body()).await)
            }
            (&Method::DELETE, ["files", kind, name]) => reply(self.delete_file(kind, name).await),
            (&Method::GET, ["xdp", "bans"]) => reply(Ok(self.bans(req.uri().query()))),
            (&Method::DELETE, ["xdp", "bans", ip]) => reply(self.unban(ip)),
            (&Method::DELETE, ["xdp", "presets", preset]) => reply(self.flush_preset(preset)),
            _ => reply(Err::<(), _>(Refusal(
                StatusCode::NOT_FOUND,
                "unknown route".to_string(),
            ))),
        }
    }

    async fn on_files<T: Send + 'static>(
        &self,
        task: impl FnOnce(SyncedFiles) -> Result<T, SyncedFileError> + Send + 'static,
    ) -> Result<T, Refusal> {
        let files = self.files.clone();
        match tokio::task::spawn_blocking(move || task(files)).await {
            Ok(outcome) => Ok(outcome?),
            Err(err) => Err(Refusal::internal(err)),
        }
    }

    async fn state(&self) -> Result<NodeState, Refusal> {
        let files = self.on_files(|files| files.manifest()).await?;
        let config = self.context.engine.snapshot();

        Ok(NodeState {
            node_id: config.node_id.clone(),
            config_sha256: config_fingerprint(&config).map_err(Refusal::internal)?,
            domains: config.domains.len(),
            files,
            reload_pending: self.reload_pending.load(Ordering::SeqCst),
            missing_certificates: missing_certificates(&config, &self.context.certs),
            xdp_active: self.context.xdp_active,
        })
    }

    async fn put_config(&self, body: Incoming) -> Result<ConfigReply, Refusal> {
        let bytes = read_body(body, MAX_CONFIG_BYTES).await?;
        let pushed: DitchConfig = serde_json::from_slice(&bytes)
            .map_err(|err| Refusal(StatusCode::BAD_REQUEST, err.to_string()))?;
        if !pushed.has_strong_server_secret() {
            return Err(Refusal::unprocessable(
                "refusing a config with a weak `server_secret_key`",
            ));
        }

        let _serialized = self.mutations.lock().await;
        let current = self.context.engine.snapshot();
        let merged = pushed.for_node(&current);
        WafEngine::validate(&merged).map_err(Refusal::unprocessable)?;

        // A swap recompiles every WAF policy, which the periodic sync must not cause for nothing.
        let wanted = config_fingerprint(&merged).map_err(Refusal::internal)?;
        if wanted == config_fingerprint(&current).map_err(Refusal::internal)? {
            return Ok(ConfigReply { changed: false });
        }

        let applied = self
            .context
            .engine
            .save(merged)
            .await
            .map_err(Refusal::internal)?;

        // These do not follow the configuration pointer, so a new domain would otherwise have no
        // certificate until the next restart.
        self.context
            .certs
            .reconcile_from_config_lenient(&applied, &self.context.layout);
        if let Some(acme) = &self.context.acme {
            acme.trigger_reconcile();
        }
        self.context.error_pages.reload(applied).await;

        info!("Applied configuration pushed by the panel");
        Ok(ConfigReply { changed: true })
    }

    async fn put_file(&self, kind: &str, name: &str, body: Incoming) -> Result<Done, Refusal> {
        let (kind, name) = file_target(kind, name)?;
        let bytes = read_body(body, kind.max_bytes()).await?;

        let _serialized = self.mutations.lock().await;
        self.on_files(move |files| files.write(kind, &name, &bytes))
            .await?;
        self.reload_pending.store(true, Ordering::SeqCst);
        Ok(Done {})
    }

    async fn delete_file(&self, kind: &str, name: &str) -> Result<Done, Refusal> {
        let (kind, name) = file_target(kind, name)?;

        let _serialized = self.mutations.lock().await;
        self.on_files(move |files| files.remove(kind, &name))
            .await?;
        self.reload_pending.store(true, Ordering::SeqCst);
        Ok(Done {})
    }

    /// A failed IP set reload keeps the active sets and stays pending, so that the panel keeps
    /// seeing the failure instead of a node that merely looks up to date.
    async fn reload(&self) -> Result<Done, Refusal> {
        let _serialized = self.mutations.lock().await;
        let report = self
            .context
            .ip_sets
            .reload()
            .await
            .map_err(Refusal::unprocessable)?;
        info!(?report, "Reloaded IP sets for the panel");

        self.context
            .error_pages
            .reload(self.context.engine.snapshot())
            .await;
        self.reload_pending.store(false, Ordering::SeqCst);
        Ok(Done {})
    }

    fn bans(&self, query: Option<&str>) -> BanList {
        let limit = query
            .and_then(|query| query.strip_prefix("limit="))
            .and_then(|limit| limit.parse::<usize>().ok())
            .unwrap_or(DEFAULT_BAN_LIMIT)
            .min(MAX_BAN_LIMIT);
        self.context.xdp.bans(limit)
    }

    fn unban(&self, ip: &str) -> Result<UnbanReply, Refusal> {
        let ip: IpAddr = ip
            .parse()
            .map_err(|_| Refusal(StatusCode::BAD_REQUEST, "invalid IP address".to_string()))?;
        Ok(UnbanReply {
            removed: self.context.xdp.unban(ip.to_canonical()),
        })
    }

    fn flush_preset(&self, preset: &str) -> Result<FlushReply, Refusal> {
        let preset: BanPreset = serde_json::from_value(preset.into())
            .map_err(|_| Refusal(StatusCode::NOT_FOUND, "unknown preset".to_string()))?;
        Ok(FlushReply {
            removed: self.context.xdp.flush_preset(preset),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_key_matches() {
        let key = "k".repeat(MIN_CLUSTER_API_KEY_BYTES);

        assert!(key_matches(&key, key.as_bytes()));
        assert!(!key_matches(&key, b""));
        assert!(!key_matches(&key, &key.as_bytes()[1..]));
        assert!(!key_matches(&key, format!("{key}k").as_bytes()));
        assert!(!key_matches(&key, "K".repeat(key.len()).as_bytes()));
    }
}
