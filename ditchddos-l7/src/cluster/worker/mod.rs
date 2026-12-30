mod admission;
mod certs;
mod defense;
mod feeds;
mod node;
mod replay;
mod router;
mod sync;
mod xdp;

pub use defense::DefenseRequest;

use admission::{WorkerAdmission, restore_peers};

use crate::RuntimeContext;
use crate::bans::ManualBans;
use crate::cluster::ClusterError;
use crate::cluster::files::SyncedFiles;
use crate::cluster::tls::server_config_with_identity;
use crate::config::{ConfigEngine, DitchConfig, MIN_CLUSTER_API_KEY_BYTES};
use crate::error_pages::ErrorPages;
use crate::ipset::IpSetManager;
use crate::layout::DirectoryLayout;
use crate::notify::NodeWatch;
use crate::optimization::ResponseCache;
use crate::server::L7Server;
use crate::server::admin::{AdminLimits, Admission, run_admin_listener};
use crate::tls::{AcmeManager, CertRegistry};
use crate::xdp::XdpControl;
use futures_util::future::BoxFuture;
use ring::hmac;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

const MAX_CONNECTIONS: usize = 32;
/// For peers that are not known; a slot is taken at accept, before TLS or the key check.
const MAX_CONNECTIONS_PER_ADDRESS: usize = 8;

const MAX_CONFIG_BYTES: usize = 16 * 1024 * 1024;

const DEFAULT_BAN_LIMIT: usize = 10_000;
const MAX_BAN_LIMIT: usize = 100_000;

#[derive(Clone)]
pub struct WorkerApiContext {
    pub engine: ConfigEngine,
    pub layout: DirectoryLayout,
    pub ip_sets: IpSetManager,
    pub error_pages: ErrorPages,
    pub certs: Arc<CertRegistry>,
    pub acme: Option<Arc<AcmeManager>>,
    pub cache: ResponseCache,
    pub xdp: Arc<dyn XdpControl>,
    pub xdp_active: bool,
    pub manual_bans: ManualBans,
    pub watch: NodeWatch,
}

/// Brings along what does not follow the configuration pointer, so that a new domain does not stay
/// without a certificate until the next restart.
#[derive(Clone)]
pub struct NodeRefresh {
    pub layout: DirectoryLayout,
    pub certs: Arc<CertRegistry>,
    pub acme: Option<Arc<AcmeManager>>,
    pub error_pages: ErrorPages,
}

impl NodeRefresh {
    pub async fn refresh(&self, applied: Arc<DitchConfig>) {
        self.certs
            .reconcile_off_runtime(Arc::clone(&applied), self.layout.clone())
            .await;
        if let Some(acme) = &self.acme {
            acme.trigger_reconcile();
        }
        self.error_pages.reload(applied).await;
    }
}

impl WorkerApiContext {
    #[must_use]
    pub fn from_runtime(runtime: &RuntimeContext, server: &L7Server) -> Self {
        let watch = NodeWatch {
            detector: server.detector().clone(),
            telemetry: server.telemetry().clone(),
            bans: Some(runtime.bans.clone()),
            upstreams: server.upstream_health().clone(),
            feeds: Some(runtime.feeds.clone()),
            under_attack: runtime.under_attack.clone(),
            defense: Some(runtime.defense.clone()),
        };
        Self {
            engine: runtime.config_engine.clone(),
            layout: runtime.layout.clone(),
            ip_sets: runtime.ip_sets.clone(),
            error_pages: runtime.error_pages.clone(),
            certs: Arc::clone(server.cert_registry()),
            acme: server.acme_manager().cloned(),
            cache: server.response_cache().clone(),
            xdp: Arc::new(runtime.bans.clone()),
            xdp_active: runtime.xdp_active,
            manual_bans: runtime.manual_bans.clone(),
            watch,
        }
    }

    fn refresh(&self) -> NodeRefresh {
        NodeRefresh {
            layout: self.layout.clone(),
            certs: Arc::clone(&self.certs),
            acme: self.acme.clone(),
            error_pages: self.error_pages.clone(),
        }
    }
}

#[derive(Serialize)]
struct Done {}

struct ApiState {
    context: WorkerApiContext,
    admission: Arc<WorkerAdmission>,
    files: SyncedFiles,
    /// A panel works through a batch of requests, and those must not interleave with a reload.
    mutations: Mutex<()>,
    reload_pending: AtomicBool,
    /// `None` without TLS.
    identity: Option<Arc<super::tls::ServerIdentity>>,
}

pub struct WorkerApi {
    /// `None` on a node that only fetches from its source.
    addr: Option<SocketAddr>,
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    dialers: Vec<JoinHandle<()>>,
}

impl WorkerApi {
    /// Without an API key there is nothing to authenticate against, so no port is opened: the node
    /// then serves traffic and cannot be managed. Any other unusable setting is an error, as
    /// silently running without the API would look like a network problem from the panel.
    ///
    /// Boxed for the reason given at [`crate::PanelServer::start_with_options`].
    pub fn start(
        context: WorkerApiContext,
    ) -> BoxFuture<'static, Result<Option<Self>, ClusterError>> {
        Box::pin(Self::bind_and_spawn(context))
    }

    async fn bind_and_spawn(context: WorkerApiContext) -> Result<Option<Self>, ClusterError> {
        let config = context.engine.snapshot();
        let cluster = &config.cluster;
        let Some(api_key) = cluster.api_key.as_deref() else {
            warn!("Cluster API disabled: `cluster.api_key` is not set");
            return Ok(None);
        };
        if api_key.len() < MIN_CLUSTER_API_KEY_BYTES {
            return Err(ClusterError::WeakApiKey);
        }
        let sync = super::scopes::SyncState::load(&context.layout.cluster_sync_file());
        crate::feeds::set_fetched_for_source(sync.fetch_feeds);
        super::scopes::set_certificate_handover(super::scopes::handover_domains(
            &sync,
            &super::scopes::accepted(&config),
        ));

        // A node that fetches from its source needs no port of its own.
        let listens = !(cluster.source.is_some() && cluster.api_bind.trim().is_empty());
        let requested: Option<SocketAddr> =
            if listens {
                Some(cluster.api_bind.parse().map_err(|source| {
                    ClusterError::InvalidBindAddress {
                        address: cluster.api_bind.clone(),
                        source,
                    }
                })?)
            } else {
                None
            };
        let (acceptor, identity) = match &cluster.tls {
            Some(tls) => {
                if tls.ca_path.is_none() {
                    warn!(
                        "The cluster API takes any client with the API key; `cluster.tls.ca_path` \
                         would admit only the panel's client certificate"
                    );
                }
                let (config, identity) =
                    server_config_with_identity(tls, context.layout.base_dir())?;
                (Some(TlsAcceptor::from(Arc::new(config))), Some(identity))
            }
            // This channel carries `server_secret_key` and every Turnstile secret.
            None if requested.is_none_or(|addr| !addr.ip().is_loopback()) => {
                return Err(match requested {
                    Some(addr) => ClusterError::PlaintextBind { addr },
                    None => ClusterError::TlsConfig(
                        "fetching from a source needs `cluster.tls`".to_string(),
                    ),
                });
            }
            None => (None, None),
        };

        let listener = match requested {
            Some(requested) => Some(
                crate::net::listen(requested, config.ipv6.prefer)
                    .await
                    .map_err(|source| ClusterError::Bind {
                        addr: requested,
                        source,
                    })?,
            ),
            None => None,
        };
        let addr = match (&listener, requested) {
            (Some(listener), Some(requested)) => {
                let addr = listener.local_addr().map_err(|source| ClusterError::Bind {
                    addr: requested,
                    source,
                })?;
                crate::net::register_admin_listener(addr);
                Some(addr)
            }
            _ => None,
        };

        let peers_file = context.layout.cluster_peers_file();
        let known = tokio::fs::read(&peers_file)
            .await
            .map(|bytes| restore_peers(&bytes, crate::challenge::unix_now()))
            .unwrap_or_default();
        let admission = Arc::new(WorkerAdmission::new(
            context.engine.clone(),
            Some(peers_file),
            known,
        ));
        let (engine, base_dir) = (
            context.engine.clone(),
            context.layout.base_dir().to_path_buf(),
        );
        let state = Arc::new(ApiState {
            files: SyncedFiles::new(context.layout.clone()),
            admission: Arc::clone(&admission),
            context,
            mutations: Mutex::new(()),
            reload_pending: AtomicBool::new(false),
            identity,
        });
        let (shutdown, shutdown_rx) = watch::channel(false);
        let handler = move |req, peer: SocketAddr| {
            let state = Arc::clone(&state);
            async move { state.handle(req, peer.ip()).await }
        };
        let dialers = if cluster.source.is_some() {
            crate::cluster::tunnel::spawn_dialer(
                engine,
                base_dir,
                handler.clone(),
                shutdown_rx.clone(),
            )
        } else {
            Vec::new()
        };
        // An idle connection is closed after the header timeout, so the panel's pool holds few.
        let limits = AdminLimits {
            max_connections: MAX_CONNECTIONS,
            keep_alive: true,
            per_address: MAX_CONNECTIONS_PER_ADDRESS,
            reserved: MAX_CONNECTIONS / 2,
        };
        let task = listener.map(|listener| {
            tokio::spawn(run_admin_listener(
                listener,
                acceptor,
                limits,
                Some(admission as Arc<dyn Admission>),
                shutdown_rx,
                handler,
            ))
        });

        match (addr, &cluster.source) {
            (Some(addr), _) => info!(%addr, "Cluster API listening"),
            (None, Some(source)) => info!(source = source.url, "Fetching from the cluster source"),
            (None, None) => {}
        }
        Ok(Some(Self {
            addr,
            shutdown,
            task,
            dialers,
        }))
    }

    #[must_use]
    pub const fn local_addr(&self) -> Option<SocketAddr> {
        self.addr
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task {
            let _ = task.await;
        }
        for dialer in self.dialers {
            let _ = dialer.await;
        }
    }
}

/// The comparison goes through HMAC so that it takes the same time wherever the bytes differ.
pub(crate) fn key_matches(expected: &str, presented: &[u8]) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, expected.as_bytes());
    let tag = hmac::sign(&key, expected.as_bytes());
    hmac::verify(&key, presented, tag.as_ref()).is_ok()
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
