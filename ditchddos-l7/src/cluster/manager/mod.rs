mod calls;
mod relay;
pub use calls::CaRotation;
mod sync;

use crate::cluster::ClusterError;
use crate::cluster::client::ClusterClient;
use crate::cluster::files::SyncedFiles;
use crate::config::{ConfigEngine, DitchConfig, SyncScope};
use crate::layout::DirectoryLayout;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeStatus {
    pub url: String,
    /// Whether the last round reached the node at all; `refused` then lists what it turned down.
    pub reachable: bool,
    pub refused: Vec<String>,
    pub version: Option<String>,
    pub node_id: Option<String>,
    pub in_sync: bool,
    pub xdp_active: Option<bool>,
    pub last_attempt_unix_secs: u64,
    /// When the node last ended a round fully in sync.
    pub last_success_unix_secs: Option<u64>,
    pub error: Option<String>,
    pub warnings: Vec<String>,
    /// For an edge that takes scopes: each offered scope and where it stands there.
    pub scopes: Vec<ScopeStatus>,
    /// When the node's cluster certificate ends, as it last reported.
    pub tls_expires_unix: Option<u64>,
    /// The node fetches its feeds itself instead of getting the files.
    pub fetches_feeds: bool,
    /// The domains the push carried when the node was last fully in sync, to tell a domain it has
    /// from one it gets only at the next round it takes.
    pub synced_domains: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopeStatus {
    pub scope: SyncScope,
    /// `in_sync`, `differs`, `held` (waits for that node's operator) or `excluded` (refused there).
    pub state: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeReply<T> {
    pub url: String,
    pub result: Result<T, String>,
}

struct Inner {
    engine: ConfigEngine,
    layout: DirectoryLayout,
    files: SyncedFiles,
    statuses: Mutex<HashMap<String, NodeStatus>>,
    wake: Notify,
    /// Rebuilt when the cluster section changes, and now and then for certificate files replaced
    /// under the same path.
    client: Mutex<
        Option<(
            crate::config::ClusterConfig,
            std::time::Instant,
            Arc<ClusterClient>,
        )>,
    >,
    tunnels: Arc<crate::cluster::tunnel::Tunnels>,
    joins: Arc<crate::cluster::pending::PendingJoins>,
    /// The port nodes that fetch connect to, while `cluster.pull_listener` is set.
    pull: tokio::sync::Mutex<Option<crate::cluster::tunnel::PullServer>>,
    /// Held for a whole round, so that a round for one node never pushes beside a full one.
    round: tokio::sync::Mutex<()>,
}

const CLIENT_REFRESH: Duration = Duration::from_secs(600);

/// The panel's side of the cluster. Runs wherever the panel does, and treats what is on this node
/// as the truth: each round compares every worker against it and sends only the difference, so a
/// worker that was down simply catches up on the next one.
#[derive(Clone)]
pub struct ClusterManager {
    inner: Arc<Inner>,
}

impl ClusterManager {
    #[must_use]
    pub fn new(engine: ConfigEngine, layout: DirectoryLayout) -> Self {
        Self {
            inner: Arc::new(Inner {
                engine,
                files: SyncedFiles::new(layout.clone()),
                joins: Arc::new(crate::cluster::pending::PendingJoins::load(
                    layout.cluster_joins_file(),
                )),
                layout,
                statuses: Mutex::default(),
                wake: Notify::new(),
                client: Mutex::default(),
                tunnels: Arc::default(),
                pull: tokio::sync::Mutex::default(),
                round: tokio::sync::Mutex::default(),
            }),
        }
    }

    async fn client(&self, config: &Arc<DitchConfig>) -> Result<Arc<ClusterClient>, ClusterError> {
        let cached = || {
            self.inner
                .client
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if let Some((cluster, built, client)) = cached().as_ref()
            && *cluster == config.cluster
            && built.elapsed() < CLIENT_REFRESH
        {
            return Ok(Arc::clone(client));
        }
        let (owned, base_dir) = (
            Arc::clone(config),
            self.inner.layout.base_dir().to_path_buf(),
        );
        let client =
            tokio::task::spawn_blocking(move || ClusterClient::from_config(&owned, &base_dir))
                .await
                .map_err(|err| ClusterError::Protocol(err.to_string()))??;
        let client = Arc::new(client.with_tunnels(Arc::clone(&self.inner.tunnels)));
        *cached() = Some((
            config.cluster.clone(),
            std::time::Instant::now(),
            Arc::clone(&client),
        ));
        Ok(client)
    }

    /// For changes the configuration pointer does not show, such as an uploaded `.cidr` file.
    /// The next call builds the client again, for files that changed under the same settings.
    fn forget_client(&self) {
        *self
            .inner
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Starts, moves or stops the port nodes that fetch connect to, and reloads its certificate,
    /// which a CA rotation or a renewal may have replaced.
    async fn ensure_pull_server(&self, config: &DitchConfig) {
        let mut running = self.inner.pull.lock().await;
        let Some(listener) = config.cluster.pull_listener.clone() else {
            if let Some(server) = running.take() {
                server.stop().await;
            }
            return;
        };
        let base = self.inner.layout.base_dir().to_path_buf();
        let address = listener.address.clone();
        let now = crate::challenge::unix_now();
        let tls = tokio::task::spawn_blocking(move || {
            let (cert, key, ca) =
                crate::setup::cluster_ca::ensure_source_pair(&base, &address, now)?;
            crate::cluster::tls::pull_server_config(&cert, &key, &ca).map_err(|err| err.to_string())
        })
        .await
        .map_err(|err| err.to_string())
        .and_then(|built| built);
        let tls = match tls {
            Ok(tls) => tls,
            Err(err) => {
                tracing::warn!(%err, "Nodes that fetch cannot connect: no usable certificate");
                return;
            }
        };
        if let Some(server) = running.as_ref()
            && server.bind() == listener.bind
        {
            server.replace(tls);
            return;
        }
        if let Some(server) = running.take() {
            server.stop().await;
        }
        let wake = Arc::downgrade(&self.inner);
        let returned: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Some(inner) = wake.upgrade() {
                inner.wake.notify_one();
            }
        });
        match crate::cluster::tunnel::PullServer::start(
            &listener.bind,
            tls,
            self.inner.engine.clone(),
            Arc::clone(&self.inner.tunnels),
            Arc::clone(&self.inner.joins),
            returned,
        )
        .await
        {
            Ok(server) => *running = Some(server),
            Err(err) => tracing::warn!(%err, "Nodes that fetch cannot connect"),
        }
    }

    /// When the node `pull://<name>` last connected, and from where.
    #[must_use]
    pub fn pull_connected(&self, name: &str) -> Option<(u64, std::net::IpAddr)> {
        self.inner
            .tunnels
            .connected(name)
            .then(|| self.inner.tunnels.last_seen(name))
            .flatten()
    }

    /// Whether no node has answered yet with the key of the last join command for `url`, so the
    /// next command may bring another.
    #[must_use]
    pub fn never_joined(&self, url: &str) -> bool {
        self.inner.joins.never_joined(url)
    }

    /// Follows the join command issued for `url` until its key is replaced; `first` when the node
    /// had no key before it.
    ///
    /// # Errors
    /// The state file could not be written.
    pub async fn join_issued(
        &self,
        config: &DitchConfig,
        url: &str,
        cert_expires_unix: Option<u64>,
        expires_unix: u64,
        first: bool,
    ) -> std::io::Result<()> {
        let (joins, cluster, url) = (
            Arc::clone(&self.inner.joins),
            config.cluster.clone(),
            url.to_owned(),
        );
        tokio::task::spawn_blocking(move || {
            joins.issued(&cluster, &url, cert_expires_unix, expires_unix, first)
        })
        .await
        .map_err(std::io::Error::other)?
    }

    pub fn request_sync(&self) {
        self.inner.wake.notify_one();
    }

    #[must_use]
    pub fn statuses(&self) -> Vec<NodeStatus> {
        let statuses = self.inner.statuses.lock().expect("status lock");
        let mut statuses: Vec<_> = statuses.values().cloned().collect();
        statuses.sort_by(|left, right| left.url.cmp(&right.url));
        statuses
    }

    #[must_use]
    pub fn spawn(&self) -> ClusterService {
        let (stop, stopped) = oneshot::channel();
        let task = crate::supervise::spawn_critical("cluster sync", self.clone().run(stopped));
        ClusterService { stop, task }
    }
}

/// Dropping it also stops the sync.
#[derive(Debug)]
pub struct ClusterService {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl ClusterService {
    pub async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}
