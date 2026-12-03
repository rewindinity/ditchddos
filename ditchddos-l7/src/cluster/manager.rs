use super::ClusterError;
use super::client::{ClusterClient, NodeAddress};
use super::files::{FileKind, SyncedFiles};
use super::scopes;
use super::wire::{
    ApiKeyChange, FileDigest, FlushReply, NodeState, UnbanReply, XdpDrops, XdpNodeStatus,
    shared_config, shared_fingerprint,
};
use crate::config::{ConfigEngine, DitchConfig, SyncScope, XdpLimitsOverride};
use crate::layout::DirectoryLayout;
use crate::tls::RenewalStatus;
use crate::waf::BanPreset;
use crate::xdp::BanList;
use bytes::Bytes;
use futures_util::future::join_all;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// Saving a form often writes several times; this turns that into one broadcast.
const CHANGE_DEBOUNCE: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeStatus {
    pub url: String,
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

/// What one round pushes, so that all nodes get the same snapshot.
struct RoundTarget {
    manifest: Vec<FileDigest>,
    /// Feed files each node writes for itself: never sent, and never removed from a worker that
    /// has not yet learned that it fetches them.
    own_feeds: HashSet<(FileKind, String)>,
    config_json: Bytes,
    fingerprint: String,
    domains: usize,
    /// What a scoped push sends: the shared config, with the alert channels it otherwise leaves out.
    scoped_config: Arc<DitchConfig>,
    scoped_json: Bytes,
    peer_scopes: BTreeMap<String, BTreeSet<SyncScope>>,
    node_id: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct FilePlan {
    upload: Vec<FileDigest>,
    remove: Vec<FileDigest>,
    kept_kinds: Vec<FileKind>,
}

impl FilePlan {
    /// Deletes what the panel no longer has, except that a kind the panel holds nothing of is left
    /// alone: that is what an unprovisioned panel looks like, and it must not strip every worker of
    /// its malicious network lists.
    pub(super) fn between(panel: &[FileDigest], node: &[FileDigest]) -> Self {
        let known: HashMap<(FileKind, &str), &str> = node
            .iter()
            .map(|file| ((file.kind, file.name.as_str()), file.sha256.as_str()))
            .collect();
        let wanted: HashSet<(FileKind, &str)> = panel
            .iter()
            .map(|file| (file.kind, file.name.as_str()))
            .collect();
        let kinds_on_panel: HashSet<FileKind> = panel.iter().map(|file| file.kind).collect();

        let upload = panel
            .iter()
            .filter(|file| {
                known.get(&(file.kind, file.name.as_str())) != Some(&file.sha256.as_str())
            })
            .cloned()
            .collect();

        let surplus = node
            .iter()
            .filter(|file| !wanted.contains(&(file.kind, file.name.as_str())));
        // A worker may hold certificates of its own, which the panel never sends and must not remove.
        let (remove, kept): (Vec<_>, Vec<_>) = surplus
            .filter(|file| {
                file.kind != FileKind::Certificate && file.kind != FileKind::AcmeCertificate
            })
            .cloned()
            .partition(|file| kinds_on_panel.contains(&file.kind));

        let mut kept_kinds: Vec<FileKind> = kept.iter().map(|file| file.kind).collect();
        kept_kinds.dedup();

        Self {
            upload,
            remove,
            kept_kinds,
        }
    }

    const fn is_applied(&self) -> bool {
        self.upload.is_empty() && self.remove.is_empty()
    }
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
}

const CLIENT_REFRESH: Duration = Duration::from_secs(600);

/// The panel's side of the cluster. Runs wherever the panel does, and treats what is on this node
/// as the truth: each round compares every worker against it and sends only the difference, so a
/// worker that was down simply catches up on the next one.
#[derive(Clone)]
pub struct ClusterManager {
    inner: Arc<Inner>,
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

impl ClusterManager {
    #[must_use]
    pub fn new(engine: ConfigEngine, layout: DirectoryLayout) -> Self {
        Self {
            inner: Arc::new(Inner {
                engine,
                files: SyncedFiles::new(layout.clone()),
                layout,
                statuses: Mutex::default(),
                wake: Notify::new(),
                client: Mutex::default(),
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
        let client = tokio::task::spawn_blocking(move || {
            ClusterClient::from_config(&owned, &base_dir).map(Arc::new)
        })
        .await
        .map_err(|err| ClusterError::Protocol(err.to_string()))??;
        *cached() = Some((
            config.cluster.clone(),
            std::time::Instant::now(),
            Arc::clone(&client),
        ));
        Ok(client)
    }

    /// For changes the configuration pointer does not show, such as an uploaded `.cidr` file.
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

    async fn run(self, mut stopped: oneshot::Receiver<()>) {
        let mut changes = self.inner.engine.subscribe();

        loop {
            changes.mark_unchanged();
            tokio::select! {
                _ = &mut stopped => break,
                _ = self.sync_now() => {}
            }

            let period = self.inner.engine.load().cluster.sync_interval_secs.max(1);
            tokio::select! {
                _ = &mut stopped => break,
                changed = changes.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    tokio::time::sleep(CHANGE_DEBOUNCE).await;
                }
                () = self.inner.wake.notified() => {
                    tokio::time::sleep(CHANGE_DEBOUNCE).await;
                }
                () = tokio::time::sleep(Duration::from_secs(period)) => {}
            }
        }
    }

    /// Runs one round against every configured worker and returns where they ended up.
    pub async fn sync_now(&self) -> Vec<NodeStatus> {
        let config = self.inner.engine.snapshot();
        self.forget_removed_nodes(&config);
        if config.cluster.worker_nodes.is_empty() {
            return Vec::new();
        }

        let attempted = async {
            let client = self.client(&config).await?;
            Ok::<_, ClusterError>((client, self.round_target(&config).await?))
        }
        .await;

        match attempted {
            Ok((client, target)) => {
                let rounds = config
                    .cluster
                    .worker_nodes
                    .iter()
                    .map(|url| self.sync_and_record(&client, url, &target));
                join_all(rounds).await;
            }
            Err(err) => {
                warn!(%err, "Cluster sync could not start");
                for url in &config.cluster.worker_nodes {
                    self.record(url, Err(&err));
                }
            }
        }
        self.statuses()
    }

    fn forget_removed_nodes(&self, config: &DitchConfig) {
        let configured: HashSet<&String> = config.cluster.worker_nodes.iter().collect();
        self.inner
            .statuses
            .lock()
            .expect("status lock")
            .retain(|url, _| configured.contains(url));
    }

    async fn round_target(&self, config: &DitchConfig) -> Result<RoundTarget, ClusterError> {
        let files = self.inner.files.clone();
        let manifest = tokio::task::spawn_blocking(move || files.manifest())
            .await
            .map_err(|err| ClusterError::Protocol(err.to_string()))??;

        let synced: HashSet<String> = config
            .domains
            .iter()
            .filter_map(|domain| domain.tls.synced_files())
            .flatten()
            .collect();
        let own_feeds = crate::feeds::sync_exclusions(config);
        let manifest = manifest
            .into_iter()
            .filter(|file| file.kind != FileKind::Certificate || synced.contains(&file.name))
            .filter(|file| !own_feeds.contains(&(file.kind, file.name.clone())))
            .collect();

        let shared = shared_config(config);
        let config_json = serde_json::to_vec(&shared)
            .map_err(ClusterError::Serialize)?
            .into();
        let fingerprint = shared_fingerprint(&shared).map_err(ClusterError::Serialize)?;
        let mut scoped = shared;
        scoped.notifications.clone_from(&config.notifications);
        scoped.reports.clone_from(&config.reports);
        scoped.event_export.clone_from(&config.event_export);
        Ok(RoundTarget {
            manifest,
            own_feeds,
            config_json,
            fingerprint,
            domains: config.domains.len(),
            scoped_json: serde_json::to_vec(&scoped)
                .map_err(ClusterError::Serialize)?
                .into(),
            scoped_config: Arc::new(scoped),
            peer_scopes: config
                .cluster
                .peer_scopes
                .iter()
                .map(|(url, list)| (url.clone(), list.iter().copied().collect()))
                .collect(),
            node_id: config.node_id.clone(),
        })
    }

    async fn sync_and_record(&self, client: &ClusterClient, url: &str, target: &RoundTarget) {
        let outcome = match NodeAddress::parse(url) {
            Ok(node) => match target.peer_scopes.get(url) {
                Some(offered) => self.sync_edge(client, &node, target, offered).await,
                None => self.sync_node(client, &node, target).await,
            },
            Err(err) => Err(err),
        };
        if let Err(err) = &outcome {
            debug!(url, %err, "Cluster node did not sync");
        }
        self.record(url, outcome.as_ref());
    }

    fn record(&self, url: &str, outcome: Result<&Synced, &ClusterError>) {
        let now = unix_secs(SystemTime::now());
        let mut statuses = self.inner.statuses.lock().expect("status lock");
        let previous = statuses.get(url);
        let status = match outcome {
            Ok(synced) => NodeStatus {
                url: url.to_owned(),
                node_id: Some(synced.state.node_id.clone()),
                in_sync: synced.in_sync,
                xdp_active: Some(synced.state.xdp_active),
                last_attempt_unix_secs: now,
                last_success_unix_secs: if synced.in_sync {
                    Some(now)
                } else {
                    previous.and_then(|status| status.last_success_unix_secs)
                },
                error: (!synced.refused.is_empty()).then(|| synced.refused.join("; ")),
                warnings: synced.warnings.clone(),
                scopes: synced.scopes.clone(),
            },
            Err(err) => NodeStatus {
                url: url.to_owned(),
                node_id: previous.and_then(|status| status.node_id.clone()),
                in_sync: false,
                xdp_active: previous.and_then(|status| status.xdp_active),
                last_attempt_unix_secs: now,
                last_success_unix_secs: previous.and_then(|status| status.last_success_unix_secs),
                error: Some(err.to_string()),
                warnings: Vec::new(),
                scopes: previous
                    .map(|status| status.scopes.clone())
                    .unwrap_or_default(),
            },
        };

        if previous.is_none_or(|previous| previous.error.is_none()) && status.error.is_some() {
            warn!(url, error = ?status.error, "Cluster node is not syncing");
        }
        if previous.is_some_and(|previous| previous.error.is_some()) && status.error.is_none() {
            info!(url, "Cluster node is syncing again");
        }
        statuses.insert(url.to_owned(), status);
    }

    /// Files go first, so that a configuration never refers to a set the node does not have yet. A
    /// refusal only skips that item: one bad list must not hold back an urgent rule change. Failing
    /// to reach the node ends the attempt, as everything after it would fail the same way.
    async fn sync_node(
        &self,
        client: &ClusterClient,
        node: &NodeAddress,
        target: &RoundTarget,
    ) -> Result<Synced, ClusterError> {
        // Private keys never cross a plaintext connection.
        let manifest: Vec<FileDigest> = target
            .manifest
            .iter()
            .filter(|file| node.is_tls() || file.kind != FileKind::Certificate)
            .filter(|file| file.kind != FileKind::AcmeCertificate)
            .cloned()
            .collect();
        let before = client.state(node).await?;
        let plan_for = |files: &[FileDigest]| {
            let mut plan = FilePlan::between(&manifest, files);
            plan.remove
                .retain(|file| !target.own_feeds.contains(&(file.kind, file.name.clone())));
            plan
        };
        let plan = plan_for(&before.files);
        let mut refused = Refusals::default();

        for file in &plan.upload {
            let (files, kind, name) = (self.inner.files.clone(), file.kind, file.name.clone());
            let bytes = tokio::task::spawn_blocking(move || files.read(kind, &name))
                .await
                .map_err(|err| ClusterError::Protocol(err.to_string()))??;
            refused.note(&file.name, client.put_file(node, file, bytes).await)?;
        }
        for file in &plan.remove {
            refused.note(&file.name, client.delete_file(node, file).await)?;
        }
        if !plan.is_applied() || before.reload_pending {
            refused.note("reload", client.reload(node).await)?;
        }

        let config_differs = before.config_sha256 != target.fingerprint;
        if config_differs {
            // A panel that has not been set up yet would otherwise take every site offline.
            if target.domains == 0 && before.domains > 0 {
                refused.0.push(
                    ClusterError::EmptyConfigRefused {
                        domains: before.domains,
                    }
                    .to_string(),
                );
            } else {
                let pushed = client
                    .put_config(node, target.config_json.clone(), None)
                    .await;
                refused.note("config", pushed.map(drop))?;
            }
        }

        let state = if config_differs || !plan.is_applied() || before.reload_pending {
            client.state(node).await?
        } else {
            before
        };

        let mut warnings: Vec<String> = plan
            .kept_kinds
            .iter()
            .map(|kind| {
                format!(
                    "kept the node's {} files: the panel has none",
                    kind.as_str()
                )
            })
            .collect();
        warnings.extend(
            state
                .missing_certificates
                .iter()
                .map(|domain| format!("no custom certificate on this node for {domain}")),
        );

        let in_sync = refused.0.is_empty()
            && state.config_sha256 == target.fingerprint
            && !state.reload_pending
            && plan_for(&state.files).is_applied();
        Ok(Synced {
            state,
            in_sync,
            warnings,
            refused: refused.0,
            scopes: Vec::new(),
        })
    }

    /// A round against another edge that takes the `offered` scopes it also accepts: only their
    /// files, and the config whenever one of their fingerprints differs from what it applied.
    async fn sync_edge(
        &self,
        client: &ClusterClient,
        node: &NodeAddress,
        target: &RoundTarget,
        offered: &BTreeSet<SyncScope>,
    ) -> Result<Synced, ClusterError> {
        let before = client.state(node).await?;
        let accepted: BTreeSet<SyncScope> = before.accept.as_ref().map_or_else(
            || SyncScope::ALL.into_iter().collect(),
            |list| list.iter().copied().collect(),
        );
        let effective: BTreeSet<SyncScope> = offered.intersection(&accepted).copied().collect();
        let kinds = scopes::file_kinds(&effective);
        let manifest: Vec<FileDigest> = target
            .manifest
            .iter()
            .filter(|file| kinds.contains(&file.kind))
            .filter(|file| {
                node.is_tls()
                    || !matches!(file.kind, FileKind::Certificate | FileKind::AcmeCertificate)
            })
            .cloned()
            .collect();
        let plan_for = |files: &[FileDigest]| {
            let theirs: Vec<FileDigest> = files
                .iter()
                .filter(|file| kinds.contains(&file.kind))
                .cloned()
                .collect();
            let mut plan = FilePlan::between(&manifest, &theirs);
            plan.remove
                .retain(|file| !target.own_feeds.contains(&(file.kind, file.name.clone())));
            plan
        };
        let plan = plan_for(&before.files);
        let mut refused = Refusals::default();
        for file in &plan.upload {
            let (files, kind, name) = (self.inner.files.clone(), file.kind, file.name.clone());
            let bytes = tokio::task::spawn_blocking(move || files.read(kind, &name))
                .await
                .map_err(|err| ClusterError::Protocol(err.to_string()))??;
            refused.note(&file.name, client.put_file(node, file, bytes).await)?;
        }
        for file in &plan.remove {
            refused.note(&file.name, client.delete_file(node, file).await)?;
        }
        if !plan.is_applied() || before.reload_pending {
            refused.note("reload", client.reload(node).await)?;
        }

        let ours = scopes::fingerprints(&target.scoped_config, &effective);
        let differs = |state: &NodeState| {
            ours.iter()
                .any(|(scope, print)| state.applied.get(scope) != Some(print))
        };
        let mut pushed = false;
        if differs(&before) && !effective.is_empty() {
            let offer = scopes::join_scopes(offered);
            let reply = client
                .put_config(
                    node,
                    target.scoped_json.clone(),
                    Some((&offer, &target.node_id)),
                )
                .await;
            refused.note("config", reply.map(drop))?;
            pushed = true;
        }
        let state = if pushed || !plan.is_applied() || before.reload_pending {
            client.state(node).await?
        } else {
            before
        };

        let held: BTreeSet<SyncScope> = state.held.iter().copied().collect();
        let scope_states: Vec<ScopeStatus> = offered
            .iter()
            .map(|scope| ScopeStatus {
                scope: *scope,
                state: if !accepted.contains(scope) {
                    "excluded"
                } else if held.contains(scope) {
                    "held"
                } else if state.applied.get(scope) == ours.get(scope) {
                    "in_sync"
                } else {
                    "differs"
                },
            })
            .collect();
        let mut warnings = Vec::new();
        if state.promoted {
            warnings.push("the node was promoted: its operator must accept each push".to_string());
        } else if !held.is_empty() {
            warnings.push(format!(
                "changed on the node itself, waiting for its operator: {}",
                scopes::join_scopes(&held)
            ));
        }
        let in_sync = refused.0.is_empty()
            && !state.reload_pending
            && plan_for(&state.files).is_applied()
            && scope_states
                .iter()
                .all(|status| matches!(status.state, "in_sync" | "excluded"));
        Ok(Synced {
            state,
            in_sync,
            warnings,
            refused: refused.0,
            scopes: scope_states,
        })
    }

    /// What `url` would receive in each scope this node offers it, secrets redacted.
    #[must_use]
    pub fn preview(&self, url: &str) -> Option<BTreeMap<SyncScope, serde_json::Value>> {
        let config = self.inner.engine.snapshot();
        let offered = config.cluster.peer_scopes.get(url)?;
        let mut shared = shared_config(&config);
        shared.notifications.clone_from(&config.notifications);
        shared.reports.clone_from(&config.reports);
        shared.event_export.clone_from(&config.event_export);
        Some(
            offered
                .iter()
                .map(|scope| (*scope, scopes::redacted_projection(&shared, *scope)))
                .collect(),
        )
    }

    async fn on_every_node<T, F, Fut>(&self, operation: F) -> Vec<NodeReply<T>>
    where
        F: Fn(Arc<ClusterClient>, NodeAddress) -> Fut,
        Fut: Future<Output = Result<T, ClusterError>>,
    {
        let config = self.inner.engine.snapshot();
        if config.cluster.worker_nodes.is_empty() {
            return Vec::new();
        }
        let client = self.client(&config).await;

        let calls = config.cluster.worker_nodes.iter().map(|url| {
            let (client, operation) = (&client, &operation);
            async move {
                let result = match (client, NodeAddress::parse(url)) {
                    (Ok(client), Ok(node)) => operation(Arc::clone(client), node)
                        .await
                        .map_err(|err| err.to_string()),
                    (Err(err), _) => Err(err.to_string()),
                    (_, Err(err)) => Err(err.to_string()),
                };
                NodeReply {
                    url: url.clone(),
                    result,
                }
            }
        });
        join_all(calls).await
    }

    /// One worker of this cluster, named by its URL as `worker_nodes` lists it.
    async fn on_node<T, F, Fut>(&self, url: &str, operation: F) -> Result<T, String>
    where
        F: FnOnce(Arc<ClusterClient>, NodeAddress) -> Fut,
        Fut: Future<Output = Result<T, ClusterError>>,
    {
        self.on_known_node(url, operation)
            .await
            .unwrap_or_else(|| Err("no such worker".to_string()))
    }

    /// [`Self::on_node`], with `None` when `url` is not one of the configured workers.
    async fn on_known_node<T, E, F, Fut>(
        &self,
        url: &str,
        operation: F,
    ) -> Option<Result<T, String>>
    where
        F: FnOnce(Arc<ClusterClient>, NodeAddress) -> Fut,
        Fut: Future<Output = Result<T, E>>,
        E: std::fmt::Display,
    {
        let config = self.inner.engine.snapshot();
        if !config.cluster.worker_nodes.iter().any(|node| node == url) {
            return None;
        }
        let result = async {
            let client = self.client(&config).await.map_err(|err| err.to_string())?;
            let node = NodeAddress::parse(url).map_err(|err| err.to_string())?;
            operation(client, node).await.map_err(|err| err.to_string())
        };
        Some(result.await)
    }

    pub async fn simulation(&self, url: &str) -> Result<crate::simulation::Status, String> {
        self.on_node(
            url,
            |client, node| async move { client.simulation(&node).await },
        )
        .await
    }

    pub async fn start_simulation(
        &self,
        url: &str,
        request: &crate::simulation::RemoteRequest,
    ) -> Result<(), String> {
        let body = Bytes::from(serde_json::to_vec(request).map_err(|err| err.to_string())?);
        self.on_node(url, |client, node| async move {
            client.start_simulation(&node, body).await
        })
        .await
    }

    pub async fn abort_simulation(&self, url: &str) -> Result<bool, String> {
        self.on_node(url, |client, node| async move {
            client.abort_simulation(&node).await
        })
        .await
    }

    pub async fn bans(&self, limit: usize) -> Vec<NodeReply<BanList>> {
        self.on_every_node(move |client, node| async move { client.bans(&node, limit).await })
            .await
    }

    /// A panel that shows one table has no reason to leave an address banned on the other nodes.
    pub async fn unban(&self, ip: IpAddr) -> Vec<NodeReply<UnbanReply>> {
        self.on_every_node(move |client, node| async move { client.unban(&node, ip).await })
            .await
    }

    pub async fn purge_cache(&self, domain: &str) -> Vec<NodeReply<()>> {
        self.purge_cache_matching(domain, &crate::optimization::PurgeRequest::default())
            .await
    }

    pub async fn purge_cache_matching(
        &self,
        domain: &str,
        target: &crate::optimization::PurgeRequest,
    ) -> Vec<NodeReply<()>> {
        let domain = Arc::new(domain.to_owned());
        let target = Arc::new(target.clone());
        self.on_every_node(move |client, node| {
            let domain = Arc::clone(&domain);
            let target = Arc::clone(&target);
            async move { client.purge_cache(&node, &domain, &target).await }
        })
        .await
    }

    pub async fn cache_entries(
        &self,
        domain: &str,
        search: &str,
    ) -> Vec<NodeReply<crate::optimization::CacheListing>> {
        let domain = Arc::new(domain.to_owned());
        let search = Arc::new(search.to_owned());
        self.on_every_node(move |client, node| {
            let domain = Arc::clone(&domain);
            let search = Arc::clone(&search);
            async move { client.cache_entries(&node, &domain, &search).await }
        })
        .await
    }

    pub async fn certificates(&self) -> Vec<NodeReply<Vec<RenewalStatus>>> {
        self.on_every_node(|client, node| async move { client.certificates(&node).await })
            .await
    }

    pub async fn reports(&self) -> Vec<NodeReply<crate::notify::NodeReport>> {
        self.on_every_node(|client, node| async move { client.report(&node).await })
            .await
    }

    /// Every node orders its own certificate, as each answers its own HTTP-01 challenges.
    pub async fn renew_certificate(&self, domain: &str) -> Vec<NodeReply<RenewalStatus>> {
        let domain = Arc::new(domain.to_owned());
        self.on_every_node(move |client, node| {
            let domain = Arc::clone(&domain);
            async move { client.renew_certificate(&node, &domain).await }
        })
        .await
    }

    pub async fn xdp_statuses(&self) -> Vec<NodeReply<XdpNodeStatus>> {
        self.on_every_node(|client, node| async move { client.xdp_status(&node).await })
            .await
    }

    pub async fn upstreams(&self) -> Vec<NodeReply<Vec<crate::proxy::DomainUpstreams>>> {
        self.on_every_node(|client, node| async move { client.upstreams(&node).await })
            .await
    }

    /// Workers first, then this node: if any refuses, those that took the new key get the old one
    /// back, authenticated with the new one. Returns the outcome per worker and whether this node
    /// switched.
    pub async fn rotate_api_key(&self, new_key: &str) -> (Vec<NodeReply<()>>, bool) {
        let config = self.inner.engine.snapshot();
        let Some(old_key) = config.cluster.api_key.clone() else {
            return (Vec::new(), false);
        };
        let pushed = {
            let change = Arc::new(ApiKeyChange {
                api_key: new_key.to_owned(),
            });
            self.on_every_node(move |client, node| {
                let change = Arc::clone(&change);
                async move { client.put_api_key(&node, &change).await }
            })
            .await
        };
        if pushed.iter().all(|reply| reply.result.is_ok()) {
            let mut next = (*config).clone();
            next.cluster.api_key = Some(new_key.to_owned());
            let switched = self.inner.engine.save(next).await.is_ok();
            return (pushed, switched);
        }

        let mut with_new_key = (*config).clone();
        with_new_key.cluster.api_key = Some(new_key.to_owned());
        let back = ApiKeyChange { api_key: old_key };
        if let Ok(client) = ClusterClient::from_config(&with_new_key, self.inner.layout.base_dir())
        {
            for reply in pushed.iter().filter(|reply| reply.result.is_ok()) {
                let restored = match NodeAddress::parse(&reply.url) {
                    Ok(node) => client.put_api_key(&node, &back).await,
                    Err(err) => Err(err),
                };
                if let Err(err) = restored {
                    warn!(url = reply.url, %err, "A worker kept the new API key after an aborted rotation");
                }
            }
        }
        (pushed, false)
    }

    pub async fn xdp_drops(&self) -> Vec<NodeReply<XdpDrops>> {
        self.on_every_node(|client, node| async move { client.xdp_drops(&node).await })
            .await
    }

    /// `None` when `url` is not one of the configured workers.
    pub async fn set_node_limits(
        &self,
        url: &str,
        limits: Option<&XdpLimitsOverride>,
    ) -> Option<Result<XdpNodeStatus, String>> {
        let body = serde_json::to_vec(&limits).map_err(|err| err.to_string());
        self.on_known_node(url, |client, node| async move {
            client
                .put_node_limits(&node, body?.into())
                .await
                .map_err(|err| err.to_string())
        })
        .await
    }

    pub async fn feeds(&self) -> Vec<NodeReply<crate::feeds::FeedsReport>> {
        self.on_every_node(|client, node| async move { client.feeds(&node).await })
            .await
    }

    pub async fn update_feed(&self, name: &str) -> Vec<NodeReply<Vec<crate::feeds::RunSummary>>> {
        let name = Arc::new(name.to_owned());
        self.on_every_node(move |client, node| {
            let name = Arc::clone(&name);
            async move { client.update_feed(&node, &name).await }
        })
        .await
    }

    pub async fn countries(&self) -> Vec<NodeReply<crate::feeds::CountriesReport>> {
        self.on_every_node(|client, node| async move { client.countries(&node).await })
            .await
    }

    /// Starts the job on every worker and returns at once.
    pub async fn update_countries(
        &self,
        codes: &[String],
    ) -> Vec<NodeReply<crate::feeds::CountriesReport>> {
        let body = Bytes::from(serde_json::to_vec(&codes).unwrap_or_default());
        self.on_every_node(move |client, node| {
            let body = body.clone();
            async move { client.update_countries(&node, body).await }
        })
        .await
    }

    pub async fn apply_held_country(&self, iso: &str) -> Vec<NodeReply<crate::feeds::RunRecord>> {
        let iso = Arc::new(iso.to_owned());
        self.on_every_node(move |client, node| {
            let iso = Arc::clone(&iso);
            async move { client.apply_held_country(&node, &iso).await }
        })
        .await
    }

    pub async fn asns(&self) -> Vec<NodeReply<crate::feeds::AsnsReport>> {
        self.on_every_node(|client, node| async move { client.asns(&node).await })
            .await
    }

    /// Starts the job on every worker and returns at once.
    pub async fn update_asns(
        &self,
        numbers: &[String],
    ) -> Vec<NodeReply<crate::feeds::AsnsReport>> {
        let body = Bytes::from(serde_json::to_vec(&numbers).unwrap_or_default());
        self.on_every_node(move |client, node| {
            let body = body.clone();
            async move { client.update_asns(&node, body).await }
        })
        .await
    }

    pub async fn apply_held_asn(&self, name: &str) -> Vec<NodeReply<crate::feeds::RunRecord>> {
        let name = Arc::new(name.to_owned());
        self.on_every_node(move |client, node| {
            let name = Arc::clone(&name);
            async move { client.apply_held_asn(&node, &name).await }
        })
        .await
    }

    pub async fn apply_held_feed(&self, name: &str) -> Vec<NodeReply<crate::feeds::RunRecord>> {
        let name = Arc::new(name.to_owned());
        self.on_every_node(move |client, node| {
            let name = Arc::clone(&name);
            async move { client.apply_held_feed(&node, &name).await }
        })
        .await
    }

    /// `None` when `url` is not one of the configured workers.
    pub async fn feed_history(
        &self,
        url: &str,
        name: &str,
    ) -> Option<Result<Vec<crate::feeds::RunRecord>, String>> {
        self.on_known_node(url, |client, node| async move {
            client.feed_history(&node, name).await
        })
        .await
    }

    pub async fn flush_preset(&self, preset: BanPreset) -> Vec<NodeReply<FlushReply>> {
        self.on_every_node(
            move |client, node| async move { client.flush_preset(&node, preset).await },
        )
        .await
    }
}

struct Synced {
    state: NodeState,
    in_sync: bool,
    warnings: Vec<String>,
    refused: Vec<String>,
    scopes: Vec<ScopeStatus>,
}

#[derive(Default)]
struct Refusals(Vec<String>);

impl Refusals {
    fn note(&mut self, item: &str, outcome: Result<(), ClusterError>) -> Result<(), ClusterError> {
        match outcome {
            Err(err @ ClusterError::Rejected { .. }) => {
                self.0.push(format!("{item}: {err}"));
                Ok(())
            }
            other => other,
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn single_worker_calls_tell_unknown_workers_from_failed_calls() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(base.path());
        layout.ensure_directories().expect("directories");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        let mut config = DitchConfig::default();
        config.cluster.api_key = Some("k".repeat(32));
        config.cluster.worker_nodes = vec!["http://127.0.0.1:1".into()];
        engine.save_local(config).expect("save");
        let manager = ClusterManager::new(engine, layout);
        let unknown = "http://127.0.0.2:1";

        assert_eq!(
            manager.simulation(unknown).await.err().as_deref(),
            Some("no such worker")
        );
        assert!(manager.set_node_limits(unknown, None).await.is_none());
        assert!(manager.feed_history(unknown, "tor").await.is_none());

        let known = "http://127.0.0.1:1";
        let simulation = manager.simulation(known).await.expect_err("unreachable");
        let limits = manager
            .set_node_limits(known, None)
            .await
            .expect("a configured worker")
            .expect_err("unreachable");
        let history = manager
            .feed_history(known, "tor")
            .await
            .expect("a configured worker")
            .expect_err("unreachable");
        assert!(
            simulation.starts_with("could not connect to the node: "),
            "{simulation}"
        );
        assert_eq!((&limits, &history), (&simulation, &simulation));
    }

    #[tokio::test]
    async fn a_round_sends_the_shared_config_and_scoped_pushes_add_the_alert_channels() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(base.path());
        layout.ensure_directories().expect("directories");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        let manager = ClusterManager::new(engine, layout);
        let database = "postgres://ditch:secret@db.internal/ditch".to_string();
        let mut config = DitchConfig {
            database_config_url: Some(database.clone()),
            node_id: "panel-1".into(),
            ..DitchConfig::default()
        };
        config.telemetry.postgres_url = Some(database);
        config.notifications.language = "pl".into();
        config.reports.ipinfo_token = Some("token".into());
        config.reports.retention_days = 3;

        let target = manager.round_target(&config).await.expect("target");

        let json = |bytes: &[u8]| serde_json::from_slice::<serde_json::Value>(bytes).expect("json");
        let value = |config: &DitchConfig| serde_json::to_value(config).expect("value");
        let shared = shared_config(&config);
        assert_eq!(shared.telemetry.postgres_url, None);
        assert_ne!(shared.notifications.language, "pl");
        assert_eq!(json(&target.config_json), value(&shared));
        assert_eq!(
            target.fingerprint,
            super::super::wire::config_fingerprint(&config).expect("fingerprint")
        );
        let mut scoped = shared;
        scoped.notifications.clone_from(&config.notifications);
        scoped.reports.clone_from(&config.reports);
        scoped.event_export.clone_from(&config.event_export);
        assert_eq!(json(&target.scoped_json), value(&scoped));
        assert_eq!(value(&target.scoped_config), value(&scoped));
        assert_eq!(target.scoped_config.notifications.language, "pl");
        assert_eq!((target.domains, target.node_id.as_str()), (0, "panel-1"));
    }

    fn digest(kind: FileKind, name: &str, sha256: &str) -> FileDigest {
        FileDigest {
            kind,
            name: name.to_string(),
            sha256: sha256.to_string(),
        }
    }

    #[test]
    fn identical_nodes_need_nothing() {
        let files = [digest(FileKind::Geoip, "PL.cidr", "a")];

        let plan = FilePlan::between(&files, &files);

        assert!(plan.is_applied());
        assert!(plan.kept_kinds.is_empty());
    }

    #[test]
    fn new_and_changed_files_are_uploaded_and_only_those() {
        let panel = [
            digest(FileKind::Geoip, "PL.cidr", "new"),
            digest(FileKind::Geoip, "DE.cidr", "same"),
            digest(FileKind::Geoip, "FR.cidr", "added"),
        ];
        let node = [
            digest(FileKind::Geoip, "PL.cidr", "old"),
            digest(FileKind::Geoip, "DE.cidr", "same"),
        ];

        let plan = FilePlan::between(&panel, &node);

        let names: Vec<_> = plan.upload.iter().map(|file| file.name.as_str()).collect();
        assert_eq!(names, ["PL.cidr", "FR.cidr"]);
        assert!(plan.remove.is_empty());
    }

    #[test]
    fn the_same_name_in_another_kind_is_a_different_file() {
        let panel = [digest(FileKind::Geoip, "x.cidr", "a")];
        let node = [
            digest(FileKind::Malicious, "x.cidr", "a"),
            digest(FileKind::Geoip, "keep.cidr", "b"),
        ];

        let plan = FilePlan::between(&panel, &node);

        assert_eq!(plan.upload.len(), 1);
        assert_eq!(plan.upload[0].kind, FileKind::Geoip);
    }

    #[test]
    fn files_the_panel_removed_are_removed_from_nodes() {
        let panel = [digest(FileKind::Geoip, "PL.cidr", "a")];
        let node = [
            digest(FileKind::Geoip, "PL.cidr", "a"),
            digest(FileKind::Geoip, "CN.cidr", "b"),
        ];

        let plan = FilePlan::between(&panel, &node);

        assert_eq!(plan.remove.len(), 1);
        assert_eq!(plan.remove[0].name, "CN.cidr");
    }

    #[test]
    fn a_panel_with_nothing_of_a_kind_strips_no_node_of_it() {
        let panel = [digest(FileKind::Geoip, "PL.cidr", "a")];
        let node = [
            digest(FileKind::Geoip, "PL.cidr", "a"),
            digest(FileKind::Malicious, "spamhaus.cidr", "b"),
            digest(FileKind::Malicious, "tor.cidr", "c"),
        ];

        let plan = FilePlan::between(&panel, &node);

        assert!(plan.is_applied());
        assert_eq!(plan.kept_kinds, [FileKind::Malicious]);
    }
}
