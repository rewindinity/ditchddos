use super::{ClusterManager, NodeStatus, ScopeStatus};
use crate::cluster::ClusterError;
use crate::cluster::client::{ClusterClient, NodeAddress};
use crate::cluster::files::FileKind;
use crate::cluster::scopes;
use crate::cluster::wire::{
    FEATURE_FETCH_FEEDS, FEATURE_TLS_RENEW, FeedsMode, FileDigest, NodeState, TlsRenewal,
    shared_config, shared_fingerprint,
};
use crate::config::{DitchConfig, PeerOptions, SyncScope, normalize_domain};
use bytes::Bytes;
use futures_util::future::{BoxFuture, join_all};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

/// A node's cluster certificate that the panel cannot renew is reported from this many days on.
const WARN_BEFORE_DAYS: u64 = 30;

/// Saving a form often writes several times; this turns that into one broadcast.
const CHANGE_DEBOUNCE: Duration = Duration::from_millis(200);

/// What one round pushes, so that all nodes get the same snapshot.
struct RoundTarget {
    manifest: Vec<FileDigest>,
    /// Feed files each node writes for itself: never sent, and never removed from a worker that
    /// has not yet learned that it fetches them.
    own_feeds: HashSet<(FileKind, String)>,
    /// Every feed file, which a node that fetches feeds for itself never gets.
    feed_files: HashSet<(FileKind, String)>,
    payload: Payload,
    /// For nodes that would ignore an access gate, and the domains left out for it.
    ungated: Option<(Payload, Vec<String>)>,
    domains: usize,
    peer_scopes: BTreeMap<String, BTreeSet<SyncScope>>,
    peers: BTreeMap<String, PeerOptions>,
    /// Custom certificate files of domains with `sync_to_workers`, the only ones a node that takes
    /// the whole configuration gets.
    legacy_certificates: HashSet<String>,
    node_id: String,
}

/// The configuration a round sends.
struct Payload {
    config_json: Bytes,
    fingerprint: String,
    /// The domains a node that takes the whole configuration gets.
    shared_domains: Vec<String>,
    /// What a scoped push sends: the shared config, with the alert channels it otherwise leaves out.
    scoped_config: Arc<DitchConfig>,
}

impl Payload {
    fn new(shared: DitchConfig, config: &DitchConfig) -> Result<Self, ClusterError> {
        let config_json = serde_json::to_vec(&shared)
            .map_err(ClusterError::Serialize)?
            .into();
        let fingerprint = shared_fingerprint(&shared).map_err(ClusterError::Serialize)?;
        let shared_domains = domain_names(&shared);
        let mut scoped = shared;
        scoped.notifications.clone_from(&config.notifications);
        scoped.reports.clone_from(&config.reports);
        scoped.event_export.clone_from(&config.event_export);
        Ok(Self {
            config_json,
            fingerprint,
            shared_domains,
            scoped_config: Arc::new(scoped),
        })
    }
}

/// `shared` without the domains behind an access gate, and their names, if there are any.
fn without_gated_domains(shared: &DitchConfig) -> Option<(DitchConfig, Vec<String>)> {
    let gated =
        |domain: &crate::config::DomainConfig| domain.access.mode != crate::config::AccessMode::Off;
    let names: Vec<String> = shared
        .domains
        .iter()
        .filter(|domain| gated(domain))
        .map(|domain| normalize_domain(&domain.domain).into_owned())
        .collect();
    if names.is_empty() {
        return None;
    }
    let mut open = shared.clone();
    open.domains.retain(|domain| !gated(domain));
    Some((open, names))
}

impl RoundTarget {
    /// What `state` may be sent, with a warning about domains held back from it.
    fn payload_for(&self, state: &NodeState) -> (&Payload, Option<String>) {
        match &self.ungated {
            Some((payload, names)) if !state.has(crate::cluster::wire::FEATURE_ACCESS_GATE) => (
                payload,
                Some(format!(
                    "held back {}: the node runs an older release without the access gate and \
                     would serve them to everyone; update it",
                    names.join(", ")
                )),
            ),
            _ => (&self.payload, None),
        }
    }

    const fn skipped_feeds(&self, fetched_there: bool) -> &HashSet<(FileKind, String)> {
        if fetched_there {
            &self.feed_files
        } else {
            &self.own_feeds
        }
    }
}

/// What a scoped push to one node carries: the domains chosen for it and their own scopes.
pub(super) struct PeerPush {
    pub(super) config: Arc<DitchConfig>,
    pub(super) overrides: scopes::DomainScopes,
}

impl PeerPush {
    /// `accepted` is what the node takes, which it applies to the domains' own scopes too: both
    /// sides must fingerprint the same overrides.
    pub(super) fn new(
        shared: &Arc<DitchConfig>,
        peer: Option<&PeerOptions>,
        accepted: &BTreeSet<SyncScope>,
    ) -> Self {
        let chosen: Option<HashSet<String>> = peer.and_then(|peer| {
            peer.domains.as_ref().map(|list| {
                list.iter()
                    .map(|name| normalize_domain(name).into_owned())
                    .collect()
            })
        });
        let config = match &chosen {
            Some(chosen) => {
                let mut narrowed = (**shared).clone();
                narrowed
                    .domains
                    .retain(|domain| chosen.contains(normalize_domain(&domain.domain).as_ref()));
                Arc::new(narrowed)
            }
            None => Arc::clone(shared),
        };
        let present: HashSet<String> = config
            .domains
            .iter()
            .map(|domain| normalize_domain(&domain.domain).into_owned())
            .collect();
        let overrides = peer
            .map(|peer| {
                peer.domain_scopes
                    .iter()
                    .map(|(name, own)| (normalize_domain(name).into_owned(), own))
                    .filter(|(name, _)| present.contains(name))
                    .map(|(name, own)| {
                        let own = own
                            .iter()
                            .copied()
                            .filter(|scope| scope.is_domain_level() && accepted.contains(scope))
                            .collect();
                        (name, own)
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self { config, overrides }
    }

    /// Leaves out every setting the node does not take: the receiver would ignore it, but it may
    /// be a secret that node has no business with.
    fn reduced_to(mut self, effective: &BTreeSet<SyncScope>) -> Result<Self, ClusterError> {
        self.config = Arc::new(
            scopes::offered_config(&self.config, effective, &self.overrides)
                .map_err(ClusterError::Serialize)?,
        );
        Ok(self)
    }

    /// The certificate and key files of the domains that take `certificates`, custom and ACME.
    fn certificate_files(&self, effective: &BTreeSet<SyncScope>) -> HashSet<(FileKind, String)> {
        let mut files = HashSet::new();
        for domain in &self.config.domains {
            let name = normalize_domain(&domain.domain).into_owned();
            let own = self.overrides.get(&name).unwrap_or(effective);
            if !own.contains(&SyncScope::Certificates) {
                continue;
            }
            for file in domain.tls.custom_files().into_iter().flatten() {
                files.insert((FileKind::Certificate, file));
            }
            if let Ok((cert, key)) = crate::tls::acme_cert_paths(&name, std::path::Path::new("")) {
                for path in [cert, key] {
                    if let Some(file) = path.to_str() {
                        files.insert((FileKind::AcmeCertificate, file.to_owned()));
                    }
                }
            }
        }
        files
    }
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

/// What this node sends anywhere: its domains but those it keeps to itself.
fn without_local_domains(mut shared: DitchConfig, config: &DitchConfig) -> DitchConfig {
    if !config.cluster.local_domains.is_empty() {
        shared.domains.retain(|domain| {
            !config
                .cluster
                .is_local_domain(normalize_domain(&domain.domain).as_ref())
        });
    }
    shared
}

fn domain_names(config: &DitchConfig) -> Vec<String> {
    config
        .domains
        .iter()
        .map(|domain| normalize_domain(&domain.domain).into_owned())
        .collect()
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

impl ClusterManager {
    pub(super) async fn run(self, mut stopped: oneshot::Receiver<()>) {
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
        if let Some(server) = self.inner.pull.lock().await.take() {
            server.stop().await;
        }
    }

    /// Runs one round against every configured worker and returns where they ended up.
    ///
    /// Boxed for the reason given at [`crate::PanelServer::start_with_options`].
    pub fn sync_now(&self) -> BoxFuture<'_, Vec<NodeStatus>> {
        Box::pin(self.round(None))
    }

    /// Runs a round against `url` alone and returns where it ended up, or `None` when it is no
    /// node of this cluster.
    pub async fn sync_node_now(&self, url: &str) -> Option<NodeStatus> {
        if !self
            .inner
            .engine
            .load()
            .cluster
            .worker_nodes
            .iter()
            .any(|node| node == url)
        {
            return None;
        }
        self.round(Some(url))
            .await
            .into_iter()
            .find(|status| status.url == url)
    }

    async fn round(&self, only: Option<&str>) -> Vec<NodeStatus> {
        let _round = self.inner.round.lock().await;
        let config = self.inner.engine.snapshot();
        self.forget_removed_nodes(&config);
        self.ensure_pull_server(&config).await;
        if config.cluster.worker_nodes.is_empty() {
            return Vec::new();
        }

        self.renew_own_certificate(&config).await;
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
                    .filter(|url| only.is_none_or(|only| only == url.as_str()))
                    .map(|url| self.sync_and_record(&client, url, &target));
                join_all(rounds).await;
            }
            Err(err) => {
                warn!(%err, "Cluster sync could not start");
                for url in &config.cluster.worker_nodes {
                    if only.is_some_and(|only| only != url) {
                        continue;
                    }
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

        let legacy_certificates: HashSet<String> = config
            .domains
            .iter()
            .filter_map(|domain| domain.tls.synced_files())
            .flatten()
            .collect();
        let feed_files = crate::feeds::feed_files(config);
        // Not `sync_exclusions`: that also answers for this node as the receiver of another.
        let own_feeds = if config.feeds.fetch_on == crate::config::FetchOn::EachNode {
            feed_files.clone()
        } else {
            HashSet::new()
        };
        let manifest = manifest
            .into_iter()
            .filter(|file| !own_feeds.contains(&(file.kind, file.name.clone())))
            .collect();

        let shared = without_local_domains(shared_config(config), config);
        let ungated = without_gated_domains(&shared)
            .map(|(open, names)| Ok::<_, ClusterError>((Payload::new(open, config)?, names)))
            .transpose()?;
        let payload = Payload::new(shared, config)?;
        Ok(RoundTarget {
            manifest,
            own_feeds,
            feed_files,
            payload,
            ungated,
            domains: config.domains.len(),
            peer_scopes: config
                .cluster
                .peer_scopes
                .iter()
                .map(|(url, list)| (url.clone(), list.iter().copied().collect()))
                .collect(),
            peers: config.cluster.peers.clone(),
            legacy_certificates,
            node_id: config.node_id.clone(),
        })
    }

    async fn sync_and_record(&self, client: &ClusterClient, url: &str, target: &RoundTarget) {
        let outcome = match NodeAddress::parse(url) {
            Ok(node) => match target.peer_scopes.get(url) {
                Some(offered) => {
                    self.sync_edge(client, &node, target, offered, target.peers.get(url))
                        .await
                }
                None => self.sync_node(client, &node, target).await,
            },
            Err(err) => Err(err),
        };
        let outcome = match (outcome, NodeAddress::parse(url)) {
            (Ok(mut synced), Ok(node)) => {
                if let Some(warning) = self.renew_node_tls(client, &node, &synced.state).await {
                    synced.warnings.push(warning);
                }
                if let Some(warning) = self.replace_join_key(url, &synced.state).await {
                    synced.warnings.push(warning);
                }
                Ok(synced)
            }
            (outcome, _) => outcome,
        };
        if let Err(err) = &outcome {
            debug!(url, %err, "Cluster node did not sync");
        }
        self.record(url, outcome.as_ref());
    }

    /// Whether the node fetches its feeds itself, after asking one that can to start. Until it
    /// says so, it gets the feed files as before.
    async fn fetch_feeds_there(
        &self,
        client: &ClusterClient,
        node: &NodeAddress,
        state: &NodeState,
    ) -> bool {
        if state.fetches_feeds {
            return true;
        }
        if !state.has(FEATURE_FETCH_FEEDS) {
            return false;
        }
        match client.put_feeds_mode(node, FeedsMode { fetch: true }).await {
            Ok(()) => {
                info!(
                    url = node.url,
                    "The node fetches its feeds itself from now on"
                );
                true
            }
            Err(err) => {
                warn!(url = node.url, %err, "The node did not take over fetching its feeds");
                false
            }
        }
    }

    /// Gives a node that joined a key that was never in a join command. Returns a warning for its
    /// status when that failed, and tries again with the next round.
    async fn replace_join_key(&self, url: &str, state: &NodeState) -> Option<String> {
        let joins = &self.inner.joins;
        let config = self.inner.engine.snapshot();
        let key = config.cluster.key_for(url)?;
        let now = unix_secs(SystemTime::now());
        if !joins.is_due(url, key, state.tls_expires_unix, now) {
            return None;
        }
        let failed = |err: String| Some(format!("key: the join command's key still works: {err}"));
        let Some(fresh) = crate::panel::auth::random_hex(32) else {
            return failed("no randomness available".to_string());
        };
        let keys = BTreeMap::from([(url.to_owned(), fresh)]);
        let (replies, switched) = self.rotate_api_keys(keys, None).await;
        if !switched {
            let reason = replies.into_iter().find_map(|reply| reply.result.err());
            return failed(reason.unwrap_or_else(|| "it could not be saved".to_string()));
        }
        info!(url, "Replaced the key of the join command");
        let (joins, url) = (Arc::clone(joins), url.to_owned());
        let forgotten = tokio::task::spawn_blocking(move || joins.done(&url)).await;
        if !matches!(forgotten, Ok(Ok(()))) {
            warn!("Cannot update the list of open join commands");
        }
        None
    }

    async fn renew_own_certificate(&self, config: &DitchConfig) {
        let Some(tls) = config.cluster.tls.clone() else {
            return;
        };
        let base = self.inner.layout.base_dir().to_path_buf();
        let now = unix_secs(SystemTime::now());
        let renewed = tokio::task::spawn_blocking(move || {
            crate::setup::cluster_ca::renew_panel_client(&tls, &base, now)
        })
        .await;
        match renewed {
            Ok(Ok(true)) => {
                info!("Renewed this panel's cluster client certificate");
                self.forget_client();
            }
            Ok(Ok(false)) => {}
            Ok(Err(err)) => warn!(%err, "Cannot renew this panel's cluster client certificate"),
            Err(err) => warn!(%err, "The cluster certificate renewal task failed"),
        }
    }

    /// Issues the node a new certificate once its own ends within the renewal window. Returns a
    /// warning for the node's status when that is due and cannot happen.
    async fn renew_node_tls(
        &self,
        client: &ClusterClient,
        node: &NodeAddress,
        state: &NodeState,
    ) -> Option<String> {
        let expires = state.tls_expires_unix?;
        let now = unix_secs(SystemTime::now());
        if expires > now + crate::setup::cluster_ca::RENEW_BEFORE_SECS {
            return None;
        }
        let days = expires.saturating_sub(now) / 86_400;
        let by_hand = || {
            (days <= WARN_BEFORE_DAYS).then(|| {
                format!(
                    "tls: the node's cluster certificate expires in {days} days; issue a new join \
                     command for it"
                )
            })
        };
        if !state.has(FEATURE_TLS_RENEW) || !state.tls_renewable {
            return by_hand();
        }
        let config = self.inner.engine.snapshot();
        let base = self.inner.layout.base_dir().to_path_buf();
        let managed = config
            .cluster
            .tls
            .as_ref()
            .is_some_and(|tls| crate::setup::cluster_ca::is_managed(tls, &base));
        if !managed {
            return by_hand();
        }
        let host = node.host().to_owned();
        let pair =
            tokio::task::spawn_blocking(move || crate::setup::cluster_ca::issue_node(&base, &host))
                .await
                .map_err(|err| err.to_string())
                .and_then(|issued| issued);
        let renewed = match pair {
            Ok(pair) => client
                .put_tls(
                    node,
                    &TlsRenewal {
                        cert_pem: Some(pair.cert_pem),
                        key_pem: Some(pair.key_pem),
                        ca_pem: None,
                    },
                )
                .await
                .map_err(|err| err.to_string()),
            Err(err) => Err(err),
        };
        match renewed {
            Ok(()) => {
                info!(url = node.url, "Renewed the node's cluster certificate");
                None
            }
            Err(err) => Some(format!(
                "tls: the node's cluster certificate expires in {days} days and could not be \
                 renewed: {err}"
            )),
        }
    }

    fn record(&self, url: &str, outcome: Result<&Synced, &ClusterError>) {
        let now = unix_secs(SystemTime::now());
        let mut statuses = self.inner.statuses.lock().expect("status lock");
        let previous = statuses.get(url);
        let status = match outcome {
            Ok(synced) => NodeStatus {
                url: url.to_owned(),
                reachable: true,
                refused: synced.refused.clone(),
                version: synced.state.version.clone(),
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
                tls_expires_unix: synced.state.tls_expires_unix,
                fetches_feeds: synced.state.fetches_feeds,
                synced_domains: if synced.in_sync {
                    Some(synced.domains.clone())
                } else {
                    previous.and_then(|status| status.synced_domains.clone())
                },
            },
            Err(err) => NodeStatus {
                url: url.to_owned(),
                reachable: false,
                refused: Vec::new(),
                version: previous.and_then(|status| status.version.clone()),
                node_id: previous.and_then(|status| status.node_id.clone()),
                in_sync: false,
                xdp_active: previous.and_then(|status| status.xdp_active),
                last_attempt_unix_secs: now,
                last_success_unix_secs: previous.and_then(|status| status.last_success_unix_secs),
                error: Some(crate::cluster::client::describe(url, err)),
                warnings: Vec::new(),
                scopes: previous
                    .map(|status| status.scopes.clone())
                    .unwrap_or_default(),
                tls_expires_unix: previous.and_then(|status| status.tls_expires_unix),
                fetches_feeds: previous.is_some_and(|status| status.fetches_feeds),
                synced_domains: previous.and_then(|status| status.synced_domains.clone()),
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
            .filter(|file| {
                file.kind != FileKind::Certificate
                    || (node.is_tls() && target.legacy_certificates.contains(&file.name))
            })
            .filter(|file| file.kind != FileKind::AcmeCertificate)
            .cloned()
            .collect();
        let before = client.state(node).await?;
        let (payload, held_back) = target.payload_for(&before);
        let skip = target.skipped_feeds(self.fetch_feeds_there(client, node, &before).await);
        let manifest: Vec<FileDigest> = manifest
            .into_iter()
            .filter(|file| !skip.contains(&(file.kind, file.name.clone())))
            .collect();
        let plan_for = |files: &[FileDigest]| {
            let mut plan = FilePlan::between(&manifest, files);
            plan.remove
                .retain(|file| !skip.contains(&(file.kind, file.name.clone())));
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

        let config_differs = before.config_sha256 != payload.fingerprint;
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
                    .put_config(node, payload.config_json.clone(), None)
                    .await;
                refused.note("config", pushed.map(drop))?;
            }
        }

        let state = if config_differs || !plan.is_applied() || before.reload_pending {
            client.state(node).await?
        } else {
            before
        };

        let mut warnings: Vec<String> = held_back.into_iter().collect();
        warnings.extend(plan.kept_kinds.iter().map(|kind| {
            format!(
                "kept the node's {} files: the panel has none",
                kind.as_str()
            )
        }));
        warnings.extend(
            state
                .missing_certificates
                .iter()
                .map(|domain| format!("no custom certificate on this node for {domain}")),
        );

        let in_sync = refused.0.is_empty()
            && state.config_sha256 == payload.fingerprint
            && !state.reload_pending
            && plan_for(&state.files).is_applied();
        Ok(Synced {
            state,
            domains: payload.shared_domains.clone(),
            in_sync,
            warnings,
            refused: refused.0,
            scopes: Vec::new(),
        })
    }

    /// A round against another edge that takes the `offered` scopes it also accepts: only their
    /// files, and the config whenever one of their fingerprints differs from what it applied.
    /// `peer` narrows the push to some domains and gives single domains scopes of their own.
    async fn sync_edge(
        &self,
        client: &ClusterClient,
        node: &NodeAddress,
        target: &RoundTarget,
        offered: &BTreeSet<SyncScope>,
        peer: Option<&PeerOptions>,
    ) -> Result<Synced, ClusterError> {
        let before = client.state(node).await?;
        let (payload, held_back) = target.payload_for(&before);
        let accepted: BTreeSet<SyncScope> = before.accept.as_ref().map_or_else(
            || SyncScope::ALL.into_iter().collect(),
            |list| list.iter().copied().collect(),
        );
        let effective: BTreeSet<SyncScope> = offered.intersection(&accepted).copied().collect();
        let push = PeerPush::new(&payload.scoped_config, peer, &accepted).reduced_to(&effective)?;
        let mut carried = effective.clone();
        carried.extend(push.overrides.values().flatten().copied());
        let kinds = scopes::file_kinds(&carried);
        let certificates = push.certificate_files(&effective);
        let skip = target.skipped_feeds(self.fetch_feeds_there(client, node, &before).await);
        let manifest: Vec<FileDigest> = target
            .manifest
            .iter()
            .filter(|file| kinds.contains(&file.kind))
            .filter(|file| !skip.contains(&(file.kind, file.name.clone())))
            .filter(|file| {
                !matches!(file.kind, FileKind::Certificate | FileKind::AcmeCertificate)
                    || (node.is_tls() && certificates.contains(&(file.kind, file.name.clone())))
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
                .retain(|file| !skip.contains(&(file.kind, file.name.clone())));
            plan
        };
        // A promoted node keeps its files, and an older release would let this round replace them.
        let plan = if before.promoted {
            FilePlan::default()
        } else {
            plan_for(&before.files)
        };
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

        let ours = scopes::fingerprints_with(&push.config, &effective, &push.overrides);
        let differs = |state: &NodeState| {
            ours.iter()
                .any(|(scope, print)| state.applied.get(scope) != Some(print))
        };
        let understood = push.overrides.is_empty()
            || before
                .features
                .iter()
                .any(|feature| feature == crate::cluster::wire::FEATURE_DOMAIN_SCOPES);
        let mut pushed = false;
        if !understood {
            refused.0.push(
                "config: the node runs an older release that cannot take scopes for single \
                 domains; update it"
                    .to_string(),
            );
        } else if differs(&before) && !effective.is_empty() {
            // Not `offered`: a node that starts to accept more meanwhile would apply the defaults
            // this push has in place of the rest.
            let offer = scopes::join_scopes(&effective);
            let json = serde_json::to_vec(&*push.config).map_err(ClusterError::Serialize)?;
            let domain_scopes = scopes::encode_domain_scopes(&push.overrides);
            let reply = client
                .put_config(
                    node,
                    json.into(),
                    Some((&offer, &target.node_id, &domain_scopes)),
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
        let mut warnings: Vec<String> = held_back.into_iter().collect();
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
            domains: if effective.contains(&SyncScope::Domains) {
                domain_names(&push.config)
            } else {
                Vec::new()
            },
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
        let mut shared = without_local_domains(shared_config(&config), &config);
        shared.notifications.clone_from(&config.notifications);
        shared.reports.clone_from(&config.reports);
        shared.event_export.clone_from(&config.event_export);
        let all: BTreeSet<SyncScope> = SyncScope::ALL.into_iter().collect();
        let push = PeerPush::new(&Arc::new(shared), config.cluster.peers.get(url), &all);
        Some(
            offered
                .iter()
                .map(|scope| (*scope, scopes::redacted_projection(&push.config, *scope)))
                .collect(),
        )
    }
}

struct Synced {
    state: NodeState,
    /// The domains this round's push carried.
    domains: Vec<String>,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigEngine;
    use crate::layout::DirectoryLayout;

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
        assert_eq!(json(&target.payload.config_json), value(&shared));
        assert_eq!(
            target.payload.fingerprint,
            crate::cluster::wire::config_fingerprint(&config).expect("fingerprint")
        );
        let mut scoped = shared;
        scoped.notifications.clone_from(&config.notifications);
        scoped.reports.clone_from(&config.reports);
        scoped.event_export.clone_from(&config.event_export);
        assert_eq!(value(&target.payload.scoped_config), value(&scoped));
        assert_eq!(target.payload.scoped_config.notifications.language, "pl");
        assert_eq!((target.domains, target.node_id.as_str()), (0, "panel-1"));
    }

    #[tokio::test]
    async fn a_gated_domain_stays_away_from_nodes_without_the_gate() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(base.path());
        layout.ensure_directories().expect("directories");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        let manager = ClusterManager::new(engine, layout);
        let config: DitchConfig = serde_json::from_value(serde_json::json!({"domains": [
            {"domain": "open.example", "mode": {"type": "proxy", "backend_url": "http://10.0.0.1"}},
            {"domain": "gated.example", "mode": {"type": "proxy", "backend_url": "http://10.0.0.1"},
             "access": {"mode": "oidc"}},
        ]}))
        .expect("config");
        let target = manager.round_target(&config).await.expect("target");

        let state = |features: &[&str]| {
            let mut state: NodeState = serde_json::from_value(
                serde_json::json!({"node_id": "edge", "config_sha256": "", "domains": 0, "files": [],
                    "reload_pending": false, "missing_certificates": [], "xdp_active": false}),
            )
            .expect("state");
            state.features = features.iter().map(|name| (*name).to_string()).collect();
            state
        };
        let (old, warning) = target.payload_for(&state(&[]));
        assert_eq!(old.shared_domains, ["open.example"]);
        assert!(old.scoped_config.find_domain("gated.example").is_none());
        assert!(warning.is_some_and(|text| text.contains("gated.example")));
        let (new, warning) =
            target.payload_for(&state(&[crate::cluster::wire::FEATURE_ACCESS_GATE]));
        assert_eq!(new.shared_domains.len(), 2);
        assert_eq!(warning, None);
    }

    #[test]
    fn a_domain_kept_here_goes_to_no_node() {
        use crate::config::{DomainConfig, DomainMode};
        let domain = |name: &str| {
            serde_json::from_value::<DomainConfig>(serde_json::json!({
                "domain": name, "mode": DomainMode::proxy("http://127.0.0.1:1"),
            }))
            .expect("domain")
        };
        let mut config = DitchConfig {
            domains: vec![domain("shop.example"), domain("lab.example")],
            ..DitchConfig::default()
        };
        config.cluster.local_domains = vec!["Lab.Example".into()];
        let sent = without_local_domains(shared_config(&config), &config);
        let names: Vec<&str> = sent.domains.iter().map(|d| d.domain.as_str()).collect();
        assert_eq!(names, ["shop.example"]);
    }

    #[test]
    fn a_peer_gets_its_domains_and_the_certificates_of_those_that_take_them() {
        use crate::config::{DomainConfig, DomainMode, TlsCertConfig};
        let domain = |name: &str, tls: TlsCertConfig| DomainConfig {
            domain: name.to_string(),
            tls,
            ..serde_json::from_value::<DomainConfig>(serde_json::json!({
                "domain": name, "mode": DomainMode::proxy("http://127.0.0.1:1"),
            }))
            .expect("domain")
        };
        let custom = TlsCertConfig::Custom {
            cert_path: "a.pem".into(),
            key_path: "a.key".into(),
            sync_to_workers: false,
        };
        let acme = TlsCertConfig::Acme {
            auto_renew: None,
            renew_before_days: None,
        };
        let shared = Arc::new(DitchConfig {
            domains: vec![
                domain("a.example", custom),
                domain("b.example", acme.clone()),
                domain("c.example", acme),
            ],
            ..DitchConfig::default()
        });
        let all: BTreeSet<SyncScope> = SyncScope::ALL.into_iter().collect();
        let peer = PeerOptions {
            name: None,
            api_key: None,
            domains: Some(vec!["A.example".into(), "b.example".into()]),
            domain_scopes: [
                ("b.example".to_string(), vec![SyncScope::Waf]),
                ("c.example".to_string(), vec![SyncScope::Certificates]),
            ]
            .into(),
        };

        let push = PeerPush::new(&shared, Some(&peer), &all);

        let names: Vec<&str> = push
            .config
            .domains
            .iter()
            .map(|d| d.domain.as_str())
            .collect();
        assert_eq!(names, ["a.example", "b.example"]);
        assert_eq!(
            push.overrides.keys().collect::<Vec<_>>(),
            ["b.example"],
            "only domains it gets"
        );
        let files = push.certificate_files(&scopes::parse_scopes("domains,certificates"));
        let mut files: Vec<(FileKind, String)> = files.into_iter().collect();
        files.sort();
        assert_eq!(
            files,
            [
                (FileKind::Certificate, "a.key".to_string()),
                (FileKind::Certificate, "a.pem".to_string()),
                (FileKind::AcmeCertificate, "a.example.key".to_string()),
                (FileKind::AcmeCertificate, "a.example.pem".to_string()),
            ],
            "a custom certificate without sync_to_workers goes; b takes only waf"
        );

        let whole = PeerPush::new(&shared, None, &all);
        assert_eq!(whole.config.domains.len(), 3);
        assert!(whole.overrides.is_empty());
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
