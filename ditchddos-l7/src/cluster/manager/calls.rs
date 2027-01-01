use super::{ClusterManager, NodeReply};
use crate::cluster::ClusterError;
use crate::cluster::client::{CheckStep, ClusterClient, NodeAddress};
use crate::cluster::wire::{
    ApiKeyChange, FlushReply, LeaveRequest, UnbanReply, XdpDrops, XdpNodeStatus,
};
use crate::cluster::wire::{FEATURE_CA_ROTATION, TlsRenewal};
use crate::config::XdpLimitsOverride;
use crate::tls::RenewalStatus;
use crate::waf::BanPreset;
use crate::xdp::BanList;
use bytes::Bytes;
use futures_util::future::{BoxFuture, join_all};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use tracing::warn;

/// What [`ClusterManager::rotate_ca`] did, per node.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CaRotation {
    pub switched: bool,
    pub nodes: Vec<NodeReply<()>>,
    /// Nodes that could not take part and need a new join command.
    pub skipped: Vec<String>,
    pub error: Option<String>,
}

impl ClusterManager {
    async fn on_every_node<T, F, Fut>(&self, operation: F) -> Vec<NodeReply<T>>
    where
        F: Fn(Arc<ClusterClient>, NodeAddress) -> Fut,
        Fut: Future<Output = Result<T, ClusterError>>,
    {
        self.on_nodes(|_| true, operation).await
    }

    /// The nodes that fetch feeds: every node when `feeds.fetch_on` says so, otherwise those that
    /// took over fetching their own. A node that gets the files has nothing to run or show.
    async fn on_feed_nodes<T, F, Fut>(&self, operation: F) -> Vec<NodeReply<T>>
    where
        F: Fn(Arc<ClusterClient>, NodeAddress) -> Fut,
        Fut: Future<Output = Result<T, ClusterError>>,
    {
        if self.inner.engine.load().feeds.fetch_on == crate::config::FetchOn::EachNode {
            return self.on_every_node(operation).await;
        }
        let fetching = self.feed_fetching_nodes();
        self.on_nodes(|url| fetching.contains(url), operation).await
    }

    /// Nodes that reported fetching their feeds themselves in the last round.
    #[must_use]
    pub fn feed_fetching_nodes(&self) -> std::collections::BTreeSet<String> {
        self.statuses()
            .into_iter()
            .filter(|status| status.fetches_feeds)
            .map(|status| status.url)
            .collect()
    }

    async fn on_nodes<T, F, Fut>(
        &self,
        wanted: impl Fn(&String) -> bool,
        operation: F,
    ) -> Vec<NodeReply<T>>
    where
        F: Fn(Arc<ClusterClient>, NodeAddress) -> Fut,
        Fut: Future<Output = Result<T, ClusterError>>,
    {
        let config = self.inner.engine.snapshot();
        let urls: Vec<&String> = config
            .cluster
            .worker_nodes
            .iter()
            .filter(|url| wanted(url))
            .collect();
        if urls.is_empty() {
            return Vec::new();
        }
        let client = self.client(&config).await;

        let calls = urls.into_iter().map(|url| {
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

    pub async fn act_on_defense(
        &self,
        url: &str,
        request: &crate::cluster::DefenseRequest,
    ) -> Result<crate::defense::mitigation::Mitigation, String> {
        let body = Bytes::from(serde_json::to_vec(request).map_err(|err| err.to_string())?);
        self.on_node(url, |client, node| async move {
            client.act_on_defense(&node, body).await
        })
        .await
    }

    pub(super) async fn shared_bans(
        &self,
        url: &str,
        epoch: u64,
        after: u64,
    ) -> Result<crate::defense::shared_bans::Outgoing, String> {
        self.on_node(url, |client, node| async move {
            client.shared_bans(&node, epoch, after).await
        })
        .await
    }

    pub(super) async fn share_bans(
        &self,
        url: &str,
        bans: &[crate::defense::shared_bans::SharedBan],
    ) -> Result<crate::defense::shared_bans::Accepted, String> {
        let body = Bytes::from(serde_json::to_vec(bans).map_err(|err| err.to_string())?);
        self.on_node(url, |client, node| async move {
            client.share_bans(&node, body).await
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

    /// A worker older than this call answers with an unknown route.
    pub async fn connections(
        &self,
        domain: &str,
        filter: &str,
    ) -> Vec<NodeReply<crate::server::live::ConnectionListing>> {
        let domain = Arc::new(domain.to_owned());
        let filter = Arc::new(filter.to_owned());
        self.on_every_node(move |client, node| {
            let domain = Arc::clone(&domain);
            let filter = Arc::clone(&filter);
            async move { client.connections(&node, &domain, &filter).await }
        })
        .await
    }

    /// Runs what each node kept of its traffic through the proposed rules.
    pub(crate) async fn replay(
        &self,
        request: &crate::replay::ReplayRequest,
    ) -> Vec<NodeReply<crate::replay::ReplayReport>> {
        let body = bytes::Bytes::from(serde_json::to_vec(request).unwrap_or_default());
        self.on_every_node(move |client, node| {
            let body = body.clone();
            async move { client.replay(&node, body).await }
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

    /// Gives each node in `keys` (by URL) its new key, then saves them here, with `own` as this
    /// node's `cluster.api_key` when given. If any node refuses, those that took a new key get
    /// their old one back, authenticated with the new one, and nothing is saved. Returns the
    /// outcome per node and whether the keys switched.
    pub async fn rotate_api_keys(
        &self,
        keys: BTreeMap<String, String>,
        own: Option<String>,
    ) -> (Vec<NodeReply<()>>, bool) {
        let config = self.inner.engine.snapshot();
        let client = match self.client(&config).await {
            Ok(client) => client,
            Err(err) => {
                let replies = keys
                    .keys()
                    .map(|url| NodeReply {
                        url: url.clone(),
                        result: Err(err.to_string()),
                    })
                    .collect();
                return (replies, false);
            }
        };
        let pushes = keys.iter().map(|(url, key)| {
            let client = Arc::clone(&client);
            async move {
                let change = ApiKeyChange {
                    api_key: key.clone(),
                };
                let result = match NodeAddress::parse(url) {
                    Ok(node) => client.put_api_key(&node, &change).await,
                    Err(err) => Err(err),
                };
                (url, result)
            }
        });
        let pushed = join_all(pushes).await;
        // A node whose reply got lost may have switched as well.
        let maybe_switched: Vec<&String> = pushed
            .iter()
            .filter(|(_, result)| {
                matches!(
                    result,
                    Ok(()) | Err(ClusterError::Timeout | ClusterError::Protocol(_))
                )
            })
            .map(|(url, _)| *url)
            .collect();
        let pushed: Vec<NodeReply<()>> = pushed
            .iter()
            .map(|(url, result)| NodeReply {
                url: (*url).clone(),
                result: result.as_ref().copied().map_err(ToString::to_string),
            })
            .collect();
        if pushed.iter().all(|reply| reply.result.is_ok()) {
            // From the configuration as it is now: other edits may have landed during the pushes.
            let edit = self.inner.engine.edit().await;
            let mut next = (*edit.current()).clone();
            for (url, key) in &keys {
                if next.cluster.worker_nodes.contains(url) {
                    next.cluster.peers.entry(url.clone()).or_default().api_key = Some(key.clone());
                }
            }
            if let Some(own) = own {
                next.cluster.api_key = Some(own);
            }
            match edit.save(next).await {
                Ok(_) => return (pushed, true),
                Err(err) => warn!(%err, "Cannot save the new cluster API keys"),
            }
        }

        let mut with_new_keys = (*config).clone();
        for (url, key) in &keys {
            with_new_keys
                .cluster
                .peers
                .entry(url.clone())
                .or_default()
                .api_key = Some(key.clone());
        }
        if let Ok(client) = ClusterClient::from_config(&with_new_keys, self.inner.layout.base_dir())
        {
            for url in maybe_switched {
                let Some(old) = config.cluster.key_for(url) else {
                    continue;
                };
                let back = ApiKeyChange {
                    api_key: old.to_owned(),
                };
                let restored = match NodeAddress::parse(url) {
                    Ok(node) => client.put_api_key(&node, &back).await,
                    Err(err) => Err(err),
                };
                if let Err(err) = restored {
                    warn!(url, %err, "A node may have kept its new API key after an aborted rotation");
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
        self.on_feed_nodes(|client, node| async move { client.feeds(&node).await })
            .await
    }

    /// Moves the cluster to a new CA: every node first trusts both and gets a certificate from the
    /// new one, then this panel switches its own, then the nodes drop the old CA. A node that
    /// refuses the first step puts everything back. Nodes that cannot take part (unreachable,
    /// before v0.0.5, or with certificates of their own) stop it unless `force`; they then need a
    /// new join command.
    ///
    /// Boxed for the reason given at [`crate::PanelServer::start_with_options`].
    pub fn rotate_ca(&self, force: bool) -> BoxFuture<'_, CaRotation> {
        Box::pin(self.switch_ca(force))
    }

    async fn switch_ca(&self, force: bool) -> CaRotation {
        use crate::setup::cluster_ca;
        let config = self.inner.engine.snapshot();
        let base = self.inner.layout.base_dir().to_path_buf();
        let failed = |error: String, skipped: Vec<String>| CaRotation {
            switched: false,
            nodes: Vec::new(),
            skipped,
            error: Some(error),
        };
        let managed = config
            .cluster
            .tls
            .as_ref()
            .is_some_and(|tls| cluster_ca::is_managed(tls, &base));
        if !managed {
            return failed(
                "this panel does not keep the cluster CA: it uses certificates of your own".into(),
                Vec::new(),
            );
        }
        let client = match self.client(&config).await {
            Ok(client) => client,
            Err(err) => return failed(err.to_string(), Vec::new()),
        };
        let checks = config.cluster.worker_nodes.iter().map(|url| {
            let client = Arc::clone(&client);
            async move {
                let node = NodeAddress::parse(url).ok()?;
                let state = client.state(&node).await.ok()?;
                (node.is_tls() && state.has(FEATURE_CA_ROTATION) && state.tls_renewable)
                    .then_some(node)
            }
        });
        let checked = join_all(checks).await;
        let mut ready = Vec::new();
        let mut skipped = Vec::new();
        for (url, node) in config.cluster.worker_nodes.iter().zip(checked) {
            match node {
                Some(node) => ready.push(node),
                None => skipped.push(url.clone()),
            }
        }
        if !skipped.is_empty() && !force {
            return failed(
                "these nodes cannot take a new CA now: they are unreachable, run a release \
                 before 0.0.5, or use certificates of their own"
                    .into(),
                skipped,
            );
        }

        let blocking = |task: Box<dyn FnOnce() -> Result<(), String> + Send>| async move {
            tokio::task::spawn_blocking(task)
                .await
                .map_err(|err| err.to_string())
                .and_then(|done| done)
        };
        let at = base.clone();
        if let Err(err) = blocking(Box::new(move || cluster_ca::begin_ca_rotation(&at))).await {
            return failed(err, skipped);
        }
        self.forget_client();
        // Nodes that fetch dial with their new certificate as soon as they have it.
        self.ensure_pull_server(&config).await;
        let (Some(old), Some(next)) = (
            cluster_ca::ca_pem(&base, false),
            cluster_ca::ca_pem(&base, true),
        ) else {
            cluster_ca::abort_ca_rotation(&base);
            return failed("the CA files are unreadable".into(), skipped);
        };
        let both = format!("{}\n{}", old.trim_end(), next);
        // Trusts nodes with a certificate from either CA from here on.
        let client = match self.client(&config).await {
            Ok(client) => client,
            Err(err) => {
                cluster_ca::abort_ca_rotation(&base);
                self.forget_client();
                return failed(err.to_string(), skipped);
            }
        };

        let send = |node: NodeAddress, next_ca: bool, ca: String| {
            let (client, base) = (Arc::clone(&client), base.clone());
            async move {
                let host = node.host().to_owned();
                let pair = tokio::task::spawn_blocking(move || {
                    if next_ca {
                        cluster_ca::issue_node_next(&base, &host)
                    } else {
                        cluster_ca::issue_node(&base, &host)
                    }
                })
                .await
                .map_err(|err| err.to_string())
                .and_then(|issued| issued);
                let result = match pair {
                    Ok(pair) => client
                        .put_tls(
                            &node,
                            &TlsRenewal {
                                cert_pem: Some(pair.cert_pem),
                                key_pem: Some(pair.key_pem),
                                ca_pem: Some(ca),
                            },
                        )
                        .await
                        .map_err(|err| err.to_string()),
                    Err(err) => Err(err),
                };
                NodeReply {
                    url: node.url.clone(),
                    result,
                }
            }
        };
        let moved = join_all(
            ready
                .iter()
                .cloned()
                .map(|node| send(node, true, both.clone())),
        )
        .await;
        if moved.iter().any(|reply| reply.result.is_err()) {
            let back = ready
                .iter()
                .zip(&moved)
                .filter(|(_, reply)| reply.result.is_ok())
                .map(|(node, _)| send(node.clone(), false, old.clone()));
            for restored in join_all(back).await {
                if let Err(err) = restored.result {
                    warn!(url = restored.url, %err, "A node kept the new cluster CA after an aborted rotation");
                }
            }
            cluster_ca::abort_ca_rotation(&base);
            self.forget_client();
            return CaRotation {
                switched: false,
                nodes: moved,
                skipped,
                error: Some("a node refused the new CA; every node keeps the old one".into()),
            };
        }

        let at = base.clone();
        if let Err(err) = blocking(Box::new(move || cluster_ca::finish_ca_rotation(&at))).await {
            // The nodes trust both CAs, so this panel keeps working with the old one.
            return failed(err, skipped);
        }
        self.forget_client();
        self.ensure_pull_server(&config).await;
        let mut nodes = moved;
        if let Ok(client) = self.client(&config).await {
            let drops = ready.iter().map(|node| {
                let client = Arc::clone(&client);
                let only_new = TlsRenewal {
                    cert_pem: None,
                    key_pem: None,
                    ca_pem: Some(next.clone()),
                };
                async move { (node.url.clone(), client.put_tls(node, &only_new).await) }
            });
            for (url, dropped) in join_all(drops).await {
                if let Err(err) = dropped
                    && let Some(reply) = nodes.iter_mut().find(|reply| reply.url == url)
                {
                    reply.result = Err(format!("still trusts the old CA as well: {err}"));
                }
            }
        }
        CaRotation {
            switched: true,
            nodes,
            skipped,
            error: None,
        }
    }

    /// Asks the node to stop taking pushes; `None` when it is not a node of this cluster.
    pub async fn leave(&self, url: &str, remove_domains: bool) -> Option<Result<(), String>> {
        self.on_known_node(url, |client, node| async move {
            client.leave(&node, LeaveRequest { remove_domains }).await
        })
        .await
    }

    /// Each stage of reaching the node at `url`; `None` when it is not a node of this cluster.
    pub async fn diagnose(&self, url: &str) -> Option<Vec<CheckStep>> {
        let config = self.inner.engine.snapshot();
        if !config.cluster.worker_nodes.iter().any(|node| node == url) {
            return None;
        }
        let failed = |detail: String| vec![CheckStep::new_failed("settings", detail)];
        let node = match NodeAddress::parse(url) {
            Ok(node) => node,
            Err(err) => return Some(failed(err.to_string())),
        };
        let client = match self.client(&config).await {
            Ok(client) => client,
            Err(err) => return Some(failed(err.to_string())),
        };
        Some(client.diagnose(&node).await)
    }

    pub async fn update_feed(&self, name: &str) -> Vec<NodeReply<Vec<crate::feeds::RunSummary>>> {
        let name = Arc::new(name.to_owned());
        self.on_feed_nodes(move |client, node| {
            let name = Arc::clone(&name);
            async move { client.update_feed(&node, &name).await }
        })
        .await
    }

    pub async fn countries(&self) -> Vec<NodeReply<crate::feeds::CountriesReport>> {
        self.on_feed_nodes(|client, node| async move { client.countries(&node).await })
            .await
    }

    /// Starts the job on every worker and returns at once.
    pub async fn update_countries(
        &self,
        codes: &[String],
    ) -> Vec<NodeReply<crate::feeds::CountriesReport>> {
        let body = Bytes::from(serde_json::to_vec(&codes).unwrap_or_default());
        self.on_feed_nodes(move |client, node| {
            let body = body.clone();
            async move { client.update_countries(&node, body).await }
        })
        .await
    }

    pub async fn apply_held_country(&self, iso: &str) -> Vec<NodeReply<crate::feeds::RunRecord>> {
        let iso = Arc::new(iso.to_owned());
        self.on_feed_nodes(move |client, node| {
            let iso = Arc::clone(&iso);
            async move { client.apply_held_country(&node, &iso).await }
        })
        .await
    }

    pub async fn asns(&self) -> Vec<NodeReply<crate::feeds::AsnsReport>> {
        self.on_feed_nodes(|client, node| async move { client.asns(&node).await })
            .await
    }

    /// Starts the job on every worker and returns at once.
    pub async fn update_asns(
        &self,
        numbers: &[String],
    ) -> Vec<NodeReply<crate::feeds::AsnsReport>> {
        let body = Bytes::from(serde_json::to_vec(&numbers).unwrap_or_default());
        self.on_feed_nodes(move |client, node| {
            let body = body.clone();
            async move { client.update_asns(&node, body).await }
        })
        .await
    }

    pub async fn apply_held_asn(&self, name: &str) -> Vec<NodeReply<crate::feeds::RunRecord>> {
        let name = Arc::new(name.to_owned());
        self.on_feed_nodes(move |client, node| {
            let name = Arc::clone(&name);
            async move { client.apply_held_asn(&node, &name).await }
        })
        .await
    }

    pub async fn apply_held_feed(&self, name: &str) -> Vec<NodeReply<crate::feeds::RunRecord>> {
        let name = Arc::new(name.to_owned());
        self.on_feed_nodes(move |client, node| {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ConfigEngine, DitchConfig};
    use crate::layout::DirectoryLayout;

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

        assert!(manager.set_node_limits(unknown, None).await.is_none());
        assert!(manager.feed_history(unknown, "tor").await.is_none());

        let known = "http://127.0.0.1:1";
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
            limits.starts_with("could not connect to the node: "),
            "{limits}"
        );
        assert_eq!(limits, history);
    }
}
