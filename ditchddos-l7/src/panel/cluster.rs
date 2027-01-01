//! Administration → Clusters: the nodes this one pushes to, what each gets, and the command that
//! joins a new one.

use super::Panel;
use super::activity::ActivityKind;
use super::api::{json_body, query_param};
use super::auth::random_hex;
use super::tokens::TokenGrant;
use crate::challenge::unix_now;
use crate::cluster::join::{self, JOIN_VALID_SECS, JoinToken};
use crate::cluster::scopes::SyncState;
use crate::config::{DitchConfig, PeerOptions, SyncScope, normalize_domain};
use crate::server::admin::{ApiResponse, Refusal, reply};
use crate::setup::cluster_ca;
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewNode {
    /// A host name, an address or a whole `https://` URL.
    address: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    name: Option<String>,
    /// Replaces cluster certificates of the operator's own with ones this panel issues; nodes
    /// that trust only the old CA have to join again.
    #[serde(default)]
    replace_certificates: bool,
    /// The node connects to this one instead: `address` is then unused, and `source_address`
    /// is how the node reaches this one.
    #[serde(default)]
    fetches: bool,
    #[serde(default)]
    source_address: Option<String>,
    #[serde(default)]
    source_port: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LocalDomain {
    domain: String,
    /// Kept on this node only: no node gets it, and nodes that took it remove it.
    local: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NodeProfile {
    url: String,
    #[serde(default)]
    name: Option<String>,
    /// `None` sends the whole configuration, as to a worker from before scopes.
    scopes: Option<Vec<SyncScope>>,
    /// `None` sends every domain.
    #[serde(default)]
    domains: Option<Vec<String>>,
    #[serde(default)]
    domain_scopes: BTreeMap<String, Vec<SyncScope>>,
}

fn clean_name(name: Option<String>) -> Option<String> {
    name.map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
}

/// `Backup DE` to `backup-de`: the name a fetching node goes by in `pull://` and its certificate.
fn pull_slug(label: &str) -> Option<String> {
    let mut slug = String::new();
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let slug: String = slug.trim_end_matches('-').chars().take(63).collect();
    let slug = slug.trim_end_matches('-').to_owned();
    crate::config::is_pull_name(&slug).then_some(slug)
}

fn bind_port(bind: &str) -> Option<u16> {
    bind.parse::<SocketAddr>().ok().map(|addr| addr.port())
}

/// The ports this node's own listeners take, besides the one for nodes that fetch. The cluster
/// API counts only while it runs, which it does on a node that takes pushes.
fn ports_in_use(config: &crate::config::DitchConfig, takes_pushes: bool) -> BTreeSet<u16> {
    let listeners = &config.listeners;
    let mut binds = vec![
        listeners.http_bind.as_str(),
        listeners.https_bind.as_str(),
        listeners.panel_bind.as_str(),
    ];
    if takes_pushes {
        binds.push(config.cluster.api_bind.as_str());
    }
    if config.metrics.enabled {
        binds.push(config.metrics.bind.as_str());
    }
    binds
        .into_iter()
        .filter_map(bind_port)
        .chain(
            config
                .streams
                .iter()
                .filter(|stream| {
                    stream.protocol == crate::config::StreamProtocol::Tcp
                        && stream.runs_on(&config.node_id)
                })
                .filter_map(|stream| stream.address())
                .map(|address| address.port()),
        )
        .collect()
}

fn free_pull_port(config: &crate::config::DitchConfig, takes_pushes: bool) -> u16 {
    let used = ports_in_use(config, takes_pushes);
    (join::DEFAULT_PORT..u16::MAX)
        .find(|port| !used.contains(port))
        .unwrap_or(join::DEFAULT_PORT)
}

fn dedup<T: Ord + Clone>(list: &[T]) -> Vec<T> {
    let mut seen = BTreeSet::new();
    list.iter()
        .filter(|item| seen.insert((*item).clone()))
        .cloned()
        .collect()
}

impl Panel {
    /// The part of this node and of every other one in high availability.
    fn ha_view(&self, config: &DitchConfig) -> Vec<serde_json::Value> {
        let local = self
            .context
            .local
            .as_ref()
            .and_then(|local| local.watch.defense.as_ref()?.ha_report())
            .map(|report| json!({ "node": config.node_id, "url": null, "report": report }));
        let others = self.notifier.ha_reports().into_iter();
        local
            .into_iter()
            .chain(
                others
                    .filter(|(url, _)| config.cluster.worker_nodes.contains(url))
                    .map(|(url, (_, node, report))| {
                        json!({ "node": node, "url": url, "report": report })
                    }),
            )
            .collect()
    }

    pub(super) async fn cluster_overview(&self) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.snapshot();
        let base = self.context.layout.base_dir().to_path_buf();
        let statuses: BTreeMap<String, crate::cluster::NodeStatus> = self
            .context
            .manager
            .statuses()
            .into_iter()
            .map(|status| (status.url.clone(), status))
            .collect();
        let cluster = &config.cluster;
        let nodes: Vec<serde_json::Value> = cluster
            .worker_nodes
            .iter()
            .map(|url| {
                let peer = cluster.peers.get(url).cloned().unwrap_or_default();
                let fetching = url.strip_prefix(crate::config::PULL_SCHEME);
                let connected = fetching.and_then(|name| self.context.manager.pull_connected(name));
                json!({
                    "url": url,
                    "name": peer.name,
                    "fetches": fetching.is_some(),
                    "connected_from": connected.map(|(_, peer)| peer.to_string()),
                    "scopes": cluster.peer_scopes.get(url),
                    "domains": peer.domains,
                    "domain_scopes": peer.domain_scopes,
                    "status": statuses.get(url),
                })
            })
            .collect();
        let path = self.context.layout.cluster_sync_file();
        let state = tokio::task::spawn_blocking(move || SyncState::load(&path))
            .await
            .map_err(Refusal::internal)?;
        let receiving = cluster.accept.is_some() && self.context.mode.runs_waf();
        let receiving_api =
            cluster.accept.is_some() || self.context.mode == crate::cli::OperatingMode::WafOnly;
        let own_domains: Vec<&str> = if receiving && state.source.is_some() {
            config
                .domains
                .iter()
                .map(|domain| domain.domain.as_str())
                .filter(|name| {
                    !state
                        .pushed_domains
                        .contains(normalize_domain(name).as_ref())
                })
                .collect()
        } else {
            Vec::new()
        };
        // What the source manages of each domain it sent, for the domain pages.
        let managed_domains: BTreeMap<&str, Vec<SyncScope>> = if receiving && !state.promoted {
            let accepted: BTreeSet<SyncScope> = cluster.accept.iter().flatten().copied().collect();
            let offered = state.offered.clone().unwrap_or_default();
            config
                .domains
                .iter()
                .map(|domain| domain.domain.as_str())
                .filter_map(|name| {
                    let key = normalize_domain(name);
                    if !state.pushed_domains.contains(key.as_ref()) {
                        return None;
                    }
                    let scopes: Vec<SyncScope> = match state.domain_scopes.get(key.as_ref()) {
                        Some(own) => own.iter().copied().collect(),
                        None => offered
                            .intersection(&accepted)
                            .copied()
                            .filter(|scope| scope.is_domain_level())
                            .collect(),
                    };
                    Some((name, scopes))
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        Ok(json!({
            "node_id": config.node_id,
            "version": env!("CARGO_PKG_VERSION"),
            "source": state.source,
            "managed_domains": managed_domains,
            "mode": self.context.mode,
            "api_key_set": cluster.api_key.is_some(),
            "api_bind": cluster.api_bind,
            "pull_listener": cluster.pull_listener,
            "pull_port": cluster
                .pull_listener
                .as_ref()
                .and_then(|listener| bind_port(&listener.bind))
                .unwrap_or_else(|| free_pull_port(&config, receiving_api)),
            "fetches_from": cluster.source.as_ref().map(|source| &source.url),
            "local_domains": cluster.local_domains,
            "sync_interval_secs": cluster.sync_interval_secs,
            "tls": cluster.tls,
            "managed_tls": cluster
                .tls
                .as_ref()
                .is_some_and(|tls| cluster_ca::is_managed(tls, &base)),
            "allowed_networks": cluster.allowed_networks,
            "nodes": nodes,
            "ha": self.ha_view(&config),
            "domains": config
                .domains
                .iter()
                .map(|domain| domain.domain.as_str())
                .collect::<Vec<_>>(),
            "receiver": self.sync_view().await?,
            "own_domains": own_domains,
        }))
    }

    /// Adds the node, or issues a new command for one already here, and returns the command
    /// that joins it. The command holds the cluster key and the node's private key, so it is
    /// shown once and never logged.
    pub(super) async fn add_cluster_node(
        &self,
        request: NewNode,
    ) -> Result<serde_json::Value, Refusal> {
        if request.fetches {
            return self.add_fetching_node(request).await;
        }
        let (host, url) =
            join::node_url(&request.address, request.port).map_err(Refusal::unprocessable)?;
        let name = clean_name(request.name);
        let current = self.context.engine.snapshot();
        let base = self.context.layout.base_dir().to_path_buf();
        if let Some(tls) = &current.cluster.tls
            && !cluster_ca::is_managed(tls, &base)
            && !request.replace_certificates
        {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "this node uses cluster certificates of its own: the panel can issue a node \
                 certificate only with the cluster CA it keeps",
            ));
        }
        let issue_for = host.clone();
        let (tls, pair) = tokio::task::spawn_blocking(move || {
            let tls = cluster_ca::ensure_managed(&base)?;
            let pair = cluster_ca::issue_node(&base, &issue_for)?;
            Ok::<_, String>((tls, pair))
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::internal)?;

        let fresh = random_hex(32).ok_or_else(|| Refusal::internal("no randomness available"))?;
        let mut key = String::new();
        let added = url.clone();
        // A command nobody ran yet is replaced whole; a node already here keeps syncing with its
        // key until it joins again.
        let mut first = self.context.manager.never_joined(&url);
        let applied = self
            .edit_config_noted(
                Some(format!("Issued a join command for {added}")),
                |config| {
                    let cluster = &mut config.cluster;
                    first |= !cluster.worker_nodes.contains(&added);
                    let peer = cluster.peers.entry(added.clone()).or_default();
                    if first {
                        peer.api_key = Some(fresh);
                    } else {
                        peer.api_key.get_or_insert(fresh);
                    }
                    key = peer.api_key.clone().unwrap_or_default();
                    cluster.tls = Some(tls);
                    if !cluster.worker_nodes.contains(&added) {
                        cluster.worker_nodes.push(added.clone());
                        cluster
                            .peer_scopes
                            .insert(added.clone(), SyncScope::ALL.to_vec());
                    }
                    if name.is_some() {
                        cluster.peers.entry(added.clone()).or_default().name = name;
                    }
                    cluster.prune_peers();
                    self.check_node(config)
                },
            )
            .await?;
        let expires_unix = unix_now() + JOIN_VALID_SECS;
        self.context
            .manager
            .join_issued(
                &applied,
                &url,
                crate::cluster::tls_expires_unix(pair.cert_pem.as_bytes()),
                expires_unix,
                first,
            )
            .await
            .map_err(Refusal::internal)?;
        self.context.manager.request_sync();

        let token = JoinToken {
            source: applied.node_id.clone(),
            url: url.clone(),
            bind: join::bind_for(&url),
            api_key: key,
            ca_pem: pair.ca_pem,
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            expires_unix,
            pull: None,
        }
        .encode();
        Ok(json!({
            "url": url,
            "command": format!("echo '{token}' | sudo ditchddos cluster join"),
            "restart": "sudo systemctl restart ditchddos",
            "port": join::bind_for(&url).rsplit(':').next(),
            "expires_unix": expires_unix,
        }))
    }

    /// [`Self::add_cluster_node`] for a node that connects to this one: no address of the node is
    /// needed, only how it reaches this node, which then listens for it.
    async fn add_fetching_node(&self, request: NewNode) -> Result<serde_json::Value, Refusal> {
        let label = clean_name(request.name)
            .ok_or_else(|| Refusal::unprocessable("give the node a name"))?;
        let slug = pull_slug(&label)
            .ok_or_else(|| Refusal::unprocessable("the name needs at least one letter or digit"))?;
        let current = self.context.engine.snapshot();
        let base = self.context.layout.base_dir().to_path_buf();
        if let Some(tls) = &current.cluster.tls
            && !cluster_ca::is_managed(tls, &base)
            && !request.replace_certificates
        {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "this node uses cluster certificates of its own: the panel can issue a node \
                 certificate only with the cluster CA it keeps",
            ));
        }
        let address = request
            .source_address
            .as_deref()
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .ok_or_else(|| {
                Refusal::unprocessable("enter the address the node reaches this one at")
            })?;
        let takes_pushes = current.cluster.accept.is_some()
            || self.context.mode == crate::cli::OperatingMode::WafOnly;
        let port = match (request.source_port, &current.cluster.pull_listener) {
            (Some(port), _) => port,
            (None, Some(listener)) => bind_port(&listener.bind).unwrap_or(join::DEFAULT_PORT),
            (None, None) => free_pull_port(&current, takes_pushes),
        };
        if ports_in_use(&current, takes_pushes).contains(&port)
            && current
                .cluster
                .pull_listener
                .as_ref()
                .is_none_or(|listener| bind_port(&listener.bind) != Some(port))
        {
            return Err(Refusal::unprocessable(format!(
                "port {port} is taken by another listener of this node; choose another"
            )));
        }
        let (host, source_url) =
            join::node_url(address, Some(port)).map_err(Refusal::unprocessable)?;
        let listener = crate::config::PullListener {
            bind: join::bind_for(&source_url),
            address: host,
        };
        let others_fetch = current.cluster.worker_nodes.iter().any(|url| {
            url.starts_with(crate::config::PULL_SCHEME)
                && *url != format!("{}{slug}", crate::config::PULL_SCHEME)
        });
        if others_fetch
            && let Some(running) = &current.cluster.pull_listener
            && (running.address != listener.address || running.bind != listener.bind)
        {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                format!(
                    "nodes that fetch already connect to {} on port {}: use the same, or remove \
                     them first",
                    running.address,
                    bind_port(&running.bind).unwrap_or_default()
                ),
            ));
        }

        let issue_for = slug.clone();
        let (tls, pair) = tokio::task::spawn_blocking(move || {
            let tls = cluster_ca::ensure_managed(&base)?;
            let pair = cluster_ca::issue_node(&base, &issue_for)?;
            Ok::<_, String>((tls, pair))
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::internal)?;

        let url = format!("{}{slug}", crate::config::PULL_SCHEME);
        let fresh = random_hex(32).ok_or_else(|| Refusal::internal("no randomness available"))?;
        let mut key = String::new();
        let added = url.clone();
        // A command nobody ran yet is replaced whole; a node already here keeps syncing with its
        // key until it joins again.
        let mut first = self.context.manager.never_joined(&url);
        let applied = self
            .edit_config_noted(
                Some(format!(
                    "Issued a join command for {label}, which fetches from here"
                )),
                |config| {
                    let cluster = &mut config.cluster;
                    first |= !cluster.worker_nodes.contains(&added);
                    let peer = cluster.peers.entry(added.clone()).or_default();
                    if first {
                        peer.api_key = Some(fresh);
                    } else {
                        peer.api_key.get_or_insert(fresh);
                    }
                    key = peer.api_key.clone().unwrap_or_default();
                    peer.name = Some(label.clone());
                    cluster.tls = Some(tls);
                    cluster.pull_listener = Some(listener.clone());
                    if !cluster.worker_nodes.contains(&added) {
                        cluster.worker_nodes.push(added.clone());
                        cluster
                            .peer_scopes
                            .insert(added.clone(), SyncScope::ALL.to_vec());
                    }
                    cluster.prune_peers();
                    self.check_node(config)
                },
            )
            .await?;
        let expires_unix = unix_now() + JOIN_VALID_SECS;
        self.context
            .manager
            .join_issued(
                &applied,
                &url,
                crate::cluster::tls_expires_unix(pair.cert_pem.as_bytes()),
                expires_unix,
                first,
            )
            .await
            .map_err(Refusal::internal)?;
        self.context.manager.request_sync();

        let token = JoinToken {
            source: applied.node_id.clone(),
            url: url.clone(),
            bind: String::new(),
            api_key: key,
            ca_pem: pair.ca_pem,
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            expires_unix,
            pull: Some(crate::config::PullSource {
                url: source_url.clone(),
                name: slug,
            }),
        }
        .encode();
        Ok(json!({
            "url": url,
            "command": format!("echo '{token}' | sudo ditchddos cluster join"),
            "restart": "sudo systemctl restart ditchddos",
            "port": port,
            "fetches": true,
            "source_url": source_url,
            "expires_unix": expires_unix,
        }))
    }

    pub(super) async fn update_cluster_node(
        &self,
        profile: NodeProfile,
    ) -> Result<serde_json::Value, Refusal> {
        if profile.scopes.as_ref().is_some_and(Vec::is_empty) {
            return Err(Refusal::unprocessable("choose at least one thing to sync"));
        }
        let url = profile.url.trim().to_owned();
        self.edit_config(|config| {
            let cluster = &mut config.cluster;
            if !cluster.worker_nodes.contains(&url) {
                return Err(Refusal::not_found(format!(
                    "{url} is not a node of this cluster"
                )));
            }
            match &profile.scopes {
                Some(scopes) => {
                    cluster.peer_scopes.insert(url.clone(), dedup(scopes));
                }
                None => {
                    cluster.peer_scopes.remove(&url);
                }
            }
            let api_key = cluster
                .peers
                .get(&url)
                .and_then(|peer| peer.api_key.clone());
            let peer = PeerOptions {
                name: clean_name(profile.name),
                api_key,
                domains: profile.domains.map(|list| {
                    dedup(
                        &list
                            .iter()
                            .map(|name| normalize_domain(name.trim()).into_owned())
                            .filter(|name| !name.is_empty())
                            .collect::<Vec<_>>(),
                    )
                }),
                domain_scopes: profile
                    .domain_scopes
                    .into_iter()
                    .map(|(name, scopes)| {
                        (normalize_domain(name.trim()).into_owned(), dedup(&scopes))
                    })
                    .filter(|(name, _)| !name.is_empty())
                    .collect(),
            };
            cluster.peers.insert(url.clone(), peer);
            cluster.prune_peers();
            Ok(())
        })
        .await?;
        self.context.manager.request_sync();
        self.cluster_overview().await
    }

    /// The node keeps what it has; it only stops getting pushes from here.
    pub(super) async fn remove_cluster_node(
        &self,
        url: &str,
        disconnect: Option<bool>,
    ) -> Result<serde_json::Value, Refusal> {
        let url = url.trim().to_owned();
        // The node first: once removed here, this panel no longer has its key to ask it.
        if let Some(remove_domains) = disconnect {
            match self.context.manager.leave(&url, remove_domains).await {
                None => {
                    return Err(Refusal::not_found(format!(
                        "{url} is not a node of this cluster"
                    )));
                }
                Some(Err(err)) => {
                    return Err(Refusal::new(
                        StatusCode::BAD_GATEWAY,
                        format!("the node did not leave: {err}"),
                    ));
                }
                Some(Ok(())) => {}
            }
        }
        self.edit_config(|config| {
            let cluster = &mut config.cluster;
            if !cluster.worker_nodes.contains(&url) {
                return Err(Refusal::not_found(format!(
                    "{url} is not a node of this cluster"
                )));
            }
            cluster.worker_nodes.retain(|other| *other != url);
            cluster.prune_peers();
            if !cluster
                .worker_nodes
                .iter()
                .any(|other| other.starts_with(crate::config::PULL_SCHEME))
            {
                cluster.pull_listener = None;
            }
            Ok(())
        })
        .await?;
        self.cluster_overview().await
    }

    pub(super) async fn check_cluster_node(&self, url: &str) -> Result<serde_json::Value, Refusal> {
        let url = url.trim();
        let steps =
            self.context.manager.diagnose(url).await.ok_or_else(|| {
                Refusal::not_found(format!("{url} is not a node of this cluster"))
            })?;
        Ok(json!({ "url": url, "steps": steps }))
    }

    /// A new key for this node only; the others keep theirs.
    pub(super) async fn rotate_cluster_node_key(
        &self,
        url: &str,
    ) -> Result<serde_json::Value, Refusal> {
        let url = url.trim().to_owned();
        if !self
            .context
            .engine
            .load()
            .cluster
            .worker_nodes
            .contains(&url)
        {
            return Err(Refusal::not_found(format!(
                "{url} is not a node of this cluster"
            )));
        }
        self.rotate_node_keys(std::slice::from_ref(&url), false)
            .await
    }

    pub(super) async fn rotate_cluster_ca(
        &self,
        force: bool,
    ) -> Result<serde_json::Value, Refusal> {
        let _serialized = self.config_edits.lock().await;
        let outcome = self.context.manager.rotate_ca(force).await;
        drop(_serialized);
        self.activity.record(
            ActivityKind::ApiKey,
            if outcome.switched {
                "Moved the cluster to a new CA"
            } else {
                "A cluster CA rotation did not happen"
            },
            Vec::new(),
        );
        serde_json::to_value(outcome).map_err(Refusal::internal)
    }

    /// Also for a domain that does not exist yet, so that the add form can keep it here before
    /// the first sync round would send it.
    pub(super) async fn set_local_domain(
        &self,
        request: LocalDomain,
    ) -> Result<serde_json::Value, Refusal> {
        let name = normalize_domain(request.domain.trim()).into_owned();
        if name.is_empty() || name.len() > 253 {
            return Err(Refusal::unprocessable("enter a domain"));
        }
        let note = if request.local {
            format!("Kept {name} on this node only")
        } else {
            format!("Let the cluster nodes get {name}")
        };
        self.edit_config_noted(Some(note), |config| {
            let cluster = &mut config.cluster;
            cluster
                .local_domains
                .retain(|other| normalize_domain(other) != name);
            if request.local {
                cluster.local_domains.push(name.clone());
            }
            // Gone domains are forgotten here, so the list does not grow forever.
            let present: BTreeSet<String> = config
                .domains
                .iter()
                .map(|domain| normalize_domain(&domain.domain).into_owned())
                .collect();
            config
                .cluster
                .local_domains
                .retain(|other| *other == name || present.contains(other));
            Ok(())
        })
        .await?;
        self.context.manager.request_sync();
        self.cluster_overview().await
    }

    /// With `node`, syncs that node alone and answers once it is done, so the page shows where it
    /// ended up; without, wakes the round for every node.
    pub(super) async fn cluster_sync_now(
        &self,
        node: Option<&str>,
    ) -> Result<serde_json::Value, Refusal> {
        let Some(url) = node else {
            self.context.manager.request_sync();
            self.activity
                .record(ActivityKind::Config, "Started a cluster sync", Vec::new());
            return self.cluster_overview().await;
        };
        if self.context.manager.sync_node_now(url).await.is_none() {
            return Err(Refusal::not_found(format!(
                "{url} is not a node of this cluster"
            )));
        }
        self.activity
            .record(ActivityKind::Config, format!("Synced {url}"), Vec::new());
        self.cluster_overview().await
    }

    pub(super) async fn cluster_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["cluster"]) => reply(self.cluster_overview().await),
            (&Method::POST, ["cluster", "nodes"]) => match json_body(req).await {
                Ok(node) => reply(self.add_cluster_node(node).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["cluster", "nodes"]) => match json_body(req).await {
                Ok(profile) => reply(self.update_cluster_node(profile).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::DELETE, ["cluster", "nodes"]) => {
                let node = query_param(req.uri(), "node").unwrap_or_default();
                let disconnect = match query_param(req.uri(), "disconnect").as_deref() {
                    Some("keep") => Some(false),
                    Some("remove") => Some(true),
                    _ => None,
                };
                reply(self.remove_cluster_node(&node, disconnect).await)
            }
            (&Method::POST, ["cluster", "sync-now"]) => {
                let node = query_param(req.uri(), "node").filter(|node| !node.is_empty());
                reply(self.cluster_sync_now(node.as_deref()).await)
            }
            (&Method::PUT, ["cluster", "local-domains"]) => match json_body(req).await {
                Ok(request) => reply(self.set_local_domain(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["cluster", "rotate-ca"]) => {
                let force = query_param(req.uri(), "force").as_deref() == Some("1");
                reply(self.rotate_cluster_ca(force).await)
            }
            (&Method::POST, ["cluster", "nodes", "check"]) => {
                let node = query_param(req.uri(), "node").unwrap_or_default();
                reply(self.check_cluster_node(&node).await)
            }
            (&Method::POST, ["cluster", "nodes", "rotate-key"]) => {
                let node = query_param(req.uri(), "node").unwrap_or_default();
                reply(self.rotate_cluster_node_key(&node).await)
            }
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DitchConfig;

    fn peers_of(config: &DitchConfig) -> Vec<(&String, Option<&PeerOptions>)> {
        config
            .cluster
            .worker_nodes
            .iter()
            .map(|url| (url, config.cluster.peers.get(url)))
            .collect()
    }

    #[test]
    fn pruning_drops_choices_a_node_cannot_use() {
        let mut config = DitchConfig::default();
        let (a, b) = ("https://a:9443".to_string(), "https://b:9443".to_string());
        config.cluster.worker_nodes = vec![a.clone(), b.clone()];
        config
            .cluster
            .peer_scopes
            .insert(a.clone(), vec![SyncScope::Waf]);
        for url in [&a, &b, &"https://gone:9443".to_string()] {
            config.cluster.peers.insert(
                url.clone(),
                PeerOptions {
                    name: Some("x".into()),
                    api_key: None,
                    domains: Some(vec!["d.example".into()]),
                    domain_scopes: BTreeMap::new(),
                },
            );
        }
        config.cluster.prune_peers();
        let peers = peers_of(&config);
        assert_eq!(peers.len(), 2);
        assert_eq!(
            peers[0].1.and_then(|peer| peer.domains.clone()),
            Some(vec!["d.example".to_string()])
        );
        assert_eq!(
            peers[1].1.and_then(|peer| peer.domains.clone()),
            None,
            "whole config"
        );
        assert_eq!(
            peers[1].1.and_then(|peer| peer.name.clone()).as_deref(),
            Some("x")
        );
        crate::config::validate_sync(&config.cluster).expect("valid");
    }
}
