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
use crate::config::{PeerOptions, SyncScope, normalize_domain};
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

fn dedup<T: Ord + Clone>(list: &[T]) -> Vec<T> {
    let mut seen = BTreeSet::new();
    list.iter()
        .filter(|item| seen.insert((*item).clone()))
        .cloned()
        .collect()
}

impl Panel {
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
                json!({
                    "url": url,
                    "name": peer.name,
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
            "sync_interval_secs": cluster.sync_interval_secs,
            "tls": cluster.tls,
            "managed_tls": cluster
                .tls
                .as_ref()
                .is_some_and(|tls| cluster_ca::is_managed(tls, &base)),
            "allowed_networks": cluster.allowed_networks,
            "nodes": nodes,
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
        let applied = self
            .edit_config_noted(
                Some(format!("Issued a join command for {added}")),
                |config| {
                    let cluster = &mut config.cluster;
                    let peer = cluster.peers.entry(added.clone()).or_default();
                    key = peer.api_key.get_or_insert(fresh).clone();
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
        self.context.manager.request_sync();

        let expires_unix = unix_now() + JOIN_VALID_SECS;
        let token = JoinToken {
            source: applied.node_id.clone(),
            url: url.clone(),
            bind: join::bind_for(&url),
            api_key: key,
            ca_pem: pair.ca_pem,
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            expires_unix,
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

    pub(super) async fn cluster_sync_now(&self) -> Result<serde_json::Value, Refusal> {
        self.context.manager.request_sync();
        self.activity
            .record(ActivityKind::Config, "Started a cluster sync", Vec::new());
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
            (&Method::POST, ["cluster", "sync-now"]) => reply(self.cluster_sync_now().await),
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
