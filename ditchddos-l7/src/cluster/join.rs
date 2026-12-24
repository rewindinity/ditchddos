//! One pasted command that makes a node take pushes from this one: the cluster key, the CA and a
//! server certificate for the node, issued by the panel, so nobody copies certificate files.

use super::tls::server_config;
use crate::config::{ClusterConfig, ClusterTlsConfig, DitchConfig, SyncScope};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const PREFIX: &str = "ddjoin1.";
/// How long a join command works. The command holds the cluster key, and is likely to stay
/// behind in a chat or a ticket.
pub const JOIN_VALID_SECS: u64 = 24 * 60 * 60;
pub const DEFAULT_PORT: u16 = 9443;
const MAX_TOKEN_BYTES: usize = 64 * 1024;

/// The files a joined node keeps, apart from a CA of its own in the same directory.
const FILES: [&str; 3] = ["join-ca.pem", "join-node.pem", "join-node.key"];

/// Whether `cert` and `key` (as `cluster.tls` names them, or resolved under `base`) are the pair
/// a join command wrote.
#[must_use]
pub fn is_join_pair(base: &Path, cert: &Path, key: &Path) -> bool {
    let dir = PathBuf::from(crate::setup::cluster_ca::CLUSTER_DIR);
    let matches = |path: &Path, name: &str| {
        let relative = dir.join(name);
        path == relative || path == base.join(&relative)
    };
    matches(cert, FILES[1]) && matches(key, FILES[2])
}

/// Whether `ca` is the CA file a join command wrote.
#[must_use]
pub fn is_join_ca(base: &Path, ca: &Path) -> bool {
    let relative = PathBuf::from(crate::setup::cluster_ca::CLUSTER_DIR).join(FILES[0]);
    ca == relative || ca == base.join(&relative)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinToken {
    /// The node that issued it, for the joining node's messages.
    pub source: String,
    /// Where the source reaches the joining node.
    pub url: String,
    pub bind: String,
    pub api_key: String,
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub expires_unix: u64,
    /// Set when the node fetches: it connects to the source and opens no port of its own. A
    /// release before this field reads such a token as damaged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull: Option<crate::config::PullSource>,
}

impl JoinToken {
    #[must_use]
    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
    }

    /// # Errors
    /// Not a join command of this release, or one that expired.
    pub fn decode(raw: &str, now_unix: u64) -> Result<Self, String> {
        let raw = raw.trim();
        if raw.len() > MAX_TOKEN_BYTES {
            return Err("the join token is too long".to_string());
        }
        let body = raw
            .strip_prefix(PREFIX)
            .ok_or("this is not a DitchDDoS join token; copy the whole command again")?;
        let json = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| "the join token is damaged; copy the whole command again")?;
        let token: Self = serde_json::from_slice(&json)
            .map_err(|err| format!("the join token is damaged: {err}"))?;
        if token.expires_unix < now_unix {
            return Err(format!(
                "the join token expired; issue a new one in the panel of {}",
                token.source
            ));
        }
        Ok(token)
    }
}

/// `10.0.0.2`, `edge.example.com`, `[2001:db8::2]` or a whole `https://` URL, to the host and the
/// URL the panel uses.
///
/// # Errors
/// Anything else, or a URL with a path or plain `http`.
pub fn node_url(address: &str, port: Option<u16>) -> Result<(String, String), String> {
    let address = address.trim().trim_end_matches('/');
    if address.is_empty() {
        return Err("enter the node's address".to_string());
    }
    let (host, url) = if address.contains("://") {
        let parsed = super::client::NodeAddress::parse(address).map_err(|err| err.to_string())?;
        if !parsed.is_tls() {
            return Err("a joined node is reached over https".to_string());
        }
        (parsed.host().to_owned(), address.to_owned())
    } else {
        let bare = address.trim_start_matches('[').trim_end_matches(']');
        let port = port.unwrap_or(DEFAULT_PORT);
        let url = if bare.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("https://[{bare}]:{port}")
        } else {
            if bare.contains(['/', ':', '@', '?', '#', ' ']) {
                return Err(format!("`{address}` is not a host name or address"));
            }
            format!("https://{bare}:{port}")
        };
        super::client::NodeAddress::parse(&url).map_err(|err| err.to_string())?;
        (bare.to_owned(), url)
    };
    Ok((host, url))
}

/// The cluster API address a node joining as `url` listens on: every interface, on the port the
/// source dials.
#[must_use]
pub fn bind_for(url: &str) -> String {
    let port = url
        .rsplit(':')
        .next()
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(DEFAULT_PORT);
    if url.contains('[') {
        format!("[::]:{port}")
    } else {
        format!("0.0.0.0:{port}")
    }
}

/// What joining changed, for the console.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    pub source: String,
    pub bind: String,
    pub accept_set: bool,
    /// The source's address, for a node that fetches.
    pub fetches_from: Option<String>,
    /// The id this node took because it had the source's own, which would merge their statistics.
    pub renamed_to: Option<String>,
}

/// Writes the token's files under `certs/cluster/` and points the cluster section at them. A node
/// that already chose what it takes keeps that choice; any other takes every scope, and the
/// source decides what it sends. Its own domains, and everything outside the cluster section, stay.
///
/// # Errors
/// A file could not be written, or the certificates do not load.
pub fn apply(config: &mut DitchConfig, base: &Path, token: &JoinToken) -> Result<Joined, String> {
    let dir = PathBuf::from(crate::setup::cluster_ca::CLUSTER_DIR);
    for (name, pem) in FILES
        .iter()
        .zip([&token.ca_pem, &token.cert_pem, &token.key_pem])
    {
        let path = base.join(&dir).join(name);
        super::files::atomic_write_private(&path, pem.as_bytes())
            .map_err(|err| format!("cannot write `{}`: {err}", path.display()))?;
    }
    let tls = ClusterTlsConfig {
        cert_path: Some(dir.join(FILES[1])),
        key_path: Some(dir.join(FILES[2])),
        ca_path: Some(dir.join(FILES[0])),
    };
    server_config(&tls, base).map_err(|err| err.to_string())?;

    let cluster = &mut config.cluster;
    keep_worker_keys(cluster);
    cluster.api_key = Some(token.api_key.clone());
    cluster.api_bind.clone_from(&token.bind);
    cluster.tls = Some(tls);
    cluster.source.clone_from(&token.pull);
    let accept_set = cluster.accept.is_none();
    if accept_set {
        cluster.accept = Some(SyncScope::ALL.to_vec());
    }
    let renamed_to = (config.node_id == token.source).then(|| {
        config.node_id = token
            .pull
            .as_ref()
            .map_or_else(|| node_name(&token.url), |pull| pull.name.clone());
        config.node_id.clone()
    });
    Ok(Joined {
        source: token.source.clone(),
        bind: token.bind.clone(),
        accept_set,
        fetches_from: token.pull.as_ref().map(|pull| pull.url.clone()),
        renamed_to,
    })
}

/// `node-<host>` from the address the source reaches a node at.
fn node_name(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split('/').next().unwrap_or(rest);
    let host = match authority.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or(bracketed),
        None => authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host),
    };
    let label: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("node-{}", label.trim_matches('-'))
}

/// Gives each node this one pushes to without a key of its own the current `cluster.api_key`,
/// which is about to change: it also opens this node's API, so it cannot stay for their sake.
pub(super) fn keep_worker_keys(cluster: &mut ClusterConfig) {
    let Some(shared) = cluster.api_key.clone() else {
        return;
    };
    for url in &cluster.worker_nodes {
        let peer = cluster.peers.entry(url.clone()).or_default();
        peer.api_key.get_or_insert_with(|| shared.clone());
    }
}

/// What [`leave`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    pub source: Option<String>,
    /// Domains the source sent, now removed or now this node's own.
    pub domains: Vec<String>,
    pub removed: bool,
    /// The certificate files of the join command, which nothing uses any more.
    unused_files: Vec<PathBuf>,
}

impl Left {
    /// Deletes the join certificate once the configuration without it is saved. Returns whether
    /// there was one.
    ///
    /// # Errors
    /// A file could not be deleted.
    pub fn delete_files(&self) -> Result<bool, String> {
        let mut deleted = false;
        for path in &self.unused_files {
            match std::fs::remove_file(path) {
                Ok(()) => deleted = true,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(format!("cannot delete `{}`: {err}", path.display())),
            }
        }
        Ok(deleted)
    }
}

/// Stops taking pushes: the cluster API and its join certificates go, and the domains the source
/// sent are removed or kept as this node's own. The caller saves the configuration, then deletes
/// [`Left::delete_files`] and the sync state, so ACME runs here again for every domain.
pub fn leave(
    config: &mut DitchConfig,
    base: &Path,
    state: &super::scopes::SyncState,
    remove_domains: bool,
) -> Left {
    let sent: std::collections::BTreeSet<String> = if state.version >= 1 {
        state.pushed_domains.clone()
    } else {
        state.origins.keys().cloned().collect()
    };
    let domains: Vec<String> = config
        .domains
        .iter()
        .map(|domain| crate::config::normalize_domain(&domain.domain).into_owned())
        .filter(|name| sent.contains(name))
        .collect();
    if remove_domains {
        // A domain this node had before it joined stays; a state file from before v0.0.5 does
        // not tell them apart.
        let arrived = state.arrived.as_ref().unwrap_or(&sent);
        config.domains.retain(|domain| {
            !arrived.contains(crate::config::normalize_domain(&domain.domain).as_ref())
        });
    }

    let cluster = &mut config.cluster;
    cluster.accept = None;
    cluster.local_paths.clear();
    cluster.source = None;
    let defaults = crate::config::ClusterConfig::default();
    cluster.api_bind = defaults.api_bind;
    // The source knows this key, and without `accept` it would open everything.
    keep_worker_keys(cluster);
    cluster.api_key = None;
    let joined = cluster.tls.as_ref().is_some_and(|tls| {
        matches!((&tls.cert_path, &tls.key_path), (Some(cert), Some(key)) if is_join_pair(base, cert, key))
    });
    let mut unused_files = Vec::new();
    // This node may push to others, and then the pair and its CA are how it reaches them.
    if joined && cluster.worker_nodes.is_empty() {
        cluster.tls = None;
        let dir = base.join(crate::setup::cluster_ca::CLUSTER_DIR);
        unused_files.extend(FILES.map(|name| dir.join(name)));
    }
    Left {
        source: state.source.clone(),
        domains,
        removed: remove_domains,
        unused_files,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::OperatingMode;
    use tempfile::TempDir;

    fn token(base: &Path) -> JoinToken {
        crate::setup::cluster_ca::ensure_managed(base).expect("ca");
        let pair = crate::setup::cluster_ca::issue_node(base, "10.0.0.2").expect("pair");
        JoinToken {
            source: "edge-pl".into(),
            url: "https://10.0.0.2:9443".into(),
            bind: "0.0.0.0:9443".into(),
            api_key: "k".repeat(64),
            ca_pem: pair.ca_pem,
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            expires_unix: 2_000,
            pull: None,
        }
    }

    #[test]
    fn a_fetching_node_dials_its_source_and_leaving_forgets_it() {
        let (panel, node) = (
            TempDir::new().expect("panel"),
            TempDir::new().expect("node"),
        );
        let mut token = token(panel.path());
        token.bind = String::new();
        token.pull = Some(crate::config::PullSource {
            url: "https://203.0.113.5:9443".into(),
            name: "backup-de".into(),
        });
        let read = JoinToken::decode(&token.encode(), 1_000).expect("decode");
        let mut config = DitchConfig {
            node_id: "edge-pl".into(),
            ..DitchConfig::default()
        };
        let joined = apply(&mut config, node.path(), &read).expect("join");
        assert_eq!(joined.renamed_to.as_deref(), Some("backup-de"));
        assert_eq!(config.node_id, "backup-de");
        assert_eq!(
            joined.fetches_from.as_deref(),
            Some("https://203.0.113.5:9443")
        );
        assert_eq!(config.cluster.api_bind, "");
        assert_eq!(config.cluster.source, token.pull);
        crate::config_check::validate_config(&config).expect("valid");
        crate::cluster::check_cluster_config(&config, node.path(), crate::cli::OperatingMode::All)
            .expect("a fetching node needs no port");

        let state = crate::cluster::scopes::SyncState::default();
        leave(&mut config, node.path(), &state, false);
        assert_eq!(config.cluster.source, None);
        assert_eq!(config.cluster.api_bind, "127.0.0.1:9443");
    }

    #[test]
    fn a_token_reads_back_until_it_expires() {
        let panel = TempDir::new().expect("panel");
        let token = token(panel.path());
        let encoded = token.encode();
        assert!(!encoded.contains(['\n', ' ', '\'', '"']));
        assert_eq!(
            JoinToken::decode(&format!(" {encoded}\n"), 1_000),
            Ok(token)
        );
        assert!(JoinToken::decode(&encoded, 3_000).is_err());
        assert!(JoinToken::decode("ddjoin1.@@@", 0).is_err());
        assert!(JoinToken::decode("something else", 0).is_err());
    }

    #[test]
    fn joining_points_the_cluster_section_at_the_files_and_keeps_the_rest() {
        let panel = TempDir::new().expect("panel");
        let node = TempDir::new().expect("node");
        std::fs::create_dir_all(node.path().join(crate::setup::cluster_ca::CLUSTER_DIR))
            .expect("dir");
        let token = token(panel.path());
        let mut config = DitchConfig {
            node_id: "edge-de".into(),
            ..DitchConfig::default()
        };
        config.cluster.local_paths = vec!["domains.*.mode.backends".into()];

        let joined = apply(&mut config, node.path(), &token).expect("joined");

        assert!(joined.accept_set);
        assert_eq!(config.cluster.accept, Some(SyncScope::ALL.to_vec()));
        assert_eq!(config.cluster.api_bind, "0.0.0.0:9443");
        assert_eq!(config.cluster.local_paths, ["domains.*.mode.backends"]);
        assert_eq!(config.node_id, "edge-de");
        assert_eq!(joined.renamed_to, None);
        super::super::check_cluster_config(&config, node.path(), OperatingMode::All)
            .expect("the API starts");

        config.cluster.accept = Some(vec![SyncScope::Waf]);
        assert!(
            !apply(&mut config, node.path(), &token)
                .expect("again")
                .accept_set
        );
        assert_eq!(config.cluster.accept, Some(vec![SyncScope::Waf]));
    }

    #[test]
    fn a_node_with_the_sources_id_takes_one_from_its_address() {
        let panel = TempDir::new().expect("panel");
        let node = TempDir::new().expect("node");
        let mut config = DitchConfig {
            node_id: "edge-pl".into(),
            ..DitchConfig::default()
        };
        let joined = apply(&mut config, node.path(), &token(panel.path())).expect("joined");
        assert_eq!(config.node_id, "node-10-0-0-2");
        assert_eq!(joined.renamed_to.as_deref(), Some("node-10-0-0-2"));
        assert_eq!(node_name("https://[2001:db8::2]:9443"), "node-2001-db8--2");
        assert_eq!(
            node_name("https://Edge.Example.com:8443/"),
            "node-edge-example-com"
        );
    }

    #[test]
    fn addresses_become_https_urls_and_binds() {
        assert_eq!(
            node_url("10.0.0.2", None).unwrap(),
            ("10.0.0.2".into(), "https://10.0.0.2:9443".into())
        );
        assert_eq!(
            node_url("edge.example.com", Some(8443)).unwrap().1,
            "https://edge.example.com:8443"
        );
        assert_eq!(
            node_url("2001:db8::2", None).unwrap(),
            ("2001:db8::2".into(), "https://[2001:db8::2]:9443".into())
        );
        assert_eq!(
            node_url("https://10.0.0.3:7443/", None).unwrap(),
            ("10.0.0.3".into(), "https://10.0.0.3:7443".into())
        );
        for bad in ["", "http://10.0.0.2:9443", "a b", "x/y"] {
            assert!(node_url(bad, None).is_err(), "{bad}");
        }
        assert_eq!(bind_for("https://10.0.0.2:9443"), "0.0.0.0:9443");
        assert_eq!(bind_for("https://[2001:db8::2]:7443"), "[::]:7443");
    }

    #[test]
    fn leaving_drops_the_cluster_part_and_keeps_or_removes_the_sent_domains() {
        use crate::cluster::scopes::SyncState;
        use crate::config::DomainConfig;
        let base = TempDir::new().expect("node");
        let panel = TempDir::new().expect("panel");
        let mut config = DitchConfig::default();
        apply(&mut config, base.path(), &token(panel.path())).expect("joined");
        let domain = |name: &str| {
            serde_json::from_value::<DomainConfig>(serde_json::json!({
                "domain": name, "mode": crate::config::DomainMode::proxy("http://127.0.0.1:1"),
            }))
            .expect("domain")
        };
        config.domains = vec![domain("sent.example"), domain("own.example")];
        let state = SyncState {
            source: Some("edge-pl".into()),
            version: crate::cluster::scopes::SYNC_STATE_VERSION,
            pushed_domains: ["sent.example".to_string()].into(),
            ..SyncState::default()
        };

        let mut kept = config.clone();
        let left = leave(&mut kept, base.path(), &state, false);
        assert_eq!(left.domains, ["sent.example"]);
        assert_eq!(left.delete_files(), Ok(true));
        assert_eq!(kept.domains.len(), 2);
        assert!(kept.cluster.accept.is_none());
        assert!(kept.cluster.api_key.is_none());
        assert!(kept.cluster.tls.is_none());
        assert!(
            !base
                .path()
                .join(crate::setup::cluster_ca::CLUSTER_DIR)
                .join(FILES[2])
                .exists()
        );

        let left = leave(&mut config, base.path(), &state, true);
        assert!(left.removed);
        assert_eq!(left.delete_files(), Ok(false));
        let names: Vec<&str> = config.domains.iter().map(|d| d.domain.as_str()).collect();
        assert_eq!(names, ["own.example"]);
    }

    /// The source's key must not outlive the scopes that limited it, and the nodes this one
    /// pushes to must stay reachable.
    #[test]
    fn leaving_with_nodes_of_its_own_shuts_out_the_source_and_keeps_reaching_them() {
        let base = TempDir::new().expect("node");
        let panel = TempDir::new().expect("panel");
        let mut config = DitchConfig::default();
        apply(&mut config, base.path(), &token(panel.path())).expect("joined");
        config.cluster.accept = Some(vec![SyncScope::Waf]);
        let (shared, own) = ("https://10.0.0.8:9443", "https://10.0.0.9:9443");
        config.cluster.worker_nodes = vec![shared.into(), own.into()];
        config.cluster.peers.insert(
            own.into(),
            crate::config::PeerOptions {
                api_key: Some("o".repeat(64)),
                ..Default::default()
            },
        );

        let left = leave(
            &mut config,
            base.path(),
            &crate::cluster::scopes::SyncState::default(),
            false,
        );

        assert_eq!(config.cluster.api_key, None);
        assert_eq!(
            config.cluster.key_for(shared),
            Some("k".repeat(64).as_str())
        );
        assert_eq!(config.cluster.key_for(own), Some("o".repeat(64).as_str()));
        assert_eq!(left.delete_files(), Ok(false));
        super::super::client::ClusterClient::from_config(&config, base.path())
            .expect("its own nodes stay reachable");
    }
}
