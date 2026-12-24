mod client;
pub(crate) mod files;
pub mod join;
mod manager;
mod pending;
pub mod scopes;
pub(crate) mod tls;
pub(crate) mod tunnel;
mod wire;
mod worker;

use std::net::SocketAddr;
use std::path::PathBuf;
use thiserror::Error;

pub use client::CheckStep;
pub use files::{FileKind, SyncedFileError, SyncedFiles};
pub use manager::{CaRotation, ClusterManager, ClusterService, NodeReply, NodeStatus, ScopeStatus};
pub(crate) use wire::sha256_hex;
pub use wire::{
    ConfigReply, FileDigest, FlushReply, NodeState, UnbanReply, XdpDrops, XdpNodeStatus,
    config_fingerprint, shared_config,
};
pub(crate) use worker::key_matches;
pub use worker::{NodeRefresh, WorkerApi, WorkerApiContext};

#[derive(Debug, Error)]
pub enum ClusterError {
    #[error("`cluster.api_key` is not set")]
    MissingApiKey,

    #[error("`cluster.api_key` must be at least 32 bytes of header-safe text")]
    WeakApiKey,

    #[error("`cluster.allowed_networks` entry `{0}` is not an address or CIDR")]
    InvalidAllowedNetwork(String),

    #[error("invalid `cluster.api_bind` address `{address}`: {source}")]
    InvalidBindAddress {
        address: String,
        #[source]
        source: std::net::AddrParseError,
    },

    #[error("failed to bind the cluster API on `{addr}`: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("refusing plaintext cluster API on non-loopback `{addr}`: set `cluster.tls`")]
    PlaintextBind { addr: SocketAddr },

    #[error("invalid worker node `{url}`: {reason}")]
    InvalidNodeUrl { url: String, reason: String },

    #[error("refusing plaintext connection to non-loopback worker `{url}`: use `https`")]
    PlaintextNode { url: String },

    #[error("cluster TLS is misconfigured: {0}")]
    TlsConfig(String),

    #[error("cluster TLS file `{path}` is unusable: {reason}")]
    TlsFile { path: PathBuf, reason: String },

    #[error("could not connect to the node: {0}")]
    Connect(#[source] std::io::Error),

    #[error("the node did not answer in time")]
    Timeout,

    #[error("the node `{0}` has not connected to this one")]
    NotConnected(String),

    #[error("the node rejected the API key")]
    Unauthorized,

    #[error("the node refused the request ({status}): {message}")]
    Rejected { status: u16, message: String },

    #[error("unexpected exchange with the node: {0}")]
    Protocol(String),

    #[error("failed to serialize the configuration: {0}")]
    Serialize(#[source] serde_json::Error),

    #[error(transparent)]
    File(#[from] SyncedFileError),

    #[error("refusing to replace {domains} domains on the node with a config that has none")]
    EmptyConfigRefused { domains: usize },
}

/// When the first certificate of a PEM chain stops being valid.
#[must_use]
pub fn tls_expires_unix(pem: &[u8]) -> Option<u64> {
    tls::pem_expires_unix(pem)
}

/// Whether the panel could reach a worker at this URL.
pub(crate) fn check_node_url(url: &str) -> Result<(), String> {
    client::NodeAddress::parse(url)
        .map(drop)
        .map_err(|err| err.to_string())
}

/// What a node would refuse at startup in its cluster role, short of binding the port.
pub(crate) fn check_cluster_config(
    config: &crate::config::DitchConfig,
    base_dir: &std::path::Path,
    mode: crate::cli::OperatingMode,
) -> Result<(), ClusterError> {
    use crate::cli::OperatingMode;
    let cluster = &config.cluster;
    if let Some(entry) = cluster
        .allowed_networks
        .iter()
        .find(|entry| crate::ipset::parse_cidr_entry(entry.trim()).is_none())
    {
        return Err(ClusterError::InvalidAllowedNetwork(entry.clone()));
    }
    let fetches = cluster.source.is_some() && cluster.api_bind.trim().is_empty();
    if fetches {
        match &cluster.tls {
            Some(tls) => {
                tls::client_config(Some(tls), base_dir)?;
            }
            None => {
                return Err(ClusterError::TlsConfig(
                    "fetching from a source needs `cluster.tls`".to_string(),
                ));
            }
        }
    } else if mode == OperatingMode::WafOnly || (mode.runs_waf() && cluster.accept.is_some()) {
        let requested: SocketAddr =
            cluster
                .api_bind
                .parse()
                .map_err(|source| ClusterError::InvalidBindAddress {
                    address: cluster.api_bind.clone(),
                    source,
                })?;
        match &cluster.tls {
            Some(tls) => {
                tls::server_config(tls, base_dir)?;
            }
            None if !requested.ip().is_loopback() => {
                return Err(ClusterError::PlaintextBind { addr: requested });
            }
            None => {}
        }
    }
    if mode.runs_panel() && !cluster.worker_nodes.is_empty() {
        client::ClusterClient::from_config(config, base_dir)?;
    }
    Ok(())
}
/// Whether the configuration names a node by `ip`: one it pushes to or its source.
pub(crate) fn names_address(cluster: &crate::config::ClusterConfig, ip: std::net::IpAddr) -> bool {
    cluster
        .worker_nodes
        .iter()
        .chain(cluster.source.as_ref().map(|source| &source.url))
        .filter_map(|url| client::NodeAddress::parse(url).ok())
        .filter_map(|node| node.host().parse::<std::net::IpAddr>().ok())
        .any(|node| node.to_canonical() == ip.to_canonical())
}
