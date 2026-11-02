mod client;
pub(crate) mod files;
mod manager;
mod tls;
mod wire;
mod worker;

use std::net::SocketAddr;
use std::path::PathBuf;
use thiserror::Error;

pub use files::{FileKind, SyncedFileError, SyncedFiles};
pub use manager::{ClusterManager, ClusterService, NodeReply, NodeStatus};
pub(crate) use wire::sha256_hex;
pub use wire::{
    ConfigReply, FileDigest, FlushReply, NodeState, UnbanReply, config_fingerprint, shared_config,
};
pub use worker::{NodeRefresh, WorkerApi, WorkerApiContext};

#[derive(Debug, Error)]
pub enum ClusterError {
    #[error("`cluster.api_key` is not set")]
    MissingApiKey,

    #[error("`cluster.api_key` must be at least 32 bytes of header-safe text")]
    WeakApiKey,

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
