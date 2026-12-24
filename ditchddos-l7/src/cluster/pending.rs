//! Join commands this node issued whose key still opens something. A command stays behind in a
//! chat or a shell history, so its key is replaced once the node has joined with it.

use super::wire::sha256_hex;
use crate::config::ClusterConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Pending {
    /// Of the key, so that one replaced by hand meanwhile is not replaced again.
    key_sha256: String,
    /// When the certificate in the command ends, which tells a node that joined with it from one
    /// that has not run it yet.
    cert_expires_unix: Option<u64>,
    expires_unix: u64,
    /// No node had this key before the command.
    first: bool,
}

/// `state/cluster-joins.json`, by node URL.
#[derive(Debug, Default)]
pub(crate) struct PendingJoins {
    path: PathBuf,
    list: Mutex<BTreeMap<String, Pending>>,
}

impl PendingJoins {
    /// A missing or unreadable file means no command to follow: those keys stay as they are.
    pub(super) fn load(path: PathBuf) -> Self {
        let list = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self {
            path,
            list: Mutex::new(list),
        }
    }

    fn list(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Pending>> {
        self.list
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn change(&self, change: impl FnOnce(&mut BTreeMap<String, Pending>)) -> std::io::Result<()> {
        let mut list = self.list();
        change(&mut list);
        let bytes = serde_json::to_vec_pretty(&*list).map_err(std::io::Error::other)?;
        super::files::write_private(&self.path, &bytes)
    }

    /// Whether the node at `url` was only ever given a command, and never answered with its key.
    pub(super) fn never_joined(&self, url: &str) -> bool {
        self.list().get(url).is_some_and(|pending| pending.first)
    }

    /// Follows the command just issued for `url`. Blocks on the disk.
    pub(super) fn issued(
        &self,
        cluster: &ClusterConfig,
        url: &str,
        cert_expires_unix: Option<u64>,
        expires_unix: u64,
        first: bool,
    ) -> std::io::Result<()> {
        let Some(key) = cluster.key_for(url) else {
            return Ok(());
        };
        let pending = Pending {
            key_sha256: sha256_hex(key.as_bytes()),
            cert_expires_unix,
            expires_unix,
            first,
        };
        self.change(|list| {
            list.retain(|other, _| cluster.worker_nodes.contains(other));
            list.insert(url.to_owned(), pending);
        })
    }

    /// Whether `key` came with a command that ended before any node used it.
    pub(super) fn is_expired(&self, url: &str, key: &str, now_unix: u64) -> bool {
        self.list().get(url).is_some_and(|pending| {
            pending.first
                && pending.expires_unix < now_unix
                && pending.key_sha256 == sha256_hex(key.as_bytes())
        })
    }

    /// Whether the node at `url`, which just answered to `key`, should get another: it joined, or
    /// the command that also holds its key was never run and has ended.
    pub(super) fn is_due(
        &self,
        url: &str,
        key: &str,
        node_cert_expires_unix: Option<u64>,
        now_unix: u64,
    ) -> bool {
        self.list().get(url).is_some_and(|pending| {
            pending.key_sha256 == sha256_hex(key.as_bytes())
                && (pending.first
                    || pending.expires_unix < now_unix
                    || (pending.cert_expires_unix.is_some()
                        && pending.cert_expires_unix == node_cert_expires_unix))
        })
    }

    /// Blocks on the disk.
    pub(super) fn done(&self, url: &str) -> std::io::Result<()> {
        self.change(|list| {
            list.remove(url);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cluster(url: &str, key: &str) -> ClusterConfig {
        ClusterConfig {
            worker_nodes: vec![url.to_owned()],
            api_key: Some(key.to_owned()),
            ..ClusterConfig::default()
        }
    }

    #[test]
    fn a_first_command_is_done_with_the_first_answer_and_refused_once_it_ends() {
        let dir = tempfile::TempDir::new().expect("dir");
        let path = dir.path().join("cluster-joins.json");
        let (url, key) = ("pull://backup-de", "k".repeat(64));
        let joins = PendingJoins::load(path.clone());
        joins
            .issued(&cluster(url, &key), url, Some(9_000), 1_000, true)
            .expect("saved");
        assert!(!std::fs::read_to_string(&path).expect("file").contains(&key));

        let joins = PendingJoins::load(path.clone());
        assert!(joins.never_joined(url));
        assert!(!joins.is_expired(url, &key, 1_000));
        assert!(joins.is_expired(url, &key, 1_001));
        assert!(!joins.is_expired(url, "another key", 1_001));
        assert!(joins.is_due(url, &key, None, 500));

        joins.done(url).expect("saved");
        assert!(!PendingJoins::load(path).is_due(url, &key, None, 500));
    }

    #[test]
    fn a_node_already_here_keeps_its_key_until_it_joined_again_or_the_command_ended() {
        let dir = tempfile::TempDir::new().expect("dir");
        let (url, key) = ("https://10.0.0.2:9443", "k".repeat(64));
        let joins = PendingJoins::load(dir.path().join("cluster-joins.json"));
        joins
            .issued(&cluster(url, &key), url, Some(9_000), 1_000, false)
            .expect("saved");
        assert!(!joins.never_joined(url));
        assert!(!joins.is_due(url, &key, Some(8_000), 500), "not run yet");
        assert!(joins.is_due(url, &key, Some(9_000), 500), "joined");
        assert!(joins.is_due(url, &key, Some(8_000), 1_001), "ended");
        assert!(!joins.is_due(url, "replaced by hand", Some(9_000), 500));
        assert!(
            !joins.is_expired(url, &key, 1_001),
            "the node itself has it"
        );
    }
}
