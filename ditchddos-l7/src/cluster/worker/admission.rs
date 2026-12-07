use crate::config::ConfigEngine;
use crate::server::admin::Admission;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tracing::warn;

/// A panel syncs every few minutes at most, so its address stays known between rounds.
const KNOWN_FOR: Duration = Duration::from_secs(3600);
const MAX_KNOWN_PEERS: usize = 64;
/// How often a known peer's last check is written out while it keeps calling.
const PERSIST_EVERY: Duration = Duration::from_secs(300);

/// Peers that never present the key must not be able to hold the slots the panel needs. The peers
/// that passed are written to disk, so that after a restart the panel is not left among strangers
/// for the open slots until it gets through once.
pub(super) struct WorkerAdmission {
    engine: ConfigEngine,
    authenticated: std::sync::Mutex<HashMap<IpAddr, Instant>>,
    peers_file: Option<std::path::PathBuf>,
    persisted: std::sync::Mutex<Option<Instant>>,
}

impl WorkerAdmission {
    pub(super) fn new(
        engine: ConfigEngine,
        peers_file: Option<std::path::PathBuf>,
        known: HashMap<IpAddr, Instant>,
    ) -> Self {
        Self {
            engine,
            authenticated: std::sync::Mutex::new(known),
            peers_file,
            persisted: std::sync::Mutex::new(None),
        }
    }

    pub(super) fn authenticated(&self, peer: IpAddr) {
        let now = Instant::now();
        let mut known = self
            .authenticated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        known.retain(|_, seen| now.duration_since(*seen) < KNOWN_FOR);
        if known.len() >= MAX_KNOWN_PEERS
            && let Some(oldest) = known
                .iter()
                .min_by_key(|(_, seen)| **seen)
                .map(|(ip, _)| *ip)
        {
            known.remove(&oldest);
        }
        let new = known
            .insert(crate::net::client_bucket(peer.to_canonical()), now)
            .is_none();
        let Some(path) = &self.peers_file else {
            return;
        };
        let mut persisted = self
            .persisted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !new && persisted.is_some_and(|at| now.duration_since(at) < PERSIST_EVERY) {
            return;
        }
        *persisted = Some(now);
        let bytes = save_peers(&known, now, crate::challenge::unix_now());
        let path = path.clone();
        let write = move || {
            if let Err(err) = crate::cluster::files::atomic_write_private(&path, &bytes) {
                warn!(%err, path = %path.display(), "Failed to save the known cluster peers");
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(write)),
            Err(_) => write(),
        }
    }
}

/// `{"address": unix seconds of its last key check}`.
fn save_peers(known: &HashMap<IpAddr, Instant>, now: Instant, now_unix: u64) -> Vec<u8> {
    let peers: HashMap<String, u64> = known
        .iter()
        .map(|(ip, seen)| {
            let ago = now.duration_since(*seen).as_secs();
            (ip.to_string(), now_unix.saturating_sub(ago))
        })
        .collect();
    serde_json::to_vec(&peers).unwrap_or_default()
}

pub(super) fn restore_peers(bytes: &[u8], now_unix: u64) -> HashMap<IpAddr, Instant> {
    let Ok(peers) = serde_json::from_slice::<HashMap<String, u64>>(bytes) else {
        return HashMap::new();
    };
    let now = Instant::now();
    peers
        .into_iter()
        .filter_map(|(ip, seen)| {
            let ip = ip.parse::<IpAddr>().ok()?;
            let ago = Duration::from_secs(now_unix.checked_sub(seen)?);
            (ago < KNOWN_FOR).then_some((crate::net::client_bucket(ip), now.checked_sub(ago)?))
        })
        .take(MAX_KNOWN_PEERS)
        .collect()
}

impl Admission for WorkerAdmission {
    fn allows(&self, peer: IpAddr) -> bool {
        crate::panel::network_allows(&self.engine.load().cluster.allowed_networks, peer)
    }

    fn is_known(&self, peer: IpAddr) -> bool {
        let config = self.engine.load();
        let listed = |entries: &[String]| {
            entries
                .iter()
                .filter_map(|entry| crate::ipset::parse_cidr_entry(entry.trim()))
                .any(|network| network.contains(peer))
        };
        listed(&config.cluster.allowed_networks)
            || listed(&config.xdp.trusted_networks)
            || self
                .authenticated
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&crate::net::client_bucket(peer))
                .is_some_and(|seen| seen.elapsed() < KNOWN_FOR)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listed_and_recently_keyed_peers_are_known_and_others_need_the_list() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let engine =
            ConfigEngine::load_or_init_local(base.path().join("config.json")).expect("config");
        let admission = WorkerAdmission::new(engine.clone(), None, HashMap::new());
        let ip = |raw: &str| raw.parse::<IpAddr>().expect("ip");

        assert!(admission.allows(ip("203.0.113.9")));
        assert!(!admission.is_known(ip("203.0.113.9")));
        admission.authenticated(ip("203.0.113.9"));
        assert!(admission.is_known(ip("203.0.113.9")));
        assert!(!admission.is_known(ip("203.0.113.10")));

        let mut config = (*engine.snapshot()).clone();
        config.cluster.allowed_networks = vec!["198.51.100.0/24".to_string()];
        config.xdp.trusted_networks = vec!["192.0.2.7".to_string()];
        engine.save_local(config).expect("save");
        assert!(admission.allows(ip("198.51.100.4")));
        assert!(admission.allows(ip("127.0.0.1")));
        assert!(!admission.allows(ip("203.0.113.11")));
        assert!(admission.is_known(ip("198.51.100.4")));
        assert!(admission.is_known(ip("192.0.2.7")));
    }

    #[test]
    fn keyed_peers_are_known_again_after_a_restart() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let engine =
            ConfigEngine::load_or_init_local(base.path().join("config.json")).expect("config");
        let file = base.path().join("cluster-peers.json");
        let ip = |raw: &str| raw.parse::<IpAddr>().expect("ip");
        WorkerAdmission::new(engine.clone(), Some(file.clone()), HashMap::new())
            .authenticated(ip("203.0.113.9"));

        let bytes = std::fs::read(&file).expect("saved");
        let restarted = WorkerAdmission::new(
            engine.clone(),
            Some(file),
            restore_peers(&bytes, crate::challenge::unix_now()),
        );
        assert!(restarted.is_known(ip("203.0.113.9")));
        assert!(!restarted.is_known(ip("203.0.113.10")));

        let later = crate::challenge::unix_now() + KNOWN_FOR.as_secs();
        assert!(restore_peers(&bytes, later).is_empty(), "too old to count");
        assert!(restore_peers(b"not json", 0).is_empty());
    }
}
