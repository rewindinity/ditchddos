mod protect;
pub mod repeat;
pub mod snapshot;

pub(crate) use protect::url_host_ip;
pub use protect::{
    ProtectedNetworks, admin_networks, firewall_exempt_networks, guard_exempt_networks,
    is_admin_address, known_resolvers, local_addresses, system_resolvers,
};

use crate::cluster::files::atomic_write_private;
use arc_swap::{ArcSwap, ArcSwapOption};
use ip_network::IpNetwork;
use ip_network_table::IpNetworkTable;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::sync::watch;

pub const MAX_NOTE_CHARS: usize = 512;
pub const MAX_MANUAL_BANS: usize = 100_000;
const MAX_NODE_ID_CHARS: usize = 128;

/// Kernel drops have no per-domain scope, so a stray `0.0.0.0/0` would take the whole host offline.
pub const MIN_PREFIX_V4: u8 = 8;
pub const MIN_PREFIX_V6: u8 = 12;

#[must_use]
pub fn is_too_broad(network: &IpNetwork) -> bool {
    let minimum = if network.is_ipv4() {
        MIN_PREFIX_V4
    } else {
        MIN_PREFIX_V6
    };
    network.netmask() < minimum
}

/// One address, or a subnet. A `/32` or `/128` is an address, so that it lands in the ban map,
/// whose counters and expiry the trie does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BanTarget {
    Address(IpAddr),
    Network(IpNetwork),
}

impl BanTarget {
    #[must_use]
    pub fn network(self) -> IpNetwork {
        match self {
            Self::Address(ip) => IpNetwork::from(ip),
            Self::Network(network) => network,
        }
    }

    #[must_use]
    pub fn overlaps(self, other: IpNetwork) -> bool {
        let own = self.network();
        own.contains(other.network_address()) || other.contains(own.network_address())
    }
}

impl FromStr for BanTarget {
    type Err = String;

    /// Host bits are cleared, so `192.0.2.7/24` names `192.0.2.0/24`.
    fn from_str(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        let invalid = || format!("`{raw}` is neither an IP address nor a subnet");
        let Some((address, prefix)) = raw.split_once('/') else {
            let ip: IpAddr = raw.parse().map_err(|_| invalid())?;
            return Ok(Self::Address(ip.to_canonical()));
        };

        let ip = address
            .parse::<IpAddr>()
            .map_err(|_| invalid())?
            .to_canonical();
        let prefix: u8 = prefix
            .parse()
            .ok()
            .filter(|_| prefix.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(invalid)?;
        let full = if ip.is_ipv4() { 32 } else { 128 };
        if prefix == full {
            return Ok(Self::Address(ip));
        }
        IpNetwork::new_truncate(ip, prefix)
            .map(Self::Network)
            .map_err(|_| invalid())
    }
}

impl fmt::Display for BanTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(ip) => ip.fmt(f),
            Self::Network(network) => network.fmt(f),
        }
    }
}

impl Serialize for BanTarget {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for BanTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// `"all"`, or the `node_id`s that enforce the ban.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum BanScope {
    #[default]
    All,
    Nodes(Vec<String>),
}

impl BanScope {
    #[must_use]
    pub fn includes(&self, node_id: &str) -> bool {
        match self {
            Self::All => true,
            Self::Nodes(nodes) => nodes.iter().any(|node| node == node_id),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum ScopeRepr {
    Word(String),
    Nodes(Vec<String>),
}

impl Serialize for BanScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::All => ScopeRepr::Word("all".to_string()),
            Self::Nodes(nodes) => ScopeRepr::Nodes(nodes.clone()),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BanScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        match ScopeRepr::deserialize(deserializer)? {
            ScopeRepr::Word(word) if word == "all" => Ok(Self::All),
            ScopeRepr::Word(word) => Err(D::Error::custom(format!(
                "a ban scope is `all` or a list of node IDs, not `{word}`"
            ))),
            ScopeRepr::Nodes(nodes)
                if nodes.is_empty()
                    || nodes
                        .iter()
                        .any(|node| node.trim().is_empty() || node.len() > MAX_NODE_ID_CHARS) =>
            {
                Err(D::Error::custom(
                    "a ban scope lists at least one node, and every node ID is a short name",
                ))
            }
            ScopeRepr::Nodes(nodes) => Ok(Self::Nodes(nodes)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualBan {
    pub target: BanTarget,
    /// Wall-clock seconds, so that the expiry survives reboots and means the same on every node.
    /// `None` is permanent.
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub scope: BanScope,
    pub created_at: u64,
    /// The panel user who added it. Older files leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
}

impl ManualBan {
    #[must_use]
    pub fn is_live(&self, now: u64) -> bool {
        self.expires_at.is_none_or(|expires_at| expires_at > now)
    }

    #[must_use]
    pub fn applies(&self, node_id: &str, now: u64) -> bool {
        self.is_live(now) && self.scope.includes(node_id)
    }
}

#[derive(Serialize, Deserialize)]
struct BanFile {
    #[serde(default)]
    bans: Vec<ManualBan>,
}

#[derive(Debug, Error)]
pub enum ManualBanError {
    #[error("failed to read `{path}`: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("failed to write `{path}`: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("`{path}` is not a valid list of manual bans: {message}")]
    Invalid { path: PathBuf, message: String },
}

#[derive(Debug, Error)]
pub enum EditError<E> {
    #[error("the change was refused")]
    Refused(E),

    #[error("{0}")]
    Invalid(String),

    #[error(transparent)]
    Store(ManualBanError),
}

/// What a pushed or loaded list must satisfy. The panel checks the same before writing it, so a
/// worker never takes a list its panel would not have produced.
pub fn parse_ban_list(bytes: &[u8]) -> Result<Vec<ManualBan>, String> {
    let file: BanFile = serde_json::from_slice(bytes).map_err(|err| err.to_string())?;
    check_bans(&file.bans)?;
    Ok(file.bans)
}

fn check_bans(bans: &[ManualBan]) -> Result<(), String> {
    if bans.len() > MAX_MANUAL_BANS {
        return Err(format!("more than {MAX_MANUAL_BANS} bans"));
    }
    let mut targets = HashSet::with_capacity(bans.len());
    for ban in bans {
        if !targets.insert(ban.target) {
            return Err(format!("`{}` is listed twice", ban.target));
        }
        if let BanTarget::Network(network) = ban.target
            && is_too_broad(&network)
        {
            return Err(format!(
                "`{network}` is broader than /{MIN_PREFIX_V4} or /{MIN_PREFIX_V6}"
            ));
        }
        if ban.note.chars().count() > MAX_NOTE_CHARS {
            return Err(format!(
                "the note of `{}` is over {MAX_NOTE_CHARS} characters",
                ban.target
            ));
        }
    }
    Ok(())
}

fn serialize_bans(bans: &[ManualBan]) -> Vec<u8> {
    #[derive(Serialize)]
    struct Borrowed<'a> {
        bans: &'a [ManualBan],
    }
    let mut bytes = serde_json::to_vec_pretty(&Borrowed { bans }).unwrap_or_default();
    bytes.push(b'\n');
    bytes
}

/// The live bans that one node enforces, compiled for the request path.
struct Compiled {
    generation: u64,
    node_id: String,
    table: IpNetworkTable<Option<u64>>,
}

impl Compiled {
    fn new(bans: &[ManualBan], generation: u64, node_id: &str) -> Self {
        let mut table = IpNetworkTable::new();
        for ban in bans {
            if ban.scope.includes(node_id) {
                table.insert(ban.target.network(), ban.expires_at);
            }
        }
        Self {
            generation,
            node_id: node_id.to_owned(),
            table,
        }
    }
}

struct Inner {
    path: PathBuf,
    current: ArcSwap<Vec<ManualBan>>,
    compiled: ArcSwapOption<Compiled>,
    generation: watch::Sender<u64>,
    /// `generation` for the request path, which a watch would read under a lock.
    current_generation: AtomicU64,
    /// One worker compiles a changed list while the rest wait for it.
    compiling: Mutex<()>,
    /// Held across read, change and save, so that two edits cannot lose one another.
    edits: Mutex<()>,
}

/// The authoritative list of manual bans, kept in `state/bans.json`. Only a panel edits it; workers
/// take the panel's file through the cluster sync and [`Self::reload`] it.
#[derive(Clone)]
pub struct ManualBans {
    inner: Arc<Inner>,
}

impl fmt::Debug for ManualBans {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualBans")
            .field("path", &self.inner.path)
            .field("bans", &self.inner.current.load().len())
            .finish_non_exhaustive()
    }
}

impl ManualBans {
    /// A missing file is an empty list. A broken one is an error, as for IP sets: starting without
    /// the bans it holds would quietly let those addresses back in.
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, ManualBanError> {
        let path = path.into();
        let bans = read_list(&path)?;
        Ok(Self {
            inner: Arc::new(Inner {
                path,
                current: ArcSwap::from_pointee(bans),
                compiled: ArcSwapOption::empty(),
                generation: watch::channel(0).0,
                current_generation: AtomicU64::new(0),
                compiling: Mutex::new(()),
                edits: Mutex::new(()),
            }),
        })
    }

    /// For tests and nodes that keep no state.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Inner {
                path: PathBuf::new(),
                current: ArcSwap::from_pointee(Vec::new()),
                compiled: ArcSwapOption::empty(),
                generation: watch::channel(0).0,
                current_generation: AtomicU64::new(0),
                compiling: Mutex::new(()),
                edits: Mutex::new(()),
            }),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    #[must_use]
    pub fn snapshot(&self) -> Arc<Vec<ManualBan>> {
        self.inner.current.load_full()
    }

    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.generation.subscribe()
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.current_generation.load(Ordering::Acquire)
    }

    /// Rereads the file, keeping the active list if it fails. Blocking.
    pub fn reload(&self) -> Result<(), ManualBanError> {
        let _edit = self.inner.edits.lock().expect("edit lock");
        let bans = read_list(&self.inner.path)?;
        if *self.inner.current.load_full() != bans {
            self.publish(bans);
        }
        Ok(())
    }

    /// Saves before publishing, so that a failed write changes nothing. Blocking.
    pub fn edit<T, E>(
        &self,
        change: impl FnOnce(&mut Vec<ManualBan>) -> Result<T, E>,
    ) -> Result<T, EditError<E>> {
        let _edit = self.inner.edits.lock().expect("edit lock");
        let mut bans = (*self.inner.current.load_full()).clone();
        let outcome = change(&mut bans).map_err(EditError::Refused)?;
        check_bans(&bans).map_err(EditError::Invalid)?;
        if !self.inner.path.as_os_str().is_empty() {
            atomic_write_private(&self.inner.path, &serialize_bans(&bans)).map_err(|source| {
                EditError::Store(ManualBanError::Write {
                    path: self.inner.path.clone(),
                    source,
                })
            })?;
        }
        self.publish(bans);
        Ok(outcome)
    }

    /// The caller holds `edits`. A long list takes a while to compile, so it is compiled here and
    /// not by the next request, which every other one would then wait for.
    fn publish(&self, bans: Vec<ManualBan>) {
        let node_id = self
            .inner
            .compiled
            .load()
            .as_ref()
            .map(|compiled| compiled.node_id.clone());
        let compiled =
            node_id.map(|node_id| Arc::new(Compiled::new(&bans, self.generation() + 1, &node_id)));
        let _compiling = self
            .inner
            .compiling
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.inner.current.store(Arc::new(bans));
        self.inner.compiled.store(compiled);
        self.inner.generation.send_modify(|generation| {
            *generation += 1;
            self.inner
                .current_generation
                .store(*generation, Ordering::Release);
        });
    }

    #[must_use]
    pub fn active(&self, node_id: &str, now: u64) -> Vec<ManualBan> {
        self.snapshot()
            .iter()
            .filter(|ban| ban.applies(node_id, now))
            .cloned()
            .collect()
    }

    /// For the request path: an empty list costs one pointer load.
    #[must_use]
    pub fn blocks(&self, ip: IpAddr, node_id: &str, now: u64) -> bool {
        if self.inner.current.load().is_empty() {
            return false;
        }
        let fresh = |compiled: &Compiled| {
            compiled.generation == self.generation() && compiled.node_id == node_id
        };
        let hit = |compiled: &Compiled| {
            compiled
                .table
                .matches(ip.to_canonical())
                .any(|(_, expires_at)| expires_at.is_none_or(|expires_at| expires_at > now))
        };
        if let Some(compiled) = &*self.inner.compiled.load()
            && fresh(compiled)
        {
            return hit(compiled);
        }
        let _compiling = self
            .inner
            .compiling
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(compiled) = &*self.inner.compiled.load()
            && fresh(compiled)
        {
            return hit(compiled);
        }
        let compiled = Compiled::new(&self.snapshot(), self.generation(), node_id);
        let blocked = hit(&compiled);
        self.inner.compiled.store(Some(Arc::new(compiled)));
        blocked
    }
}

fn read_list(path: &Path) -> Result<Vec<ManualBan>, ManualBanError> {
    match std::fs::read(path) {
        Ok(bytes) => parse_ban_list(&bytes).map_err(|message| ManualBanError::Invalid {
            path: path.to_path_buf(),
            message,
        }),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(ManualBanError::Read {
            path: path.to_path_buf(),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const NOW: u64 = 1_800_000_000;

    fn target(raw: &str) -> BanTarget {
        raw.parse().expect("target")
    }

    fn ban(raw: &str, expires_at: Option<u64>, scope: BanScope) -> ManualBan {
        ManualBan {
            target: target(raw),
            expires_at,
            note: String::new(),
            scope,
            created_at: NOW - 10,
            created_by: None,
        }
    }

    #[test]
    fn targets_parse_as_addresses_or_truncated_subnets() {
        assert_eq!(
            target("192.0.2.7"),
            BanTarget::Address("192.0.2.7".parse().expect("ip"))
        );
        assert_eq!(target("192.0.2.7/32"), target("192.0.2.7"));
        assert_eq!(target("::ffff:192.0.2.7"), target("192.0.2.7"));
        assert_eq!(target("2001:db8::1/128"), target("2001:db8::1"));
        assert_eq!(target("192.0.2.7/24").to_string(), "192.0.2.0/24");
        assert_eq!(target("2001:db8:1:2::/48").to_string(), "2001:db8:1::/48");

        for broken in [
            "",
            "nope",
            "192.0.2.0/33",
            "192.0.2.0/",
            "192.0.2.0/+8",
            "1.2.3/8",
        ] {
            assert!(broken.parse::<BanTarget>().is_err(), "{broken:?}");
        }
    }

    #[test]
    fn overlap_works_both_ways_and_never_across_families() {
        let subnet = target("10.0.0.0/8");
        let address = target("10.1.2.3");

        assert!(subnet.overlaps("10.1.0.0/16".parse().expect("net")));
        assert!(address.overlaps("10.0.0.0/8".parse().expect("net")));
        assert!(!address.overlaps("10.2.0.0/16".parse().expect("net")));
        assert!(!target("::/12").overlaps("10.0.0.0/8".parse().expect("net")));
    }

    #[test]
    fn scopes_are_all_or_a_list_of_nodes() {
        let all: BanScope = serde_json::from_str(r#""all""#).expect("all");
        let some: BanScope = serde_json::from_str(r#"["edge-1", "edge-2"]"#).expect("nodes");

        assert!(all.includes("anything"));
        assert!(some.includes("edge-2"));
        assert!(!some.includes("edge-3"));
        assert_eq!(serde_json::to_string(&all).expect("json"), r#""all""#);
        for broken in [r#""some""#, "[]", r#"[""]"#, "7"] {
            assert!(
                serde_json::from_str::<BanScope>(broken).is_err(),
                "{broken}"
            );
        }
    }

    #[test]
    fn a_list_with_duplicates_overbroad_subnets_or_long_notes_is_refused() {
        let file = |bans: Vec<ManualBan>| serialize_bans(&bans);
        let mut noted = ban("192.0.2.1", None, BanScope::All);
        noted.note = "x".repeat(MAX_NOTE_CHARS + 1);

        assert!(parse_ban_list(&file(vec![ban("192.0.2.1", None, BanScope::All)])).is_ok());
        assert!(parse_ban_list(b"{}").expect("empty").is_empty());
        for broken in [
            file(vec![
                ban("192.0.2.1", None, BanScope::All),
                ban("192.0.2.1/32", Some(NOW), BanScope::All),
            ]),
            file(vec![ban("10.0.0.0/7", None, BanScope::All)]),
            file(vec![ban("2001::/11", None, BanScope::All)]),
            file(vec![noted]),
            b"not json".to_vec(),
        ] {
            assert!(parse_ban_list(&broken).is_err());
        }
    }

    #[test]
    fn edits_are_saved_owner_only_and_survive_a_reload() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("bans.json");
        let store = ManualBans::load(&path).expect("missing file is empty");
        let mut changes = store.subscribe();

        store
            .edit(|bans| {
                bans.push(ban("192.0.2.1", Some(NOW + 60), BanScope::All));
                Ok::<_, String>(())
            })
            .expect("edit");

        assert!(changes.has_changed().expect("open"));
        changes.mark_unchanged();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("file").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let other = ManualBans::load(&path).expect("reload");
        assert_eq!(other.snapshot(), store.snapshot());

        store.reload().expect("unchanged reload");
        assert!(!changes.has_changed().expect("open"), "nothing changed");
    }

    #[test]
    fn a_refused_edit_or_a_broken_file_keeps_the_active_list() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("bans.json");
        let store = ManualBans::load(&path).expect("load");
        store
            .edit(|bans| {
                bans.push(ban("192.0.2.1", None, BanScope::All));
                Ok::<_, String>(())
            })
            .expect("edit");

        let refused = store.edit(|bans| {
            bans.push(ban("192.0.2.1", None, BanScope::All));
            Ok::<_, String>(())
        });
        assert!(refused.is_err());
        std::fs::write(&path, "garbage").expect("corrupt");
        assert!(store.reload().is_err());
        assert!(ManualBans::load(&path).is_err());

        assert_eq!(store.snapshot().len(), 1);
    }

    #[test]
    fn the_request_path_honours_scope_expiry_and_subnets() {
        let store = ManualBans::in_memory();
        store
            .edit(|bans| {
                bans.extend([
                    ban("198.51.100.0/24", None, BanScope::All),
                    ban(
                        "192.0.2.1",
                        Some(NOW + 60),
                        BanScope::Nodes(vec!["edge-1".into()]),
                    ),
                    ban("192.0.2.2", Some(NOW - 1), BanScope::All),
                    ban("2001:db8::/32", Some(NOW + 60), BanScope::All),
                ]);
                Ok::<_, String>(())
            })
            .expect("edit");
        let ip = |raw: &str| raw.parse::<IpAddr>().expect("ip");

        assert!(store.blocks(ip("198.51.100.9"), "edge-1", NOW));
        assert!(store.blocks(ip("::ffff:198.51.100.9"), "edge-1", NOW));
        assert!(store.blocks(ip("192.0.2.1"), "edge-1", NOW));
        assert!(
            !store.blocks(ip("192.0.2.1"), "edge-2", NOW),
            "out of scope"
        );
        assert!(!store.blocks(ip("192.0.2.2"), "edge-1", NOW), "expired");
        assert!(store.blocks(ip("2001:db8::5"), "edge-2", NOW));
        assert!(!store.blocks(ip("2001:db8::5"), "edge-2", NOW + 60));
        assert_eq!(store.active("edge-2", NOW).len(), 2);
    }

    #[test]
    fn an_expired_address_inside_a_live_subnet_still_blocks() {
        let store = ManualBans::in_memory();
        store
            .edit(|bans| {
                bans.extend([
                    ban("198.51.100.0/24", None, BanScope::All),
                    ban("198.51.100.7", Some(NOW - 1), BanScope::All),
                ]);
                Ok::<_, String>(())
            })
            .expect("edit");

        assert!(store.blocks("198.51.100.7".parse().expect("ip"), "n", NOW));
    }

    #[test]
    fn the_request_path_follows_every_edit_and_each_node_its_own_scope() {
        let store = ManualBans::in_memory();
        let ip = |raw: &str| raw.parse::<IpAddr>().expect("ip");
        let edit = |change: &dyn Fn(&mut Vec<ManualBan>)| {
            store
                .edit(|bans| {
                    change(bans);
                    Ok::<_, String>(())
                })
                .expect("edit");
        };
        assert!(!store.blocks(ip("192.0.2.1"), "edge-1", NOW));

        edit(&|bans| {
            bans.push(ban(
                "192.0.2.1",
                None,
                BanScope::Nodes(vec!["edge-1".into()]),
            ))
        });
        for _ in 0..3 {
            assert!(store.blocks(ip("192.0.2.1"), "edge-1", NOW));
            assert!(!store.blocks(ip("192.0.2.1"), "edge-2", NOW));
        }

        edit(&|bans| bans.push(ban("192.0.2.9", None, BanScope::All)));
        let ready = store.inner.compiled.load().as_ref().map(|c| c.generation);
        assert_eq!(ready, Some(store.generation()), "no request compiles it");
        assert!(store.blocks(ip("192.0.2.9"), "edge-2", NOW));
        assert!(store.blocks(ip("192.0.2.9"), "edge-1", NOW));
        assert!(store.blocks(ip("192.0.2.1"), "edge-1", NOW));

        edit(&|bans| bans.retain(|ban| ban.target.to_string() != "192.0.2.1"));
        assert!(!store.blocks(ip("192.0.2.1"), "edge-1", NOW));
        assert!(store.blocks(ip("192.0.2.9"), "edge-1", NOW));

        edit(&|bans| bans.clear());
        assert!(!store.blocks(ip("192.0.2.9"), "edge-1", NOW));
        edit(&|bans| bans.push(ban("192.0.2.9", Some(NOW + 5), BanScope::All)));
        assert!(store.blocks(ip("192.0.2.9"), "edge-1", NOW));
        assert!(!store.blocks(ip("192.0.2.9"), "edge-1", NOW + 5));
    }
}
