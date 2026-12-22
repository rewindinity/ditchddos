mod abi;
mod bans;
mod cidr;
mod control;
mod limits;
mod proxy;
mod stats;
#[cfg(test)]
mod tests;

pub use abi::*;
use bans::{BanOrigins, L7BanKeys};
pub use cidr::CidrWriter;
use cidr::{CidrHint, CidrTries};
use proxy::ProxyMaps;

use crate::xdp::sys::{BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_LRU_HASH, BPF_MAP_TYPE_PERCPU_ARRAY, Map};
use crate::xdp::{BanSummary, SyncStatus, sys};
use ip_network::IpNetwork;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{fs, io};
use thiserror::Error;
use tokio::runtime::Handle;
use tracing::warn;

/// How long L7 may take to notice that the XDP program was detached and start rejecting bans itself.
const ENFORCEMENT_RECHECK: Duration = Duration::from_secs(1);

const LINK_PIN_PREFIX: &str = "link_";
const ATTACH_NATIVE: &str = "native";
/// The driver has no XDP support, so the program runs on packets the kernel already buffered.
pub const ATTACH_GENERIC: &str = "generic";

#[derive(Debug, Error)]
pub enum XdpError {
    #[error(
        "failed to open pinned eBPF map `{path}`: {source} (this needs CAP_BPF and read-write access to the pin, which `ditchddos-xdp attach` grants to the `ditchddos` group)"
    )]
    Open {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error(
        "pinned eBPF map `{path}` does not match this build: {found}, expected {expected}; reload ditchddos-l3 from the same release"
    )]
    Incompatible {
        path: PathBuf,
        found: String,
        expected: String,
    },

    #[error("eBPF map operation failed: {0}")]
    Map(#[from] io::Error),
}

pub(super) struct Expected {
    pub(super) name: &'static str,
    pub(super) map_type: u32,
    pub(super) key_size: usize,
    pub(super) value_size: usize,
    pub(super) min_entries: u32,
}

/// `None` for a map that pins from an older `ditchddos-l3` lack.
pub(super) fn open_if_pinned(pin_dir: &Path, expected: &Expected) -> Result<Option<Map>, XdpError> {
    if pin_dir.join(expected.name).exists() {
        open_checked(pin_dir, expected).map(Some)
    } else {
        Ok(None)
    }
}

pub(super) fn open_checked(pin_dir: &Path, expected: &Expected) -> Result<Map, XdpError> {
    let path = pin_dir.join(expected.name);
    let map = Map::open(&path).map_err(|source| XdpError::Open {
        path: path.clone(),
        source,
    })?;

    let info = map.info();
    let matches = info.map_type == expected.map_type
        && info.key_size as usize == expected.key_size
        && info.value_size as usize == expected.value_size
        && info.max_entries >= expected.min_entries;
    if matches {
        Ok(map)
    } else {
        Err(XdpError::Incompatible {
            path,
            found: format!(
                "type {} key {} value {} entries {}",
                info.map_type, info.key_size, info.value_size, info.max_entries
            ),
            expected: format!(
                "type {} key {} value {} entries >= {}",
                expected.map_type, expected.key_size, expected.value_size, expected.min_entries
            ),
        })
    }
}

/// Created and pinned by `ditchddos-l3`, which keeps filtering whether or not this process runs.
/// This side only opens them, and its descriptors stay valid across a reload of the XDP program.
#[derive(Debug)]
pub struct XdpMaps {
    pin_dir: PathBuf,
    banlist_v4: Map,
    banlist_v6: Map,
    /// The filter's own bans, apart from the ones above; `None` before they had maps of their own.
    autobans: Option<(Map, Map)>,
    cidr_v4: CidrTries,
    cidr_v6: CidrTries,
    presets: Map,
    stats: Map,
    limits: Map,
    amp_ports: Map,
    guard: Option<Map>,
    /// `None` when the loaded `ditchddos-l3` predates the SYN proxy and QUIC validation.
    proxy: Option<ProxyMaps>,
    /// `None` when the loaded `ditchddos-l3` predates the firewall and the protocol filters.
    firewall: Option<super::firewall::FirewallMaps>,
    /// `None` when the loaded `ditchddos-l3` predates packet captures.
    capture: Option<super::capture::CaptureMaps>,
    /// `None` when the loaded `ditchddos-l3` predates targets, services, TCP state and signatures.
    stages: Option<super::stages::StageMaps>,
    cidr_hint: Option<CidrHint>,
    /// When L7 last wrote a QUIC key, in Unix seconds.
    quic_key_written_at: AtomicU64,
    opened_at: Instant,
    enforcing: AtomicBool,
    enforcement_checked_ms: AtomicU64,
    /// The uncovered interfaces last warned about, so a lasting gap is logged once.
    uncovered_warned: Mutex<Vec<String>>,
    /// What the last enforcement check found, for reports that must not wait on syscalls.
    attached_any: AtomicBool,
    maps_current: AtomicBool,
    /// `xdp.internal_interfaces`, set by [`super::XdpManager`] on every config change.
    internal_interfaces: Mutex<Vec<String>>,
    origins: BanOrigins,
    l7_ban_keys: L7BanKeys,
    /// Written by [`super::XdpManager`] after every sync.
    sync_status: Mutex<Option<SyncStatus>>,
    /// Orders single-address IPv6 ban writes against a vouch for `v6_prefix_bans_only`.
    prefix_bans: Mutex<()>,
    prefix_vouched_ns: AtomicU64,
    l3_whitelist: Mutex<Option<(Instant, Arc<[IpNetwork]>)>>,
    ban_summary: Mutex<Option<(Instant, Arc<BanSummary>)>>,
    ban_summary_walk: Mutex<()>,
    ban_summary_refreshing: AtomicBool,
    ban_summary_generation: AtomicU64,
}

impl XdpMaps {
    pub fn open(pin_dir: &Path) -> Result<Self, XdpError> {
        let banlist = |name, key_size| Expected {
            name,
            map_type: BPF_MAP_TYPE_LRU_HASH,
            key_size,
            value_size: BAN_ENTRY_SIZE,
            min_entries: 1,
        };
        let maps = Self {
            pin_dir: pin_dir.to_path_buf(),
            banlist_v4: open_checked(pin_dir, &banlist("xdp_banlist_v4", 4))?,
            banlist_v6: open_checked(pin_dir, &banlist("xdp_banlist_v6", 16))?,
            autobans: match (
                open_if_pinned(pin_dir, &banlist("xdp_autoban_v4", 4))?,
                open_if_pinned(pin_dir, &banlist("xdp_autoban_v6", 16))?,
            ) {
                (Some(v4), Some(v6)) => Some((v4, v6)),
                _ => None,
            },
            cidr_v4: CidrTries::open(pin_dir, "xdp_cidr_v4", CIDR_KEY_V4_SIZE)?,
            cidr_v6: CidrTries::open(pin_dir, "xdp_cidr_v6", CIDR_KEY_V6_SIZE)?,
            presets: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_presets_config",
                    map_type: BPF_MAP_TYPE_ARRAY,
                    key_size: 4,
                    value_size: 4,
                    min_entries: PRESET_SLOTS,
                },
            )?,
            stats: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_stats",
                    map_type: BPF_MAP_TYPE_PERCPU_ARRAY,
                    key_size: 4,
                    value_size: 8,
                    min_entries: PRESET_SLOTS,
                },
            )?,
            limits: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_limits",
                    map_type: BPF_MAP_TYPE_ARRAY,
                    key_size: 4,
                    value_size: XDP_LIMITS_SIZE,
                    min_entries: 1,
                },
            )?,
            amp_ports: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_amp_ports",
                    map_type: BPF_MAP_TYPE_ARRAY,
                    key_size: 4,
                    value_size: 1,
                    min_entries: AMP_PORT_SLOTS,
                },
            )?,
            guard: if pin_dir.join(GUARD_MAP).exists() {
                Some(open_checked(
                    pin_dir,
                    &Expected {
                        name: GUARD_MAP,
                        map_type: BPF_MAP_TYPE_ARRAY,
                        key_size: 4,
                        value_size: GUARD_SIZE,
                        min_entries: 1,
                    },
                )?)
            } else {
                None
            },
            proxy: ProxyMaps::open(pin_dir)?,
            firewall: super::firewall::FirewallMaps::open(pin_dir)?,
            capture: super::capture::CaptureMaps::open(pin_dir)?,
            stages: super::stages::StageMaps::open(pin_dir)?,
            cidr_hint: CidrHint::open(pin_dir),
            quic_key_written_at: AtomicU64::new(0),
            opened_at: Instant::now(),
            enforcing: AtomicBool::new(false),
            uncovered_warned: Mutex::new(Vec::new()),
            attached_any: AtomicBool::new(false),
            maps_current: AtomicBool::new(true),
            internal_interfaces: Mutex::new(crate::config::default_internal_interfaces()),
            enforcement_checked_ms: AtomicU64::new(0),
            prefix_bans: Mutex::new(()),
            prefix_vouched_ns: AtomicU64::new(0),
            l3_whitelist: Mutex::new(None),
            ban_summary: Mutex::new(None),
            ban_summary_walk: Mutex::new(()),
            ban_summary_refreshing: AtomicBool::new(false),
            ban_summary_generation: AtomicU64::new(0),
            origins: BanOrigins::default(),
            l7_ban_keys: L7BanKeys::default(),
            sync_status: Mutex::new(None),
        };
        maps.check_enforcement();
        Ok(maps)
    }

    /// Names of the 7.1 and 7.2 maps missing from the pins, which an older object never created.
    #[must_use]
    pub fn missing_proxy_maps(&self) -> Vec<String> {
        if self.proxy.is_some() {
            return Vec::new();
        }
        PROXY_MAPS
            .iter()
            .filter(|name| !self.pin_dir.join(name).exists())
            .map(|name| (*name).to_string())
            .collect()
    }

    #[must_use]
    pub const fn firewall_maps(&self) -> Option<&super::firewall::FirewallMaps> {
        self.firewall.as_ref()
    }

    pub(super) const fn stage_maps(&self) -> Option<&super::stages::StageMaps> {
        self.stages.as_ref()
    }

    pub(super) const fn capture_maps(&self) -> Option<&super::capture::CaptureMaps> {
        self.capture.as_ref()
    }

    #[must_use]
    pub const fn has_proxy_maps(&self) -> bool {
        self.proxy.is_some()
    }

    pub fn record_sync(&self, status: SyncStatus) {
        *self.sync_status.lock().expect("sync status lock") = Some(status);
    }

    #[must_use]
    pub fn sync_status(&self) -> Option<SyncStatus> {
        self.sync_status.lock().expect("sync status lock").clone()
    }

    /// The link pins belong to root alone, since opening one is enough to detach it. Their names
    /// say where the loader attached, and the kernel says whether a program still runs there: a
    /// link outlives its interface, and a new interface of that name starts without one.
    fn attached_links(&self) -> Vec<(u32, u8)> {
        let Ok(entries) = fs::read_dir(&self.pin_dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name();
                let index = sys::interface_index(name.to_str()?.strip_prefix(LINK_PIN_PREFIX)?)?;
                let mode = sys::xdp_attach_mode(index)?;
                (mode != 0).then_some((index, mode))
            })
            .collect()
    }

    #[must_use]
    pub fn attached_interfaces(&self) -> Vec<u32> {
        self.attached_links()
            .into_iter()
            .map(|(index, _)| index)
            .collect()
    }

    /// Each attached interface by name, with how the kernel runs the program there.
    #[must_use]
    pub fn attached(&self) -> Vec<(String, &'static str)> {
        self.attached_links()
            .into_iter()
            .map(|(index, mode)| {
                let mode = match mode {
                    1 => ATTACH_NATIVE,
                    2 => ATTACH_GENERIC,
                    3 => "offload",
                    _ => "unknown",
                };
                (sys::interface_name(index), mode)
            })
            .collect()
    }

    /// The attached interfaces by name, and those with an address that XDP does not cover.
    #[must_use]
    pub fn coverage(&self) -> (Vec<String>, Vec<String>) {
        let attached = self.attached_interfaces();
        let uncovered = if attached.is_empty() {
            Vec::new()
        } else {
            self.uncovered_interfaces(&attached)
        };
        (
            attached.into_iter().map(sys::interface_name).collect(),
            uncovered,
        )
    }

    #[must_use]
    pub fn pin_dir(&self) -> &Path {
        &self.pin_dir
    }

    /// [`Self::is_enforcing`] without waiting for the interval. Blocking.
    pub fn recheck_enforcement(&self) -> bool {
        self.check_enforcement()
    }

    /// XDP enforces for the node only when it runs on every interface traffic arrives on;
    /// otherwise L7 keeps its own ban checks and the sets it would leave to XDP, for everyone.
    fn check_enforcement(&self) -> bool {
        let attached = self.attached_interfaces();
        let uncovered = if attached.is_empty() {
            Vec::new()
        } else {
            self.uncovered_interfaces(&attached)
        };
        let current = self.opened_maps_are_current();
        let enforcing = current && !attached.is_empty() && uncovered.is_empty();
        self.attached_any
            .store(!attached.is_empty(), Ordering::Relaxed);
        self.maps_current.store(current, Ordering::Relaxed);
        let mut warned = self
            .uncovered_warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *warned != uncovered {
            if !uncovered.is_empty() {
                warn!(
                    interfaces = ?uncovered,
                    "XDP is not attached to every interface with an address; L7 keeps enforcing bans and every IP set itself"
                );
            }
            *warned = uncovered;
        }
        drop(warned);
        self.enforcing.store(enforcing, Ordering::Relaxed);
        enforcing
    }

    /// Why XDP does not enforce for the whole node, as of the last check.
    #[must_use]
    pub fn enforcement_gap(&self) -> super::EnforcementGap {
        use super::EnforcementGap;
        if self.enforcing.load(Ordering::Relaxed) {
            return EnforcementGap::None;
        }
        if !self.maps_current.load(Ordering::Relaxed) {
            return EnforcementGap::StaleMaps;
        }
        if !self.attached_any.load(Ordering::Relaxed) {
            return EnforcementGap::Detached;
        }
        EnforcementGap::Uncovered(
            self.uncovered_warned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        )
    }

    pub fn set_internal_interfaces(&self, patterns: &[String]) {
        let mut held = self
            .internal_interfaces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if held.as_slice() != patterns {
            *held = patterns.to_vec();
        }
    }

    /// Interfaces with an address that the program is not attached to, leaving out the internal
    /// ones; traffic arriving there would pass unfiltered.
    fn uncovered_interfaces(&self, attached: &[u32]) -> Vec<String> {
        let internal = self
            .internal_interfaces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        sys::addressed_interfaces()
            .into_iter()
            .filter(|name| !crate::config::interface_matches(&internal, name))
            .filter(|name| {
                sys::interface_index(name).is_none_or(|index| !attached.contains(&index))
            })
            .collect()
    }

    /// The check opens pins and walks the pin directory, so it is refreshed off the request path and
    /// the answer may be one interval old.
    pub fn is_enforcing(self: &Arc<Self>) -> bool {
        let interval = u64::try_from(ENFORCEMENT_RECHECK.as_millis()).unwrap_or(u64::MAX);
        let now_ms = u64::try_from(self.opened_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last = self.enforcement_checked_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last) >= interval
            && self
                .enforcement_checked_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            && let Ok(runtime) = Handle::try_current()
        {
            let maps = Arc::clone(self);
            runtime.spawn_blocking(move || maps.check_enforcement());
        }
        self.enforcing.load(Ordering::Relaxed)
    }

    /// Wiping the pins recreates the maps, and the descriptors held here would then feed maps the
    /// running program no longer reads.
    fn opened_maps_are_current(&self) -> bool {
        Map::open(&self.pin_dir.join("xdp_banlist_v4"))
            .is_ok_and(|pinned| pinned.info().id == self.banlist_v4.info().id)
    }
}
