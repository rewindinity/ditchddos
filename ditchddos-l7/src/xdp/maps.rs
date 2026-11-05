use super::sys::{
    self, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_LPM_TRIE, BPF_MAP_TYPE_LRU_HASH,
    BPF_MAP_TYPE_PERCPU_ARRAY, Map,
};
use super::{
    BanCreator, BanList, BanRecord, PresetCount, SyncStatus, XdpControl, XdpLimitValues, XdpStatus,
};
use crate::config::XdpConfig;
use crate::waf::{BanPreset, BanRequest, BanSink};
use dashmap::DashMap;
use ip_network::IpNetwork;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::runtime::Handle;
use tracing::warn;

/// How long L7 may take to notice that the XDP program was detached and start rejecting bans itself.
const ENFORCEMENT_RECHECK: Duration = Duration::from_secs(1);

pub const PRESET_NONE: u8 = 0;
pub const PRESET_DITCHDDOS: u8 = BanPreset::DitchDdos as u8;
pub const PRESET_RATELIMIT: u8 = BanPreset::RateLimit as u8;
pub const PRESET_MANUAL: u8 = BanPreset::Manual as u8;
pub const PRESET_GEOBLOCK: u8 = 10;
pub const PRESET_MALICIOUS: u8 = 11;
pub const PRESET_ANTI_AMP: u8 = 12;
pub const PRESET_TLS_ANOMALY: u8 = 13;
pub const PRESET_QUIC_ANOMALY: u8 = 14;
pub const PRESET_SYNFLOOD: u8 = 15;
pub const PRESET_ICMP: u8 = 16;
pub const PRESET_FRAGMENT: u8 = 17;
pub const PRESET_L4_ANOMALY: u8 = 18;
pub const PRESET_BYTE_RATE: u8 = 19;
pub const PRESET_MANUAL_BLOCK: u8 = 20;
pub const PRESET_SLOTS: u32 = 32;

pub const BAN_FLAG_STORED: u8 = 0x1;
pub const BAN_FLAG_L7: u8 = 0x2;

pub const CIDR_ACTION_PASS: u8 = 0;
pub const CIDR_ACTION_DROP: u8 = 1;
pub const CIDR_SET_MANAGED: u16 = 0x8000;

pub const STAT_PASSED: u32 = 0;
pub const STAT_WHITELISTED: u32 = 4;
pub const STAT_MALFORMED: u32 = 5;
pub const STAT_NON_IP: u32 = 6;

/// Names match `ditchddos-xdp status`.
pub const PASSED_SLOTS: [(u32, &str); 3] = [
    (STAT_PASSED, "passed"),
    (STAT_WHITELISTED, "whitelisted"),
    (STAT_NON_IP, "non_ip"),
];
pub const DROP_SLOTS: [(u8, &str); 15] = [
    (STAT_MALFORMED as u8, "malformed"),
    (PRESET_DITCHDDOS, "ditchddos"),
    (PRESET_RATELIMIT, "ratelimit"),
    (PRESET_MANUAL, "manual"),
    (PRESET_GEOBLOCK, "geoblock"),
    (PRESET_MALICIOUS, "malicious"),
    (PRESET_ANTI_AMP, "anti_amp"),
    (PRESET_TLS_ANOMALY, "tls_anomaly"),
    (PRESET_QUIC_ANOMALY, "quic_anomaly"),
    (PRESET_SYNFLOOD, "synflood"),
    (PRESET_ICMP, "icmp"),
    (PRESET_FRAGMENT, "fragment"),
    (PRESET_L4_ANOMALY, "l4_anomaly"),
    (PRESET_BYTE_RATE, "byte_rate"),
    (PRESET_MANUAL_BLOCK, "manual_block"),
];

const BAN_ENTRY_SIZE: usize = 24;
const XDP_LIMITS_SIZE: usize = 128;
const LIMIT_FIELDS: usize = 13;
const AMP_PORT_SLOTS: u32 = 65_536;
/// Bounds what a flood of distinct addresses can make L7 remember about who banned them.
const MAX_BAN_ORIGINS: usize = 1 << 16;
const ORIGIN_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// Wall and kernel clocks drift apart, and rewriting a ban for that alone would reset its counter.
const STORED_EXPIRY_SLACK_NS: u64 = 5_000_000_000;
const CIDR_RULE_SIZE: usize = 4;
const CIDR_KEY_V4_SIZE: usize = 8;
const CIDR_KEY_V6_SIZE: usize = 20;
const LINK_PIN_PREFIX: &str = "link_";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanEntry {
    pub expires_at_ns: u64,
    pub dropped_packets: u64,
    pub preset_id: u8,
    pub flags: u8,
}

impl BanEntry {
    fn to_bytes(self) -> [u8; BAN_ENTRY_SIZE] {
        let mut bytes = [0; BAN_ENTRY_SIZE];
        bytes[..8].copy_from_slice(&self.expires_at_ns.to_ne_bytes());
        bytes[8..16].copy_from_slice(&self.dropped_packets.to_ne_bytes());
        bytes[16] = self.preset_id;
        bytes[17] = self.flags;
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            expires_at_ns: u64::from_ne_bytes(bytes.get(..8)?.try_into().ok()?),
            dropped_packets: u64::from_ne_bytes(bytes.get(8..16)?.try_into().ok()?),
            preset_id: *bytes.get(16)?,
            flags: *bytes.get(17)?,
        })
    }

    const fn is_live(&self, now_ns: u64) -> bool {
        self.expires_at_ns == 0 || self.expires_at_ns > now_ns
    }

    /// `None` means permanent, as in [`BanRecord`].
    const fn remaining_secs(&self, now_ns: u64) -> Option<u64> {
        if self.expires_at_ns == 0 {
            None
        } else {
            Some(self.expires_at_ns.saturating_sub(now_ns) / 1_000_000_000)
        }
    }

    fn record(&self, ip: IpAddr, preset: BanPreset, now_ns: u64, creator: BanCreator) -> BanRecord {
        BanRecord {
            ip,
            preset,
            remaining_secs: self.remaining_secs(now_ns),
            dropped_packets: self.dropped_packets,
            creator: Some(creator),
        }
    }
}

impl XdpLimitValues {
    const fn fields(&self) -> [u64; LIMIT_FIELDS] {
        [
            self.rate_bytes,
            self.rate_burst,
            self.syn_pps,
            self.syn_burst,
            self.icmp_pps,
            self.icmp_burst,
            self.icmp_errors,
            self.frag_pps,
            self.frag_burst,
            self.amp_ephemeral,
            self.v4_prefix,
            self.v6_prefix,
            self.v6_max_ext,
        ]
    }

    const fn from_fields(fields: [u64; LIMIT_FIELDS]) -> Self {
        Self {
            rate_bytes: fields[0],
            rate_burst: fields[1],
            syn_pps: fields[2],
            syn_burst: fields[3],
            icmp_pps: fields[4],
            icmp_burst: fields[5],
            icmp_errors: fields[6],
            frag_pps: fields[7],
            frag_burst: fields[8],
            amp_ephemeral: fields[9],
            v4_prefix: fields[10],
            v6_prefix: fields[11],
            v6_max_ext: fields[12],
        }
    }

    /// Leaves the spare fields after the known ones as they were.
    fn write_into(&self, bytes: &mut [u8; XDP_LIMITS_SIZE]) {
        for (cell, value) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(self.fields()) {
            *cell = value.to_ne_bytes();
        }
    }

    fn from_bytes(bytes: &[u8; XDP_LIMITS_SIZE]) -> Self {
        let mut fields = [0; LIMIT_FIELDS];
        for (field, cell) in fields.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *field = u64::from_ne_bytes(*cell);
        }
        Self::from_fields(fields)
    }
}

/// Which rule wrote a ban, kept while that same ban lives. Matching the expiry tells it apart from a
/// later ban of the address by someone else.
#[derive(Debug, Default)]
struct BanOrigins {
    entries: DashMap<IpAddr, (Arc<str>, u64)>,
    last_sweep_ns: AtomicU64,
}

impl BanOrigins {
    fn record(&self, ip: IpAddr, rule: &str, expires_at_ns: u64, now_ns: u64) {
        if self.entries.len() >= MAX_BAN_ORIGINS && !self.entries.contains_key(&ip) {
            let interval = u64::try_from(ORIGIN_SWEEP_INTERVAL.as_nanos()).unwrap_or(u64::MAX);
            let last = self.last_sweep_ns.load(Ordering::Relaxed);
            if now_ns.saturating_sub(last) < interval
                || self
                    .last_sweep_ns
                    .compare_exchange(last, now_ns, Ordering::Relaxed, Ordering::Relaxed)
                    .is_err()
            {
                return;
            }
            self.entries
                .retain(|_, (_, expires)| *expires == 0 || *expires > now_ns);
            if self.entries.len() >= MAX_BAN_ORIGINS {
                return;
            }
        }
        self.entries.insert(ip, (Arc::from(rule), expires_at_ns));
    }

    fn creator(&self, ip: IpAddr, entry: &BanEntry) -> BanCreator {
        if entry.flags & BAN_FLAG_STORED != 0 {
            return BanCreator::Panel;
        }
        if entry.flags & BAN_FLAG_L7 == 0 {
            return BanCreator::Cli;
        }
        match self.entries.get(&ip) {
            Some(origin) if origin.1 == entry.expires_at_ns => BanCreator::Rule {
                rule: origin.0.to_string(),
            },
            _ => BanCreator::L7,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrRule {
    pub action: u8,
    pub preset_id: u8,
    pub set_id: u16,
}

impl CidrRule {
    #[must_use]
    pub const fn pass(set_id: u16) -> Self {
        Self {
            action: CIDR_ACTION_PASS,
            preset_id: PRESET_NONE,
            set_id,
        }
    }

    #[must_use]
    pub const fn drop(preset_id: u8, set_id: u16) -> Self {
        Self {
            action: CIDR_ACTION_DROP,
            preset_id,
            set_id,
        }
    }

    #[must_use]
    pub const fn is_managed(self) -> bool {
        self.set_id >= CIDR_SET_MANAGED
    }

    fn to_bytes(self) -> [u8; CIDR_RULE_SIZE] {
        let set_id = self.set_id.to_ne_bytes();
        [self.action, self.preset_id, set_id[0], set_id[1]]
    }

    fn from_bytes(bytes: [u8; CIDR_RULE_SIZE]) -> Self {
        Self {
            action: bytes[0],
            preset_id: bytes[1],
            set_id: u16::from_ne_bytes([bytes[2], bytes[3]]),
        }
    }
}

const fn preset_from_id(id: u8) -> Option<BanPreset> {
    match id {
        PRESET_DITCHDDOS => Some(BanPreset::DitchDdos),
        PRESET_RATELIMIT => Some(BanPreset::RateLimit),
        PRESET_MANUAL => Some(BanPreset::Manual),
        _ => None,
    }
}

fn preset_cells(config: &XdpConfig) -> [(u8, bool); 13] {
    [
        (PRESET_MANUAL_BLOCK, true),
        (PRESET_DITCHDDOS, config.preset_ditchddos),
        (PRESET_RATELIMIT, config.preset_ratelimit),
        (PRESET_GEOBLOCK, config.preset_geoblock),
        (PRESET_MALICIOUS, config.preset_malicious),
        (PRESET_ANTI_AMP, config.preset_anti_amp),
        (PRESET_TLS_ANOMALY, config.preset_tls_anomaly),
        (PRESET_QUIC_ANOMALY, config.preset_quic_anomaly),
        (PRESET_SYNFLOOD, config.preset_synflood),
        (PRESET_ICMP, config.preset_icmp),
        (PRESET_FRAGMENT, config.preset_fragment),
        (PRESET_L4_ANOMALY, config.preset_l4_anomaly),
        (PRESET_BYTE_RATE, config.preset_byte_rate),
    ]
}

fn cidr_key(network: IpNetwork) -> (bool, [u8; CIDR_KEY_V6_SIZE], usize) {
    let mut key = [0; CIDR_KEY_V6_SIZE];
    key[..4].copy_from_slice(&u32::from(network.netmask()).to_ne_bytes());
    match network {
        IpNetwork::V4(network) => {
            key[4..8].copy_from_slice(&network.network_address().octets());
            (true, key, CIDR_KEY_V4_SIZE)
        }
        IpNetwork::V6(network) => {
            key[4..20].copy_from_slice(&network.network_address().octets());
            (false, key, CIDR_KEY_V6_SIZE)
        }
    }
}

fn network_from_key(key: &[u8]) -> Option<IpNetwork> {
    let prefix = u32::from_ne_bytes(key.get(..4)?.try_into().ok()?);
    let address = match key.len() {
        CIDR_KEY_V4_SIZE => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&key[4..]).ok()?)),
        CIDR_KEY_V6_SIZE => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&key[4..]).ok()?)),
        _ => return None,
    };
    IpNetwork::new(address, u8::try_from(prefix).ok()?).ok()
}

struct Expected {
    name: &'static str,
    map_type: u32,
    key_size: usize,
    value_size: usize,
    min_entries: u32,
}

fn open_checked(pin_dir: &Path, expected: &Expected) -> Result<Map, XdpError> {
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
    cidr_v4: Map,
    cidr_v6: Map,
    presets: Map,
    stats: Map,
    limits: Map,
    amp_ports: Map,
    opened_at: Instant,
    enforcing: AtomicBool,
    enforcement_checked_ms: AtomicU64,
    origins: BanOrigins,
    /// Written by [`super::XdpManager`] after every sync.
    sync_status: Mutex<Option<SyncStatus>>,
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
        let cidr = |name, key_size| Expected {
            name,
            map_type: BPF_MAP_TYPE_LPM_TRIE,
            key_size,
            value_size: CIDR_RULE_SIZE,
            min_entries: 1,
        };

        let maps = Self {
            pin_dir: pin_dir.to_path_buf(),
            banlist_v4: open_checked(pin_dir, &banlist("xdp_banlist_v4", 4))?,
            banlist_v6: open_checked(pin_dir, &banlist("xdp_banlist_v6", 16))?,
            cidr_v4: open_checked(pin_dir, &cidr("xdp_cidr_v4", CIDR_KEY_V4_SIZE))?,
            cidr_v6: open_checked(pin_dir, &cidr("xdp_cidr_v6", CIDR_KEY_V6_SIZE))?,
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
            opened_at: Instant::now(),
            enforcing: AtomicBool::new(false),
            enforcement_checked_ms: AtomicU64::new(0),
            origins: BanOrigins::default(),
            sync_status: Mutex::new(None),
        };
        maps.check_enforcement();
        Ok(maps)
    }

    fn write_preset(&self, id: u8, enabled: bool) -> Result<(), XdpError> {
        self.presets.update(
            &u32::from(id).to_ne_bytes(),
            &u32::from(enabled).to_ne_bytes(),
        )?;
        Ok(())
    }

    pub fn apply_presets(&self, config: &XdpConfig) -> Result<(), XdpError> {
        for (id, enabled) in preset_cells(config) {
            self.write_preset(id, enabled)?;
        }
        Ok(())
    }

    pub fn disable_presets(&self, config: &XdpConfig) -> Result<(), XdpError> {
        for (id, enabled) in preset_cells(config) {
            if !enabled {
                self.write_preset(id, false)?;
            }
        }
        Ok(())
    }

    pub fn preset_enabled(&self, id: u8) -> Result<bool, XdpError> {
        let mut value = [0; 4];
        self.presets
            .lookup(&u32::from(id).to_ne_bytes(), &mut value)?;
        Ok(u32::from_ne_bytes(value) != 0)
    }

    /// Every packet the filter dropped since its maps were created, by any preset.
    pub fn dropped_packets(&self) -> Result<u64, XdpError> {
        Ok(self
            .stat_counters()?
            .iter()
            .enumerate()
            .filter(|(slot, _)| {
                !matches!(*slot as u32, STAT_PASSED | STAT_WHITELISTED | STAT_NON_IP)
            })
            .fold(0, |total, (_, count)| total.saturating_add(*count)))
    }

    /// `xdp_stats` summed over CPUs, indexed by slot.
    pub fn stat_counters(&self) -> Result<[u64; PRESET_SLOTS as usize], XdpError> {
        let cpus = sys::possible_cpus()?;
        let mut values = vec![0; cpus * size_of::<u64>()];
        let mut totals = [0u64; PRESET_SLOTS as usize];

        for (slot, total) in (0..PRESET_SLOTS).zip(totals.iter_mut()) {
            self.stats.lookup(&slot.to_ne_bytes(), &mut values)?;
            *total = values
                .as_chunks::<{ size_of::<u64>() }>()
                .0
                .iter()
                .map(|cell| u64::from_ne_bytes(*cell))
                .fold(0, u64::saturating_add);
        }
        Ok(totals)
    }

    fn read_limit_bytes(&self) -> Result<[u8; XDP_LIMITS_SIZE], XdpError> {
        let mut bytes = [0; XDP_LIMITS_SIZE];
        self.limits.lookup(&0u32.to_ne_bytes(), &mut bytes)?;
        Ok(bytes)
    }

    pub fn limits(&self) -> Result<XdpLimitValues, XdpError> {
        Ok(XdpLimitValues::from_bytes(&self.read_limit_bytes()?))
    }

    /// Returns `false` when the map already held these values.
    pub fn write_limits(&self, values: &XdpLimitValues) -> Result<bool, XdpError> {
        let current = self.read_limit_bytes()?;
        let mut wanted = current;
        values.write_into(&mut wanted);
        if wanted == current {
            return Ok(false);
        }
        self.limits.update(&0u32.to_ne_bytes(), &wanted)?;
        Ok(true)
    }

    pub fn amp_ports(&self) -> Result<Vec<u16>, XdpError> {
        let mut ports = Vec::new();
        self.amp_ports.for_each(|key, value| {
            if value.first().is_some_and(|reflector| *reflector != 0)
                && let Ok(key) = <[u8; 4]>::try_from(key)
                && let Ok(port) = u16::try_from(u32::from_ne_bytes(key))
            {
                ports.push(port);
            }
        })?;
        ports.sort_unstable();
        Ok(ports)
    }

    /// Changes only the ports that differ, and returns how many did.
    pub fn write_amp_ports(&self, ports: &[u16]) -> Result<usize, XdpError> {
        let wanted: BTreeSet<u16> = ports.iter().copied().collect();
        let current: BTreeSet<u16> = self.amp_ports()?.into_iter().collect();
        let mut changed = 0;
        for (port, reflector) in wanted
            .difference(&current)
            .map(|port| (*port, 1u8))
            .chain(current.difference(&wanted).map(|port| (*port, 0u8)))
        {
            self.amp_ports
                .update(&u32::from(port).to_ne_bytes(), &[reflector])?;
            changed += 1;
        }
        Ok(changed)
    }

    pub fn record_sync(&self, status: SyncStatus) {
        *self.sync_status.lock().expect("sync status lock") = Some(status);
    }

    #[must_use]
    pub fn sync_status(&self) -> Option<SyncStatus> {
        self.sync_status.lock().expect("sync status lock").clone()
    }

    fn cidr_map(&self, is_v4: bool) -> &Map {
        if is_v4 { &self.cidr_v4 } else { &self.cidr_v6 }
    }

    pub fn insert_network(&self, network: IpNetwork, rule: CidrRule) -> Result<(), XdpError> {
        let (is_v4, key, key_size) = cidr_key(network);
        self.cidr_map(is_v4)
            .update(&key[..key_size], &rule.to_bytes())?;
        Ok(())
    }

    /// The kernel answers with the longest match, so an enclosing prefix can stand in for `network`.
    pub fn network_rule(&self, network: IpNetwork) -> Result<Option<CidrRule>, XdpError> {
        let (is_v4, key, key_size) = cidr_key(network);
        let mut value = [0; CIDR_RULE_SIZE];
        let found = self.cidr_map(is_v4).lookup(&key[..key_size], &mut value)?;
        Ok(found.then(|| CidrRule::from_bytes(value)))
    }

    pub fn remove_network(&self, network: IpNetwork) -> Result<bool, XdpError> {
        let (is_v4, key, key_size) = cidr_key(network);
        Ok(self.cidr_map(is_v4).delete(&key[..key_size])?)
    }

    fn walk_cidr(map: &Map, entries: &mut Vec<(IpNetwork, CidrRule)>) -> Result<(), XdpError> {
        let mut key = vec![0; map.info().key_size as usize];
        let mut next = key.clone();
        let mut value = [0; CIDR_RULE_SIZE];
        let mut started = false;

        // A concurrent delete of the current key restarts the walk, which this bounds.
        for _ in 0..=map.info().max_entries {
            if !map.next_key(started.then_some(key.as_slice()), &mut next)? {
                break;
            }
            key.copy_from_slice(&next);
            started = true;
            if map.lookup(&key, &mut value)?
                && let Some(network) = network_from_key(&key)
            {
                entries.push((network, CidrRule::from_bytes(value)));
            }
        }
        Ok(())
    }

    /// Both tries, including entries the sync does not own.
    pub fn cidr_entries(&self) -> Result<Vec<(IpNetwork, CidrRule)>, XdpError> {
        let mut entries = Vec::new();
        Self::walk_cidr(&self.cidr_v4, &mut entries)?;
        Self::walk_cidr(&self.cidr_v6, &mut entries)?;
        Ok(entries)
    }

    fn read_ban(&self, ip: IpAddr) -> io::Result<Option<BanEntry>> {
        let mut value = [0; BAN_ENTRY_SIZE];
        let found = match ip {
            IpAddr::V4(ip) => self.banlist_v4.lookup(&ip.octets(), &mut value)?,
            IpAddr::V6(ip) => self.banlist_v6.lookup(&ip.octets(), &mut value)?,
        };
        Ok(found.then(|| BanEntry::from_bytes(&value)).flatten())
    }

    fn write_ban(&self, ip: IpAddr, entry: BanEntry) -> io::Result<()> {
        match ip {
            IpAddr::V4(ip) => self.banlist_v4.update(&ip.octets(), &entry.to_bytes()),
            IpAddr::V6(ip) => self.banlist_v6.update(&ip.octets(), &entry.to_bytes()),
        }
    }

    fn delete_ban(&self, ip: IpAddr) -> io::Result<bool> {
        match ip {
            IpAddr::V4(ip) => self.banlist_v4.delete(&ip.octets()),
            IpAddr::V6(ip) => self.banlist_v6.delete(&ip.octets()),
        }
    }

    /// A rule never replaces a live manual ban, which would shorten what an operator decided.
    /// Returns the expiry written, if any.
    fn store_ban(&self, request: BanRequest, now: u64) -> io::Result<Option<u64>> {
        let ip = request.ip.to_canonical();
        let duration = u64::try_from(request.duration.as_nanos()).unwrap_or(u64::MAX);
        let existing = self.read_ban(ip)?;
        if existing.is_some_and(|ban| ban.preset_id == PRESET_MANUAL && ban.is_live(now)) {
            return Ok(None);
        }

        // Zero would turn this into a permanent ban.
        let expires_at_ns = now.saturating_add(duration).max(1);
        self.write_ban(
            ip,
            BanEntry {
                expires_at_ns,
                dropped_packets: existing.map_or(0, |ban| ban.dropped_packets),
                preset_id: request.preset as u8,
                flags: BAN_FLAG_L7,
            },
        )?;
        Ok(Some(expires_at_ns))
    }

    /// Writes a ban of L7's manual list, converting its wall-clock expiry to the kernel's clock.
    /// Returns `false` when an equal ban was already there, which keeps its drop counter.
    pub fn put_stored_ban(
        &self,
        ip: IpAddr,
        expires_at_unix: Option<u64>,
        now_unix: u64,
    ) -> Result<bool, XdpError> {
        let ip = ip.to_canonical();
        let now = sys::monotonic_ns();
        let expires_at_ns = expires_at_unix.map_or(0, |expires_at| {
            let left = expires_at
                .saturating_sub(now_unix)
                .saturating_mul(1_000_000_000);
            now.saturating_add(left).max(1)
        });
        let existing = self.read_ban(ip)?;
        let unchanged = existing.is_some_and(|ban| {
            ban.flags & BAN_FLAG_STORED != 0
                && ban.preset_id == PRESET_MANUAL
                && (ban.expires_at_ns == 0) == (expires_at_ns == 0)
                && ban.expires_at_ns.abs_diff(expires_at_ns) < STORED_EXPIRY_SLACK_NS
        });
        if unchanged {
            return Ok(false);
        }

        self.write_ban(
            ip,
            BanEntry {
                expires_at_ns,
                dropped_packets: existing.map_or(0, |ban| ban.dropped_packets),
                preset_id: PRESET_MANUAL,
                flags: BAN_FLAG_STORED,
            },
        )?;
        Ok(true)
    }

    /// Every address whose ban was written by [`Self::put_stored_ban`].
    #[must_use]
    pub fn stored_ban_addresses(&self) -> Vec<IpAddr> {
        let mut stored = Vec::new();
        self.for_each_ban(|ip, entry| {
            if entry.flags & BAN_FLAG_STORED != 0 {
                stored.push(ip);
            }
        });
        stored
    }

    pub fn remove_ban(&self, ip: IpAddr) -> Result<bool, XdpError> {
        Ok(self.delete_ban(ip.to_canonical())?)
    }

    fn for_each_ban(&self, mut visit: impl FnMut(IpAddr, BanEntry)) {
        let v4 = self.banlist_v4.for_each(|key, value| {
            if let (Ok(octets), Some(entry)) =
                (<[u8; 4]>::try_from(key), BanEntry::from_bytes(value))
            {
                visit(IpAddr::V4(Ipv4Addr::from(octets)), entry);
            }
        });
        let v6 = self.banlist_v6.for_each(|key, value| {
            if let (Ok(octets), Some(entry)) =
                (<[u8; 16]>::try_from(key), BanEntry::from_bytes(value))
            {
                visit(IpAddr::V6(Ipv6Addr::from(octets)), entry);
            }
        });
        if let Err(err) = v4.and(v6) {
            warn!(%err, "Failed to read the XDP ban maps");
        }
    }

    #[must_use]
    pub fn live_bans_by_preset(&self) -> [(BanPreset, u64); 3] {
        let now = sys::monotonic_ns();
        let mut counts = BanPreset::ALL.map(|preset| (preset, 0));
        self.for_each_ban(|_, entry| {
            if let Some(preset) = preset_from_id(entry.preset_id)
                && entry.is_live(now)
                && let Some((_, count)) = counts.iter_mut().find(|(p, _)| *p == preset)
            {
                *count += 1;
            }
        });
        counts
    }

    #[must_use]
    pub fn attached_interfaces(&self) -> Vec<u32> {
        let Ok(entries) = fs::read_dir(&self.pin_dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(LINK_PIN_PREFIX)
            })
            .filter_map(|entry| sys::xdp_link_ifindex(&entry.path()).ok().flatten())
            .collect()
    }

    fn check_enforcement(&self) -> bool {
        let enforcing = self.opened_maps_are_current() && !self.attached_interfaces().is_empty();
        self.enforcing.store(enforcing, Ordering::Relaxed);
        enforcing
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

    #[must_use]
    pub fn live_ban(&self, ip: IpAddr) -> Option<BanPreset> {
        let entry = self.read_ban(ip.to_canonical()).ok().flatten()?;
        if !entry.is_live(sys::monotonic_ns()) {
            return None;
        }
        preset_from_id(entry.preset_id)
    }

    /// Wiping the pins recreates the maps, and the descriptors held here would then feed maps the
    /// running program no longer reads.
    fn opened_maps_are_current(&self) -> bool {
        Map::open(&self.pin_dir.join("xdp_banlist_v4"))
            .is_ok_and(|pinned| pinned.info().id == self.banlist_v4.info().id)
    }
}

impl BanSink for XdpMaps {
    fn ban(&self, request: BanRequest) {
        if let Err(err) = self.store_ban(request, sys::monotonic_ns()) {
            warn!(%err, ip = %request.ip, "Failed to write an XDP ban");
        }
    }

    fn ban_for_rule(&self, request: BanRequest, rule: &str) {
        let now = sys::monotonic_ns();
        match self.store_ban(request, now) {
            Ok(Some(expires_at_ns)) => {
                self.origins
                    .record(request.ip.to_canonical(), rule, expires_at_ns, now);
            }
            Ok(None) => {}
            Err(err) => warn!(%err, ip = %request.ip, "Failed to write an XDP ban"),
        }
    }
}

impl XdpControl for XdpMaps {
    fn bans(&self, limit: usize) -> BanList {
        let now = sys::monotonic_ns();
        let mut total = 0;
        let mut bans = Vec::new();
        self.for_each_ban(|ip, entry| {
            if let Some(preset) = preset_from_id(entry.preset_id)
                && entry.is_live(now)
            {
                total += 1;
                if bans.len() < limit {
                    let creator = self.origins.creator(ip, &entry);
                    bans.push(entry.record(ip, preset, now, creator));
                }
            }
        });

        let dropped_total = self.dropped_packets().unwrap_or_else(|err| {
            warn!(%err, "Failed to read the XDP drop counters");
            0
        });

        BanList {
            total,
            enforced: self.check_enforcement(),
            dropped_total,
            bans,
        }
    }

    fn status(&self) -> XdpStatus {
        let mut status = XdpStatus {
            loaded: true,
            enforced: self.check_enforcement(),
            interfaces: self
                .attached_interfaces()
                .into_iter()
                .map(sys::interface_name)
                .collect(),
            sync: self.sync_status(),
            ..XdpStatus::default()
        };
        let read = || -> Result<_, XdpError> {
            Ok((self.stat_counters()?, self.limits()?, self.amp_ports()?))
        };
        match read() {
            Ok((counters, limits, amp_ports)) => {
                status.passed = PASSED_SLOTS
                    .iter()
                    .map(|(slot, name)| PresetCount::new(name, counters[*slot as usize]))
                    .collect();
                status.dropped = DROP_SLOTS
                    .iter()
                    .map(|(slot, name)| PresetCount::new(name, counters[usize::from(*slot)]))
                    .collect();
                status.limits = Some(limits);
                status.amp_ports = Some(amp_ports);
            }
            Err(err) => status.error = Some(err.to_string()),
        }
        status
    }

    fn drops(&self) -> Option<Vec<u64>> {
        match self.stat_counters() {
            Ok(counters) => Some(
                DROP_SLOTS
                    .iter()
                    .map(|(slot, _)| counters[usize::from(*slot)])
                    .collect(),
            ),
            Err(err) => {
                warn!(%err, "Failed to read the XDP drop counters");
                None
            }
        }
    }

    fn unban(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let live = self
            .read_ban(ip)
            .ok()
            .flatten()
            .is_some_and(|entry| entry.is_live(sys::monotonic_ns()));
        match self.delete_ban(ip) {
            Ok(deleted) => deleted && live,
            Err(err) => {
                warn!(%err, %ip, "Failed to remove an XDP ban");
                false
            }
        }
    }

    fn flush_preset(&self, preset: BanPreset) -> u64 {
        let now = sys::monotonic_ns();
        let mut matching = Vec::new();
        self.for_each_ban(|ip, entry| {
            if entry.preset_id == preset as u8 {
                matching.push((ip, entry.is_live(now)));
            }
        });

        let mut removed = 0;
        for (ip, live) in matching {
            match self.delete_ban(ip) {
                Ok(deleted) => removed += u64::from(deleted && live),
                Err(err) => warn!(%err, %ip, "Failed to remove an XDP ban"),
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../ditchddos-l3/include/ditchddos_maps.h"
    ));

    fn c_define(name: &str) -> u32 {
        HEADER
            .lines()
            .filter_map(|line| line.strip_prefix("#define "))
            .filter_map(|define| define.split_once(char::is_whitespace))
            .find(|(candidate, _)| *candidate == name)
            .and_then(|(_, value)| {
                let value = value.trim();
                match value.strip_prefix("0x") {
                    Some(hex) => u32::from_str_radix(hex, 16).ok(),
                    None => value.parse().ok(),
                }
            })
            .unwrap_or_else(|| panic!("{name} is not a numeric #define"))
    }

    fn network(raw: &str) -> IpNetwork {
        raw.parse().expect("network")
    }

    #[test]
    fn identifiers_match_the_c_contract() {
        for (name, value) in [
            ("PRESET_NONE", PRESET_NONE),
            ("PRESET_DITCHDDOS", PRESET_DITCHDDOS),
            ("PRESET_RATELIMIT", PRESET_RATELIMIT),
            ("PRESET_MANUAL", PRESET_MANUAL),
            ("PRESET_GEOBLOCK", PRESET_GEOBLOCK),
            ("PRESET_MALICIOUS", PRESET_MALICIOUS),
            ("PRESET_ANTI_AMP", PRESET_ANTI_AMP),
            ("PRESET_TLS_ANOMALY", PRESET_TLS_ANOMALY),
            ("PRESET_QUIC_ANOMALY", PRESET_QUIC_ANOMALY),
            ("PRESET_SYNFLOOD", PRESET_SYNFLOOD),
            ("PRESET_ICMP", PRESET_ICMP),
            ("PRESET_FRAGMENT", PRESET_FRAGMENT),
            ("PRESET_L4_ANOMALY", PRESET_L4_ANOMALY),
            ("PRESET_BYTE_RATE", PRESET_BYTE_RATE),
            ("PRESET_MANUAL_BLOCK", PRESET_MANUAL_BLOCK),
            ("BAN_FLAG_STORED", BAN_FLAG_STORED),
            ("BAN_FLAG_L7", BAN_FLAG_L7),
            ("CIDR_ACTION_PASS", CIDR_ACTION_PASS),
            ("CIDR_ACTION_DROP", CIDR_ACTION_DROP),
        ] {
            assert_eq!(c_define(name), u32::from(value), "{name}");
        }
        assert_eq!(c_define("PRESET_SLOTS"), PRESET_SLOTS);
        assert_eq!(c_define("CIDR_SET_MANAGED"), u32::from(CIDR_SET_MANAGED));
        assert_eq!(c_define("STAT_WHITELISTED"), STAT_WHITELISTED);
        assert_eq!(c_define("STAT_MALFORMED"), STAT_MALFORMED);
        assert_eq!(c_define("STAT_NON_IP"), STAT_NON_IP);
        assert_eq!(c_define("AMP_PORT_SLOTS"), AMP_PORT_SLOTS);
    }

    #[test]
    fn struct_sizes_match_the_c_contract() {
        for (name, size) in [
            ("ban_entry", BAN_ENTRY_SIZE),
            ("cidr_rule", CIDR_RULE_SIZE),
            ("cidr_key_v4", CIDR_KEY_V4_SIZE),
            ("cidr_key_v6", CIDR_KEY_V6_SIZE),
            ("xdp_limits", XDP_LIMITS_SIZE),
        ] {
            let assertion = format!("sizeof(struct {name}) == {size},");
            assert!(HEADER.contains(&assertion), "{assertion}");
        }
    }

    #[test]
    fn limit_fields_follow_the_c_struct_in_order() {
        let body = HEADER
            .split("struct xdp_limits {")
            .nth(1)
            .and_then(|rest| rest.split("};").next())
            .expect("struct xdp_limits");
        let fields: Vec<&str> = body
            .lines()
            .filter_map(|line| line.trim().strip_prefix("__u64 "))
            .map(|field| field.trim_end_matches(';'))
            .filter(|field| !field.starts_with("reserved"))
            .collect();
        let json = serde_json::to_value(XdpLimitValues::default()).expect("json");
        let names: Vec<&str> = json
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();

        assert_eq!(fields.len(), LIMIT_FIELDS);
        let mut sorted_fields = fields.clone();
        sorted_fields.sort_unstable();
        assert_eq!(names, sorted_fields, "serde_json sorts the keys");

        let probe = XdpLimitValues::from_fields(std::array::from_fn(|index| index as u64));
        let probe = serde_json::to_value(probe).expect("json");
        for (index, field) in fields.iter().enumerate() {
            assert_eq!(probe[field], index as u64, "{field} is field {index}");
        }
    }

    #[test]
    fn writing_limits_keeps_the_spare_fields() {
        let mut bytes = [0xAB; XDP_LIMITS_SIZE];
        let values = XdpLimitValues {
            syn_pps: 500,
            v6_max_ext: 3,
            ..XdpLimitValues::default()
        };

        values.write_into(&mut bytes);

        assert_eq!(XdpLimitValues::from_bytes(&bytes), values);
        assert_eq!(
            bytes[LIMIT_FIELDS * 8..],
            [0xAB; XDP_LIMITS_SIZE - LIMIT_FIELDS * 8]
        );
    }

    #[test]
    fn the_flags_and_the_remembered_rule_name_who_banned() {
        let origins = BanOrigins::default();
        let ip: IpAddr = "192.0.2.1".parse().expect("ip");
        let entry = |flags, expires_at_ns| BanEntry {
            expires_at_ns,
            dropped_packets: 0,
            preset_id: PRESET_DITCHDDOS,
            flags,
        };
        origins.record(ip, "path-7", 500, 100);

        assert_eq!(
            origins.creator(ip, &entry(BAN_FLAG_STORED, 0)),
            BanCreator::Panel
        );
        assert_eq!(origins.creator(ip, &entry(0, 500)), BanCreator::Cli);
        assert_eq!(
            origins.creator(ip, &entry(BAN_FLAG_L7, 500)),
            BanCreator::Rule {
                rule: "path-7".to_string()
            }
        );
        assert_eq!(
            origins.creator(ip, &entry(BAN_FLAG_L7, 900)),
            BanCreator::L7,
            "a later ban of the address"
        );
    }

    #[test]
    fn remembered_rules_stay_bounded() {
        let origins = BanOrigins::default();
        for index in 0..MAX_BAN_ORIGINS as u32 + 10 {
            origins.record(IpAddr::V4(Ipv4Addr::from(index)), "r", 0, 1);
        }

        assert_eq!(origins.entries.len(), MAX_BAN_ORIGINS);
    }

    #[test]
    fn every_preset_switch_has_its_own_cell() {
        let cells = preset_cells(&XdpConfig::default());
        let mut ids: Vec<u8> = cells.iter().map(|(id, _)| *id).collect();
        ids.sort_unstable();
        ids.dedup();

        assert_eq!(ids.len(), cells.len());
        assert!(ids.iter().all(|id| u32::from(*id) < PRESET_SLOTS));
    }

    #[test]
    fn preset_switches_reach_the_matching_cell() {
        let config = XdpConfig {
            preset_ditchddos: false,
            preset_ratelimit: false,
            preset_geoblock: true,
            preset_malicious: false,
            preset_anti_amp: false,
            preset_tls_anomaly: false,
            preset_quic_anomaly: false,
            preset_synflood: false,
            preset_icmp: false,
            preset_fragment: false,
            preset_l4_anomaly: false,
            preset_byte_rate: false,
            ..XdpConfig::default()
        };

        let enabled: Vec<u8> = preset_cells(&config)
            .iter()
            .filter(|(_, enabled)| *enabled)
            .map(|(id, _)| *id)
            .collect();

        assert_eq!(
            enabled,
            [PRESET_MANUAL_BLOCK, PRESET_GEOBLOCK],
            "manual blocks have no switch"
        );
    }

    #[test]
    fn a_ban_entry_is_laid_out_like_the_c_struct() {
        let entry = BanEntry {
            expires_at_ns: 0x0102_0304_0506_0708,
            dropped_packets: 0x1112_1314_1516_1718,
            preset_id: PRESET_RATELIMIT,
            flags: BAN_FLAG_STORED,
        };

        let bytes = entry.to_bytes();

        assert_eq!(bytes[..8], entry.expires_at_ns.to_ne_bytes());
        assert_eq!(bytes[8..16], entry.dropped_packets.to_ne_bytes());
        assert_eq!(bytes[16], PRESET_RATELIMIT);
        assert_eq!(bytes[17], BAN_FLAG_STORED);
        assert_eq!(bytes[18..], [0; 6]);
        assert_eq!(BanEntry::from_bytes(&bytes), Some(entry));
    }

    #[test]
    fn a_cidr_rule_is_laid_out_like_the_c_struct() {
        let rule = CidrRule::drop(PRESET_GEOBLOCK, 0x0102);

        let bytes = rule.to_bytes();

        assert_eq!(bytes[0], CIDR_ACTION_DROP);
        assert_eq!(bytes[1], PRESET_GEOBLOCK);
        assert_eq!(bytes[2..], 0x0102u16.to_ne_bytes());
        assert_eq!(CidrRule::from_bytes(bytes), rule);
    }

    #[test]
    fn a_v4_key_holds_the_prefix_then_the_address_in_network_order() {
        let (is_v4, key, size) = cidr_key(network("203.0.113.0/24"));

        assert!(is_v4);
        assert_eq!(size, CIDR_KEY_V4_SIZE);
        assert_eq!(key[..4], 24u32.to_ne_bytes());
        assert_eq!(key[4..8], [203, 0, 113, 0]);
    }

    #[test]
    fn a_v6_key_holds_the_prefix_then_the_address_in_network_order() {
        let (is_v4, key, size) = cidr_key(network("2001:db8::/32"));

        assert!(!is_v4);
        assert_eq!(size, CIDR_KEY_V6_SIZE);
        assert_eq!(key[..4], 32u32.to_ne_bytes());
        assert_eq!(key[4..8], [0x20, 0x01, 0x0d, 0xb8]);
        assert_eq!(key[8..], [0; 12]);
    }

    #[test]
    fn a_key_decodes_back_into_its_network() {
        for raw in [
            "203.0.113.0/24",
            "2001:db8::/32",
            "0.0.0.0/0",
            "192.0.2.1/32",
        ] {
            let (_, key, size) = cidr_key(network(raw));
            assert_eq!(network_from_key(&key[..size]), Some(network(raw)), "{raw}");
        }
    }

    #[test]
    fn a_key_with_an_impossible_prefix_is_ignored() {
        let (_, mut key, size) = cidr_key(network("203.0.113.0/24"));
        key[..4].copy_from_slice(&33u32.to_ne_bytes());

        assert_eq!(network_from_key(&key[..size]), None);
    }

    #[test]
    fn zero_means_permanent_rather_than_expired() {
        let permanent = BanEntry {
            expires_at_ns: 0,
            dropped_packets: 0,
            preset_id: PRESET_MANUAL,
            flags: 0,
        };

        assert!(permanent.is_live(u64::MAX));
        assert_eq!(permanent.remaining_secs(u64::MAX), None);
    }

    #[test]
    fn a_ban_expires_at_its_deadline() {
        let entry = BanEntry {
            expires_at_ns: 5_000_000_000,
            dropped_packets: 0,
            preset_id: PRESET_DITCHDDOS,
            flags: 0,
        };

        assert!(entry.is_live(4_999_999_999));
        assert!(!entry.is_live(5_000_000_000));
        assert_eq!(entry.remaining_secs(2_000_000_000), Some(3));
    }

    #[test]
    fn only_ban_presets_are_listed() {
        assert_eq!(preset_from_id(PRESET_MANUAL), Some(BanPreset::Manual));
        assert_eq!(preset_from_id(PRESET_NONE), None);
        assert_eq!(preset_from_id(PRESET_GEOBLOCK), None);
    }
}
