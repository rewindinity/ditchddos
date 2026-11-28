use super::sys::{
    self, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_ARRAY_OF_MAPS, BPF_MAP_TYPE_LPM_TRIE,
    BPF_MAP_TYPE_LRU_HASH, BPF_MAP_TYPE_PERCPU_ARRAY, Map,
};
use super::{
    BAN_SUMMARY_TTL, BanCreator, BanList, BanRecord, BanSummary, PresetCount, QuicXdpStatus,
    SynProxyStatus, SyncStatus, TOP_DROPPERS, XdpControl, XdpGuardValues, XdpLimitValues,
    XdpStatus,
};
use crate::config::XdpConfig;
use crate::waf::{BanPreset, BanRequest, BanSink};
use dashmap::DashMap;
use ip_network::{IpNetwork, Ipv4Network, Ipv6Network};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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
pub const PRESET_ASN: u8 = 21;
pub const PRESET_SYNPROXY: u8 = 22;
pub const PRESET_FIREWALL: u8 = 23;
pub const PRESET_PROTOCOL: u8 = 24;
pub const PRESET_SLOTS: u32 = 32;

pub const BAN_FLAG_STORED: u8 = 0x1;
pub const BAN_FLAG_L7: u8 = 0x2;
pub const BAN_FLAG_PREFIX: u8 = 0x4;
pub const BAN_FLAG_AUTO: u8 = 0x8;

pub const CIDR_ACTION_PASS: u8 = 0;
pub const CIDR_ACTION_DROP: u8 = 1;
pub const CIDR_ACTION_TRUST: u8 = 2;
pub const CIDR_SET_MANAGED: u16 = 0x8000;
pub const CIDR_SET_LOCAL: u16 = 0x7fff;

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
pub const DROP_SLOTS: [(u8, &str); 19] = [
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
    (PRESET_ASN, "asn"),
    (PRESET_SYNPROXY, "synproxy"),
    (PRESET_FIREWALL, "firewall"),
    (PRESET_PROTOCOL, "protocol"),
];

const BAN_ENTRY_SIZE: usize = 24;
const XDP_LIMITS_SIZE: usize = 128;
/// `xdp_limits.v6_prefix_bans_only`, after the fields of [`XdpLimitValues`].
const PREFIX_BANS_ONLY_OFFSET: usize = 14 * 8;
/// `xdp_limits.icmp_echo_total_pps`, after the flag.
const ICMP_ECHO_TOTAL_OFFSET: usize = 15 * 8;
/// How often the IPv6 ban map is walked to vouch that it holds prefix bans only.
const PREFIX_VOUCH_INTERVAL: Duration = Duration::from_secs(60);
const LIMIT_FIELDS: usize = 14;
const GUARD_SIZE: usize = 64;
const GUARD_FIELDS: usize = 5;
/// Gained after 7.12. Without it the filter neither meters packets per source nor bans by itself.
pub const GUARD_MAP: &str = "xdp_source_guard";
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
const ATTACH_NATIVE: &str = "native";
/// The driver has no XDP support, so the program runs on packets the kernel already buffered.
pub const ATTACH_GENERIC: &str = "generic";
const SYNPROXY_CONFIG_SIZE: usize = 128;
const QUIC_CONFIG_SIZE: usize = 128;
const SIPHASH_KEY_SIZE: usize = 16;
const BUCKET_KEY_SIZE: usize = 16;
const PORT_SLOTS: u32 = 65_536;

/// What the filter's 64-bit refill arithmetic holds; see `LIMIT_MAX_*` in the header.
pub(super) const LIMIT_MAX_RATE_BYTES: u64 = 10_000_000_000;
pub(super) const LIMIT_MAX_PPS: u64 = 10_000_000;
pub(super) const LIMIT_MAX_BURST: u64 = 1 << 50;
const QUIC_PORTS: usize = 8;
pub const SYNPROXY_STAT_SLOTS: usize = 16;
/// Two cookie periods and slack, as `SYNPROXY_ACK_GRACE_NS` in `ditchddos_maps.h`.
const SYNPROXY_ACK_GRACE_NS: u64 = 130_000_000_000;

/// Maps of the IPv4 trie hint, which an older `ditchddos-l3` object lacks.
pub const CIDR_HINT_MAPS: [&str; 2] = ["xdp_cidr_v4_hint", "xdp_cidr_hint_state"];
const CIDR_V4_HINT_WORDS: u32 = 1 << 18;
/// The IPv6 hint, which an object from before it lacks while it has the IPv4 one.
const CIDR_V6_HINT_MAP: &str = "xdp_cidr_v6_hint";
const CIDR_V6_HINT_WORDS: u32 = 1 << 18;
const HINT_STATE_SIZE: usize = 32;
/// How long the filter trusts the hint after the last renewal, so that it falls back to the trie
/// soon after this process stops vouching for the bits.
const CIDR_HINT_LEASE: Duration = Duration::from_secs(10);
const CIDR_WALK_ATTEMPTS: usize = 3;
/// The kernel's own "not supported", which bpf() can return as is.
const KERNEL_ENOTSUPP: i32 = 524;
/// How long a ban check trusts the L3 whitelist it was last told of.
const L3_WHITELIST_FRESH: Duration = Duration::from_secs(60);

/// Maps that `ditchddos-l3` gained in 7.1 and 7.2. An object from before has none of them.
pub const PROXY_MAPS: [&str; 7] = [
    "xdp_synproxy_config",
    "xdp_synproxy_keys",
    "xdp_synproxy_ports",
    "xdp_synproxy_stats",
    "xdp_syn_validated",
    "xdp_quic_config",
    "xdp_quic_keys",
];

pub const SYNPROXY_OFF: u32 = 0;
pub const SYNPROXY_ON: u32 = 1;
pub const SYNPROXY_AUTO: u32 = 2;

/// Cells of `xdp_synproxy_stats`.
pub const SYNPROXY_STAT_SYN: usize = 0;
pub const SYNPROXY_STAT_SYNACK_SENT: usize = 1;
pub const SYNPROXY_STAT_BUDGET_DROP: usize = 2;
pub const SYNPROXY_STAT_EGRESS_DROP: usize = 3;
pub const SYNPROXY_STAT_COOKIE_OK: usize = 4;
pub const SYNPROXY_STAT_COOKIE_BAD: usize = 5;
pub const SYNPROXY_STAT_VALIDATED_PASS: usize = 6;
pub const SYNPROXY_STAT_ASSIGN_FAILED: usize = 7;
pub const SYNPROXY_STAT_SHAPE_DROP: usize = 8;
pub const SYNPROXY_STAT_VALIDATED_CAPPED: usize = 9;

/// `struct xdp_synproxy_config` without its spare fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SynProxyCell {
    pub mode: u32,
    pub active: bool,
    pub key_slot: u32,
    /// Written by `ditchddos-xdp attach`: the kernel has the kfunc and TC ingress is attached.
    pub handshake_ready: bool,
    pub ack_until_ns: u64,
    pub validated_ttl_secs: u64,
    pub synack_max_pps: u64,
    pub synack_burst: u64,
    pub rcv_wscale: u32,
    pub features: u32,
    /// `0` stands for the built-in cap in XDP, never for none.
    pub validated_syn_pps: u64,
    pub validated_syn_burst: u64,
}

impl SynProxyCell {
    fn read_u32(bytes: &[u8; SYNPROXY_CONFIG_SIZE], at: usize) -> u32 {
        u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
    }

    fn read_u64(bytes: &[u8; SYNPROXY_CONFIG_SIZE], at: usize) -> u64 {
        u64::from_ne_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
    }

    fn from_bytes(bytes: &[u8; SYNPROXY_CONFIG_SIZE]) -> Self {
        Self {
            mode: Self::read_u32(bytes, 0),
            active: Self::read_u32(bytes, 4) != 0,
            key_slot: Self::read_u32(bytes, 8),
            handshake_ready: Self::read_u32(bytes, 12) != 0,
            ack_until_ns: Self::read_u64(bytes, 16),
            validated_ttl_secs: Self::read_u64(bytes, 24),
            synack_max_pps: Self::read_u64(bytes, 32),
            synack_burst: Self::read_u64(bytes, 40),
            rcv_wscale: Self::read_u32(bytes, 48),
            features: Self::read_u32(bytes, 52),
            validated_syn_pps: Self::read_u64(bytes, 56),
            validated_syn_burst: Self::read_u64(bytes, 64),
        }
    }

    /// Leaves the spare fields as they were.
    fn write_into(&self, bytes: &mut [u8; SYNPROXY_CONFIG_SIZE]) {
        bytes[0..4].copy_from_slice(&self.mode.to_ne_bytes());
        bytes[4..8].copy_from_slice(&u32::from(self.active).to_ne_bytes());
        bytes[8..12].copy_from_slice(&self.key_slot.to_ne_bytes());
        bytes[12..16].copy_from_slice(&u32::from(self.handshake_ready).to_ne_bytes());
        bytes[16..24].copy_from_slice(&self.ack_until_ns.to_ne_bytes());
        bytes[24..32].copy_from_slice(&self.validated_ttl_secs.to_ne_bytes());
        bytes[32..40].copy_from_slice(&self.synack_max_pps.to_ne_bytes());
        bytes[40..48].copy_from_slice(&self.synack_burst.to_ne_bytes());
        bytes[48..52].copy_from_slice(&self.rcv_wscale.to_ne_bytes());
        bytes[52..56].copy_from_slice(&self.features.to_ne_bytes());
        bytes[56..64].copy_from_slice(&self.validated_syn_pps.to_ne_bytes());
        bytes[64..72].copy_from_slice(&self.validated_syn_burst.to_ne_bytes());
    }
}

/// `struct xdp_quic_config` without its spare fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuicCell {
    pub enabled: bool,
    pub ports: [u16; QUIC_PORTS],
    pub initial_pps: u64,
    pub initial_burst: u64,
    pub unknown_version_pps: u64,
    pub unknown_version_burst: u64,
    /// `0` stands for the built-in cap in XDP, never for none.
    pub cid_pps: u64,
    pub cid_burst: u64,
}

impl QuicCell {
    fn from_bytes(bytes: &[u8; QUIC_CONFIG_SIZE]) -> Self {
        let u64_at = |at: usize| u64::from_ne_bytes(bytes[at..at + 8].try_into().expect("8"));
        let mut ports = [0; QUIC_PORTS];
        for (index, port) in ports.iter_mut().enumerate() {
            let at = 8 + index * 2;
            *port = u16::from_ne_bytes([bytes[at], bytes[at + 1]]);
        }
        Self {
            enabled: u32::from_ne_bytes(bytes[0..4].try_into().expect("4")) != 0,
            ports,
            initial_pps: u64_at(24),
            initial_burst: u64_at(32),
            unknown_version_pps: u64_at(40),
            unknown_version_burst: u64_at(48),
            cid_pps: u64_at(56),
            cid_burst: u64_at(64),
        }
    }

    fn write_into(&self, bytes: &mut [u8; QUIC_CONFIG_SIZE]) {
        bytes[0..4].copy_from_slice(&u32::from(self.enabled).to_ne_bytes());
        for (index, port) in self.ports.iter().enumerate() {
            let at = 8 + index * 2;
            bytes[at..at + 2].copy_from_slice(&port.to_ne_bytes());
        }
        for (at, value) in [
            (24, self.initial_pps),
            (32, self.initial_burst),
            (40, self.unknown_version_pps),
            (48, self.unknown_version_burst),
            (56, self.cid_pps),
            (64, self.cid_burst),
        ] {
            bytes[at..at + 8].copy_from_slice(&value.to_ne_bytes());
        }
    }
}

/// A SipHash key as the maps store it. All zero means the slot is empty.
pub type SipKey = (u64, u64);

fn key_bytes(key: SipKey) -> [u8; SIPHASH_KEY_SIZE] {
    let mut bytes = [0; SIPHASH_KEY_SIZE];
    bytes[..8].copy_from_slice(&key.0.to_ne_bytes());
    bytes[8..].copy_from_slice(&key.1.to_ne_bytes());
    bytes
}

fn key_from_bytes(bytes: &[u8; SIPHASH_KEY_SIZE]) -> SipKey {
    (
        u64::from_ne_bytes(bytes[..8].try_into().expect("8")),
        u64::from_ne_bytes(bytes[8..].try_into().expect("8")),
    )
}

#[derive(Debug)]
struct ProxyMaps {
    synproxy_config: Map,
    synproxy_keys: Map,
    synproxy_ports: Map,
    synproxy_stats: Map,
    syn_validated: Map,
    /// `None` before IPv4 validations got a table of their own.
    syn_validated_v4: Option<Map>,
    quic_config: Map,
    quic_keys: Map,
}

/// One bit per IPv4 /24, and per /27 of IPv6 2000::/3, that holds any trie entry, which lets the
/// filter skip the trie for every other source. Bits are set around each insert here and by
/// `ditchddos-xdp`, and the filter trusts them only while the lease in `xdp_cidr_hint_state` runs,
/// which only this process extends.
#[derive(Debug)]
struct CidrHint {
    words: sys::MappedWords,
    words_v6: Option<sys::MappedWords>,
    state: Map,
    /// Whether the bits were rebuilt from the trie. Held across a rebuild, so that the lease is
    /// never extended over half-built bits.
    built: Mutex<bool>,
}

impl CidrHint {
    /// `None` leaves the lease at zero, and the filter on the trie alone.
    fn open(pin_dir: &Path) -> Option<Self> {
        if !CIDR_HINT_MAPS
            .iter()
            .all(|name| pin_dir.join(name).exists())
        {
            return None;
        }
        let array = |name, value_size, min_entries| Expected {
            name,
            map_type: BPF_MAP_TYPE_ARRAY,
            key_size: 4,
            value_size,
            min_entries,
        };
        let open = || -> Result<Self, XdpError> {
            let bits = open_checked(pin_dir, &array(CIDR_HINT_MAPS[0], 8, CIDR_V4_HINT_WORDS))?;
            let words_v6 = if pin_dir.join(CIDR_V6_HINT_MAP).exists() {
                let bits = open_checked(pin_dir, &array(CIDR_V6_HINT_MAP, 8, CIDR_V6_HINT_WORDS))?;
                Some(bits.map_words()?)
            } else {
                None
            };
            Ok(Self {
                words: bits.map_words()?,
                words_v6,
                state: open_checked(pin_dir, &array(CIDR_HINT_MAPS[1], HINT_STATE_SIZE, 1))?,
                built: Mutex::new(false),
            })
        };
        open()
            .inspect_err(|err| warn!(%err, "Not using the XDP CIDR hint"))
            .ok()
    }

    fn mark(&self, network: IpNetwork) {
        let (words, covered) = match network {
            IpNetwork::V4(network) => (self.words.words(), slash24s(network)),
            IpNetwork::V6(network) => match &self.words_v6 {
                Some(words) => (words.words(), slash27s(network)),
                None => return,
            },
        };
        if covered.is_empty() {
            return;
        }
        let mut bit = covered.start;
        while bit < covered.end {
            let Some(word) = words.get((bit >> 6) as usize) else {
                return;
            };
            if bit & 63 == 0 && covered.end - bit >= 64 {
                word.fetch_or(u64::MAX, Ordering::SeqCst);
                bit += 64;
            } else {
                word.fetch_or(1 << (bit & 63), Ordering::SeqCst);
                bit += 1;
            }
        }
    }

    fn copy(words: &sys::MappedWords) -> Vec<u64> {
        words
            .words()
            .iter()
            .map(|word| word.load(Ordering::SeqCst))
            .collect()
    }

    /// The v6 lease stays 0 without the v6 map, so a hint created zeroed by a later attach is
    /// not trusted until a process that fills it renews.
    fn write_lease(&self, valid_until_ns: u64) -> io::Result<()> {
        let mut state = [0; HINT_STATE_SIZE];
        state[..8].copy_from_slice(&valid_until_ns.to_ne_bytes());
        if self.words_v6.is_some() {
            state[8..16].copy_from_slice(&valid_until_ns.to_ne_bytes());
        }
        self.state.update(&0u32.to_ne_bytes(), &state)
    }
}

impl ProxyMaps {
    fn open(pin_dir: &Path) -> Result<Option<Self>, XdpError> {
        if !PROXY_MAPS.iter().all(|name| pin_dir.join(name).exists()) {
            return Ok(None);
        }
        let array = |name, value_size, min_entries| Expected {
            name,
            map_type: BPF_MAP_TYPE_ARRAY,
            key_size: 4,
            value_size,
            min_entries,
        };
        Ok(Some(Self {
            synproxy_config: open_checked(
                pin_dir,
                &array("xdp_synproxy_config", SYNPROXY_CONFIG_SIZE, 1),
            )?,
            synproxy_keys: open_checked(pin_dir, &array("xdp_synproxy_keys", SIPHASH_KEY_SIZE, 2))?,
            synproxy_ports: open_checked(pin_dir, &array("xdp_synproxy_ports", 1, PORT_SLOTS))?,
            synproxy_stats: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_synproxy_stats",
                    map_type: BPF_MAP_TYPE_PERCPU_ARRAY,
                    key_size: 4,
                    value_size: 8,
                    min_entries: SYNPROXY_STAT_SLOTS as u32,
                },
            )?,
            syn_validated: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_syn_validated",
                    map_type: BPF_MAP_TYPE_LRU_HASH,
                    key_size: BUCKET_KEY_SIZE,
                    value_size: 8,
                    min_entries: 1,
                },
            )?,
            syn_validated_v4: open_if_pinned(
                pin_dir,
                &Expected {
                    name: "xdp_syn_validated_v4",
                    map_type: BPF_MAP_TYPE_LRU_HASH,
                    key_size: BUCKET_KEY_SIZE,
                    value_size: 8,
                    min_entries: 1,
                },
            )?,
            quic_config: open_checked(pin_dir, &array("xdp_quic_config", QUIC_CONFIG_SIZE, 1))?,
            quic_keys: open_checked(pin_dir, &array("xdp_quic_keys", SIPHASH_KEY_SIZE, 2))?,
        }))
    }
}

/// The two tries of one family. The filter reads the one that `active` points at, so a set can be
/// built in the other and switched in whole.
#[derive(Debug)]
struct CidrTries {
    first: Map,
    /// `None` when the loaded `ditchddos-l3` predates the pair, which leaves only `first`.
    pair: Option<CidrPair>,
}

#[derive(Debug)]
struct CidrPair {
    alt: Map,
    active: Map,
}

impl CidrTries {
    fn open(pin_dir: &Path, name: &'static str, key_size: usize) -> Result<Self, XdpError> {
        let trie = |name| Expected {
            name,
            map_type: BPF_MAP_TYPE_LPM_TRIE,
            key_size,
            value_size: CIDR_RULE_SIZE,
            min_entries: 1,
        };
        let (alt, active) = match name {
            "xdp_cidr_v4" => ("xdp_cidr_v4_alt", "xdp_cidr_v4_active"),
            _ => ("xdp_cidr_v6_alt", "xdp_cidr_v6_active"),
        };
        let paired = pin_dir.join(alt).exists() && pin_dir.join(active).exists();
        Ok(Self {
            first: open_checked(pin_dir, &trie(name))?,
            pair: if paired {
                Some(CidrPair {
                    alt: open_checked(pin_dir, &trie(alt))?,
                    active: open_checked(
                        pin_dir,
                        &Expected {
                            name: active,
                            map_type: BPF_MAP_TYPE_ARRAY_OF_MAPS,
                            key_size: 4,
                            value_size: 4,
                            min_entries: 1,
                        },
                    )?,
                })
            } else {
                None
            },
        })
    }

    fn trie(&self, alt: bool) -> &Map {
        match &self.pair {
            Some(pair) if alt => &pair.alt,
            _ => &self.first,
        }
    }

    /// Whether the filter reads the second trie. Read from user space, the cell holds a map id.
    fn alt_in_use(&self) -> io::Result<bool> {
        let Some(pair) = &self.pair else {
            return Ok(false);
        };
        let mut id = [0; 4];
        if !pair.active.lookup(&0u32.to_ne_bytes(), &mut id)? {
            return Err(io::Error::other("the trie in use is not set"));
        }
        let id = u32::from_ne_bytes(id);
        if id == self.first.info().id {
            Ok(false)
        } else if id == pair.alt.info().id {
            Ok(true)
        } else {
            Err(io::Error::other(
                "the trie in use is not one of the pinned pair",
            ))
        }
    }

    fn in_use(&self) -> io::Result<&Map> {
        Ok(self.trie(self.alt_in_use()?))
    }

    fn switch_to(&self, alt: bool) -> io::Result<()> {
        match &self.pair {
            Some(pair) => pair.active.point_at(self.trie(alt)),
            None => Ok(()),
        }
    }
}

fn empty_trie(map: &Map) -> io::Result<()> {
    let mut key = vec![0; map.info().key_size as usize];
    while map.next_key(None, &mut key)? {
        map.delete(&key)?;
    }
    Ok(())
}

/// Exclusive use of the tries, shared with `ditchddos-xdp` through a lock on the pin directory:
/// a write made after another process switched tries would land in the one the filter left.
#[derive(Debug)]
pub struct CidrWriter<'a> {
    maps: &'a XdpMaps,
    /// Per family, IPv4 first: whether writes go to the second trie.
    alt: [bool; 2],
    staged: bool,
    _lock: sys::DirLock,
}

impl CidrWriter<'_> {
    fn tries(&self, is_v4: bool) -> &CidrTries {
        if is_v4 {
            &self.maps.cidr_v4
        } else {
            &self.maps.cidr_v6
        }
    }

    fn target(&self, is_v4: bool) -> &Map {
        self.tries(is_v4).trie(self.alt[usize::from(!is_v4)])
    }

    pub fn insert(&self, network: IpNetwork, rule: CidrRule) -> Result<(), XdpError> {
        let (is_v4, key, key_size) = cidr_key(network);
        let hinted = self.maps.cidr_hint.as_ref().map(|hint| (hint, network));
        // Again after the insert: a rebuild may have cleared the bits in between.
        if let Some((hint, network)) = hinted {
            hint.mark(network);
        }
        let written = self
            .target(is_v4)
            .update(&key[..key_size], &rule.to_bytes());
        if let Some((hint, network)) = hinted {
            hint.mark(network);
        }
        Ok(written?)
    }

    pub fn remove(&self, network: IpNetwork) -> Result<bool, XdpError> {
        let (is_v4, key, key_size) = cidr_key(network);
        Ok(self.target(is_v4).delete(&key[..key_size])?)
    }

    /// Both tries the filter reads, including entries the sync does not own.
    pub fn entries(&self) -> Result<Vec<(IpNetwork, CidrRule)>, XdpError> {
        let mut entries = Vec::new();
        for tries in [&self.maps.cidr_v4, &self.maps.cidr_v6] {
            XdpMaps::walk_cidr(tries.in_use()?, |network, rule| {
                entries.push((network, rule));
            })?;
        }
        Ok(entries)
    }

    #[must_use]
    pub fn can_replace(&self) -> bool {
        self.maps.cidr_v4.pair.is_some() && self.maps.cidr_v6.pair.is_some()
    }

    /// Sends the writes that follow to the idle tries, emptied first, until [`Self::switch`].
    pub fn stage(&mut self) -> Result<(), XdpError> {
        for (family, tries) in [&self.maps.cidr_v4, &self.maps.cidr_v6]
            .into_iter()
            .enumerate()
        {
            let idle = !tries.alt_in_use()?;
            empty_trie(tries.trie(idle))?;
            self.alt[family] = idle;
        }
        self.staged = true;
        Ok(())
    }

    /// Makes the filter read the staged tries. Each family changes in one step, and what the
    /// tries held before is freed after.
    pub fn switch(&mut self) -> Result<(), XdpError> {
        if !self.staged {
            return Ok(());
        }
        for (family, tries) in [&self.maps.cidr_v4, &self.maps.cidr_v6]
            .into_iter()
            .enumerate()
        {
            tries.switch_to(self.alt[family])?;
        }
        self.staged = false;
        self.empty_idle();
        Ok(())
    }

    fn empty_idle(&self) {
        for tries in [&self.maps.cidr_v4, &self.maps.cidr_v6] {
            let emptied = tries
                .alt_in_use()
                .and_then(|alt| empty_trie(tries.trie(!alt)));
            if let Err(err) = emptied {
                warn!(%err, "Failed to empty the idle XDP trie, which holds memory until the next sync");
            }
        }
    }
}

impl Drop for CidrWriter<'_> {
    fn drop(&mut self) {
        if self.staged {
            self.empty_idle();
        }
    }
}

/// The /24s that `network` touches, as bit numbers of the hint.
fn slash24s(network: Ipv4Network) -> std::ops::Range<u32> {
    let prefix = u32::from(network.netmask());
    let count = if prefix >= 24 {
        1
    } else {
        1u32 << (24 - prefix)
    };
    let first = (u32::from(network.network_address()) >> 8) & !(count - 1);
    first..first + count
}

/// The bits of both hints, taken before a sync reads the tries.
#[derive(Debug)]
pub struct HintSnapshot {
    v4: Vec<u64>,
    v6: Option<Vec<u64>>,
}

fn set_bits(words: &mut [u64], covered: std::ops::Range<u32>) {
    for bit in covered {
        if let Some(word) = words.get_mut((bit >> 6) as usize) {
            *word |= 1 << (bit & 63);
        }
    }
}

/// Clears what `computed` lacks of what `before` held, and keeps every bit set since, which a
/// concurrent insert outside this process set before writing its prefix.
fn settle_words(live: &[AtomicU64], before: &[u64], computed: &[u64]) {
    for ((word, before), computed) in live.iter().zip(before).zip(computed) {
        let mut current = word.load(Ordering::SeqCst);
        loop {
            let wanted = computed | (current & !before);
            if wanted == current {
                break;
            }
            match word.compare_exchange(current, wanted, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => break,
                Err(seen) => current = seen,
            }
        }
    }
}

/// The /27s of 2000::/3 that `network` touches, as bit numbers of the IPv6 hint. Other sources
/// always go to the trie, so a prefix outside that space needs no bit.
fn slash27s(network: Ipv6Network) -> std::ops::Range<u32> {
    let prefix = u32::from(network.netmask());
    let top = (u128::from(network.network_address()) >> 96) as u32;
    if prefix < 3 {
        let covers = prefix == 0 || top >> (32 - prefix) == 0x2000_0000 >> (32 - prefix);
        return if covers { 0..1 << 24 } else { 0..0 };
    }
    if top >> 29 != 1 {
        return 0..0;
    }
    let count = if prefix >= 27 {
        1
    } else {
        1u32 << (27 - prefix)
    };
    let first = ((top >> 5) & 0xff_ffff) & !(count - 1);
    first..first + count
}

fn lease_ns() -> u64 {
    u64::try_from(CIDR_HINT_LEASE.as_nanos()).unwrap_or(u64::MAX)
}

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
    /// With [`BAN_FLAG_PREFIX`], the IPv6 key is a network this long.
    pub prefixlen: u8,
    /// With [`BAN_FLAG_AUTO`], the preset whose limit the source kept going over.
    pub cause: u8,
}

impl BanEntry {
    fn to_bytes(self) -> [u8; BAN_ENTRY_SIZE] {
        let mut bytes = [0; BAN_ENTRY_SIZE];
        bytes[..8].copy_from_slice(&self.expires_at_ns.to_ne_bytes());
        bytes[8..16].copy_from_slice(&self.dropped_packets.to_ne_bytes());
        bytes[16] = self.preset_id;
        bytes[17] = self.flags;
        bytes[18] = self.prefixlen;
        bytes[19] = self.cause;
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            expires_at_ns: u64::from_ne_bytes(bytes.get(..8)?.try_into().ok()?),
            dropped_packets: u64::from_ne_bytes(bytes.get(8..16)?.try_into().ok()?),
            preset_id: *bytes.get(16)?,
            flags: *bytes.get(17)?,
            prefixlen: *bytes.get(18)?,
            cause: *bytes.get(19)?,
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
            prefix_len: (self.flags & BAN_FLAG_PREFIX != 0).then_some(self.prefixlen),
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
            self.v6_ban_prefix,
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
            v6_ban_prefix: fields[13],
            icmp_echo_total_pps: 0,
        }
    }

    /// Leaves `v6_prefix_bans_only` as it was.
    fn write_into(&self, bytes: &mut [u8; XDP_LIMITS_SIZE]) {
        for (cell, value) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(self.fields()) {
            *cell = value.to_ne_bytes();
        }
        bytes[ICMP_ECHO_TOTAL_OFFSET..ICMP_ECHO_TOTAL_OFFSET + 8]
            .copy_from_slice(&self.icmp_echo_total_pps.to_ne_bytes());
    }

    fn from_bytes(bytes: &[u8; XDP_LIMITS_SIZE]) -> Self {
        let mut fields = [0; LIMIT_FIELDS];
        for (field, cell) in fields.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *field = u64::from_ne_bytes(*cell);
        }
        let mut echo = [0; 8];
        echo.copy_from_slice(&bytes[ICMP_ECHO_TOTAL_OFFSET..ICMP_ECHO_TOTAL_OFFSET + 8]);
        Self {
            icmp_echo_total_pps: u64::from_ne_bytes(echo),
            ..Self::from_fields(fields)
        }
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
        if entry.flags & BAN_FLAG_AUTO != 0 {
            return BanCreator::Xdp {
                cause: drop_slot_name(entry.cause).to_string(),
            };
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

const MAX_L7_BAN_KEYS: usize = 1 << 18;
/// Every ban of an IPv6 address or of its client prefix lies inside the address's `/32`.
const L7_BAN_KEY_V6_PREFIX: u8 = 32;

/// Where the bans this process writes may be, so that a client behind a proxy, which XDP never
/// sees, costs a map lookup only when it may be banned. Until it is seeded from the maps, and once
/// it overflows, every lookup goes to the maps, until a walk of the maps fits again. Bans another
/// process writes, such as the CLI's, are learned at the next reseed, every
/// [`super::L7_BAN_RESEED`] or with a ban summary walk.
#[derive(Debug, Default)]
struct L7BanKeys {
    entries: DashMap<IpAddr, u64>,
    len: AtomicUsize,
    seeded: AtomicBool,
    /// Overflowed while this differs from `cleared_at`: a count, so that an overflow during a
    /// walk is never lost to that walk's clearing.
    overflows: AtomicU64,
    cleared_at: AtomicU64,
    last_sweep_ns: AtomicU64,
}

impl L7BanKeys {
    fn key(ip: IpAddr) -> IpAddr {
        match ip.to_canonical() {
            IpAddr::V6(v6) => IpAddr::V6(crate::net::mask_v6(v6, L7_BAN_KEY_V6_PREFIX)),
            v4 => v4,
        }
    }

    fn record(&self, ban_key: IpAddr, prefixlen: u8, expires_at_ns: u64, now_ns: u64) {
        if ban_key.is_ipv6() && prefixlen != 0 && prefixlen < L7_BAN_KEY_V6_PREFIX {
            self.overflows.fetch_add(1, Ordering::AcqRel);
            return;
        }
        let key = Self::key(ban_key);
        let longer = |current: &mut u64| {
            if *current != 0 && (expires_at_ns == 0 || expires_at_ns > *current) {
                *current = expires_at_ns;
            }
        };
        if let Some(mut current) = self.entries.get_mut(&key) {
            longer(&mut current);
            return;
        }
        if self.len.load(Ordering::Relaxed) >= MAX_L7_BAN_KEYS {
            self.sweep_if_due(now_ns);
            if self.len.load(Ordering::Relaxed) >= MAX_L7_BAN_KEYS {
                self.overflows.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }
        match self.entries.entry(key) {
            dashmap::Entry::Occupied(mut entry) => longer(entry.get_mut()),
            dashmap::Entry::Vacant(entry) => {
                entry.insert(expires_at_ns);
                self.len.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn sweep_if_due(&self, now_ns: u64) {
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
        self.sweep(now_ns);
    }

    fn sweep(&self, now_ns: u64) {
        let mut removed = 0;
        self.entries.retain(|_, expires| {
            let keep = *expires == 0 || *expires > now_ns;
            removed += usize::from(!keep);
            keep
        });
        self.len.fetch_sub(removed, Ordering::Relaxed);
    }

    /// Starts a walk that records every live ban in the maps; returns the mark for
    /// [`Self::end_walk`].
    fn begin_walk(&self, now_ns: u64) -> u64 {
        self.sweep(now_ns);
        self.overflows.load(Ordering::Acquire)
    }

    /// A walk that recorded every ban without overflowing turns lookups back on.
    fn end_walk(&self, mark: u64) {
        if self.overflows.load(Ordering::Acquire) == mark {
            self.cleared_at.store(mark, Ordering::Release);
        }
    }

    fn may_be_banned(&self, ip: IpAddr, now_ns: u64) -> bool {
        !self.seeded.load(Ordering::Acquire)
            || self.overflows.load(Ordering::Acquire) != self.cleared_at.load(Ordering::Acquire)
            || self
                .entries
                .get(&Self::key(ip))
                .is_some_and(|expires| *expires == 0 || *expires > now_ns)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrRule {
    pub action: u8,
    pub preset_id: u8,
    pub set_id: u16,
}

impl CidrRule {
    /// Skips every XDP check, including the SYN proxy and the per-source buckets.
    #[must_use]
    pub const fn pass(set_id: u16) -> Self {
        Self {
            action: CIDR_ACTION_PASS,
            preset_id: PRESET_NONE,
            set_id,
        }
    }

    /// Skips drop lists and bans only, so that a spoofed source in the range still meets the
    /// stateless checks, the buckets and the SYN proxy.
    #[must_use]
    pub const fn trust(set_id: u16) -> Self {
        Self {
            action: CIDR_ACTION_TRUST,
            preset_id: PRESET_NONE,
            set_id,
        }
    }

    /// A source this rule matches is exempt from bans and drop lists.
    #[must_use]
    pub const fn exempts(self) -> bool {
        self.action == CIDR_ACTION_PASS || self.action == CIDR_ACTION_TRUST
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

fn drop_slot_name(slot: u8) -> &'static str {
    DROP_SLOTS
        .iter()
        .find(|(id, _)| *id == slot)
        .map_or("unknown", |(_, name)| name)
}

impl XdpGuardValues {
    const fn fields(&self) -> [u64; GUARD_FIELDS] {
        [
            self.pps,
            self.pps_burst,
            self.ban_after,
            self.ban_window_secs,
            self.ban_secs,
        ]
    }

    fn from_bytes(bytes: &[u8; GUARD_SIZE]) -> Self {
        let mut fields = [0; GUARD_FIELDS];
        for (field, cell) in fields.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *field = u64::from_ne_bytes(*cell);
        }
        let [pps, pps_burst, ban_after, ban_window_secs, ban_secs] = fields;
        Self {
            pps,
            pps_burst,
            ban_after,
            ban_window_secs,
            ban_secs,
        }
    }

    /// Leaves the spare fields after the known ones as they were.
    fn write_into(&self, bytes: &mut [u8; GUARD_SIZE]) {
        for (cell, value) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(self.fields()) {
            *cell = value.to_ne_bytes();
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

fn preset_cells(config: &XdpConfig) -> [(u8, bool); 14] {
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
        (PRESET_ASN, config.preset_asn),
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
            cidr_hint: CidrHint::open(pin_dir),
            quic_key_written_at: AtomicU64::new(0),
            opened_at: Instant::now(),
            enforcing: AtomicBool::new(false),
            uncovered_warned: Mutex::new(Vec::new()),
            internal_interfaces: Mutex::new(crate::config::default_internal_interfaces()),
            attached_any: AtomicBool::new(false),
            maps_current: AtomicBool::new(true),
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
        // A new ban prefix changes which keys are single addresses, so the next vouch decides.
        wanted[PREFIX_BANS_ONLY_OFFSET..PREFIX_BANS_ONLY_OFFSET + 8].fill(0);
        self.limits.update(&0u32.to_ne_bytes(), &wanted)?;
        Ok(true)
    }

    /// `None` when the loaded `ditchddos-l3` predates the source guard.
    pub fn guard(&self) -> Result<Option<XdpGuardValues>, XdpError> {
        let Some(map) = &self.guard else {
            return Ok(None);
        };
        let mut bytes = [0; GUARD_SIZE];
        map.lookup(&0u32.to_ne_bytes(), &mut bytes)?;
        Ok(Some(XdpGuardValues::from_bytes(&bytes)))
    }

    /// Returns `false` when the map already held these values or does not exist.
    pub fn write_guard(&self, values: &XdpGuardValues) -> Result<bool, XdpError> {
        let Some(map) = &self.guard else {
            return Ok(false);
        };
        let mut current = [0; GUARD_SIZE];
        map.lookup(&0u32.to_ne_bytes(), &mut current)?;
        let mut wanted = current;
        values.write_into(&mut wanted);
        if wanted == current {
            return Ok(false);
        }
        map.update(&0u32.to_ne_bytes(), &wanted)?;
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

    pub(super) const fn capture_maps(&self) -> Option<&super::capture::CaptureMaps> {
        self.capture.as_ref()
    }

    #[must_use]
    pub const fn has_proxy_maps(&self) -> bool {
        self.proxy.is_some()
    }

    fn proxy_maps(&self) -> Result<&ProxyMaps, XdpError> {
        self.proxy.as_ref().ok_or_else(|| {
            XdpError::Map(io::Error::new(
                io::ErrorKind::NotFound,
                "the loaded ditchddos-l3 has no SYN proxy or QUIC maps",
            ))
        })
    }

    fn read_synproxy_bytes(&self) -> Result<[u8; SYNPROXY_CONFIG_SIZE], XdpError> {
        let mut bytes = [0; SYNPROXY_CONFIG_SIZE];
        self.proxy_maps()?
            .synproxy_config
            .lookup(&0u32.to_ne_bytes(), &mut bytes)?;
        Ok(bytes)
    }

    pub fn synproxy(&self) -> Result<SynProxyCell, XdpError> {
        Ok(SynProxyCell::from_bytes(&self.read_synproxy_bytes()?))
    }

    /// Changes the fields `edit` touches and returns `false` when nothing changed. Switching the
    /// proxy off keeps TC completing the handshakes it already answered.
    pub fn update_synproxy(&self, edit: impl FnOnce(&mut SynProxyCell)) -> Result<bool, XdpError> {
        let current = self.read_synproxy_bytes()?;
        let before = SynProxyCell::from_bytes(&current);
        let mut cell = before;
        edit(&mut cell);
        if before.active && !cell.active {
            cell.ack_until_ns = sys::monotonic_ns().saturating_add(SYNPROXY_ACK_GRACE_NS);
        }
        let mut wanted = current;
        cell.write_into(&mut wanted);
        if wanted == current {
            return Ok(false);
        }
        self.proxy_maps()?
            .synproxy_config
            .update(&0u32.to_ne_bytes(), &wanted)?;
        Ok(true)
    }

    pub fn synproxy_key(&self, slot: u32) -> Result<SipKey, XdpError> {
        let mut bytes = [0; SIPHASH_KEY_SIZE];
        self.proxy_maps()?
            .synproxy_keys
            .lookup(&(slot & 1).to_ne_bytes(), &mut bytes)?;
        Ok(key_from_bytes(&bytes))
    }

    pub fn write_synproxy_key(&self, slot: u32, key: SipKey) -> Result<(), XdpError> {
        self.proxy_maps()?
            .synproxy_keys
            .update(&(slot & 1).to_ne_bytes(), &key_bytes(key))?;
        Ok(())
    }

    /// `xdp_synproxy_stats` summed over CPUs.
    pub fn synproxy_counters(&self) -> Result<[u64; SYNPROXY_STAT_SLOTS], XdpError> {
        let stats = &self.proxy_maps()?.synproxy_stats;
        let cpus = sys::possible_cpus()?;
        let mut values = vec![0; cpus * size_of::<u64>()];
        let mut totals = [0u64; SYNPROXY_STAT_SLOTS];
        for (slot, total) in (0u32..).zip(totals.iter_mut()) {
            stats.lookup(&slot.to_ne_bytes(), &mut values)?;
            *total = values
                .as_chunks::<{ size_of::<u64>() }>()
                .0
                .iter()
                .map(|cell| u64::from_ne_bytes(*cell))
                .fold(0, u64::saturating_add);
        }
        Ok(totals)
    }

    /// Sources whose validation has not expired.
    pub fn validated_sources(&self) -> Result<u64, XdpError> {
        let now = sys::monotonic_ns();
        let mut live = 0;
        let proxy = self.proxy_maps()?;
        for map in std::iter::once(&proxy.syn_validated).chain(&proxy.syn_validated_v4) {
            map.for_each(|_, value| {
                if let Ok(expires) = <[u8; 8]>::try_from(value)
                    && u64::from_ne_bytes(expires) > now
                {
                    live += 1;
                }
            })?;
        }
        Ok(live)
    }

    fn listed_ports(map: &Map) -> Result<Vec<u16>, XdpError> {
        let mut ports = Vec::new();
        map.for_each(|key, value| {
            if value.first().is_some_and(|listed| *listed != 0)
                && let Ok(key) = <[u8; 4]>::try_from(key)
                && let Ok(port) = u16::try_from(u32::from_ne_bytes(key))
            {
                ports.push(port);
            }
        })?;
        ports.sort_unstable();
        Ok(ports)
    }

    pub fn synproxy_ports(&self) -> Result<Vec<u16>, XdpError> {
        Self::listed_ports(&self.proxy_maps()?.synproxy_ports)
    }

    /// Changes only the ports that differ, and returns how many did.
    pub fn write_synproxy_ports(&self, ports: &[u16]) -> Result<usize, XdpError> {
        let map = &self.proxy_maps()?.synproxy_ports;
        let wanted: BTreeSet<u16> = ports.iter().copied().collect();
        let current: BTreeSet<u16> = Self::listed_ports(map)?.into_iter().collect();
        let mut changed = 0;
        for (port, listed) in wanted
            .difference(&current)
            .map(|port| (*port, 1u8))
            .chain(current.difference(&wanted).map(|port| (*port, 0u8)))
        {
            map.update(&u32::from(port).to_ne_bytes(), &[listed])?;
            changed += 1;
        }
        Ok(changed)
    }

    fn read_quic_bytes(&self) -> Result<[u8; QUIC_CONFIG_SIZE], XdpError> {
        let mut bytes = [0; QUIC_CONFIG_SIZE];
        self.proxy_maps()?
            .quic_config
            .lookup(&0u32.to_ne_bytes(), &mut bytes)?;
        Ok(bytes)
    }

    pub fn quic(&self) -> Result<QuicCell, XdpError> {
        Ok(QuicCell::from_bytes(&self.read_quic_bytes()?))
    }

    /// Returns `false` when the map already held these values.
    pub fn write_quic(&self, cell: &QuicCell) -> Result<bool, XdpError> {
        let current = self.read_quic_bytes()?;
        let mut wanted = current;
        cell.write_into(&mut wanted);
        if wanted == current {
            return Ok(false);
        }
        self.proxy_maps()?
            .quic_config
            .update(&0u32.to_ne_bytes(), &wanted)?;
        Ok(true)
    }

    pub fn quic_keys(&self) -> Result<[SipKey; 2], XdpError> {
        let map = &self.proxy_maps()?.quic_keys;
        let mut keys = [(0, 0); 2];
        for (slot, key) in (0u32..).zip(keys.iter_mut()) {
            let mut bytes = [0; SIPHASH_KEY_SIZE];
            map.lookup(&slot.to_ne_bytes(), &mut bytes)?;
            *key = key_from_bytes(&bytes);
        }
        Ok(keys)
    }

    /// A zero key empties the slot. With both slots empty XDP checks no connection IDs.
    pub fn write_quic_key(&self, slot: u32, key: SipKey, now_unix: u64) -> Result<(), XdpError> {
        self.proxy_maps()?
            .quic_keys
            .update(&(slot & 1).to_ne_bytes(), &key_bytes(key))?;
        self.quic_key_written_at
            .store(if key == (0, 0) { 0 } else { now_unix }, Ordering::Relaxed);
        Ok(())
    }

    #[must_use]
    pub fn quic_key_written_at(&self) -> Option<u64> {
        let at = self.quic_key_written_at.load(Ordering::Relaxed);
        (at != 0).then_some(at)
    }

    pub fn record_sync(&self, status: SyncStatus) {
        *self.sync_status.lock().expect("sync status lock") = Some(status);
    }

    #[must_use]
    pub fn sync_status(&self) -> Option<SyncStatus> {
        self.sync_status.lock().expect("sync status lock").clone()
    }

    fn cidr_tries(&self, is_v4: bool) -> &CidrTries {
        if is_v4 { &self.cidr_v4 } else { &self.cidr_v6 }
    }

    /// Blocks while another writer, here or in `ditchddos-xdp`, holds the tries.
    pub fn cidr_writer(&self) -> Result<CidrWriter<'_>, XdpError> {
        let lock = sys::DirLock::acquire(&self.pin_dir)?;
        Ok(CidrWriter {
            maps: self,
            alt: [self.cidr_v4.alt_in_use()?, self.cidr_v6.alt_in_use()?],
            staged: false,
            _lock: lock,
        })
    }

    pub fn insert_network(&self, network: IpNetwork, rule: CidrRule) -> Result<(), XdpError> {
        self.cidr_writer()?.insert(network, rule)
    }

    #[must_use]
    pub fn cidr_hint_built(&self) -> Option<bool> {
        let hint = self.cidr_hint.as_ref()?;
        Some(*hint.built.lock().expect("hint lock"))
    }

    #[must_use]
    pub fn cidr_hint_snapshot(&self) -> Option<HintSnapshot> {
        let hint = self.cidr_hint.as_ref()?;
        Some(HintSnapshot {
            v4: CidrHint::copy(&hint.words),
            v6: hint.words_v6.as_ref().map(CidrHint::copy),
        })
    }

    /// Sets the bits to exactly `networks`, everything a sync knows the tries hold, without the
    /// second walk and without withdrawing the lease: no bit of a prefix still held is ever
    /// cleared, and bits set since `before` are kept. A hint that was never built is leased once
    /// written. Returns `false` without a hint.
    pub fn rewrite_cidr_hint(
        &self,
        before: &HintSnapshot,
        networks: impl IntoIterator<Item = IpNetwork>,
    ) -> Result<bool, XdpError> {
        let Some(hint) = &self.cidr_hint else {
            return Ok(false);
        };
        let mut built = hint.built.lock().expect("hint lock");
        let mut v4 = vec![0; before.v4.len()];
        let mut v6 = before.v6.as_ref().map(|words| vec![0; words.len()]);
        for network in networks {
            match network {
                IpNetwork::V4(network) => set_bits(&mut v4, slash24s(network)),
                IpNetwork::V6(network) => {
                    if let Some(v6) = &mut v6 {
                        set_bits(v6, slash27s(network));
                    }
                }
            }
        }
        settle_words(hint.words.words(), &before.v4, &v4);
        if let (Some(words), Some(before), Some(computed)) = (&hint.words_v6, &before.v6, &v6) {
            settle_words(words.words(), before, computed);
        }
        if !*built {
            *built = true;
            hint.write_lease(sys::monotonic_ns().saturating_add(lease_ns()))?;
        }
        Ok(true)
    }

    /// What `ditchddos-xdp attach` or an operator whitelisted at L3, outside the sync. A sync
    /// leaves it here, and a ban check reads the tries itself only when that is old.
    pub fn l3_whitelist(&self) -> Result<Arc<[IpNetwork]>, XdpError> {
        if let Some((at, networks)) = &*self.l3_whitelist.lock().expect("whitelist lock")
            && at.elapsed() < L3_WHITELIST_FRESH
        {
            return Ok(Arc::clone(networks));
        }
        let networks: Arc<[IpNetwork]> = self
            .cidr_entries()?
            .into_iter()
            .filter(|(_, rule)| rule.exempts() && !rule.is_managed())
            .map(|(network, _)| network)
            .collect();
        self.remember_l3_whitelist(Arc::clone(&networks));
        Ok(networks)
    }

    pub fn remember_l3_whitelist(&self, networks: Arc<[IpNetwork]>) {
        *self.l3_whitelist.lock().expect("whitelist lock") = Some((Instant::now(), networks));
    }

    /// Extends the lease of a built hint. Skipped during a rebuild, which ends with its own.
    pub fn renew_cidr_hint(&self) -> Result<(), XdpError> {
        if let Some(hint) = &self.cidr_hint
            && let Ok(built) = hint.built.try_lock()
            && *built
        {
            hint.write_lease(sys::monotonic_ns().saturating_add(lease_ns()))?;
        }
        Ok(())
    }

    /// The kernel answers with the longest match, so an enclosing prefix can stand in for `network`.
    pub fn network_rule(&self, network: IpNetwork) -> Result<Option<CidrRule>, XdpError> {
        let (is_v4, key, key_size) = cidr_key(network);
        let mut value = [0; CIDR_RULE_SIZE];
        let found = self
            .cidr_tries(is_v4)
            .in_use()?
            .lookup(&key[..key_size], &mut value)?;
        Ok(found.then(|| CidrRule::from_bytes(value)))
    }

    pub fn remove_network(&self, network: IpNetwork) -> Result<bool, XdpError> {
        self.cidr_writer()?.remove(network)
    }

    /// Batched where the kernel supports it for tries, which saves two syscalls per entry; a
    /// kernel that refuses is remembered and walked key by key.
    fn walk_cidr(map: &Map, mut visit: impl FnMut(IpNetwork, CidrRule)) -> Result<(), XdpError> {
        static UNBATCHED: AtomicBool = AtomicBool::new(false);
        if !UNBATCHED.load(Ordering::Relaxed) {
            let mut seen = Vec::new();
            match map.for_each(|key, value| {
                if let (Some(network), Ok(value)) = (network_from_key(key), value.try_into()) {
                    seen.push((network, CidrRule::from_bytes(value)));
                }
            }) {
                Ok(()) => {
                    for (network, rule) in seen {
                        visit(network, rule);
                    }
                    return Ok(());
                }
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EINVAL | libc::EOPNOTSUPP | KERNEL_ENOTSUPP)
                    ) =>
                {
                    UNBATCHED.store(true, Ordering::Relaxed);
                }
                Err(err) => return Err(err.into()),
            }
        }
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
                visit(network, CidrRule::from_bytes(value));
            }
        }
        Ok(())
    }

    /// Both tries the filter reads, including entries the sync does not own. Takes no lock, so a
    /// walk that a switch overtook is read again.
    pub fn cidr_entries(&self) -> Result<Vec<(IpNetwork, CidrRule)>, XdpError> {
        let mut entries = Vec::new();
        for _ in 0..CIDR_WALK_ATTEMPTS {
            entries.clear();
            let read = [self.cidr_v4.alt_in_use()?, self.cidr_v6.alt_in_use()?];
            for (tries, alt) in [&self.cidr_v4, &self.cidr_v6].into_iter().zip(read) {
                Self::walk_cidr(tries.trie(alt), |network, rule| {
                    entries.push((network, rule));
                })?;
            }
            if read == [self.cidr_v4.alt_in_use()?, self.cidr_v6.alt_in_use()?] {
                break;
            }
        }
        Ok(entries)
    }

    /// The entry for `ip` in the operator list or the auto-ban list. Both can hold one, and the
    /// kernel drops on either, so a live entry wins over an expired one the LRU has not evicted yet.
    fn read_ban(&self, ip: IpAddr) -> io::Result<Option<BanEntry>> {
        let mut value = [0; BAN_ENTRY_SIZE];
        let found = match ip {
            IpAddr::V4(ip) => self.banlist_v4.lookup(&ip.octets(), &mut value)?,
            IpAddr::V6(ip) => self.banlist_v6.lookup(&ip.octets(), &mut value)?,
        };
        let operator = found.then(|| BanEntry::from_bytes(&value)).flatten();
        let now = sys::monotonic_ns();
        if operator.is_some_and(|ban| ban.is_live(now)) {
            return Ok(operator);
        }
        let Some((v4, v6)) = &self.autobans else {
            return Ok(operator);
        };
        let found = match ip {
            IpAddr::V4(ip) => v4.lookup(&ip.octets(), &mut value)?,
            IpAddr::V6(ip) => v6.lookup(&ip.octets(), &mut value)?,
        };
        let auto = found.then(|| BanEntry::from_bytes(&value)).flatten();
        Ok(match (operator, auto) {
            (_, Some(auto)) if auto.is_live(now) => Some(auto),
            (Some(operator), _) => Some(operator),
            (None, auto) => auto,
        })
    }

    /// The ban of `ip` itself, or of the IPv6 client prefix holding it, a live one first.
    fn find_ban(&self, ip: IpAddr) -> io::Result<Option<(IpAddr, BanEntry)>> {
        let ip = ip.to_canonical();
        let exact = self.read_ban(ip)?.map(|entry| (ip, entry));
        if exact.is_some_and(|(_, entry)| entry.is_live(sys::monotonic_ns())) {
            return Ok(exact);
        }
        let (IpAddr::V6(v6), prefix) = (ip, crate::net::client_prefix_v6()) else {
            return Ok(exact);
        };
        if prefix >= 128 {
            return Ok(exact);
        }
        let network = IpAddr::V6(crate::net::mask_v6(v6, prefix));
        let covering = self
            .read_ban(network)?
            .filter(|entry| entry.flags & BAN_FLAG_PREFIX != 0 && entry.prefixlen == prefix)
            .map(|entry| (network, entry));
        Ok(match (exact, covering) {
            (_, Some(covering)) if covering.1.is_live(sys::monotonic_ns()) => Some(covering),
            (Some(exact), _) => Some(exact),
            (None, covering) => covering,
        })
    }

    /// A single-address IPv6 ban withdraws `v6_prefix_bans_only` after it is written, so that a
    /// vouch racing with it either sees the ban or is withdrawn.
    fn write_ban(&self, ip: IpAddr, entry: BanEntry) -> io::Result<()> {
        match ip {
            IpAddr::V4(ip) => self.banlist_v4.update(&ip.octets(), &entry.to_bytes()),
            IpAddr::V6(ip) if entry.flags & BAN_FLAG_PREFIX == 0 => {
                let _held = self
                    .prefix_bans
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                self.banlist_v6.update(&ip.octets(), &entry.to_bytes())?;
                self.set_prefix_bans_only(false)
            }
            IpAddr::V6(ip) => self.banlist_v6.update(&ip.octets(), &entry.to_bytes()),
        }
    }

    fn set_prefix_bans_only(&self, on: bool) -> io::Result<()> {
        let mut bytes = [0; XDP_LIMITS_SIZE];
        self.limits.lookup(&0u32.to_ne_bytes(), &mut bytes)?;
        let cell = &mut bytes[PREFIX_BANS_ONLY_OFFSET..PREFIX_BANS_ONLY_OFFSET + 8];
        let wanted = u64::from(on).to_ne_bytes();
        if *cell == wanted {
            return Ok(());
        }
        cell.copy_from_slice(&wanted);
        self.limits.update(&0u32.to_ne_bytes(), &bytes)
    }

    fn live_single_v6_ban(&self) -> io::Result<bool> {
        let now = sys::monotonic_ns();
        let (mut key, mut next) = ([0; 16], [0; 16]);
        let mut value = [0; BAN_ENTRY_SIZE];
        let mut started = false;
        for _ in 0..=self.banlist_v6.info().max_entries {
            if !self
                .banlist_v6
                .next_key(started.then_some(key.as_slice()), &mut next)?
            {
                break;
            }
            key = next;
            started = true;
            if self.banlist_v6.lookup(&key, &mut value)?
                && let Some(entry) = BanEntry::from_bytes(&value)
                && entry.flags & BAN_FLAG_PREFIX == 0
                && entry.is_live(now)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Lets the filter skip the single-address IPv6 ban lookup while the map holds prefix bans
    /// only. Walks before setting the flag, so that it is never set over a ban it already saw,
    /// and again after, for a writer outside this process that wrote before the flag was set.
    pub fn vouch_prefix_bans_only(&self) -> Result<(), XdpError> {
        let now = sys::monotonic_ns();
        let interval = u64::try_from(PREFIX_VOUCH_INTERVAL.as_nanos()).unwrap_or(u64::MAX);
        let last = self.prefix_vouched_ns.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < interval {
            return Ok(());
        }
        self.prefix_vouched_ns.store(now, Ordering::Relaxed);
        let bytes = self.read_limit_bytes()?;
        let prefix = XdpLimitValues::from_bytes(&bytes).v6_ban_prefix;
        let set = bytes[PREFIX_BANS_ONLY_OFFSET..PREFIX_BANS_ONLY_OFFSET + 8] != [0; 8];
        if set || !(1..128).contains(&prefix) {
            return Ok(());
        }
        let _held = self
            .prefix_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.live_single_v6_ban()? {
            return Ok(());
        }
        self.set_prefix_bans_only(true)?;
        if self.live_single_v6_ban()? {
            self.set_prefix_bans_only(false)?;
        }
        Ok(())
    }

    fn delete_ban(&self, ip: IpAddr) -> io::Result<bool> {
        let deleted = match ip {
            IpAddr::V4(ip) => self.banlist_v4.delete(&ip.octets())?,
            IpAddr::V6(ip) => self.banlist_v6.delete(&ip.octets())?,
        };
        let auto = match (&self.autobans, ip) {
            (Some((v4, _)), IpAddr::V4(ip)) => v4.delete(&ip.octets())?,
            (Some((_, v6)), IpAddr::V6(ip)) => v6.delete(&ip.octets())?,
            (None, _) => false,
        };
        Ok(deleted || auto)
    }

    /// Deletes from one table only, so a flush leaves another preset's ban on the address.
    fn delete_ban_in(&self, ip: IpAddr, in_auto: bool) -> io::Result<bool> {
        match (in_auto, &self.autobans, ip) {
            (false, _, IpAddr::V4(ip)) => self.banlist_v4.delete(&ip.octets()),
            (false, _, IpAddr::V6(ip)) => self.banlist_v6.delete(&ip.octets()),
            (true, Some((v4, _)), IpAddr::V4(ip)) => v4.delete(&ip.octets()),
            (true, Some((_, v6)), IpAddr::V6(ip)) => v6.delete(&ip.octets()),
            (true, None, _) => Ok(false),
        }
    }

    /// A rule never replaces a live manual ban, which would shorten what an operator decided. An
    /// IPv6 address is banned with its client prefix. Returns the key and expiry written, if any.
    fn store_ban(&self, request: BanRequest, now: u64) -> io::Result<Option<(IpAddr, u64)>> {
        let ip = request.ip.to_canonical();
        let (key, prefixlen) = match (ip, crate::net::ban_prefix(ip)) {
            (IpAddr::V6(v6), Some(prefix)) => (IpAddr::V6(crate::net::mask_v6(v6, prefix)), prefix),
            _ => (ip, 0),
        };
        let duration = u64::try_from(request.duration.as_nanos()).unwrap_or(u64::MAX);
        let existing = self.read_ban(key)?;
        if existing.is_some_and(|ban| ban.preset_id == PRESET_MANUAL && ban.is_live(now)) {
            return Ok(None);
        }

        // Zero would turn this into a permanent ban.
        let expires_at_ns = now.saturating_add(duration).max(1);
        let write = |entry: BanEntry| {
            // A botnet controls how many of these there are, so they share the filter's own
            // tables and never evict a ban an operator wrote. The filter looks a single IPv6
            // address up there only without prefix bans, so such a ban stays with the others.
            match (&self.autobans, key) {
                (Some(_), _) if request.preset == BanPreset::Manual => self.write_ban(key, entry),
                (Some((v4, _)), IpAddr::V4(ip)) => v4.update(&ip.octets(), &entry.to_bytes()),
                (Some((_, v6)), IpAddr::V6(ip)) if prefixlen != 0 => {
                    v6.update(&ip.octets(), &entry.to_bytes())
                }
                _ => self.write_ban(key, entry),
            }
        };
        write(BanEntry {
            expires_at_ns,
            dropped_packets: existing.map_or(0, |ban| ban.dropped_packets),
            preset_id: request.preset as u8,
            flags: if prefixlen == 0 {
                BAN_FLAG_L7
            } else {
                BAN_FLAG_L7 | BAN_FLAG_PREFIX
            },
            prefixlen,
            cause: 0,
        })?;
        if request.preset == BanPreset::Manual {
            self.forget_ban_summary();
        }
        self.l7_ban_keys.record(key, prefixlen, expires_at_ns, now);
        Ok(Some((key, expires_at_ns)))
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
                prefixlen: 0,
                cause: 0,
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
        self.for_each_ban_in(|ip, entry, _| visit(ip, entry));
    }

    /// `visit` learns whether the entry sits in an auto-ban map, since one address can hold an
    /// operator ban and an auto or rule ban at once.
    fn for_each_ban_in(&self, mut visit: impl FnMut(IpAddr, BanEntry, bool)) {
        let auto = self.autobans.as_ref();
        let v4_maps =
            std::iter::once((&self.banlist_v4, false)).chain(auto.map(|(v4, _)| (v4, true)));
        let v6_maps =
            std::iter::once((&self.banlist_v6, false)).chain(auto.map(|(_, v6)| (v6, true)));
        let mut result = Ok(());
        for (map, in_auto) in v4_maps {
            result = result.and(map.for_each(|key, value| {
                if let (Ok(octets), Some(entry)) =
                    (<[u8; 4]>::try_from(key), BanEntry::from_bytes(value))
                {
                    visit(IpAddr::V4(Ipv4Addr::from(octets)), entry, in_auto);
                }
            }));
        }
        for (map, in_auto) in v6_maps {
            result = result.and(map.for_each(|key, value| {
                if let (Ok(octets), Some(entry)) =
                    (<[u8; 16]>::try_from(key), BanEntry::from_bytes(value))
                {
                    visit(IpAddr::V6(Ipv6Addr::from(octets)), entry, in_auto);
                }
            }));
        }
        if let Err(err) = result {
            warn!(%err, "Failed to read the XDP ban maps");
        }
    }

    fn walk_ban_summary(&self) -> BanSummary {
        let now = sys::monotonic_ns();
        let mark = self.l7_ban_keys.begin_walk(now);
        let mut summary = BanSummary::default();
        let mut droppers: Vec<(IpAddr, BanPreset, BanEntry)> = Vec::new();
        let by_drops = |a: &(IpAddr, BanPreset, BanEntry), b: &(IpAddr, BanPreset, BanEntry)| {
            b.2.dropped_packets.cmp(&a.2.dropped_packets)
        };
        self.for_each_ban(|ip, entry| {
            let Some(preset) = preset_from_id(entry.preset_id).filter(|_| entry.is_live(now))
            else {
                return;
            };
            summary.total += 1;
            if let Some((_, count)) = summary.by_preset.iter_mut().find(|(p, _)| *p == preset) {
                *count += 1;
            }
            if entry.flags & BAN_FLAG_AUTO == 0 {
                self.l7_ban_keys
                    .record(ip, entry.prefixlen, entry.expires_at_ns, now);
            }
            if entry.dropped_packets > 0 {
                droppers.push((ip, preset, entry));
                if droppers.len() >= TOP_DROPPERS * 4 {
                    droppers.select_nth_unstable_by(TOP_DROPPERS, by_drops);
                    droppers.truncate(TOP_DROPPERS);
                }
            }
        });
        self.l7_ban_keys.end_walk(mark);
        droppers.sort_unstable_by(by_drops);
        droppers.truncate(TOP_DROPPERS);
        summary.top_dropped = droppers
            .into_iter()
            .map(|(ip, preset, entry)| {
                let creator = self.origins.creator(ip, &entry);
                entry.record(ip, preset, now, creator)
            })
            .collect();
        summary
    }

    fn cached_ban_summary(&self, fresh_only: bool) -> Option<Arc<BanSummary>> {
        let cached = self
            .ban_summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cached
            .as_ref()
            .filter(|(at, _)| !fresh_only || at.elapsed() < BAN_SUMMARY_TTL)
            .map(|(_, summary)| Arc::clone(summary))
    }

    /// Walks the ban maps at most once per [`BAN_SUMMARY_TTL`], for every caller at once.
    pub fn ban_summary(&self) -> Arc<BanSummary> {
        if let Some(summary) = self.cached_ban_summary(true) {
            return summary;
        }
        let _walking = self
            .ban_summary_walk
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(summary) = self.cached_ban_summary(true) {
            return summary;
        }
        let generation = self.ban_summary_generation.load(Ordering::Acquire);
        let summary = Arc::new(self.walk_ban_summary());
        if self.ban_summary_generation.load(Ordering::Acquire) == generation {
            *self
                .ban_summary
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some((Instant::now(), Arc::clone(&summary)));
        }
        summary
    }

    #[must_use]
    pub fn live_bans_by_preset(&self) -> [(BanPreset, u64); 3] {
        self.ban_summary().by_preset
    }

    pub(super) fn recent_ban_summary(maps: &Arc<Self>) -> Option<Arc<BanSummary>> {
        if let Some(summary) = maps.cached_ban_summary(true) {
            return Some(summary);
        }
        if !maps.ban_summary_refreshing.swap(true, Ordering::AcqRel) {
            let refresh = Arc::clone(maps);
            let work = move || {
                refresh.ban_summary();
                refresh
                    .ban_summary_refreshing
                    .store(false, Ordering::Release);
            };
            match Handle::try_current() {
                Ok(handle) => drop(handle.spawn_blocking(work)),
                Err(_) => work(),
            }
        }
        maps.cached_ban_summary(false)
    }

    /// Called after the map change: a walk that began before it is then either dropped here or
    /// refused when it tries to store, by the generation.
    fn forget_ban_summary(&self) {
        self.ban_summary_generation.fetch_add(1, Ordering::AcqRel);
        *self
            .ban_summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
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
        if self.enforcing.load(Ordering::Relaxed) {
            return super::EnforcementGap::None;
        }
        if !self.maps_current.load(Ordering::Relaxed) {
            return super::EnforcementGap::StaleMaps;
        }
        if !self.attached_any.load(Ordering::Relaxed) {
            return super::EnforcementGap::Detached;
        }
        super::EnforcementGap::Uncovered(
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

    #[must_use]
    pub fn live_ban(&self, ip: IpAddr) -> Option<BanPreset> {
        let (_, entry) = self.find_ban(ip).ok().flatten()?;
        if !entry.is_live(sys::monotonic_ns()) {
            return None;
        }
        preset_from_id(entry.preset_id)
    }

    /// [`Self::live_ban`] for a client behind a proxy, which only bans this process wrote can name.
    #[must_use]
    pub fn live_ban_behind_proxy(&self, ip: IpAddr) -> Option<BanPreset> {
        let now = sys::monotonic_ns();
        if !self.l7_ban_keys.may_be_banned(ip, now) {
            return None;
        }
        let (_, entry) = self.find_ban(ip).ok().flatten()?;
        if !entry.is_live(now) {
            return None;
        }
        preset_from_id(entry.preset_id)
    }

    /// Learns the bans in the maps that this process did not write: those that outlive it, and the
    /// CLI's. In-kernel bans are left out: they name packet sources, never a client behind a proxy,
    /// and a spoofed flood would fill the table with them. Blocking: walks every ban map.
    pub fn seed_l7_bans(&self) {
        let now = sys::monotonic_ns();
        let mark = self.l7_ban_keys.begin_walk(now);
        self.for_each_ban(|ip, entry| {
            if entry.flags & BAN_FLAG_AUTO == 0 && entry.is_live(now) {
                self.l7_ban_keys
                    .record(ip, entry.prefixlen, entry.expires_at_ns, now);
            }
        });
        self.l7_ban_keys.end_walk(mark);
        self.l7_ban_keys.seeded.store(true, Ordering::Release);
    }

    /// Wiping the pins recreates the maps, and the descriptors held here would then feed maps the
    /// running program no longer reads.
    fn opened_maps_are_current(&self) -> bool {
        Map::open(&self.pin_dir.join("xdp_banlist_v4"))
            .is_ok_and(|pinned| pinned.info().id == self.banlist_v4.info().id)
    }
}

impl XdpMaps {
    fn synproxy_status(&self) -> Result<SynProxyStatus, XdpError> {
        let cell = self.synproxy()?;
        let counters = self.synproxy_counters()?;
        Ok(SynProxyStatus {
            mode: match cell.mode {
                SYNPROXY_OFF => crate::config::SynProxyMode::Off,
                SYNPROXY_ON => crate::config::SynProxyMode::On,
                _ => crate::config::SynProxyMode::Auto,
            },
            active: cell.active,
            kernel_support: cell.handshake_ready,
            ports: self.synproxy_ports()?,
            synack_max_pps: cell.synack_max_pps,
            synack_burst: cell.synack_burst,
            validated_sources: self.validated_sources()?,
            syns: counters[SYNPROXY_STAT_SYN],
            synacks_sent: counters[SYNPROXY_STAT_SYNACK_SENT],
            budget_drops: counters[SYNPROXY_STAT_BUDGET_DROP],
            egress_drops: counters[SYNPROXY_STAT_EGRESS_DROP],
            cookies_ok: counters[SYNPROXY_STAT_COOKIE_OK],
            cookies_bad: counters[SYNPROXY_STAT_COOKIE_BAD],
            validated_passes: counters[SYNPROXY_STAT_VALIDATED_PASS],
            assign_failures: counters[SYNPROXY_STAT_ASSIGN_FAILED],
            shape_drops: counters[SYNPROXY_STAT_SHAPE_DROP],
            validated_capped: counters[SYNPROXY_STAT_VALIDATED_CAPPED],
        })
    }

    fn quic_status(&self) -> Result<QuicXdpStatus, XdpError> {
        let cell = self.quic()?;
        let keyed = self.quic_keys()?.iter().any(|key| *key != (0, 0));
        Ok(QuicXdpStatus {
            enabled: cell.enabled,
            ports: cell
                .ports
                .iter()
                .copied()
                .filter(|port| *port != 0)
                .collect(),
            initial_pps: cell.initial_pps,
            initial_burst: cell.initial_burst,
            unknown_version_pps: cell.unknown_version_pps,
            unknown_version_burst: cell.unknown_version_burst,
            keyed,
            key_age_secs: self
                .quic_key_written_at()
                .filter(|_| keyed)
                .map(|at| crate::challenge::unix_now().saturating_sub(at)),
        })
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
            Ok(Some((key, expires_at_ns))) => {
                self.origins.record(key, rule, expires_at_ns, now);
            }
            Ok(None) => {}
            Err(err) => warn!(%err, ip = %request.ip, "Failed to write an XDP ban"),
        }
    }
}

impl XdpControl for XdpMaps {
    fn bans(&self, limit: usize) -> BanList {
        let (interfaces, uncovered) = self.coverage();
        if limit == 0 {
            return BanList {
                total: self.ban_summary().total,
                enforced: self.check_enforcement(),
                interfaces,
                uncovered,
                stale_maps: !self.opened_maps_are_current(),
                dropped_total: self.dropped_packets().unwrap_or_else(|err| {
                    warn!(%err, "Failed to read the XDP drop counters");
                    0
                }),
                bans: Vec::new(),
            };
        }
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
            interfaces,
            uncovered,
            stale_maps: !self.opened_maps_are_current(),
            dropped_total,
            bans,
        }
    }

    fn status(&self) -> XdpStatus {
        let attached = self.attached();
        let attached_indexes = self.attached_interfaces();
        let mut status = XdpStatus {
            loaded: true,
            enforced: self.check_enforcement(),
            uncovered: if attached_indexes.is_empty() {
                Vec::new()
            } else {
                self.uncovered_interfaces(&attached_indexes)
            },
            stale_maps: !self.opened_maps_are_current(),
            attach_modes: attached.iter().map(|(_, mode)| mode.to_string()).collect(),
            interfaces: attached.into_iter().map(|(name, _)| name).collect(),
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
        match self.guard() {
            Ok(guard) => status.guard = guard,
            Err(err) => status.error = Some(err.to_string()),
        }
        status.firewall = self.firewall_status();
        status.missing_maps = self.missing_proxy_maps();
        if self.guard.is_none() {
            status.missing_maps.push(GUARD_MAP.to_string());
        }
        if self.has_proxy_maps() {
            match self.synproxy_status() {
                Ok(synproxy) => status.synproxy = Some(synproxy),
                Err(err) => status.error = Some(err.to_string()),
            }
            match self.quic_status() {
                Ok(quic) => status.quic = Some(quic),
                Err(err) => status.error = Some(err.to_string()),
            }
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
        crate::threats::ThreatStore::forget_unbanned(ip);
        let Some((ip, entry)) = self.find_ban(ip).ok().flatten() else {
            return false;
        };
        let live = entry.is_live(sys::monotonic_ns());
        let deleted = self.delete_ban(ip);
        self.forget_ban_summary();
        match deleted {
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
        self.for_each_ban_in(|ip, entry, in_auto| {
            if entry.preset_id == preset as u8 {
                matching.push((ip, in_auto, entry.is_live(now)));
            }
        });

        let mut removed = 0;
        for (ip, in_auto, live) in matching {
            match self.delete_ban_in(ip, in_auto) {
                Ok(deleted) => removed += u64::from(deleted && live),
                Err(err) => warn!(%err, %ip, "Failed to remove an XDP ban"),
            }
        }
        self.forget_ban_summary();
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l7_ban_keys_send_only_possible_bans_to_the_maps() {
        let keys = L7BanKeys::default();
        let ip = |raw: &str| raw.parse::<IpAddr>().expect("ip");
        assert!(keys.may_be_banned(ip("192.0.2.1"), 100), "unseeded");
        keys.seeded.store(true, Ordering::Release);

        keys.record(ip("192.0.2.1"), 0, 1_000, 100);
        keys.record(ip("2001:db8:1:2::"), 64, 0, 100);
        assert!(keys.may_be_banned(ip("192.0.2.1"), 500));
        assert!(!keys.may_be_banned(ip("192.0.2.1"), 1_000), "expired");
        assert!(!keys.may_be_banned(ip("192.0.2.2"), 500));
        assert!(keys.may_be_banned(ip("2001:db8:1:2::7"), 500));
        assert!(keys.may_be_banned(ip("2001:db8:ffff::1"), 500), "same /32");
        assert!(!keys.may_be_banned(ip("2001:db9::1"), 500));

        keys.record(ip("2001:db8::"), 24, 0, 100);
        assert!(
            keys.may_be_banned(ip("2001:db9::1"), 500),
            "a wider ban turns it off"
        );

        let mark = keys.begin_walk(500);
        keys.record(ip("2001:db8::"), 24, 0, 500);
        keys.end_walk(mark);
        assert!(
            keys.may_be_banned(ip("2001:db9::1"), 500),
            "a walk that still meets the wide ban keeps it off"
        );
        let mark = keys.begin_walk(1_000);
        keys.record(ip("2001:db8:1:2::"), 64, 0, 1_000);
        keys.end_walk(mark);
        assert!(
            !keys.may_be_banned(ip("2001:db9::1"), 1_000),
            "a walk that fits turns it back on"
        );
        assert!(keys.may_be_banned(ip("2001:db8:1:2::7"), 1_000));
    }

    #[test]
    fn a_prefix_marks_every_slash24_it_touches() {
        let bits = |network: &str| {
            let IpNetwork::V4(network) = network.parse().expect("network") else {
                panic!("IPv4 only");
            };
            slash24s(network)
        };

        assert_eq!(bits("10.1.2.3/32"), 0x0a_0102..0x0a_0103);
        assert_eq!(bits("10.1.2.0/24"), 0x0a_0102..0x0a_0103);
        assert_eq!(bits("10.1.2.0/23"), 0x0a_0102..0x0a_0104);
        assert_eq!(bits("10.0.0.0/8"), 0x0a_0000..0x0b_0000);
        assert_eq!(bits("0.0.0.0/0"), 0..1 << 24);
    }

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
                let value = value.split_whitespace().next()?;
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
            ("PRESET_ASN", PRESET_ASN),
            ("PRESET_SYNPROXY", PRESET_SYNPROXY),
            ("BAN_FLAG_STORED", BAN_FLAG_STORED),
            ("BAN_FLAG_L7", BAN_FLAG_L7),
            ("BAN_FLAG_PREFIX", BAN_FLAG_PREFIX),
            ("BAN_FLAG_AUTO", BAN_FLAG_AUTO),
            ("CIDR_ACTION_PASS", CIDR_ACTION_PASS),
            ("CIDR_ACTION_DROP", CIDR_ACTION_DROP),
            ("CIDR_ACTION_TRUST", CIDR_ACTION_TRUST),
        ] {
            assert_eq!(c_define(name), u32::from(value), "{name}");
        }
        assert_eq!(c_define("PRESET_SLOTS"), PRESET_SLOTS);
        assert_eq!(c_define("CIDR_SET_MANAGED"), u32::from(CIDR_SET_MANAGED));
        assert_eq!(c_define("CIDR_SET_LOCAL"), u32::from(CIDR_SET_LOCAL));
        for (name, cell) in [
            ("SYNPROXY_STAT_SYN", SYNPROXY_STAT_SYN),
            ("SYNPROXY_STAT_SYNACK_SENT", SYNPROXY_STAT_SYNACK_SENT),
            ("SYNPROXY_STAT_BUDGET_DROP", SYNPROXY_STAT_BUDGET_DROP),
            ("SYNPROXY_STAT_EGRESS_DROP", SYNPROXY_STAT_EGRESS_DROP),
            ("SYNPROXY_STAT_COOKIE_OK", SYNPROXY_STAT_COOKIE_OK),
            ("SYNPROXY_STAT_COOKIE_BAD", SYNPROXY_STAT_COOKIE_BAD),
            ("SYNPROXY_STAT_VALIDATED_PASS", SYNPROXY_STAT_VALIDATED_PASS),
            ("SYNPROXY_STAT_ASSIGN_FAILED", SYNPROXY_STAT_ASSIGN_FAILED),
            ("SYNPROXY_STAT_SHAPE_DROP", SYNPROXY_STAT_SHAPE_DROP),
            (
                "SYNPROXY_STAT_VALIDATED_CAPPED",
                SYNPROXY_STAT_VALIDATED_CAPPED,
            ),
            ("SYNPROXY_STAT_SLOTS", SYNPROXY_STAT_SLOTS),
        ] {
            assert_eq!(c_define(name) as usize, cell, "{name}");
        }
        assert_eq!(c_define("STAT_WHITELISTED"), STAT_WHITELISTED);
        assert_eq!(c_define("STAT_MALFORMED"), STAT_MALFORMED);
        assert_eq!(c_define("STAT_NON_IP"), STAT_NON_IP);
        assert_eq!(c_define("AMP_PORT_SLOTS"), AMP_PORT_SLOTS);
        assert!(HEADER.contains(&format!("LIMIT_MAX_PPS {LIMIT_MAX_PPS}ULL")));
        assert!(HEADER.contains(&format!("LIMIT_MAX_RATE_BYTES {LIMIT_MAX_RATE_BYTES}ULL")));
        assert!(HEADER.contains("LIMIT_MAX_BURST (1ULL << 50)"));
    }

    #[test]
    fn struct_sizes_match_the_c_contract() {
        for (name, size) in [
            ("ban_entry", BAN_ENTRY_SIZE),
            ("cidr_rule", CIDR_RULE_SIZE),
            ("cidr_key_v4", CIDR_KEY_V4_SIZE),
            ("cidr_key_v6", CIDR_KEY_V6_SIZE),
            ("xdp_limits", XDP_LIMITS_SIZE),
            ("xdp_source_guard", GUARD_SIZE),
        ] {
            let assertion = format!("sizeof(struct {name}) == {size},");
            assert!(HEADER.contains(&assertion), "{assertion}");
        }
    }

    #[test]
    fn a_rewrite_clears_only_bits_it_knew_and_keeps_new_ones() {
        let live = [AtomicU64::new(0b1111)];
        let before = [0b0111];
        live[0].fetch_or(0b1000, Ordering::SeqCst);
        settle_words(&live, &before, &[0b0001]);
        assert_eq!(
            live[0].load(Ordering::SeqCst),
            0b1001,
            "bit 3 was set after the snapshot"
        );
    }

    #[test]
    fn ipv6_hint_bits_cover_global_unicast_only() {
        let bits = |raw: &str| match raw.parse::<IpNetwork>().expect("network") {
            IpNetwork::V6(network) => slash27s(network),
            IpNetwork::V4(_) => unreachable!(),
        };
        assert_eq!(bits("2000::/27"), 0..1);
        assert_eq!(bits("2001:db8::/32").len(), 1);
        assert_eq!(bits("2000::/24"), 0..8);
        assert_eq!(bits("2000::/3"), 0..1 << 24);
        assert_eq!(bits("::/0"), 0..1 << 24);
        assert_eq!(bits("fd00::/8"), 0..0);
        assert_eq!(bits("4000::/2"), 0..0);
    }

    #[test]
    fn limit_fields_follow_the_c_struct_in_order() {
        let body = HEADER
            .split("struct xdp_limits {")
            .nth(1)
            .and_then(|rest| rest.split("};").next())
            .expect("struct xdp_limits");
        let mut fields: Vec<&str> = body
            .lines()
            .filter_map(|line| line.trim().strip_prefix("__u64 "))
            .map(|field| field.trim_end_matches(';'))
            .filter(|field| !field.starts_with("reserved"))
            .collect();
        assert_eq!(
            fields.pop(),
            Some("icmp_echo_total_pps"),
            "the budget L7 writes by offset follows the flag"
        );
        assert_eq!(ICMP_ECHO_TOTAL_OFFSET, (fields.len()) * 8);
        assert_eq!(
            fields.pop(),
            Some("v6_prefix_bans_only"),
            "the flag L7 writes by offset follows the limits"
        );
        assert_eq!(PREFIX_BANS_ONLY_OFFSET, fields.len() * 8);
        let json = serde_json::to_value(XdpLimitValues::default()).expect("json");
        let names: Vec<&str> = json
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();

        assert_eq!(fields.len(), LIMIT_FIELDS);
        let mut sorted_fields = fields.clone();
        sorted_fields.push("icmp_echo_total_pps");
        sorted_fields.sort_unstable();
        assert_eq!(names, sorted_fields, "serde_json sorts the keys");

        let probe = XdpLimitValues::from_fields(std::array::from_fn(|index| index as u64));
        let probe = serde_json::to_value(probe).expect("json");
        for (index, field) in fields.iter().enumerate() {
            assert_eq!(probe[field], index as u64, "{field} is field {index}");
        }
    }

    #[test]
    fn guard_fields_follow_the_c_struct_in_order() {
        let body = HEADER
            .split("struct xdp_source_guard {")
            .nth(1)
            .and_then(|rest| rest.split("};").next())
            .expect("struct xdp_source_guard");
        let fields: Vec<&str> = body
            .lines()
            .filter_map(|line| line.trim().strip_prefix("__u64 "))
            .filter_map(|field| field.split(';').next())
            .filter(|field| !field.starts_with("reserved"))
            .collect();
        assert_eq!(
            fields,
            [
                "pps",
                "pps_burst",
                "ban_after",
                "ban_window_secs",
                "ban_secs"
            ]
        );

        let mut bytes = [0xAB; GUARD_SIZE];
        let values = XdpGuardValues {
            pps: 1,
            pps_burst: 2,
            ban_after: 3,
            ban_window_secs: 4,
            ban_secs: 5,
        };
        values.write_into(&mut bytes);
        assert_eq!(XdpGuardValues::from_bytes(&bytes), values);
        assert_eq!(bytes[16..24], 3u64.to_ne_bytes());
        assert_eq!(
            bytes[GUARD_FIELDS * 8..],
            [0xAB; GUARD_SIZE - GUARD_FIELDS * 8]
        );
    }

    #[test]
    fn writing_limits_keeps_the_prefix_flag_and_sets_the_echo_budget() {
        let mut bytes = [0xAB; XDP_LIMITS_SIZE];
        let values = XdpLimitValues {
            syn_pps: 500,
            v6_max_ext: 3,
            icmp_echo_total_pps: 2000,
            ..XdpLimitValues::default()
        };

        values.write_into(&mut bytes);

        assert_eq!(XdpLimitValues::from_bytes(&bytes), values);
        assert_eq!(
            bytes[PREFIX_BANS_ONLY_OFFSET..ICMP_ECHO_TOTAL_OFFSET],
            [0xAB; 8]
        );
        assert_eq!(ICMP_ECHO_TOTAL_OFFSET + 8, XDP_LIMITS_SIZE);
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
            prefixlen: 0,
            cause: 0,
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
        let auto = BanEntry {
            cause: PRESET_SYNFLOOD,
            ..entry(BAN_FLAG_AUTO, 500)
        };
        assert_eq!(
            origins.creator(ip, &auto),
            BanCreator::Xdp {
                cause: "synflood".to_string()
            }
        );
        let from_bytes = BanEntry::from_bytes(&auto.to_bytes()).expect("entry");
        assert_eq!(from_bytes, auto);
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
            preset_asn: false,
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
            flags: BAN_FLAG_STORED | BAN_FLAG_PREFIX,
            prefixlen: 56,
            cause: 0,
        };

        let bytes = entry.to_bytes();

        assert_eq!(bytes[..8], entry.expires_at_ns.to_ne_bytes());
        assert_eq!(bytes[8..16], entry.dropped_packets.to_ne_bytes());
        assert_eq!(bytes[16], PRESET_RATELIMIT);
        assert_eq!(bytes[17], BAN_FLAG_STORED | BAN_FLAG_PREFIX);
        assert_eq!(bytes[18], 56);
        assert_eq!(bytes[19..], [0; 5]);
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
            prefixlen: 0,
            cause: 0,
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
            prefixlen: 0,
            cause: 0,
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
