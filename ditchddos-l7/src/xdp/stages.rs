//! Writes the maps of the programs `xdp_filter` tail-calls: protected targets with their profiles
//! and source lists, service filters, TCP state and the host's own addresses.

use super::destinations::DESTINATION_MAP;
use super::l3_signatures::{SIGNATURE_SIZE, SIGNATURE_SLOTS, SignatureCell, SignatureStatus};
use super::manager::{ban_sooner, ephemeral_port_floor};
use super::maps::{
    BUCKET_KEY_SIZE, DST_TRAFFIC_SIZE, Expected, GUARD_SIZE, PRESET_SLOTS, PRESET_TCP_STATE,
    XDP_LIMITS_SIZE, XdpError, open_checked, open_if_pinned,
};
use super::sys::{
    self, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_LPM_TRIE,
    BPF_MAP_TYPE_LRU_PERCPU_HASH, BPF_MAP_TYPE_PERCPU_ARRAY, BPF_MAP_TYPE_RINGBUF, Map,
};
use super::{XdpGuardValues, XdpLimitValues, XdpMaps};
use crate::config::{
    ConfigEngine, DitchConfig, MAX_RULES_PER_PREFIX, ObservableMode, ServiceKind, ServiceRates,
    ServicesConfig, TargetProfile, TargetSources, TcpStateConfig, XdpLimitsConfig,
};
use crate::ipset::{
    IpSetCategory, IpSetManager, IpSetSnapshot, asn_set_name, parse_cidr_entry, read_networks_with,
};
use crate::under_attack::UnderAttack;
use ip_network::IpNetwork;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Its pin says that the loaded object has all of these, and that a preset may hold `observe`.
pub const STAGE_MAP: &str = "xdp_stage_config";

const STAGE_CONFIG_SIZE: usize = 64;
const TARGET_KEY_SIZE: usize = 20;
const TARGET_ENTRY_SIZE: usize = 64;
const TARGET_RULE_SIZE: usize = 8;
const PROFILE_SIZE: usize = 256;
const PROFILE_SLOTS: usize = 64;
const LIST_KEY_SIZE: usize = 24;
const LIST_FIXED_BITS: u32 = 32;
const TARGET_STATS_SIZE: usize = 32;
const SERVICE_CONFIG_SIZE: usize = 64;
const SERVICE_KINDS: usize = 64;
const SERVICE_REASONS: usize = 4;
const LOCAL_ADDR_MAX: usize = 4_096;

pub(super) const FLAG_TARGETS: u32 = 0x1;
pub(super) const FLAG_SERVICES: u32 = 0x2;
pub(super) const FLAG_TCP_STATE: u32 = 0x4;
pub(super) const FLAG_SIGNATURES: u32 = 0x8;
pub(super) const FLAG_SAMPLES: u32 = 0x10;
const FLAG_LOCAL_ADDRS: u32 = 0x20;
pub(super) const FLAG_DESTINATIONS: u32 = 0x40;

const PROFILE_OBSERVE: u32 = 0x1;
const PROFILE_IGNORE_LISTS: u32 = 0x2;
const PROFILE_LISTS: u32 = 0x4;
const PROFILE_ALLOW_ONLY: u32 = 0x8;
const PROFILE_SYN_RESET: u32 = 0x10;
const PROFILE_NO_TCP_STATE: u32 = 0x20;

const LIST_DENY: u8 = 1;
const LIST_ALLOW: u8 = 2;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const PRESET_OFF: u32 = 0;
const PRESET_ON: u32 = 1;
const PRESET_OBSERVE: u32 = 2;

const SERVICE_FIVEM_TCP: u8 = 17;
const SERVICE_NAMES: [(u8, &str); 24] = [
    (8, "source"),
    (9, "fivem"),
    (10, "minecraft"),
    (11, "raknet"),
    (12, "webrtc"),
    (13, "teamspeak"),
    (14, "openvpn"),
    (15, "mumble"),
    (16, "sip"),
    (SERVICE_FIVEM_TCP, "fivem_tcp"),
    (18, "dns"),
    (19, "dns_tcp"),
    (20, "tls"),
    (21, "http"),
    (22, "tcp"),
    (23, "redis"),
    (24, "rdp"),
    (25, "rdp_udp"),
    (26, "cs2"),
    (27, "csgo"),
    (28, "scpsl"),
    (29, "wireguard"),
    (30, "quic"),
    (31, "udp"),
];

const TICK: Duration = Duration::from_secs(2);
const ADDRESS_REFRESH: Duration = Duration::from_secs(30);
/// Rereads the maps whole, which also undoes what `ditchddos-xdp` changed meanwhile.
const FULL_RECHECK: Duration = Duration::from_secs(30);

/// The byte a service has in `xdp_fw_ports`.
pub(super) const fn service_cell(kind: ServiceKind, tcp: bool) -> u8 {
    match kind {
        ServiceKind::Source => 8,
        ServiceKind::Fivem if tcp => SERVICE_FIVEM_TCP,
        ServiceKind::Fivem => 9,
        ServiceKind::Minecraft => 10,
        ServiceKind::Raknet => 11,
        ServiceKind::Webrtc => 12,
        ServiceKind::Teamspeak => 13,
        ServiceKind::Openvpn => 14,
        ServiceKind::Mumble => 15,
        ServiceKind::Sip => 16,
        ServiceKind::Dns => 18,
        ServiceKind::DnsTcp => 19,
        ServiceKind::Tls => 20,
        ServiceKind::Http => 21,
        ServiceKind::Tcp => 22,
        ServiceKind::Redis => 23,
        ServiceKind::Rdp => 24,
        ServiceKind::RdpUdp => 25,
        ServiceKind::Cs2 => 26,
        ServiceKind::Csgo => 27,
        ServiceKind::Scpsl => 28,
        ServiceKind::Wireguard => 29,
        ServiceKind::Quic => 30,
        ServiceKind::Udp => 31,
    }
}

#[derive(Debug)]
pub(super) struct StageMaps {
    config: Map,
    observed: Map,
    profiles: Map,
    targets: Map,
    target_lists: Map,
    target_stats: Map,
    service_config: Map,
    service_stats: Map,
    signatures: Map,
    signature_stats: Map,
    pub(super) samples: Map,
    local_addrs: Map,
    /// `None` when the loaded `ditchddos-l3` predates destination counters.
    pub(super) destinations: Option<Map>,
    pub(super) reflected: Mutex<super::destinations::Reflected>,
    /// The target each profile slot stands for, which the maps do not hold.
    names: Mutex<BTreeMap<u32, String>>,
}

impl StageMaps {
    pub(super) fn open(pin_dir: &Path) -> Result<Option<Self>, XdpError> {
        if !pin_dir.join(STAGE_MAP).exists() {
            return Ok(None);
        }
        let open = |name, map_type, key_size, value_size, min_entries| {
            open_checked(
                pin_dir,
                &Expected {
                    name,
                    map_type,
                    key_size,
                    value_size,
                    min_entries,
                },
            )
        };
        let array = |name, value_size, entries: usize| {
            open(name, BPF_MAP_TYPE_ARRAY, 4, value_size, entries as u32)
        };
        let counters = |name, value_size, entries: usize| {
            open(
                name,
                BPF_MAP_TYPE_PERCPU_ARRAY,
                4,
                value_size,
                entries as u32,
            )
        };
        Ok(Some(Self {
            config: array(STAGE_MAP, STAGE_CONFIG_SIZE, 1)?,
            observed: counters("xdp_observed", 8, PRESET_SLOTS as usize)?,
            profiles: array("xdp_profiles", PROFILE_SIZE, PROFILE_SLOTS)?,
            targets: open(
                "xdp_targets",
                BPF_MAP_TYPE_LPM_TRIE,
                TARGET_KEY_SIZE,
                TARGET_ENTRY_SIZE,
                1,
            )?,
            target_lists: open(
                "xdp_target_lists",
                BPF_MAP_TYPE_LPM_TRIE,
                LIST_KEY_SIZE,
                1,
                1,
            )?,
            target_stats: counters("xdp_target_stats", TARGET_STATS_SIZE, PROFILE_SLOTS)?,
            service_config: array("xdp_service_config", SERVICE_CONFIG_SIZE, SERVICE_KINDS)?,
            service_stats: counters("xdp_service_stats", 8, SERVICE_KINDS * SERVICE_REASONS)?,
            signatures: array("xdp_signatures", SIGNATURE_SIZE, SIGNATURE_SLOTS)?,
            signature_stats: counters("xdp_signature_stats", 8, SIGNATURE_SLOTS)?,
            samples: open("xdp_samples", BPF_MAP_TYPE_RINGBUF, 0, 0, 4_096)?,
            local_addrs: open("xdp_local_addrs", BPF_MAP_TYPE_HASH, BUCKET_KEY_SIZE, 1, 1)?,
            destinations: open_if_pinned(
                pin_dir,
                &Expected {
                    name: DESTINATION_MAP,
                    map_type: BPF_MAP_TYPE_LRU_PERCPU_HASH,
                    key_size: BUCKET_KEY_SIZE,
                    value_size: DST_TRAFFIC_SIZE,
                    min_entries: 1,
                },
            )?,
            reflected: Mutex::default(),
            names: Mutex::default(),
        }))
    }

    /// Changes only the bits of `mask` and the sampling fields `edit` touches.
    pub(super) fn edit_config(
        &self,
        mask: u32,
        flags: u32,
        edit: impl FnOnce(&mut StageCell),
    ) -> Result<bool, XdpError> {
        Ok(self.config.edit_slot::<STAGE_CONFIG_SIZE>(|bytes| {
            let mut cell = StageCell::from_bytes(bytes);
            cell.flags = (cell.flags & !mask) | (flags & mask);
            edit(&mut cell);
            cell.write_into(bytes);
        })?)
    }

    fn cell(&self) -> Result<StageCell, XdpError> {
        Ok(StageCell::from_bytes(&self.config.read_slot()?))
    }

    fn keys<const N: usize>(map: &Map) -> Result<BTreeSet<[u8; N]>, XdpError> {
        let mut keys = BTreeSet::new();
        let mut next = [0u8; N];
        let mut key: Option<[u8; N]> = None;
        while map.next_key(key.as_ref().map(|key| &key[..]), &mut next)? {
            // A key deleted meanwhile sends the walk back to the start.
            if !keys.insert(next) {
                break;
            }
            key = Some(next);
        }
        Ok(keys)
    }

    fn write_changed(map: &Map, key: &[u8], value: &[u8]) -> Result<usize, XdpError> {
        let mut current = vec![0u8; value.len()];
        if map.lookup(key, &mut current)? && current == value {
            return Ok(0);
        }
        map.update(key, value)?;
        Ok(1)
    }

    fn counter(map: &Map, slot: u32) -> Result<u64, XdpError> {
        Ok(Self::words::<1>(map, slot)?[0])
    }

    /// A per-CPU cell of `N` counters summed over CPUs.
    fn words<const N: usize>(map: &Map, slot: u32) -> Result<[u64; N], XdpError> {
        let mut values = vec![0u8; sys::possible_cpus()? * N * size_of::<u64>()];
        map.lookup(&slot.to_ne_bytes(), &mut values)?;
        let mut totals = [0u64; N];
        for (index, word) in values.as_chunks::<8>().0.iter().enumerate() {
            let total = &mut totals[index % N];
            *total = total.saturating_add(u64::from_ne_bytes(*word));
        }
        Ok(totals)
    }

    pub(super) fn signature(&self, slot: u32) -> Result<SignatureCell, XdpError> {
        let mut bytes = [0u8; SIGNATURE_SIZE];
        self.signatures.lookup(&slot.to_ne_bytes(), &mut bytes)?;
        Ok(SignatureCell::from_bytes(&bytes))
    }

    pub(super) fn write_signature(&self, slot: u32, cell: &SignatureCell) -> Result<(), XdpError> {
        self.signatures
            .update(&slot.to_ne_bytes(), &cell.to_bytes())
            .map_err(XdpError::Map)
    }

    pub(super) fn signature_hits(&self, slot: u32) -> Result<u64, XdpError> {
        Self::counter(&self.signature_stats, slot)
    }

    pub(super) fn target_name(&self, profile: u32) -> Option<String> {
        self.names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&profile)
            .cloned()
    }

    /// The packets each preset would have dropped, by slot.
    pub fn observed_counters(&self) -> Result<[u64; PRESET_SLOTS as usize], XdpError> {
        let mut totals = [0u64; PRESET_SLOTS as usize];
        for (slot, total) in (0..PRESET_SLOTS).zip(totals.iter_mut()) {
            *total = Self::counter(&self.observed, slot)?;
        }
        Ok(totals)
    }

    /// The host's addresses, new ones before old ones go, so that none is missing in between.
    /// Whatever is not listed counts as forwarded, which the SYN proxy leaves alone, so before the
    /// network is up every address counts as local.
    fn refresh_addresses(&self, addresses: &[IpAddr]) -> Result<(), XdpError> {
        if !addresses.iter().any(is_configured) || addresses.len() > LOCAL_ADDR_MAX {
            self.edit_config(FLAG_LOCAL_ADDRS, 0, |_| {})?;
            return Ok(());
        }
        let wanted: BTreeSet<[u8; 16]> = addresses.iter().map(|ip| mapped(*ip)).collect();
        let current = Self::keys::<BUCKET_KEY_SIZE>(&self.local_addrs)?;
        for key in wanted.difference(&current) {
            self.local_addrs.update(key, &[1])?;
        }
        for key in current.difference(&wanted) {
            self.local_addrs.delete(key)?;
        }
        self.edit_config(FLAG_LOCAL_ADDRS, FLAG_LOCAL_ADDRS, |_| {})?;
        Ok(())
    }
}

/// Whether the network configured the address, rather than the kernel by itself.
fn is_configured(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !ip.is_loopback() && !ip.is_link_local(),
        IpAddr::V6(ip) => !ip.is_loopback() && !ip.is_unicast_link_local(),
    }
}

fn mapped(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    }
}

fn mapped_network(network: IpNetwork) -> (u32, [u8; 16]) {
    let bits = u32::from(network.netmask());
    match network {
        IpNetwork::V4(network) => (96 + bits, mapped(network.network_address().into())),
        IpNetwork::V6(network) => (bits, mapped(network.network_address().into())),
    }
}

/// `struct xdp_stage_config` without its spare fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct StageCell {
    pub(super) flags: u32,
    pub(super) sample_one_in: u32,
    pub(super) sample_until_ns: u64,
    unknown_pps: u64,
    unknown_burst: u64,
    flow_idle_secs: u64,
    pub(super) sample_max_pps: u64,
}

impl StageCell {
    fn from_bytes(bytes: &[u8; STAGE_CONFIG_SIZE]) -> Self {
        let u32_at = |at: usize| u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("4"));
        let u64_at = |at: usize| u64::from_ne_bytes(bytes[at..at + 8].try_into().expect("8"));
        Self {
            flags: u32_at(0),
            sample_one_in: u32_at(4),
            sample_until_ns: u64_at(8),
            unknown_pps: u64_at(16),
            unknown_burst: u64_at(24),
            flow_idle_secs: u64_at(32),
            sample_max_pps: u64_at(40),
        }
    }

    fn write_into(&self, bytes: &mut [u8; STAGE_CONFIG_SIZE]) {
        bytes[0..4].copy_from_slice(&self.flags.to_ne_bytes());
        bytes[4..8].copy_from_slice(&self.sample_one_in.to_ne_bytes());
        for (at, value) in [
            (8, self.sample_until_ns),
            (16, self.unknown_pps),
            (24, self.unknown_burst),
            (32, self.flow_idle_secs),
            (40, self.sample_max_pps),
        ] {
            bytes[at..at + 8].copy_from_slice(&value.to_ne_bytes());
        }
    }
}

/// A profile slot for each target. By name, so that adding or reordering targets rarely moves one
/// to another slot, whose counters and signatures would then be another target's.
#[must_use]
pub(super) fn profile_slots(targets: &[TargetProfile]) -> Vec<u32> {
    let slots = PROFILE_SLOTS as u32 - 1;
    let mut order: Vec<usize> = (0..targets.len()).collect();
    order.sort_by_key(|index| targets[*index].name.to_lowercase());
    let mut taken = BTreeSet::new();
    let mut assigned = vec![0; targets.len()];
    for index in order.into_iter().take(slots as usize) {
        let hash = targets[index]
            .name
            .to_lowercase()
            .bytes()
            .fold(0x811c_9dc5_u32, |hash, byte| {
                (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
            });
        let slot = (0..slots)
            .map(|step| (hash % slots + step) % slots + 1)
            .find(|slot| taken.insert(*slot))
            .unwrap_or(0);
        assigned[index] = slot;
    }
    assigned
}

/// Protocol or 0 for any, first and last port, and profile slot.
type TargetRule = (u8, u16, u16, u8);

/// The rules of a network, then those of each wider one: the filter reads the entry of the narrowest
/// network alone, so that a rule for one port of a host would otherwise leave its other ports
/// outside the target that names the whole network.
fn with_covering_rules(
    rules: &BTreeMap<(u32, [u8; 16]), Vec<TargetRule>>,
    bits: u32,
    address: &[u8; 16],
    own: &[TargetRule],
) -> Vec<TargetRule> {
    let mut list = own.to_vec();
    for wider in (0..bits).rev() {
        let network = u128::from_be_bytes(*address) & !(u128::MAX >> wider);
        for rule in rules
            .get(&(wider, network.to_be_bytes()))
            .into_iter()
            .flatten()
        {
            let hidden = list.iter().any(|(proto, low, high, _)| {
                (*proto == 0 || *proto == rule.0) && *low <= rule.1 && *high >= rule.2
            });
            if !hidden {
                list.push(*rule);
            }
        }
    }
    list
}

type TargetEntries = BTreeMap<[u8; TARGET_KEY_SIZE], [u8; TARGET_ENTRY_SIZE]>;

/// Also returns the networks whose entry has no room for every rule of the wider ones.
fn target_entries(targets: &[TargetProfile], slots: &[u32]) -> (TargetEntries, Vec<IpAddr>) {
    // The most specific rule of a network comes first, since the filter takes the first match.
    let mut rules: BTreeMap<(u32, [u8; 16]), Vec<TargetRule>> = BTreeMap::new();
    for (target, slot) in targets.iter().zip(slots) {
        for matched in &target.matches {
            let Some(network) = parse_cidr_entry(matched.network.trim()) else {
                continue;
            };
            let protocols: Vec<u8> = match matched.proto {
                None => vec![0],
                Some(proto) => [(proto.tcp(), IPPROTO_TCP), (proto.udp(), IPPROTO_UDP)]
                    .into_iter()
                    .filter_map(|(wanted, number)| wanted.then_some(number))
                    .collect(),
            };
            let ranges: Vec<(u16, u16)> = if matched.ports.is_empty() {
                vec![(0, u16::MAX)]
            } else {
                matched
                    .ports
                    .iter()
                    .map(|range| (range.first, range.last))
                    .collect()
            };
            let list = rules.entry(mapped_network(network)).or_default();
            for proto in protocols {
                for (low, high) in &ranges {
                    list.push((proto, *low, *high, *slot as u8));
                }
            }
        }
    }
    for list in rules.values_mut() {
        list.sort_by_key(|(proto, low, high, _)| (high - low, *proto == 0, *low));
    }
    let mut crowded = Vec::new();
    let entries = rules
        .iter()
        .map(|((bits, address), own)| {
            let list = with_covering_rules(&rules, *bits, address, own);
            if list.len() > MAX_RULES_PER_PREFIX {
                crowded.push(IpAddr::from(*address).to_canonical());
            }
            let mut key = [0u8; TARGET_KEY_SIZE];
            key[..4].copy_from_slice(&bits.to_ne_bytes());
            key[4..].copy_from_slice(address);
            let mut entry = [0u8; TARGET_ENTRY_SIZE];
            for (bytes, (proto, low, high, slot)) in entry
                .as_chunks_mut::<TARGET_RULE_SIZE>()
                .0
                .iter_mut()
                .zip(list)
            {
                bytes[0] = proto;
                bytes[1] = slot;
                bytes[2..4].copy_from_slice(&low.to_ne_bytes());
                bytes[4..6].copy_from_slice(&high.to_ne_bytes());
            }
            (key, entry)
        })
        .collect();
    (entries, crowded)
}

fn preset_bit(name: &str) -> u32 {
    super::maps::DROP_SLOTS
        .iter()
        .find(|(_, known)| *known == name)
        .map_or(0, |(slot, _)| 1 << slot)
}

/// `lists_complete` is off when a list the target names could not be read: an allow list with a
/// hole would shut out the very sources it is there for, so it stops applying.
fn profile_bytes(
    target: &TargetProfile,
    base: &XdpLimitsConfig,
    ban_prefix: u8,
    lists_complete: bool,
    sooner: bool,
) -> [u8; PROFILE_SIZE] {
    let mut limits = target.limits.apply(base);
    if sooner {
        limits.auto_ban_after = ban_sooner(limits.auto_ban_after);
    }
    let mut bytes = [0u8; PROFILE_SIZE];
    let mut cell = [0u8; XDP_LIMITS_SIZE];
    XdpLimitValues::from_config(&limits, ephemeral_port_floor(), ban_prefix).write_into(&mut cell);
    bytes[..XDP_LIMITS_SIZE].copy_from_slice(&cell);
    let mut cell = [0u8; GUARD_SIZE];
    XdpGuardValues::from_config(&limits).write_into(&mut cell);
    bytes[XDP_LIMITS_SIZE..XDP_LIMITS_SIZE + GUARD_SIZE].copy_from_slice(&cell);

    let flags = [
        (target.observe, PROFILE_OBSERVE),
        (target.ignore_host_lists, PROFILE_IGNORE_LISTS),
        (
            !target.deny.is_empty() || !target.allow.is_empty(),
            PROFILE_LISTS,
        ),
        (target.allow_only && lists_complete, PROFILE_ALLOW_ONLY),
        (target.syn_reset, PROFILE_SYN_RESET),
        (target.skip_tcp_state, PROFILE_NO_TCP_STATE),
    ]
    .into_iter()
    .filter_map(|(on, flag)| on.then_some(flag))
    .fold(0u32, |flags, flag| flags | flag);
    let (mut overridden, mut value) = (0u32, 0u32);
    for (name, on) in &target.presets {
        let bit = preset_bit(name);
        overridden |= bit;
        value |= if *on { bit } else { 0 };
    }
    for (at, word) in [(192, flags), (196, overridden), (200, value)] {
        bytes[at..at + 4].copy_from_slice(&word.to_ne_bytes());
    }
    bytes
}

fn service_bytes(rates: ServiceRates) -> [u8; SERVICE_CONFIG_SIZE] {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let milli = (rates.rate * 1_000.0).round() as u64;
    // A rate too low for the filter's unit must not turn into none.
    let milli = if rates.rate > 0.0 { milli.max(1) } else { 0 };
    let mut bytes = [0u8; SERVICE_CONFIG_SIZE];
    for (cell, value) in bytes.as_chunks_mut::<8>().0.iter_mut().zip([
        milli,
        rates.burst,
        rates.packets,
        rates.packets_burst,
        rates.total,
        rates.total_burst,
    ]) {
        *cell = value.to_ne_bytes();
    }
    bytes
}

fn service_cells(services: &ServicesConfig) -> Vec<(u8, [u8; SERVICE_CONFIG_SIZE])> {
    ServiceKind::ALL
        .into_iter()
        .flat_map(|kind| {
            [(kind.udp(), false), (kind.tcp(), true)]
                .into_iter()
                .filter_map(move |(used, tcp)| used.then_some((kind, tcp)))
        })
        .map(|(kind, tcp)| {
            (
                service_cell(kind, tcp),
                service_bytes(services.rates_of(kind, tcp)),
            )
        })
        .collect()
}

type Lists = BTreeMap<[u8; LIST_KEY_SIZE], u8>;

/// Reads the source lists of every target. The second value says, per target, whether each set it
/// names was there and readable.
fn read_lists(
    targets: &[TargetProfile],
    slots: &[u32],
    sets: &IpSetSnapshot,
) -> (Lists, Vec<bool>) {
    let mut lists = Lists::new();
    let mut complete = vec![true; targets.len()];
    for ((target, slot), complete) in targets.iter().zip(slots).zip(&mut complete) {
        // `allow` last, so that it wins a network both name.
        for (sources, action) in [(&target.deny, LIST_DENY), (&target.allow, LIST_ALLOW)] {
            let mut add = |network: IpNetwork| {
                let (bits, address) = mapped_network(network);
                let mut key = [0u8; LIST_KEY_SIZE];
                key[..4].copy_from_slice(&(LIST_FIXED_BITS + bits).to_ne_bytes());
                key[4..8].copy_from_slice(&slot.to_ne_bytes());
                key[8..].copy_from_slice(&address);
                lists.insert(key, action);
            };
            sources
                .networks
                .iter()
                .filter_map(|entry| parse_cidr_entry(entry.trim()))
                .for_each(&mut add);
            for (category, name) in named_sets(sources) {
                let set = sets
                    .sets()
                    .iter()
                    .find(|set| set.category == category && set.name.eq_ignore_ascii_case(&name));
                let read = match set {
                    Some(set) => read_networks_with(&set.path, &mut add)
                        .map(|_| ())
                        .map_err(|err| err.to_string()),
                    None => Err("no such set is loaded".to_string()),
                };
                if let Err(error) = read {
                    warn!(target_name = %target.name, set = %name, %error, "A source list of a protected target is incomplete");
                    *complete = false;
                }
            }
        }
    }
    (lists, complete)
}

/// The first target on an address of this host whose lists refuse `source` on one of `ports`.
#[must_use]
pub fn target_that_refuses(
    targets: &[TargetProfile],
    sets: &IpSetSnapshot,
    source: IpAddr,
    ports: &[u16],
) -> Option<String> {
    let addresses = sys::interface_addresses();
    refusing_target(targets, sets, source, ports, &addresses)
}

fn refusing_target(
    targets: &[TargetProfile],
    sets: &IpSetSnapshot,
    source: IpAddr,
    ports: &[u16],
    addresses: &[IpAddr],
) -> Option<String> {
    if source.is_loopback() {
        return None;
    }
    let covers = |target: &&TargetProfile| {
        target.matches.iter().any(|matched| {
            parse_cidr_entry(matched.network.trim())
                .is_some_and(|network| addresses.iter().any(|ip| network.contains(*ip)))
                && matched.proto.is_none_or(|proto| proto.tcp())
                && (matched.ports.is_empty()
                    || matched
                        .ports
                        .iter()
                        .any(|range| ports.iter().any(|port| range.contains(*port))))
        })
    };
    let source = mapped(source);
    targets
        .iter()
        .filter(|target| !target.observe)
        .filter(covers)
        .find(|target| {
            let (lists, complete) = read_lists(std::slice::from_ref(*target), &[1], sets);
            let action = lists
                .iter()
                .map(|(key, action)| {
                    let bits = u32::from_ne_bytes(key[..4].try_into().expect("4 bytes"));
                    (bits - LIST_FIXED_BITS, &key[8..], action)
                })
                .filter(|(bits, address, _)| same_prefix(&source, address, *bits))
                .max_by_key(|(bits, _, _)| *bits)
                .map(|(_, _, action)| *action);
            if target.allow_only && complete[0] {
                action != Some(LIST_ALLOW)
            } else {
                action == Some(LIST_DENY)
            }
        })
        .map(|target| target.name.clone())
}

fn same_prefix(left: &[u8; 16], right: &[u8], bits: u32) -> bool {
    let whole = (bits / 8) as usize;
    let rest = bits % 8;
    left[..whole] == right[..whole]
        && (rest == 0 || (left[whole] ^ right[whole]) >> (8 - rest) == 0)
}

fn named_sets(sources: &TargetSources) -> impl Iterator<Item = (IpSetCategory, String)> + '_ {
    sources
        .countries
        .iter()
        .map(|country| (IpSetCategory::GeoIp, country.to_ascii_uppercase()))
        .chain(
            sources
                .asns
                .iter()
                .filter_map(|asn| Some((IpSetCategory::Asn, asn_set_name(asn)?))),
        )
}

/// Everything the lists are read from, so that they are read again only when it changed.
type ListKey = (Vec<TargetProfile>, u64);

/// What this process last wrote.
#[derive(Debug, Default)]
struct Written {
    targets: Option<(ListKey, Vec<bool>)>,
    checked: Option<Instant>,
    addresses: Option<Instant>,
    managed: u32,
    /// Until when TCP state only observes, while it learns the connections that exist.
    learning: Option<Instant>,
}

/// Owns the maps of `xdp.targets`, `xdp.services` and `xdp.tcp_state` while they are configured.
#[derive(Debug)]
pub struct StageController {
    maps: Arc<XdpMaps>,
    engine: ConfigEngine,
    ip_sets: IpSetManager,
    under_attack: UnderAttack,
    written: Mutex<Written>,
}

impl StageController {
    #[must_use]
    pub fn new(
        maps: Arc<XdpMaps>,
        engine: ConfigEngine,
        ip_sets: IpSetManager,
        under_attack: UnderAttack,
    ) -> Self {
        Self {
            maps,
            engine,
            ip_sets,
            under_attack,
            written: Mutex::default(),
        }
    }

    pub fn start(self) -> Option<tokio::task::JoinHandle<()>> {
        if self.maps.stage_maps().is_none() {
            let xdp = &self.engine.load().xdp;
            if xdp.targets.is_some()
                || xdp.services.is_some()
                || xdp.tcp_state.is_some()
                || xdp.signatures.is_some()
                || !xdp.observe.is_empty()
            {
                warn!(
                    "The loaded ditchddos-l3 predates protected targets, service filters, TCP state, signatures and observe mode; attach a current ditchddos-l3 to use them"
                );
            }
            return None;
        }
        let controller = Arc::new(self);
        Some(crate::supervise::spawn_critical(
            "XDP target and service sync",
            async move {
                let mut ticks = tokio::time::interval(TICK);
                ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    ticks.tick().await;
                    let tick = Arc::clone(&controller);
                    match tokio::task::spawn_blocking(move || tick.sync()).await {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            warn!(%err, "Failed to update the XDP targets and services");
                        }
                        Err(err) => {
                            warn!(%err, "The XDP target task failed");
                            return;
                        }
                    }
                }
            },
        ))
    }

    /// Brings the maps to the configuration. Runs blocking syscalls.
    pub fn sync(&self) -> Result<(), XdpError> {
        let Some(maps) = self.maps.stage_maps() else {
            return Ok(());
        };
        let config = self.engine.snapshot();
        let mut written = self
            .written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();

        // Outside the host's network namespace these would be some container's addresses.
        if written
            .addresses
            .is_none_or(|at| now.duration_since(at) >= ADDRESS_REFRESH)
            && !self.maps.attached_interfaces().is_empty()
        {
            maps.refresh_addresses(&sys::interface_addresses())?;
            written.addresses = Some(now);
        }

        self.sync_targets(maps, &config, &mut written, now)?;
        sync_services(maps, &config, &mut written)?;
        self.sync_tcp_state(maps, config.xdp.tcp_state.as_ref(), &mut written, now)
    }

    fn sync_targets(
        &self,
        maps: &StageMaps,
        config: &DitchConfig,
        written: &mut Written,
        now: Instant,
    ) -> Result<(), XdpError> {
        let Some(targets) = &config.xdp.targets else {
            if written.managed & FLAG_TARGETS != 0 {
                maps.edit_config(FLAG_TARGETS, 0, |_| {})?;
                for key in StageMaps::keys::<TARGET_KEY_SIZE>(&maps.targets)? {
                    maps.targets.delete(&key)?;
                }
                written.managed &= !FLAG_TARGETS;
                written.targets = None;
            }
            return Ok(());
        };
        let slots = profile_slots(targets);
        let sets = self.ip_sets.snapshot();
        let key: ListKey = (targets.clone(), sets.generation());
        let lists = match &written.targets {
            Some((known, _)) if *known == key => None,
            _ => Some(read_lists(targets, &slots, &sets)),
        };
        let complete = match (&lists, &written.targets) {
            (Some((_, complete)), _) | (None, Some((_, complete))) => complete.clone(),
            (None, None) => vec![true; targets.len()],
        };

        // An allow list is whole before the profile that obeys it, and stays until none does.
        let mut stale = Vec::new();
        let mut changed = 0;
        if let Some((lists, _)) = &lists {
            let current = StageMaps::keys::<LIST_KEY_SIZE>(&maps.target_lists)?;
            for (key, action) in lists {
                changed += StageMaps::write_changed(
                    &maps.target_lists,
                    key,
                    std::slice::from_ref(action),
                )?;
            }
            stale = current
                .into_iter()
                .filter(|key| !lists.contains_key(key))
                .collect();
        }

        let mut base = config.xdp.effective_limits().unwrap_or_default();
        if self.under_attack.tightens_limits()
            && let Some(tighter) = &config.xdp.under_attack.limits
        {
            base = tighter.apply(&base);
        }
        for ((target, slot), complete) in targets.iter().zip(&slots).zip(&complete) {
            changed += StageMaps::write_changed(
                &maps.profiles,
                &slot.to_ne_bytes(),
                &profile_bytes(
                    target,
                    &base,
                    config.ipv6.client_prefix,
                    *complete,
                    self.under_attack.bans_sooner(),
                ),
            )?;
        }

        let recheck = written
            .checked
            .is_none_or(|at| now.duration_since(at) >= FULL_RECHECK);
        if recheck || lists.is_some() {
            let (entries, crowded) = target_entries(targets, &slots);
            if lists.is_some() && !crowded.is_empty() {
                warn!(
                    networks = ?crowded,
                    "These targets have no room for every rule of the wider targets around them, so some of their ports count as outside any target"
                );
            }
            let current = StageMaps::keys::<TARGET_KEY_SIZE>(&maps.targets)?;
            for (key, entry) in &entries {
                changed += StageMaps::write_changed(&maps.targets, key, entry)?;
            }
            for key in current.iter().filter(|key| !entries.contains_key(*key)) {
                changed += usize::from(maps.targets.delete(key)?);
            }
            written.checked = Some(now);
        }
        for key in stale {
            changed += usize::from(maps.target_lists.delete(&key)?);
        }
        *maps
            .names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = slots
            .iter()
            .copied()
            .zip(targets.iter().map(|target| target.name.clone()))
            .collect();
        let flag = if targets.is_empty() { 0 } else { FLAG_TARGETS };
        changed += usize::from(maps.edit_config(FLAG_TARGETS, flag, |_| {})?);
        written.managed |= FLAG_TARGETS;
        if lists.is_some() {
            written.targets = Some((key, complete));
        }
        if changed > 0 {
            info!(
                targets = targets.len(),
                changed, "Updated the protected targets"
            );
        }
        Ok(())
    }

    fn sync_tcp_state(
        &self,
        maps: &StageMaps,
        state: Option<&TcpStateConfig>,
        written: &mut Written,
        now: Instant,
    ) -> Result<(), XdpError> {
        let Some(state) = state else {
            if written.managed & FLAG_TCP_STATE != 0 {
                maps.edit_config(FLAG_TCP_STATE, 0, |_| {})?;
                written.managed &= !FLAG_TCP_STATE;
                written.learning = None;
            }
            return Ok(());
        };
        let current = self.maps.preset_value(PRESET_TCP_STATE)?;
        let running = maps.cell()?.flags & FLAG_TCP_STATE != 0;
        let value = match state.mode {
            ObservableMode::Off => {
                written.learning = None;
                PRESET_OFF
            }
            ObservableMode::Observe => {
                written.learning = None;
                PRESET_OBSERVE
            }
            // A restart in the middle of learning finds the preset observing, and learns anew.
            ObservableMode::On => {
                if running && current == PRESET_ON {
                    PRESET_ON
                } else {
                    let until = *written
                        .learning
                        .get_or_insert(now + Duration::from_secs(state.learn_secs));
                    if now < until {
                        PRESET_OBSERVE
                    } else {
                        written.learning = None;
                        PRESET_ON
                    }
                }
            }
        };
        let mut changed = current != value;
        if changed {
            self.maps.write_preset(PRESET_TCP_STATE, value)?;
        }
        let flag = if value == PRESET_OFF {
            0
        } else {
            FLAG_TCP_STATE
        };
        changed |= maps.edit_config(FLAG_TCP_STATE, flag, |cell| {
            cell.unknown_pps = state.unknown_pps;
            cell.unknown_burst = state.unknown_burst;
            cell.flow_idle_secs = state.flow_idle_secs;
        })?;
        written.managed |= FLAG_TCP_STATE;
        if changed {
            info!(
                mode = ?state.mode,
                learning = written.learning.is_some(),
                "Updated the TCP state filter"
            );
        }
        Ok(())
    }
}

fn sync_services(
    maps: &StageMaps,
    config: &DitchConfig,
    written: &mut Written,
) -> Result<(), XdpError> {
    let Some(services) = &config.xdp.services else {
        if written.managed & FLAG_SERVICES != 0 {
            maps.edit_config(FLAG_SERVICES, 0, |_| {})?;
            written.managed &= !FLAG_SERVICES;
        }
        return Ok(());
    };
    let mut changed = 0;
    for (kind, bytes) in service_cells(services) {
        changed +=
            StageMaps::write_changed(&maps.service_config, &u32::from(kind).to_ne_bytes(), &bytes)?;
    }
    let flag = if services.is_empty() {
        0
    } else {
        FLAG_SERVICES
    };
    changed += usize::from(maps.edit_config(FLAG_SERVICES, flag, |_| {})?);
    written.managed |= FLAG_SERVICES;
    if changed > 0 {
        info!(
            services = services.entries.len(),
            changed, "Updated the service filters"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetStatus {
    pub name: String,
    pub passed_packets: u64,
    pub passed_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
}

/// What the stages past the first filter do on one node. Counters are since the maps were created.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShieldStatus {
    pub targets: Vec<TargetStatus>,
    /// Packets a preset or a target would have dropped, by the preset.
    pub observed: Vec<super::PresetCount>,
    /// `off`, `observe` (also while it learns) or `on`.
    pub tcp_state: String,
    /// Whether connections this host forwards are recorded, without which only those to the host
    /// itself are judged.
    pub flows_ready: bool,
    pub service_drops: Vec<super::ProtocolDrop>,
    pub signatures: Vec<SignatureStatus>,
}

impl XdpMaps {
    /// `None` when the loaded `ditchddos-l3` predates the stages.
    pub fn shield_status(&self) -> Result<Option<ShieldStatus>, XdpError> {
        let Some(maps) = self.stage_maps() else {
            return Ok(None);
        };
        let names = maps
            .names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut targets = Vec::with_capacity(names.len());
        for (slot, name) in names {
            let [passed_packets, passed_bytes, dropped_packets, dropped_bytes] =
                StageMaps::words::<4>(&maps.target_stats, slot)?;
            targets.push(TargetStatus {
                name,
                passed_packets,
                passed_bytes,
                dropped_packets,
                dropped_bytes,
            });
        }
        targets.sort_by_key(|target| target.name.to_lowercase());
        let observed = maps.observed_counters()?;
        let mut service_drops = Vec::new();
        for (kind, service) in SERVICE_NAMES {
            for (reason, name) in super::firewall::PROTO_REASON_NAMES.iter().enumerate() {
                let slot = usize::from(kind) * SERVICE_REASONS + reason;
                let packets = StageMaps::counter(&maps.service_stats, slot as u32)?;
                if packets > 0 {
                    service_drops.push(super::ProtocolDrop {
                        service: service.to_string(),
                        reason: (*name).to_string(),
                        packets,
                    });
                }
            }
        }
        let tcp_state = if maps.cell()?.flags & FLAG_TCP_STATE == 0 {
            "off"
        } else {
            match self.preset_value(PRESET_TCP_STATE)? {
                PRESET_OFF => "off",
                PRESET_OBSERVE => "observe",
                _ => "on",
            }
        };
        Ok(Some(ShieldStatus {
            targets,
            observed: super::maps::DROP_SLOTS
                .iter()
                .map(|(slot, name)| super::PresetCount::new(name, observed[usize::from(*slot)]))
                .filter(|count| count.packets > 0)
                .collect(),
            tcp_state: tcp_state.to_string(),
            flows_ready: self
                .firewall_maps()
                .and_then(|firewall| firewall.cell().ok())
                .is_some_and(|cell| cell.flows_ready),
            service_drops,
            signatures: super::l3_signatures::status(maps)?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FirewallProto, PortRange, TargetMatch};

    fn target(name: &str, matches: Vec<TargetMatch>) -> TargetProfile {
        TargetProfile {
            name: name.to_string(),
            matches,
            ..TargetProfile::default()
        }
    }

    fn on(network: &str, proto: Option<FirewallProto>, ports: &[&str]) -> TargetMatch {
        TargetMatch {
            network: network.to_string(),
            proto,
            ports: ports
                .iter()
                .map(|port| PortRange::parse(port).unwrap())
                .collect(),
        }
    }

    #[test]
    fn slots_are_distinct_and_do_not_follow_the_order() {
        let mut targets: Vec<TargetProfile> = (0..63)
            .map(|n| target(&format!("target {n}"), Vec::new()))
            .collect();
        let slots = profile_slots(&targets);
        let distinct: BTreeSet<u32> = slots.iter().copied().collect();
        assert_eq!(distinct.len(), 63);
        assert!(slots.iter().all(|slot| (1..=63).contains(slot)));
        targets.reverse();
        let mut reversed = profile_slots(&targets);
        reversed.reverse();
        assert_eq!(slots, reversed);
    }

    #[test]
    fn the_narrowest_rule_of_a_network_comes_first() {
        let targets = [
            target("all", vec![on("10.0.0.5", None, &[])]),
            target(
                "game",
                vec![on("10.0.0.5", Some(FirewallProto::Udp), &["30000-30010"])],
            ),
        ];
        let (entries, _) = target_entries(&targets, &[1, 2]);
        assert_eq!(entries.len(), 1);
        let (key, entry) = entries.first_key_value().unwrap();
        assert_eq!(u32::from_ne_bytes(key[..4].try_into().unwrap()), 128);
        assert_eq!(&key[14..], &[0xff, 0xff, 10, 0, 0, 5]);
        assert_eq!(&entry[..2], &[IPPROTO_UDP, 2]);
        assert_eq!(u16::from_ne_bytes([entry[2], entry[3]]), 30_000);
        assert_eq!(u16::from_ne_bytes([entry[4], entry[5]]), 30_010);
        assert_eq!(&entry[8..10], &[0, 1]);
        assert_eq!(u16::from_ne_bytes([entry[12], entry[13]]), u16::MAX);
        assert!(entry[16..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn a_narrow_target_leaves_the_rest_of_its_host_to_the_covering_one() {
        let targets = [
            target(
                "site",
                vec![on("10.0.0.0/8", Some(FirewallProto::Tcp), &[])],
            ),
            target("rack", vec![on("10.0.0.0/24", None, &[])]),
            target(
                "web",
                vec![on("10.0.0.5", Some(FirewallProto::Tcp), &["443"])],
            ),
            target("elsewhere", vec![on("10.0.1.0/24", None, &[])]),
        ];
        let (entries, crowded) = target_entries(&targets, &[1, 2, 3, 4]);
        assert!(crowded.is_empty());
        let slots = |network: &str| -> Vec<u8> {
            let (bits, address) = mapped_network(parse_cidr_entry(network).unwrap());
            let mut key = [0u8; TARGET_KEY_SIZE];
            key[..4].copy_from_slice(&bits.to_ne_bytes());
            key[4..].copy_from_slice(&address);
            let rules = entries[&key].as_chunks::<TARGET_RULE_SIZE>().0;
            rules
                .iter()
                .map(|rule| rule[1])
                .take_while(|slot| *slot != 0)
                .collect()
        };
        assert_eq!(slots("10.0.0.5"), [3, 2]);
        assert_eq!(slots("10.0.0.0/24"), [2], "it already takes every packet");
        assert_eq!(slots("10.0.0.0/8"), [1]);
    }

    #[test]
    fn before_the_network_is_up_no_address_is_known() {
        let ips = |raw: &[&str]| raw.iter().map(|ip| ip.parse().unwrap()).collect::<Vec<_>>();
        let boot: Vec<IpAddr> = ips(&["127.0.0.1", "::1", "169.254.3.4", "fe80::1"]);
        assert!(!boot.iter().any(is_configured));
        let up: Vec<IpAddr> = ips(&["10.0.0.1", "2001:db8::1"]);
        assert!(up.iter().all(is_configured));
    }

    #[test]
    fn an_incomplete_allow_list_stops_applying() {
        let mut profile = target("a", Vec::new());
        profile.allow_only = true;
        profile.allow.countries = vec!["PL".into()];
        profile.presets.insert("synflood".into(), false);
        profile.presets.insert("icmp".into(), true);
        let flags = |complete| {
            let bytes = profile_bytes(&profile, &XdpLimitsConfig::default(), 64, complete, false);
            let at = |at: usize| u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap());
            (at(192), at(196), at(200))
        };
        let presets = (1 << 15 | 1 << 16, 1 << 16);
        assert_eq!(
            flags(true),
            (PROFILE_LISTS | PROFILE_ALLOW_ONLY, presets.0, presets.1)
        );
        assert_eq!(flags(false), (PROFILE_LISTS, presets.0, presets.1));
    }

    #[test]
    fn the_ban_step_reaches_protected_targets() {
        let ban_after = |limit: Option<u64>, sooner| {
            let mut profile = target("a", Vec::new());
            profile.limits.auto_ban_after = limit;
            let bytes = profile_bytes(&profile, &XdpLimitsConfig::default(), 64, true, sooner);
            let guard = &bytes[XDP_LIMITS_SIZE..XDP_LIMITS_SIZE + GUARD_SIZE];
            u64::from_ne_bytes(guard[16..24].try_into().unwrap())
        };
        assert_eq!((ban_after(None, false), ban_after(None, true)), (3000, 750));
        assert_eq!(ban_after(Some(10), true), 3, "its own limit as well");
        assert_eq!(ban_after(Some(0), true), 0, "no bans stay no bans");
    }

    #[test]
    fn a_list_reads_the_same_for_both_families_and_allow_wins() {
        let mut profile = target("a", Vec::new());
        profile.deny.networks = vec!["192.0.2.0/24".into(), "2001:db8::/32".into()];
        profile.allow.networks = vec!["192.0.2.0/24".into()];
        let (lists, complete) = read_lists(&[profile], &[7], &IpSetSnapshot::empty());
        assert_eq!(complete, [true]);
        let entries: Vec<(u32, u32, u8)> = lists
            .iter()
            .map(|(key, action)| {
                (
                    u32::from_ne_bytes(key[..4].try_into().unwrap()),
                    u32::from_ne_bytes(key[4..8].try_into().unwrap()),
                    *action,
                )
            })
            .collect();
        assert!(entries.contains(&(32 + 96 + 24, 7, LIST_ALLOW)));
        assert!(entries.contains(&(32 + 32, 7, LIST_DENY)));
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn a_change_that_shuts_its_author_out_is_seen() {
        let sets = IpSetSnapshot::empty();
        let host: IpAddr = "192.0.2.10".parse().unwrap();
        let refusing = |change: fn(&mut TargetProfile), source: &str| {
            let mut profile = target("web", vec![on("192.0.2.0/24", None, &[])]);
            change(&mut profile);
            refusing_target(&[profile], &sets, source.parse().unwrap(), &[8443], &[host])
        };
        let only_office = |target: &mut TargetProfile| {
            target.allow_only = true;
            target.allow.networks = vec!["198.51.100.0/25".into()];
        };
        assert_eq!(refusing(only_office, "198.51.100.200"), Some("web".into()));
        assert_eq!(refusing(only_office, "198.51.100.20"), None);
        assert_eq!(refusing(only_office, "127.0.0.1"), None);
        let exempt = |target: &mut TargetProfile| {
            target.deny.networks = vec!["198.51.100.0/24".into()];
            target.allow.networks = vec!["198.51.100.7".into()];
        };
        assert_eq!(refusing(exempt, "198.51.100.8"), Some("web".into()));
        assert_eq!(refusing(exempt, "198.51.100.7"), None);
        let elsewhere = |target: &mut TargetProfile| {
            target.allow_only = true;
            target.allow.networks = vec!["10.0.0.0/8".into()];
            target.matches = vec![on("192.0.2.10", Some(FirewallProto::Tcp), &["443"])];
        };
        assert_eq!(refusing(elsewhere, "198.51.100.8"), None);
    }

    #[test]
    fn the_constants_match_the_shared_header() {
        let header: String = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../ditchddos-l3/include/ditchddos_maps.h"
        ))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
        let has = |name: &str, value: String| {
            assert!(
                header.contains(&format!("#define {name} {value}")),
                "{name} {value}"
            );
        };
        for (name, value) in [
            ("STAGE_FLAG_TARGETS", FLAG_TARGETS),
            ("STAGE_FLAG_SERVICES", FLAG_SERVICES),
            ("STAGE_FLAG_TCP_STATE", FLAG_TCP_STATE),
            ("STAGE_FLAG_SIGNATURES", FLAG_SIGNATURES),
            ("STAGE_FLAG_SAMPLES", FLAG_SAMPLES),
            ("STAGE_FLAG_LOCAL_ADDRS", FLAG_LOCAL_ADDRS),
            ("STAGE_FLAG_DESTINATIONS", FLAG_DESTINATIONS),
            ("PROFILE_OBSERVE", PROFILE_OBSERVE),
            ("PROFILE_IGNORE_LISTS", PROFILE_IGNORE_LISTS),
            ("PROFILE_LISTS", PROFILE_LISTS),
            ("PROFILE_ALLOW_ONLY", PROFILE_ALLOW_ONLY),
            ("PROFILE_SYN_RESET", PROFILE_SYN_RESET),
            ("PROFILE_NO_TCP_STATE", PROFILE_NO_TCP_STATE),
        ] {
            has(name, format!("{value:#x}"));
        }
        for (kind, name) in SERVICE_NAMES {
            has(
                &format!("SERVICE_{}", name.to_uppercase()),
                kind.to_string(),
            );
        }
        has("PROFILE_SLOTS", PROFILE_SLOTS.to_string());
        has("TARGET_LIST_DENY", LIST_DENY.to_string());
        has("TARGET_LIST_ALLOW", LIST_ALLOW.to_string());
        has("PRESET_OBSERVE", PRESET_OBSERVE.to_string());
        has("SIGNATURE_SLOTS", SIGNATURE_SLOTS.to_string());
        let classes = [
            "TCP_SYN", "TCP", "UDP", "UDP_AMP", "ICMP", "FRAGMENT", "OTHER",
        ];
        for (at, name) in classes.iter().enumerate() {
            has(&format!("DST_CLASS_{name}"), at.to_string());
        }
        assert_eq!(
            classes.len(),
            crate::defense::carpet::TrafficClass::ALL.len()
        );
        has("DST_CLASSES", classes.len().to_string());
        assert!(header.contains(&format!(
            "_Static_assert(sizeof(struct dst_traffic) == {DST_TRAFFIC_SIZE}"
        )));
    }
}
