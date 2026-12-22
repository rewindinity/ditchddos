pub mod capture;
mod firewall;
pub mod l3_signatures;
mod manager;
mod maps;
mod offload;
pub mod quic;
pub mod selftest;
mod stages;
mod synproxy;
mod sys;

use crate::waf::{BanLookup, BanPreset, BanRequest, BanSink};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;

pub use firewall::{
    FIREWALL_MAPS, FirewallController, FirewallPlan, FirewallStatus, ProtocolDrop, always_open,
    firewall_warnings, plan as firewall_plan, session_survives, tcp_listening,
};
pub(crate) use manager::monitors_pass_by_address;
pub use manager::{SyncReport, XdpManager};
pub use maps::{
    ATTACH_GENERIC, BAN_FLAG_AUTO, BAN_FLAG_L7, BAN_FLAG_PREFIX, BAN_FLAG_STORED, CIDR_ACTION_DROP,
    CIDR_ACTION_PASS, CIDR_ACTION_TRUST, CIDR_SET_LOCAL, CIDR_SET_MANAGED, CidrRule, CidrWriter,
    DROP_SLOTS, GUARD_MAP, PASSED_SLOTS, PRESET_ANTI_AMP, PRESET_ASN, PRESET_BYTE_RATE,
    PRESET_DITCHDDOS, PRESET_FIREWALL, PRESET_FRAGMENT, PRESET_GEOBLOCK, PRESET_ICMP,
    PRESET_L4_ANOMALY, PRESET_MALICIOUS, PRESET_MANUAL, PRESET_MANUAL_BLOCK, PRESET_NONE,
    PRESET_PROTOCOL, PRESET_QUIC_ANOMALY, PRESET_RATELIMIT, PRESET_SIGNATURE, PRESET_SLOTS,
    PRESET_SYNFLOOD, PRESET_SYNPROXY, PRESET_TARGET, PRESET_TCP_STATE, PRESET_TLS_ANOMALY,
    PROXY_MAPS, QuicCell, STAT_MALFORMED, STAT_NON_IP, STAT_PASSED, STAT_WHITELISTED, SynProxyCell,
    XdpError, XdpMaps,
};
use maps::{LIMIT_MAX_BURST, LIMIT_MAX_PPS, LIMIT_MAX_RATE_BYTES};
pub use offload::{spawn_offload, xdp_only_sets};
pub use stages::{STAGE_MAP, ShieldStatus, StageController, TargetStatus, target_that_refuses};
pub use synproxy::{AutoSwitch, SynProxyController, listener_ports};

/// Cells of `xdp_synproxy_stats`.
pub mod maps_stat {
    pub use super::maps::{
        SYNPROXY_STAT_ASSIGN_FAILED as ASSIGN_FAILED, SYNPROXY_STAT_BUDGET_DROP as BUDGET_DROP,
        SYNPROXY_STAT_COOKIE_BAD as COOKIE_BAD, SYNPROXY_STAT_COOKIE_OK as COOKIE_OK,
        SYNPROXY_STAT_EGRESS_DROP as EGRESS_DROP, SYNPROXY_STAT_SHAPE_DROP as SHAPE_DROP,
        SYNPROXY_STAT_SYN as SYN, SYNPROXY_STAT_SYNACK_SENT as SYNACK_SENT,
        SYNPROXY_STAT_VALIDATED_CAPPED as VALIDATED_CAPPED,
        SYNPROXY_STAT_VALIDATED_PASS as VALIDATED_PASS,
    };
}

/// A flood from many addresses must not grow this without limit. The eBPF maps are LRU for the same
/// reason.
const MAX_RECORDED_BANS: usize = 1 << 20;
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Who wrote a ban: the panel's manual list, `ditchddos-xdp ban`, or an L7 rule. The rule is known
/// only to the process that banned, so a ban that outlived it shows as `L7`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BanCreator {
    Panel,
    Cli,
    L7,
    Rule {
        rule: String,
    },
    /// The filter itself, for a source that kept going over the limit of the preset `cause`.
    Xdp {
        cause: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BanRecord {
    pub ip: IpAddr,
    pub preset: BanPreset,
    /// `None` means permanent, as `expires_at_ns == 0` does in the eBPF map.
    pub remaining_secs: Option<u64>,
    pub dropped_packets: u64,
    /// `None` from a node older than this field.
    #[serde(default)]
    pub creator: Option<BanCreator>,
    /// Set when `ip` is the IPv6 network of a client prefix this long.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_len: Option<u8>,
}

/// `struct xdp_source_guard` without its spare fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct XdpGuardValues {
    pub pps: u64,
    pub pps_burst: u64,
    pub ban_after: u64,
    pub ban_window_secs: u64,
    pub ban_secs: u64,
}

impl XdpGuardValues {
    #[must_use]
    pub fn from_config(limits: &crate::config::XdpLimitsConfig) -> Self {
        Self {
            pps: limits.pps.min(LIMIT_MAX_PPS),
            pps_burst: limits.pps_burst.min(LIMIT_MAX_BURST),
            ban_after: limits.auto_ban_after.min(LIMIT_MAX_PPS),
            ban_window_secs: limits.auto_ban_window_secs,
            ban_secs: limits.auto_ban_secs.min(crate::config::MAX_AUTO_BAN_SECS),
        }
    }
}

/// `struct xdp_limits` without its spare fields, in the same order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XdpLimitValues {
    pub rate_bytes: u64,
    pub rate_burst: u64,
    pub syn_pps: u64,
    pub syn_burst: u64,
    pub icmp_pps: u64,
    pub icmp_burst: u64,
    pub icmp_errors: u64,
    pub frag_pps: u64,
    pub frag_burst: u64,
    pub amp_ephemeral: u64,
    pub v4_prefix: u64,
    pub v6_prefix: u64,
    pub v6_max_ext: u64,
    /// L7's IPv6 client prefix, which automatic bans cover. Not part of `xdp.limits`.
    #[serde(default)]
    pub v6_ban_prefix: u64,
    /// After `v6_prefix_bans_only` in the C struct, where an older object keeps a spare field.
    #[serde(default)]
    pub icmp_echo_total_pps: u64,
}

impl XdpLimitValues {
    /// `ephemeral_floor` stands in for a configuration that follows `ip_local_port_range`.
    #[must_use]
    pub fn from_config(
        limits: &crate::config::XdpLimitsConfig,
        ephemeral_floor: u64,
        v6_ban_prefix: u8,
    ) -> Self {
        Self {
            rate_bytes: limits.rate_bytes.min(LIMIT_MAX_RATE_BYTES),
            rate_burst: limits.rate_burst.min(LIMIT_MAX_BURST),
            syn_pps: limits.syn_pps.min(LIMIT_MAX_PPS),
            syn_burst: limits.syn_burst.min(LIMIT_MAX_BURST),
            icmp_pps: limits.icmp_pps.min(LIMIT_MAX_PPS),
            icmp_burst: limits.icmp_burst.min(LIMIT_MAX_BURST),
            icmp_errors: u64::from(limits.icmp_errors),
            frag_pps: limits.frag_pps.min(LIMIT_MAX_PPS),
            frag_burst: limits.frag_burst.min(LIMIT_MAX_BURST),
            amp_ephemeral: limits.amp_ephemeral.unwrap_or(ephemeral_floor),
            v4_prefix: limits.v4_prefix,
            v6_prefix: limits.v6_prefix,
            v6_max_ext: limits.v6_max_ext,
            v6_ban_prefix: u64::from(v6_ban_prefix),
            icmp_echo_total_pps: limits.icmp_echo_total_pps.min(LIMIT_MAX_PPS),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetCount {
    pub preset: String,
    pub packets: u64,
}

impl PresetCount {
    #[must_use]
    pub fn new(preset: &str, packets: u64) -> Self {
        Self {
            preset: preset.to_owned(),
            packets,
        }
    }
}

/// Pairs counters read by [`XdpControl::drops`] with their preset names.
#[must_use]
pub fn named_drops(counts: &[u64]) -> Vec<PresetCount> {
    DROP_SLOTS
        .iter()
        .zip(counts)
        .map(|((_, name), packets)| PresetCount::new(name, *packets))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetKind {
    Manual,
    Uptime,
    Malicious,
    Geoip,
    Asn,
    /// An ASN set loaded as L3 `pass`.
    AsnPass,
    GeoipPass,
    MaliciousPass,
    /// `xdp.trusted_networks`, the panel allow list, trusted proxies and cluster nodes, loaded as
    /// L3 `trust`.
    Trusted,
}

/// What the last sync did with one set on one node. Counts are prefixes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetSync {
    pub name: String,
    pub kind: SetKind,
    /// `false` keeps every prefix of the set out of the trie.
    pub preset_enabled: bool,
    /// Listed in `config.json` but no set of that name is loaded.
    pub missing: bool,
    pub prefixes: usize,
    pub loaded: usize,
    pub written: usize,
    /// Held by a set that sorts earlier, which then names the prefix.
    pub shadowed: usize,
    pub too_broad: usize,
    /// Left to an entry the sync does not own, such as a whitelist.
    pub kept_foreign: usize,
    /// The trie ran out of room.
    pub not_loaded: usize,
    /// The file could not be read, so its loaded prefixes were kept.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStatus {
    pub at: u64,
    pub sets: Vec<SetSync>,
    /// Prefixes of deselected sets taken out.
    pub removed: usize,
}

/// The SYN proxy on one node. Counters are since the maps were created.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynProxyStatus {
    pub mode: crate::config::SynProxyMode,
    /// Whether XDP answers SYNs to protected ports with cookies right now.
    pub active: bool,
    /// `false` is `budget_only`: the kernel lacks `bpf_sk_assign_tcp_reqsk` (before 6.9),
    /// `tcp_syncookies` is 0, or the TC programs are not attached. Only the budget applies then.
    pub kernel_support: bool,
    pub ports: Vec<u16>,
    pub synack_max_pps: u64,
    pub synack_burst: u64,
    pub validated_sources: u64,
    pub syns: u64,
    pub synacks_sent: u64,
    pub budget_drops: u64,
    /// SYN-ACKs of the kernel itself dropped at TC egress.
    pub egress_drops: u64,
    pub cookies_ok: u64,
    pub cookies_bad: u64,
    pub validated_passes: u64,
    pub assign_failures: u64,
    /// SYNs to protected ports the proxy cannot rebuild (IP options, IPv6 extension headers,
    /// fragments) and IPv6 chains that hide the transport header, dropped while it is active.
    #[serde(default)]
    pub shape_drops: u64,
    /// SYNs of validated sources over `validated_syn_pps`, answered with a cookie instead.
    #[serde(default)]
    pub validated_capped: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicXdpStatus {
    pub enabled: bool,
    pub ports: Vec<u16>,
    pub initial_pps: u64,
    pub initial_burst: u64,
    pub unknown_version_pps: u64,
    pub unknown_version_burst: u64,
    /// `false` until L7 writes a key, and XDP checks no connection IDs meanwhile.
    pub keyed: bool,
    pub key_age_secs: Option<u64>,
}

/// One node's L3 state for the panel. Counters are since the maps were created.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XdpStatus {
    /// `false` under `--no-xdp`, where every other field is empty.
    pub loaded: bool,
    pub enforced: bool,
    pub interfaces: Vec<String>,
    /// Interfaces with an address that the program is not attached to, apart from
    /// `xdp.internal_interfaces`. Any of them leaves `enforced` off while `interfaces` is not empty.
    #[serde(default)]
    pub uncovered: Vec<String>,
    /// The maps L7 opened are no longer the pinned ones: `ditchddos-xdp` was reloaded and L7
    /// needs a restart to follow it.
    #[serde(default)]
    pub stale_maps: bool,
    /// How the kernel runs the program on each of `interfaces`, in the same order: `native` in the
    /// driver, `generic` after the kernel has built its packet buffer, `offload` on the NIC.
    #[serde(default)]
    pub attach_modes: Vec<String>,
    pub passed: Vec<PresetCount>,
    pub dropped: Vec<PresetCount>,
    pub limits: Option<XdpLimitValues>,
    /// `None` when the loaded `ditchddos-l3` predates the source guard.
    #[serde(default)]
    pub guard: Option<XdpGuardValues>,
    pub amp_ports: Option<Vec<u16>>,
    pub sync: Option<SyncStatus>,
    pub error: Option<String>,
    #[serde(default)]
    pub synproxy: Option<SynProxyStatus>,
    #[serde(default)]
    pub quic: Option<QuicXdpStatus>,
    /// Maps of the SYN proxy and QUIC validation that an older `ditchddos-l3` object lacks.
    #[serde(default)]
    pub missing_maps: Vec<String>,
    #[serde(default)]
    pub firewall: Option<FirewallStatus>,
    /// `None` when the loaded `ditchddos-l3` predates targets, service filters and signatures.
    #[serde(default)]
    pub shield: Option<ShieldStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BanList {
    /// Bans beyond the requested limit are counted here but not listed.
    pub total: u64,
    /// Every packet XDP dropped, including those of presets that keep no ban.
    #[serde(default)]
    pub dropped_total: u64,
    /// `false` when L7 rejects these bans itself: they only exist in memory, the XDP program is
    /// not attached to any interface, or it misses one of `uncovered`.
    pub enforced: bool,
    /// Where the program is attached; XDP drops the bans there whatever `enforced` says.
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub uncovered: Vec<String>,
    #[serde(default)]
    pub stale_maps: bool,
    pub bans: Vec<BanRecord>,
}

/// Ban counts and the addresses that dropped the most, for reports, the overview and metrics.
#[derive(Debug, Clone)]
pub struct BanSummary {
    pub total: u64,
    pub by_preset: [(BanPreset, u64); 3],
    /// Most dropped packets first, at most [`TOP_DROPPERS`], only those that dropped any.
    pub top_dropped: Vec<BanRecord>,
}

pub const TOP_DROPPERS: usize = 100;
/// How often the proxied-client ban mirror relearns the maps.
pub const L7_BAN_RESEED: std::time::Duration = std::time::Duration::from_secs(60);
const BAN_SUMMARY_TTL: std::time::Duration = std::time::Duration::from_secs(5);

impl Default for BanSummary {
    fn default() -> Self {
        Self {
            total: 0,
            by_preset: BanPreset::ALL.map(|preset| (preset, 0)),
            top_dropped: Vec::new(),
        }
    }
}

/// What a remote panel can do to a node's ban state.
pub trait XdpControl: Send + Sync + 'static {
    fn bans(&self, limit: usize) -> BanList;
    fn unban(&self, ip: IpAddr) -> bool;
    fn flush_preset(&self, preset: BanPreset) -> u64;
    fn status(&self) -> XdpStatus;
    /// Drops by [`DROP_SLOTS`], or `None` without XDP.
    fn drops(&self) -> Option<Vec<u64>>;
}

#[derive(Debug, Clone)]
struct Ban {
    expires_at: Instant,
    preset: BanPreset,
    rule: Option<Arc<str>>,
    /// The key is the IPv6 network of a client prefix this long.
    prefix: Option<u8>,
}

#[derive(Debug)]
struct Inner {
    entries: DashMap<IpAddr, Ban>,
    capacity: usize,
    started: Instant,
    last_sweep_ms: AtomicU64,
}

/// Records what the WAF asked to ban on a node running without XDP. Only L7 enforces these, so
/// [`BanList::enforced`] stays `false`.
#[derive(Debug, Clone)]
pub struct BanTable {
    inner: Arc<Inner>,
}

impl Default for BanTable {
    fn default() -> Self {
        Self::with_capacity(MAX_RECORDED_BANS)
    }
}

impl BanTable {
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                entries: DashMap::new(),
                capacity,
                started: Instant::now(),
                last_sweep_ms: AtomicU64::new(0),
            }),
        }
    }

    fn live_bans_by_preset(&self) -> [(BanPreset, u64); 3] {
        let now = Instant::now();
        let mut counts = BanPreset::ALL.map(|preset| (preset, 0));
        for ban in self.inner.entries.iter().filter(|ban| ban.expires_at > now) {
            if let Some((_, count)) = counts.iter_mut().find(|(p, _)| *p == ban.preset) {
                *count += 1;
            }
        }
        counts
    }

    fn sweep(&self, now: Instant) {
        self.inner.entries.retain(|_, ban| ban.expires_at > now);
    }

    /// The key of the ban of `ip` itself, or of the IPv6 client prefix holding it.
    fn find(&self, ip: IpAddr) -> Option<IpAddr> {
        let ip = ip.to_canonical();
        if self.inner.entries.contains_key(&ip) {
            return Some(ip);
        }
        let (IpAddr::V6(v6), prefix) = (ip, crate::net::client_prefix_v6()) else {
            return None;
        };
        let network = IpAddr::V6(crate::net::mask_v6(v6, prefix));
        self.inner
            .entries
            .get(&network)
            .is_some_and(|ban| ban.prefix == Some(prefix))
            .then_some(network)
    }

    fn live_ban(&self, ip: IpAddr) -> Option<BanPreset> {
        let ban = self.inner.entries.get(&self.find(ip)?)?;
        (ban.expires_at > Instant::now()).then_some(ban.preset)
    }

    /// Runs off the request path, because a sweep walks the whole table.
    fn sweep_if_due(&self, now: Instant) {
        let due_after = u64::try_from(SWEEP_INTERVAL.as_millis()).unwrap_or(u64::MAX);
        let now_ms =
            u64::try_from(now.duration_since(self.inner.started).as_millis()).unwrap_or(u64::MAX);
        let last = self.inner.last_sweep_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last) < due_after {
            return;
        }
        let claimed = self
            .inner
            .last_sweep_ms
            .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok();
        if claimed && let Ok(runtime) = Handle::try_current() {
            let table = self.clone();
            runtime.spawn_blocking(move || table.sweep(Instant::now()));
        }
    }
}

impl BanTable {
    fn record(&self, request: BanRequest, rule: Option<&str>) {
        let now = Instant::now();
        let ip = request.ip.to_canonical();
        let (key, prefix) = match (ip, crate::net::ban_prefix(ip)) {
            (IpAddr::V6(v6), Some(prefix)) => {
                (IpAddr::V6(crate::net::mask_v6(v6, prefix)), Some(prefix))
            }
            _ => (ip, None),
        };
        let entries = &self.inner.entries;
        if entries.len() >= self.inner.capacity && !entries.contains_key(&key) {
            self.sweep_if_due(now);
            return;
        }

        entries.insert(
            key,
            Ban {
                expires_at: now + request.duration,
                preset: request.preset,
                rule: rule.map(Arc::from),
                prefix,
            },
        );
    }
}

impl BanSink for BanTable {
    fn ban(&self, request: BanRequest) {
        self.record(request, None);
    }

    fn ban_for_rule(&self, request: BanRequest, rule: &str) {
        self.record(request, Some(rule));
    }
}

impl XdpControl for BanTable {
    fn bans(&self, limit: usize) -> BanList {
        let now = Instant::now();
        self.sweep(now);

        let bans = self
            .inner
            .entries
            .iter()
            .take(limit)
            .map(|entry| BanRecord {
                ip: *entry.key(),
                preset: entry.preset,
                remaining_secs: Some(entry.expires_at.duration_since(now).as_secs()),
                dropped_packets: 0,
                creator: Some(entry.rule.as_ref().map_or(BanCreator::L7, |rule| {
                    BanCreator::Rule {
                        rule: rule.to_string(),
                    }
                })),
                prefix_len: entry.prefix,
            })
            .collect();

        BanList {
            total: self.inner.entries.len() as u64,
            enforced: false,
            interfaces: Vec::new(),
            uncovered: Vec::new(),
            stale_maps: false,
            dropped_total: 0,
            bans,
        }
    }

    fn unban(&self, ip: IpAddr) -> bool {
        crate::threats::ThreatStore::forget_unbanned(ip);
        let now = Instant::now();
        self.find(ip)
            .and_then(|key| self.inner.entries.remove(&key))
            .is_some_and(|(_, ban)| ban.expires_at > now)
    }

    fn status(&self) -> XdpStatus {
        XdpStatus::default()
    }

    fn drops(&self) -> Option<Vec<u64>> {
        None
    }

    fn flush_preset(&self, preset: BanPreset) -> u64 {
        let now = Instant::now();
        let mut removed = 0;
        self.inner.entries.retain(|_, ban| {
            let matches = ban.preset == preset;
            removed += u64::from(matches && ban.expires_at > now);
            !matches
        });
        removed
    }
}

/// Where a node keeps its bans: the pinned eBPF maps, or memory under `--no-xdp`.
#[derive(Debug, Clone)]
pub enum BanBackend {
    Memory(BanTable),
    Xdp(Arc<XdpMaps>),
}

impl BanBackend {
    fn control(&self) -> &dyn XdpControl {
        match self {
            Self::Memory(table) => table,
            Self::Xdp(maps) => maps.as_ref(),
        }
    }
}

impl BanBackend {
    #[must_use]
    pub fn live_bans_by_preset(&self) -> [(BanPreset, u64); 3] {
        match self {
            Self::Memory(table) => table.live_bans_by_preset(),
            Self::Xdp(maps) => maps.live_bans_by_preset(),
        }
    }

    /// Never walks the ban maps on the caller's thread: a stale summary is returned while a fresh
    /// one is built on the blocking pool, and `None` until the first one exists.
    #[must_use]
    pub fn recent_ban_summary(&self) -> Option<Arc<BanSummary>> {
        match self {
            Self::Memory(table) => Some(Arc::new(BanSummary {
                total: table.inner.entries.len() as u64,
                by_preset: table.live_bans_by_preset(),
                top_dropped: Vec::new(),
            })),
            Self::Xdp(maps) => XdpMaps::recent_ban_summary(maps),
        }
    }
}

impl BanSink for BanBackend {
    fn ban(&self, request: BanRequest) {
        crate::export::ban(
            request.ip,
            request.preset.as_str(),
            request.duration.as_secs(),
            None,
        );
        match self {
            Self::Memory(table) => table.ban(request),
            Self::Xdp(maps) => maps.ban(request),
        }
    }

    fn ban_for_rule(&self, request: BanRequest, rule: &str) {
        crate::export::ban(
            request.ip,
            request.preset.as_str(),
            request.duration.as_secs(),
            Some(rule),
        );
        match self {
            Self::Memory(table) => table.ban_for_rule(request, rule),
            Self::Xdp(maps) => maps.ban_for_rule(request, rule),
        }
    }
}

impl BanLookup for BanBackend {
    fn live_ban(&self, ip: IpAddr) -> Option<BanPreset> {
        match self {
            Self::Memory(table) => table.live_ban(ip),
            Self::Xdp(maps) => maps.live_ban(ip),
        }
    }

    fn live_ban_behind_proxy(&self, ip: IpAddr) -> Option<BanPreset> {
        match self {
            Self::Memory(table) => table.live_ban(ip),
            Self::Xdp(maps) => maps.live_ban_behind_proxy(ip),
        }
    }

    fn enforced_at_l3(&self) -> bool {
        match self {
            Self::Memory(_) => false,
            Self::Xdp(maps) => maps.is_enforcing(),
        }
    }
}

/// Why XDP does not enforce for a whole node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnforcementGap {
    None,
    /// No interface runs the program.
    Detached,
    /// `ditchddos-xdp` was reloaded after L7 opened the maps.
    StaleMaps,
    /// Attached, but these interfaces with an address run no program.
    Uncovered(Vec<String>),
}

impl BanBackend {
    /// The interfaces XDP misses while it runs on others; empty in every other case.
    #[must_use]
    pub fn uncovered_interfaces(&self) -> Vec<String> {
        match self {
            Self::Xdp(maps) => match maps.enforcement_gap() {
                EnforcementGap::Uncovered(interfaces) => interfaces,
                _ => Vec::new(),
            },
            Self::Memory(_) => Vec::new(),
        }
    }
}

impl XdpControl for BanBackend {
    fn bans(&self, limit: usize) -> BanList {
        self.control().bans(limit)
    }

    fn unban(&self, ip: IpAddr) -> bool {
        let removed = self.control().unban(ip);
        if removed {
            crate::export::unban(ip);
        }
        removed
    }

    fn flush_preset(&self, preset: BanPreset) -> u64 {
        self.control().flush_preset(preset)
    }

    fn status(&self) -> XdpStatus {
        self.control().status()
    }

    fn drops(&self) -> Option<Vec<u64>> {
        self.control().drops()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("ip")
    }

    fn ban(table: &BanTable, raw: &str, secs: u64, preset: BanPreset) {
        table.ban(BanRequest {
            ip: ip(raw),
            duration: Duration::from_secs(secs),
            preset,
        });
    }

    #[test]
    fn recorded_bans_are_listed_as_not_enforced() {
        let table = BanTable::default();
        ban(&table, "192.0.2.1", 3600, BanPreset::RateLimit);

        let list = table.bans(10);

        assert_eq!(list.total, 1);
        assert!(!list.enforced);
        assert_eq!(list.bans[0].ip, ip("192.0.2.1"));
        assert_eq!(list.bans[0].preset, BanPreset::RateLimit);
        assert!(list.bans[0].remaining_secs.is_some_and(|secs| secs > 3590));
        assert_eq!(list.bans[0].dropped_packets, 0);
    }

    #[test]
    fn without_xdp_every_live_ban_is_left_to_l7() {
        let table = BanTable::default();
        ban(&table, "192.0.2.1", 3600, BanPreset::RateLimit);
        ban(&table, "192.0.2.2", 0, BanPreset::DitchDdos);
        let backend = BanBackend::Memory(table);

        assert!(!backend.enforced_at_l3());
        assert_eq!(
            backend.live_ban(ip("192.0.2.1")),
            Some(BanPreset::RateLimit)
        );
        assert_eq!(
            backend.live_ban(ip("::ffff:192.0.2.1")),
            Some(BanPreset::RateLimit)
        );
        assert_eq!(backend.live_ban(ip("192.0.2.2")), None, "expired");
        assert_eq!(backend.live_ban(ip("192.0.2.3")), None);
    }

    #[test]
    fn a_ban_names_the_rule_that_made_it() {
        let table = BanTable::default();
        table.ban_for_rule(
            BanRequest {
                ip: ip("192.0.2.1"),
                duration: Duration::from_secs(60),
                preset: BanPreset::DitchDdos,
            },
            "geoip:XX",
        );
        ban(&table, "192.0.2.2", 60, BanPreset::DitchDdos);

        let list = table.bans(10);
        let creator = |raw: &str| {
            list.bans
                .iter()
                .find(|ban| ban.ip == ip(raw))
                .and_then(|ban| ban.creator.clone())
        };

        assert_eq!(
            creator("192.0.2.1"),
            Some(BanCreator::Rule {
                rule: "geoip:XX".to_string()
            })
        );
        assert_eq!(creator("192.0.2.2"), Some(BanCreator::L7));
    }

    #[test]
    fn a_record_from_an_older_node_has_no_creator() {
        let record: BanRecord = serde_json::from_str(
            r#"{ "ip": "192.0.2.1", "preset": "manual", "remaining_secs": null, "dropped_packets": 0 }"#,
        )
        .expect("record");

        assert_eq!(record.creator, None);
    }

    #[test]
    fn expired_bans_disappear() {
        let table = BanTable::default();
        ban(&table, "192.0.2.1", 0, BanPreset::DitchDdos);
        ban(&table, "192.0.2.2", 3600, BanPreset::DitchDdos);

        let list = table.bans(10);

        assert_eq!(list.total, 1);
        assert_eq!(list.bans[0].ip, ip("192.0.2.2"));
    }

    #[test]
    fn the_limit_shortens_the_list_but_not_the_total() {
        let table = BanTable::default();
        for last in 1..=5 {
            ban(
                &table,
                &format!("192.0.2.{last}"),
                3600,
                BanPreset::DitchDdos,
            );
        }

        let list = table.bans(2);

        assert_eq!(list.total, 5);
        assert_eq!(list.bans.len(), 2);
    }

    #[test]
    fn a_new_ban_replaces_the_previous_one() {
        let table = BanTable::default();
        ban(&table, "2001:db8::1", 10, BanPreset::DitchDdos);
        ban(&table, "2001:db8::1", 3600, BanPreset::RateLimit);

        let list = table.bans(10);

        assert_eq!(list.total, 1);
        assert_eq!(list.bans[0].preset, BanPreset::RateLimit);
        assert!(list.bans[0].remaining_secs.is_some_and(|secs| secs > 10));
    }

    #[test]
    fn unban_reports_whether_it_removed_a_live_ban() {
        let table = BanTable::default();
        ban(&table, "192.0.2.1", 3600, BanPreset::DitchDdos);
        ban(&table, "192.0.2.2", 0, BanPreset::DitchDdos);

        assert!(table.unban(ip("192.0.2.1")));
        assert!(!table.unban(ip("192.0.2.1")), "already gone");
        assert!(!table.unban(ip("192.0.2.2")), "already expired");
        assert!(!table.unban(ip("192.0.2.3")), "never banned");
    }

    #[test]
    fn flushing_a_preset_leaves_the_others_alone() {
        let table = BanTable::default();
        ban(&table, "192.0.2.1", 3600, BanPreset::RateLimit);
        ban(&table, "192.0.2.2", 3600, BanPreset::RateLimit);
        ban(&table, "192.0.2.3", 3600, BanPreset::DitchDdos);

        assert_eq!(table.flush_preset(BanPreset::RateLimit), 2);
        assert_eq!(table.flush_preset(BanPreset::RateLimit), 0);

        let list = table.bans(10);
        assert_eq!(list.total, 1);
        assert_eq!(list.bans[0].preset, BanPreset::DitchDdos);
    }

    #[test]
    fn a_full_table_refuses_new_addresses_but_extends_known_ones() {
        let table = BanTable::with_capacity(1);
        ban(&table, "192.0.2.1", 10, BanPreset::DitchDdos);
        ban(&table, "192.0.2.2", 3600, BanPreset::DitchDdos);
        ban(&table, "192.0.2.1", 3600, BanPreset::DitchDdos);

        let list = table.bans(10);

        assert_eq!(list.total, 1);
        assert_eq!(list.bans[0].ip, ip("192.0.2.1"));
        assert!(list.bans[0].remaining_secs.is_some_and(|secs| secs > 10));
    }

    #[tokio::test]
    async fn a_full_table_frees_expired_entries_off_the_request_path() {
        let table = BanTable::with_capacity(1);
        table.inner.entries.insert(
            ip("192.0.2.1"),
            Ban {
                expires_at: Instant::now(),
                preset: BanPreset::DitchDdos,
                rule: None,
                prefix: None,
            },
        );

        let later = Instant::now() + SWEEP_INTERVAL + Duration::from_secs(1);
        table.sweep_if_due(later);

        tokio::time::timeout(Duration::from_secs(5), async {
            while !table.inner.entries.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("expired entry swept");
    }
}
