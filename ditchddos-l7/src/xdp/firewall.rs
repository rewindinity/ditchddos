use super::XdpMaps;
use super::maps::{Expected, XdpError, open_checked};
use super::sys::{self, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_LPM_TRIE, BPF_MAP_TYPE_PERCPU_ARRAY, Map};
use crate::cli::OperatingMode;
use crate::config::{
    AlwaysOpen, ConfigEngine, ConnectionMeter, DitchConfig, DnsRole, FirewallConfig, FirewallMode,
    IcmpPolicy, Listed, ProtocolsConfig, ServicesConfig, SourcePrefix,
};
use crate::ipset::parse_cidr_entry;
use ip_network::IpNetwork;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Maps the firewall and the protocol filters gained after the SYN proxy.
pub const FIREWALL_MAPS: [&str; 5] = [
    "xdp_fw_config",
    "xdp_fw_ports",
    "xdp_fw_src_rules",
    "xdp_proto_config",
    "xdp_proto_stats",
];

const FW_CONFIG_SIZE: usize = 64;
const FW_SRC_KEY_SIZE: usize = 24;
const FW_SRC_KEY_FIXED_BITS: u32 = 32;
const PORT_SLOTS: u32 = 65_536;
const PROTO_CONFIG_SIZE: usize = 64;
pub const PROTO_KINDS: usize = 8;
const PROTO_REASONS: usize = 4;
const PROTO_STAT_SLOTS: usize = PROTO_KINDS * PROTO_REASONS;

const FW_MODE_NO_BLOCK: u32 = 0;
const FW_MODE_ALLOW_SELECTED: u32 = 1;
const FW_MODE_DENY_SELECTED: u32 = 2;
const FW_STATE_PENDING: u32 = 0;
const FW_STATE_ENFORCED: u32 = 1;

const FW_PORT_TCP: u32 = 0x1;
const FW_PORT_UDP: u32 = 0x2;
const FW_PORT_TCP_SCOPED: u32 = 0x4;
const FW_PORT_UDP_SCOPED: u32 = 0x8;
const FW_PORT_TCP_ALWAYS: u32 = 0x10;
const FW_PORT_UDP_ALWAYS: u32 = 0x20;
const FW_PORT_TCP_KIND_SHIFT: u32 = 8;
const FW_PORT_UDP_KIND_SHIFT: u32 = 16;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const FW_SRC_ADMIN: u8 = 255;
const FW_SRC_WG_PEER: u8 = 254;
const FW_SRC_DNS_CLIENT: u8 = 253;

pub const PROTO_WIREGUARD: usize = 1;
pub const PROTO_DNS: usize = 2;
pub const PROTO_DNS_RESOLVER: usize = 3;
pub const PROTO_FTP: usize = 4;
pub const PROTO_SSH: usize = 5;
const PROTO_FLAG_PEERS: u64 = 0x1;
const PROTO_FLAG_DROP_ANY: u64 = 0x2;
const MILLI_TOKENS: u64 = 1_000;

/// Names of the filter kinds and drop reasons, as `ditchddos-xdp` and the panel show them.
pub const PROTO_NAMES: [&str; PROTO_KINDS] =
    ["", "wireguard", "dns", "dns_resolver", "ftp", "ssh", "", ""];
pub const PROTO_REASON_NAMES: [&str; PROTO_REASONS] = ["shape", "rate", "source", "reflection"];

const TICK: Duration = Duration::from_secs(2);
/// Rereads the maps whole, which also undoes what `ditchddos-xdp firewall` changed meanwhile.
const FULL_RECHECK: Duration = Duration::from_secs(30);
const DEFAULT_HTTPS_PORT: u16 = 443;
const DEFAULT_EPHEMERAL: (u16, u16) = (32_768, 60_999);

#[derive(Debug)]
pub struct FirewallMaps {
    config: Map,
    ports: Map,
    sources: Map,
    proto_config: Map,
    proto_stats: Map,
}

impl FirewallMaps {
    pub(super) fn open(pin_dir: &Path) -> Result<Option<Self>, XdpError> {
        if !FIREWALL_MAPS.iter().all(|name| pin_dir.join(name).exists()) {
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
            config: open_checked(pin_dir, &array("xdp_fw_config", FW_CONFIG_SIZE, 1))?,
            ports: open_checked(pin_dir, &array("xdp_fw_ports", 4, PORT_SLOTS))?,
            sources: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_fw_src_rules",
                    map_type: BPF_MAP_TYPE_LPM_TRIE,
                    key_size: FW_SRC_KEY_SIZE,
                    value_size: 1,
                    min_entries: 1,
                },
            )?,
            proto_config: open_checked(
                pin_dir,
                &array("xdp_proto_config", PROTO_CONFIG_SIZE, PROTO_KINDS as u32),
            )?,
            proto_stats: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_proto_stats",
                    map_type: BPF_MAP_TYPE_PERCPU_ARRAY,
                    key_size: 4,
                    value_size: 8,
                    min_entries: PROTO_STAT_SLOTS as u32,
                },
            )?,
        }))
    }

    pub fn cell(&self) -> Result<FirewallCell, XdpError> {
        Ok(FirewallCell::from_bytes(&self.config.read_slot()?))
    }

    /// Writes what L7 owns and keeps what attach detected. Returns `false` when nothing changed.
    fn write_cell(&self, wanted: &FirewallCell) -> Result<bool, XdpError> {
        Ok(self.config.edit_slot(|bytes| {
            let before = FirewallCell::from_bytes(bytes);
            let mut cell = *wanted;
            cell.flows_ready = before.flows_ready;
            if before.ephemeral_low != 0 {
                cell.ephemeral_low = before.ephemeral_low;
                cell.ephemeral_high = before.ephemeral_high;
            }
            cell.write_into(bytes);
        })?)
    }

    fn port_cells(&self) -> Result<Vec<u32>, XdpError> {
        let mut cells = vec![0u32; PORT_SLOTS as usize];
        self.ports.for_each(|key, value| {
            if let (Ok(key), Ok(value)) = (<[u8; 4]>::try_from(key), <[u8; 4]>::try_from(value))
                && let Some(cell) = cells.get_mut(u32::from_ne_bytes(key) as usize)
            {
                *cell = u32::from_ne_bytes(value);
            }
        })?;
        Ok(cells)
    }

    fn write_ports(&self, current: &[u32], wanted: &[u32]) -> Result<usize, XdpError> {
        let mut changed = 0;
        for (port, (now, next)) in (0u32..).zip(current.iter().zip(wanted)) {
            if now != next {
                self.ports
                    .update(&port.to_ne_bytes(), &next.to_ne_bytes())?;
                changed += 1;
            }
        }
        Ok(changed)
    }

    fn source_keys(&self) -> Result<BTreeSet<[u8; FW_SRC_KEY_SIZE]>, XdpError> {
        let mut keys = BTreeSet::new();
        let mut key = [0u8; FW_SRC_KEY_SIZE];
        let mut next = [0u8; FW_SRC_KEY_SIZE];
        let mut first = true;
        while self
            .sources
            .next_key((!first).then_some(&key[..]), &mut next)?
        {
            keys.insert(next);
            key = next;
            first = false;
        }
        Ok(keys)
    }

    fn write_sources(&self, wanted: &BTreeSet<[u8; FW_SRC_KEY_SIZE]>) -> Result<usize, XdpError> {
        let current = self.source_keys()?;
        let mut changed = 0;
        for key in wanted.difference(&current) {
            self.sources.update(key, &[1])?;
            changed += 1;
        }
        for key in current.difference(wanted) {
            self.sources.delete(key)?;
            changed += 1;
        }
        Ok(changed)
    }

    fn write_protocols(&self, cells: &[ProtoCell; PROTO_KINDS]) -> Result<bool, XdpError> {
        let mut changed = false;
        for (kind, cell) in (0u32..).zip(cells) {
            let mut current = [0u8; PROTO_CONFIG_SIZE];
            self.proto_config
                .lookup(&kind.to_ne_bytes(), &mut current)?;
            let mut bytes = current;
            cell.write_into(&mut bytes);
            if bytes != current {
                self.proto_config.update(&kind.to_ne_bytes(), &bytes)?;
                changed = true;
            }
        }
        Ok(changed)
    }

    /// `xdp_proto_stats` summed over CPUs, by `kind * 4 + reason`.
    pub fn protocol_counters(&self) -> Result<[u64; PROTO_STAT_SLOTS], XdpError> {
        let cpus = sys::possible_cpus()?;
        let mut values = vec![0; cpus * size_of::<u64>()];
        let mut totals = [0u64; PROTO_STAT_SLOTS];
        for (slot, total) in (0u32..).zip(totals.iter_mut()) {
            self.proto_stats.lookup(&slot.to_ne_bytes(), &mut values)?;
            *total = values
                .as_chunks::<{ size_of::<u64>() }>()
                .0
                .iter()
                .map(|cell| u64::from_ne_bytes(*cell))
                .fold(0, u64::saturating_add);
        }
        Ok(totals)
    }
}

/// `struct xdp_fw_config` without its spare fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FirewallCell {
    pub mode: u32,
    pub state: u32,
    pub icmp: u32,
    /// Written by attach: TC egress records the host's own flows.
    pub flows_ready: bool,
    pub ephemeral_low: u16,
    pub ephemeral_high: u16,
    pub protocols: bool,
    pub flow_ttl_secs: u64,
    pub ssh_port: u16,
}

impl FirewallCell {
    fn from_bytes(bytes: &[u8; FW_CONFIG_SIZE]) -> Self {
        let u32_at = |at: usize| u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("4"));
        let u16_at = |at: usize| u16::from_ne_bytes([bytes[at], bytes[at + 1]]);
        Self {
            mode: u32_at(0),
            state: u32_at(4),
            icmp: u32_at(8),
            flows_ready: u32_at(12) != 0,
            ephemeral_low: u16_at(16),
            ephemeral_high: u16_at(18),
            protocols: u32_at(20) != 0,
            flow_ttl_secs: u64::from_ne_bytes(bytes[24..32].try_into().expect("8")),
            ssh_port: u16_at(32),
        }
    }

    fn write_into(&self, bytes: &mut [u8; FW_CONFIG_SIZE]) {
        bytes[0..4].copy_from_slice(&self.mode.to_ne_bytes());
        bytes[4..8].copy_from_slice(&self.state.to_ne_bytes());
        bytes[8..12].copy_from_slice(&self.icmp.to_ne_bytes());
        bytes[12..16].copy_from_slice(&u32::from(self.flows_ready).to_ne_bytes());
        bytes[16..18].copy_from_slice(&self.ephemeral_low.to_ne_bytes());
        bytes[18..20].copy_from_slice(&self.ephemeral_high.to_ne_bytes());
        bytes[20..24].copy_from_slice(&u32::from(self.protocols).to_ne_bytes());
        bytes[24..32].copy_from_slice(&self.flow_ttl_secs.to_ne_bytes());
        bytes[32..34].copy_from_slice(&self.ssh_port.to_ne_bytes());
    }
}

/// `struct xdp_proto_config` without its spare fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProtoCell {
    pub rate_milli: u64,
    pub burst: u64,
    pub ban_after: u64,
    pub ban_window_secs: u64,
    pub ban_secs: u64,
    pub flags: u64,
}

impl ProtoCell {
    fn write_into(&self, bytes: &mut [u8; PROTO_CONFIG_SIZE]) {
        for (at, value) in [
            (0, self.rate_milli),
            (8, self.burst),
            (16, self.ban_after),
            (24, self.ban_window_secs),
            (32, self.ban_secs),
            (40, self.flags),
        ] {
            bytes[at..at + 8].copy_from_slice(&value.to_ne_bytes());
        }
    }

    fn meter(meter: &ConnectionMeter) -> Self {
        Self {
            rate_milli: (meter.new_per_min.saturating_mul(MILLI_TOKENS) / 60).max(1),
            burst: meter.burst,
            ban_after: meter.ban_after,
            ban_window_secs: meter.ban_window_secs,
            ban_secs: meter.ban_secs,
            flags: 0,
        }
    }

    fn rate(pps: u64, burst: u64, flags: u64) -> Self {
        Self {
            rate_milli: pps.saturating_mul(MILLI_TOKENS),
            burst,
            flags,
            ..Self::default()
        }
    }
}

/// An entry of `xdp_fw_src_rules`, with IPv4 stored as `::ffff:a.b.c.d`.
fn source_key(kind: u8, port: u16, network: IpNetwork) -> [u8; FW_SRC_KEY_SIZE] {
    prefix_key(kind, port, SourcePrefix::of(network))
}

fn prefix_key(kind: u8, port: u16, prefix: SourcePrefix) -> [u8; FW_SRC_KEY_SIZE] {
    let mut key = [0u8; FW_SRC_KEY_SIZE];
    key[0..4].copy_from_slice(&(FW_SRC_KEY_FIXED_BITS + u32::from(prefix.bits)).to_ne_bytes());
    key[4] = kind;
    key[6..8].copy_from_slice(&port.to_ne_bytes());
    key[8..24].copy_from_slice(&prefix.address.to_be_bytes());
    key
}

/// Every source of one port and kind: `::/0`, which covers mapped IPv4 as well.
fn any_source_key(kind: u8, port: u16) -> [u8; FW_SRC_KEY_SIZE] {
    let mut key = [0u8; FW_SRC_KEY_SIZE];
    key[0..4].copy_from_slice(&FW_SRC_KEY_FIXED_BITS.to_ne_bytes());
    key[4] = kind;
    key[6..8].copy_from_slice(&port.to_ne_bytes());
    key
}

fn networks(entries: &[String]) -> impl Iterator<Item = IpNetwork> + '_ {
    entries
        .iter()
        .filter_map(|entry| parse_cidr_entry(entry.trim()))
}

/// Everything L7 writes to the firewall maps, derived from the configuration alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallPlan {
    pub cell: FirewallCell,
    pub ports: Vec<u32>,
    pub sources: BTreeSet<[u8; FW_SRC_KEY_SIZE]>,
    pub protocols: [ProtoCell; PROTO_KINDS],
}

fn https_port(config: &DitchConfig) -> u16 {
    config
        .listeners
        .https_bind
        .parse::<SocketAddr>()
        .map_or(DEFAULT_HTTPS_PORT, |address| address.port())
}

/// The ports and sources no rule may close on this node.
#[must_use]
pub fn always_open(config: &DitchConfig, mode: OperatingMode) -> AlwaysOpen {
    let mut tcp = super::listener_ports(config, mode);
    let mut udp = Vec::new();
    if mode.runs_waf() {
        udp.push(https_port(config));
        udp.extend(crate::config::stream_ports(
            config,
            crate::config::StreamProtocol::Udp,
        ));
    }
    if mode.runs_panel()
        && config.panel.http3
        && let Ok(panel) = config.listeners.panel_bind.parse::<std::net::SocketAddr>()
        && !panel.ip().is_loopback()
    {
        udp.push(panel.port());
    }
    for (service_tcp, service_udp) in [
        config
            .xdp
            .protocols
            .as_ref()
            .map(ProtocolsConfig::open_ports),
        config.xdp.services.as_ref().map(ServicesConfig::open_ports),
    ]
    .into_iter()
    .flatten()
    {
        tcp.extend(service_tcp);
        udp.extend(service_udp);
    }
    tcp.sort_unstable();
    tcp.dedup();
    udp.sort_unstable();
    udp.dedup();
    AlwaysOpen {
        tcp,
        udp,
        admin: crate::bans::admin_networks(config),
    }
}

fn read_ephemeral_range() -> (u16, u16) {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|text| {
            let mut parts = text.split_whitespace().map(str::parse::<u16>);
            Some((parts.next()?.ok()?, parts.next()?.ok()?))
        })
        .filter(|(low, high)| *low > 0 && low <= high)
        .unwrap_or(DEFAULT_EPHEMERAL)
}

const fn mode_cell(mode: FirewallMode) -> u32 {
    match mode {
        FirewallMode::NoBlock => FW_MODE_NO_BLOCK,
        FirewallMode::AllowSelected => FW_MODE_ALLOW_SELECTED,
        FirewallMode::DenySelected => FW_MODE_DENY_SELECTED,
    }
}

const fn icmp_cell(policy: IcmpPolicy) -> u32 {
    match policy {
        IcmpPolicy::Allow => 0,
        IcmpPolicy::Limit => 1,
        IcmpPolicy::Deny => 2,
    }
}

fn plan_protocols(
    protocols: &ProtocolsConfig,
    ports: &mut [u32],
    sources: &mut BTreeSet<[u8; FW_SRC_KEY_SIZE]>,
) -> [ProtoCell; PROTO_KINDS] {
    let mut cells = [ProtoCell::default(); PROTO_KINDS];
    let set_kind = |ports: &mut [u32], port: u16, kind: usize, udp: bool| {
        let shift = if udp {
            FW_PORT_UDP_KIND_SHIFT
        } else {
            FW_PORT_TCP_KIND_SHIFT
        };
        let cell = &mut ports[usize::from(port)];
        *cell = (*cell & !(0xff << shift)) | ((kind as u32) << shift);
    };

    if !protocols.wireguard.is_empty() {
        let restricted = protocols
            .wireguard
            .iter()
            .any(|service| !service.peers.is_empty());
        cells[PROTO_WIREGUARD] = ProtoCell::rate(
            protocols.wireguard_handshake_pps,
            protocols.wireguard_handshake_burst,
            if restricted { PROTO_FLAG_PEERS } else { 0 },
        );
        for service in &protocols.wireguard {
            set_kind(ports, service.port, PROTO_WIREGUARD, true);
            if !restricted {
                continue;
            }
            if service.peers.is_empty() {
                sources.insert(any_source_key(FW_SRC_WG_PEER, service.port));
            }
            for network in networks(&service.peers) {
                sources.insert(source_key(FW_SRC_WG_PEER, service.port, network));
            }
        }
    }
    let drop_any = if protocols.dns_drop_any {
        PROTO_FLAG_DROP_ANY
    } else {
        0
    };
    for service in &protocols.dns {
        let kind = match service.role {
            DnsRole::Authoritative => PROTO_DNS,
            DnsRole::Resolver => PROTO_DNS_RESOLVER,
        };
        cells[kind] = ProtoCell::rate(protocols.dns_query_pps, protocols.dns_query_burst, drop_any);
        set_kind(ports, service.port, kind, true);
        for network in networks(&service.clients) {
            sources.insert(source_key(FW_SRC_DNS_CLIENT, service.port, network));
        }
    }
    if !protocols.ftp.is_empty() {
        cells[PROTO_FTP] = ProtoCell::meter(&protocols.ftp_meter);
        for service in &protocols.ftp {
            set_kind(ports, service.control_port, PROTO_FTP, false);
        }
    }
    if let Some(ssh) = &protocols.ssh {
        cells[PROTO_SSH] = ProtoCell::meter(&ssh.meter());
        set_kind(ports, ssh.port, PROTO_SSH, false);
    }
    cells
}

/// What the firewall maps should hold for `config` on a node running in `mode`.
#[must_use]
pub fn plan(config: &DitchConfig, mode: OperatingMode) -> FirewallPlan {
    let default_firewall = FirewallConfig::default();
    let firewall = config.xdp.firewall.as_ref().unwrap_or(&default_firewall);
    let open = always_open(config, mode);
    let mut ports = vec![0u32; PORT_SLOTS as usize];
    let mut sources = BTreeSet::new();

    for (tcp, everyone, some, kind) in [
        (true, FW_PORT_TCP, FW_PORT_TCP_SCOPED, IPPROTO_TCP),
        (false, FW_PORT_UDP, FW_PORT_UDP_SCOPED, IPPROTO_UDP),
    ] {
        for (run, listed) in firewall.listed_runs(tcp) {
            for port in run.ports() {
                let cell = &mut ports[usize::from(port)];
                match &listed {
                    Listed::Nobody => {}
                    Listed::Everyone => *cell |= everyone,
                    Listed::Only(prefixes) => {
                        *cell |= some;
                        for prefix in prefixes {
                            sources.insert(prefix_key(kind, port, *prefix));
                        }
                    }
                }
            }
        }
    }
    for port in open.tcp.iter().chain(firewall.ssh_port.as_slice()) {
        ports[usize::from(*port)] |= FW_PORT_TCP_ALWAYS;
    }
    for port in &open.udp {
        ports[usize::from(*port)] |= FW_PORT_UDP_ALWAYS;
    }
    for network in open
        .admin
        .iter()
        .copied()
        .chain(networks(&firewall.admin_networks))
    {
        sources.insert(source_key(FW_SRC_ADMIN, 0, network));
    }

    let protocols = config
        .xdp
        .protocols
        .as_ref()
        .map(|protocols| plan_protocols(protocols, &mut ports, &mut sources))
        .unwrap_or_default();
    for entry in config.xdp.services.iter().flat_map(|all| &all.entries) {
        for port in entry.ports.iter().flat_map(|range| range.ports()) {
            for (used, tcp, shift) in [
                (entry.service.tcp(), true, FW_PORT_TCP_KIND_SHIFT),
                (entry.service.udp(), false, FW_PORT_UDP_KIND_SHIFT),
            ] {
                if used {
                    let cell = &mut ports[usize::from(port)];
                    let kind = u32::from(super::stages::service_cell(entry.service, tcp));
                    *cell = (*cell & !(0xff << shift)) | (kind << shift);
                }
            }
        }
    }
    let (ephemeral_low, ephemeral_high) = read_ephemeral_range();
    FirewallPlan {
        cell: FirewallCell {
            mode: mode_cell(firewall.mode),
            state: if firewall.enforced() {
                FW_STATE_ENFORCED
            } else {
                FW_STATE_PENDING
            },
            icmp: icmp_cell(firewall.icmp),
            flows_ready: false,
            ephemeral_low,
            ephemeral_high,
            protocols: config
                .xdp
                .protocols
                .as_ref()
                .is_some_and(|protocols| !protocols.is_empty()),
            flow_ttl_secs: firewall.flow_ttl_secs,
            ssh_port: firewall.ssh_port.unwrap_or(0),
        },
        ports,
        sources,
        protocols,
    }
}

/// `true` when something listens for TCP on `port`, read from `/proc/net/tcp` and `tcp6`.
#[must_use]
pub fn tcp_listening(port: u16) -> bool {
    ["/proc/net/tcp", "/proc/net/tcp6"].iter().any(|table| {
        std::fs::read_to_string(table).is_ok_and(|text| {
            text.lines().skip(1).any(|line| {
                let mut fields = line.split_whitespace();
                let local = fields.nth(1);
                let state = fields.nth(1);
                state == Some("0A")
                    && local
                        .and_then(|local| local.rsplit_once(':'))
                        .and_then(|(_, hex)| u16::from_str_radix(hex, 16).ok())
                        == Some(port)
            })
        })
    })
}

/// What `check-config` warns about: a firewall that waits for its SSH port, or one whose SSH port
/// has no listener on this host.
#[must_use]
pub fn firewall_warnings(config: &DitchConfig) -> Vec<String> {
    let Some(firewall) = &config.xdp.firewall else {
        return Vec::new();
    };
    let mut warnings = Vec::new();
    if firewall.pending() {
        warnings.push(
            "xdp.firewall is pending and filters nothing until xdp.firewall.ssh_port is set"
                .to_string(),
        );
    }
    if let Some(port) = firewall.ssh_port
        && firewall.mode != FirewallMode::NoBlock
        && !tcp_listening(port)
    {
        warnings.push(format!(
            "nothing on this host listens on xdp.firewall.ssh_port {port}: check it before the firewall is enforced"
        ));
    }
    warnings
}

/// The firewall on one node, for the panel and the API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallStatus {
    /// `false` when the loaded `ditchddos-l3` has no firewall maps.
    pub available: bool,
    /// L7 writes the maps; otherwise `ditchddos-xdp firewall` does.
    pub managed: bool,
    pub mode: FirewallMode,
    /// `pending` while no SSH port is set, `enforced` once filtering applies.
    pub state: String,
    pub ssh_port: Option<u16>,
    pub flows_ready: bool,
    pub icmp: IcmpPolicy,
    pub protocol_drops: Vec<ProtocolDrop>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolDrop {
    pub service: String,
    pub reason: String,
    pub packets: u64,
}

const fn mode_from_cell(cell: u32) -> FirewallMode {
    match cell {
        FW_MODE_ALLOW_SELECTED => FirewallMode::AllowSelected,
        FW_MODE_DENY_SELECTED => FirewallMode::DenySelected,
        _ => FirewallMode::NoBlock,
    }
}

impl XdpMaps {
    /// `None` when the loaded `ditchddos-l3` predates the firewall. `managed` is left for the
    /// caller, which knows the configuration.
    #[must_use]
    pub fn firewall_status(&self) -> Option<FirewallStatus> {
        let maps = self.firewall_maps()?;
        let cell = maps.cell().unwrap_or_default();
        let protocol_drops = maps
            .protocol_counters()
            .map(|counters| {
                (0..PROTO_STAT_SLOTS)
                    .filter(|slot| {
                        counters[*slot] > 0 && !PROTO_NAMES[slot / PROTO_REASONS].is_empty()
                    })
                    .map(|slot| ProtocolDrop {
                        service: PROTO_NAMES[slot / PROTO_REASONS].to_string(),
                        reason: PROTO_REASON_NAMES[slot % PROTO_REASONS].to_string(),
                        packets: counters[slot],
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(FirewallStatus {
            available: true,
            managed: false,
            mode: mode_from_cell(cell.mode),
            state: if cell.mode == FW_MODE_NO_BLOCK {
                "off"
            } else if cell.state == FW_STATE_ENFORCED {
                "enforced"
            } else {
                "pending"
            }
            .to_string(),
            ssh_port: (cell.ssh_port != 0).then_some(cell.ssh_port),
            flows_ready: cell.flows_ready,
            icmp: match cell.icmp {
                1 => IcmpPolicy::Limit,
                2 => IcmpPolicy::Deny,
                _ => IcmpPolicy::Allow,
            },
            protocol_drops,
        })
    }

    /// Brings the firewall maps to `plan`. Returns how many entries changed.
    pub fn apply_firewall(&self, plan: &FirewallPlan) -> Result<usize, XdpError> {
        let Some(maps) = self.firewall_maps() else {
            return Ok(0);
        };
        let current = maps.port_cells()?;
        let mut changed = if self.stage_maps().is_some() {
            maps.write_ports(&current, &plan.ports)?
        } else {
            // An older filter reads a service kind modulo PROTO_KINDS, as some other service.
            let known = |cell: u32, shift: u32| {
                if (cell >> shift) & 0xff < PROTO_KINDS as u32 {
                    cell
                } else {
                    cell & !(0xff << shift)
                }
            };
            let ports: Vec<u32> = plan
                .ports
                .iter()
                .map(|cell| known(known(*cell, FW_PORT_TCP_KIND_SHIFT), FW_PORT_UDP_KIND_SHIFT))
                .collect();
            maps.write_ports(&current, &ports)?
        };
        changed += maps.write_sources(&plan.sources)?;
        changed += usize::from(maps.write_protocols(&plan.protocols)?);
        // The cell goes last, so that a stricter mode never applies before its open ports do.
        changed += usize::from(maps.write_cell(&plan.cell)?);
        Ok(changed)
    }
}

/// `xdp.services` marks its ports in the firewall's own map.
fn is_managed(config: &DitchConfig) -> bool {
    config.xdp.firewall.is_some() || config.xdp.protocols.is_some() || config.xdp.services.is_some()
}

/// Owns the firewall and protocol maps while any of the sections that fill them is set.
#[derive(Debug)]
pub struct FirewallController {
    maps: Arc<XdpMaps>,
    engine: ConfigEngine,
    mode: OperatingMode,
}

impl FirewallController {
    #[must_use]
    pub const fn new(maps: Arc<XdpMaps>, engine: ConfigEngine, mode: OperatingMode) -> Self {
        Self { maps, engine, mode }
    }

    pub fn start(self) -> Option<tokio::task::JoinHandle<()>> {
        if self.maps.firewall_maps().is_none() {
            let config = self.engine.snapshot();
            if is_managed(&config) {
                warn!(
                    "The loaded ditchddos-l3 predates the XDP firewall and protocol filters; attach a current ditchddos-l3 to use them"
                );
            }
            return None;
        }
        let controller = Arc::new(self);
        Some(crate::supervise::spawn_critical(
            "XDP firewall sync",
            async move {
                let mut last: Option<(Instant, FirewallPlan)> = None;
                let mut managed = false;
                let mut ticks = tokio::time::interval(TICK);
                ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    ticks.tick().await;
                    let tick = Arc::clone(&controller);
                    let previous = last.take();
                    match tokio::task::spawn_blocking(move || tick.tick(previous, managed)).await {
                        Ok(Ok((next, now_managed))) => {
                            last = next;
                            managed = now_managed;
                        }
                        Ok(Err(err)) => warn!(%err, "Failed to update the XDP firewall"),
                        Err(err) => {
                            warn!(%err, "The XDP firewall task failed");
                            return;
                        }
                    }
                }
            },
        ))
    }

    fn tick(
        &self,
        last: Option<(Instant, FirewallPlan)>,
        was_managed: bool,
    ) -> Result<(Option<(Instant, FirewallPlan)>, bool), XdpError> {
        let config = self.engine.snapshot();
        let managed = is_managed(&config);
        if !managed && !was_managed {
            return Ok((None, false));
        }
        let wanted = plan(&config, self.mode);
        let now = Instant::now();
        let fresh = last
            .as_ref()
            .is_some_and(|(at, plan)| *plan == wanted && now.duration_since(*at) < FULL_RECHECK);
        if fresh {
            return Ok((last, managed));
        }
        let changed = self.maps.apply_firewall(&wanted)?;
        if changed > 0 {
            info!(
                mode = ?mode_from_cell(wanted.cell.mode),
                enforced = wanted.cell.state == FW_STATE_ENFORCED,
                ssh_port = wanted.cell.ssh_port,
                changed,
                "Updated the XDP firewall"
            );
        }
        Ok((Some((now, wanted)), managed))
    }
}

/// Whether a panel session from `source` still reaches `port` under `firewall`. Loopback never
/// passes a NIC, so XDP cannot cut it off.
#[must_use]
pub fn session_survives(
    config: &DitchConfig,
    mode: OperatingMode,
    firewall: &FirewallConfig,
    source: IpAddr,
    port: u16,
) -> bool {
    source.is_loopback()
        || crate::config::would_pass(firewall, &always_open(config, mode), source, port, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FirewallProto, FirewallRule, PortRange, SshService, WireguardService};

    fn config_with(firewall: FirewallConfig) -> DitchConfig {
        let mut config = DitchConfig::default();
        config.listeners.http_bind = "0.0.0.0:80".into();
        config.listeners.https_bind = "0.0.0.0:443".into();
        config.listeners.panel_bind = "127.0.0.1:8444".into();
        config.xdp.firewall = Some(firewall);
        config
    }

    #[test]
    fn the_plan_opens_this_nodes_listeners_and_the_ssh_port() {
        let config = config_with(FirewallConfig {
            mode: FirewallMode::AllowSelected,
            ssh_port: Some(2222),
            rules: vec![FirewallRule {
                proto: FirewallProto::Tcp,
                ports: PortRange::parse("3306").unwrap(),
                sources: vec!["10.8.0.0/24".into()],
                comment: String::new(),
                action: None,
                enabled: true,
            }],
            ..FirewallConfig::default()
        });
        let plan = plan(&config, OperatingMode::All);
        assert_eq!(plan.cell.mode, FW_MODE_ALLOW_SELECTED);
        assert_eq!(plan.cell.state, FW_STATE_ENFORCED);
        assert_eq!(plan.cell.ssh_port, 2222);
        assert_ne!(plan.ports[80] & FW_PORT_TCP_ALWAYS, 0);
        assert_ne!(plan.ports[443] & FW_PORT_UDP_ALWAYS, 0);
        assert_ne!(plan.ports[2222] & FW_PORT_TCP_ALWAYS, 0);
        assert_eq!(plan.ports[8444], 0, "a loopback panel opens nothing");
        assert_eq!(plan.ports[3306], FW_PORT_TCP_SCOPED);
        let key = source_key(IPPROTO_TCP, 3306, parse_cidr_entry("10.8.0.0/24").unwrap());
        assert!(plan.sources.contains(&key));
        assert_eq!(
            u32::from_ne_bytes(key[0..4].try_into().unwrap()),
            32 + 96 + 24
        );
    }

    #[test]
    fn without_an_ssh_port_the_plan_stays_pending() {
        let config = config_with(FirewallConfig {
            mode: FirewallMode::DenySelected,
            ..FirewallConfig::default()
        });
        let plan = plan(&config, OperatingMode::All);
        assert_eq!(plan.cell.state, FW_STATE_PENDING);
        assert_eq!(plan.cell.mode, FW_MODE_DENY_SELECTED);
    }

    #[test]
    fn services_mark_their_ports_and_sources() {
        let mut config = config_with(FirewallConfig::default());
        config.xdp.protocols = Some(ProtocolsConfig {
            wireguard: vec![
                WireguardService {
                    port: 51820,
                    peers: vec!["198.51.100.0/24".into()],
                },
                WireguardService {
                    port: 51821,
                    peers: Vec::new(),
                },
            ],
            ssh: Some(SshService::default()),
            ..ProtocolsConfig::default()
        });
        let plan = plan(&config, OperatingMode::All);
        assert!(plan.cell.protocols);
        assert_eq!(
            (plan.ports[51820] >> FW_PORT_UDP_KIND_SHIFT) & 0xff,
            PROTO_WIREGUARD as u32
        );
        assert_ne!(plan.ports[51820] & FW_PORT_UDP_ALWAYS, 0);
        assert_eq!(
            (plan.ports[22] >> FW_PORT_TCP_KIND_SHIFT) & 0xff,
            PROTO_SSH as u32
        );
        assert_eq!(plan.protocols[PROTO_WIREGUARD].flags, PROTO_FLAG_PEERS);
        assert_eq!(plan.protocols[PROTO_WIREGUARD].rate_milli, 10_000);
        assert_eq!(plan.protocols[PROTO_SSH].rate_milli, 200);
        assert!(
            plan.sources
                .contains(&any_source_key(FW_SRC_WG_PEER, 51821))
        );
    }

    #[test]
    fn the_cell_round_trips_through_its_bytes() {
        let cell = FirewallCell {
            mode: 2,
            state: 1,
            icmp: 2,
            flows_ready: true,
            ephemeral_low: 32768,
            ephemeral_high: 60999,
            protocols: true,
            flow_ttl_secs: 300,
            ssh_port: 22,
        };
        let mut bytes = [0u8; FW_CONFIG_SIZE];
        cell.write_into(&mut bytes);
        assert_eq!(FirewallCell::from_bytes(&bytes), cell);
    }
}
