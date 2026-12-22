use crate::ipset::parse_cidr_entry;
use ip_network::IpNetwork;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

pub const DEFAULT_CONFIRM_SECS: u64 = 120;
pub const MAX_CONFIRM_SECS: u64 = 3_600;
pub const DEFAULT_FLOW_TTL_SECS: u64 = 300;
pub const MAX_FIREWALL_RULES: usize = 512;
/// A rule with sources is one trie entry per port and source, out of `FW_SRC_MAX_ENTRIES`.
pub const MAX_SCOPED_PORTS: u32 = 1_024;
pub const MAX_SOURCE_ENTRIES: usize = 16_384;
pub const MAX_SERVICES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallMode {
    /// Everything passes, as before the firewall existed.
    #[default]
    NoBlock,
    /// Inbound TCP and UDP pass only to the listed ports.
    AllowSelected,
    /// Everything passes except the listed ports.
    DenySelected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProto {
    Tcp,
    Udp,
    TcpUdp,
}

impl FirewallProto {
    #[must_use]
    pub const fn tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::TcpUdp)
    }

    #[must_use]
    pub const fn udp(self) -> bool {
        matches!(self, Self::Udp | Self::TcpUdp)
    }
}

/// Echo requests only: ICMP errors about the host's own traffic always pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IcmpPolicy {
    #[default]
    Allow,
    /// The per-source bucket and the aggregate echo budget of `xdp.limits`.
    Limit,
    Deny,
}

/// One port or an inclusive range, written as `22` or `"1000-2000"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    #[must_use]
    pub const fn single(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }

    #[must_use]
    pub const fn contains(self, port: u16) -> bool {
        self.first <= port && port <= self.last
    }

    #[must_use]
    pub const fn len(self) -> u32 {
        self.last as u32 - self.first as u32 + 1
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }

    pub fn ports(self) -> impl Iterator<Item = u16> {
        self.first..=self.last
    }

    /// # Errors
    /// A port of 0, above 65535, or a range that runs backwards.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let port = |part: &str| match part.trim().parse::<u16>() {
            Ok(port) if port > 0 => Ok(port),
            _ => Err(format!(
                "`{text}` is not a port or a range such as 1000-2000"
            )),
        };
        let (first, last) = match text.split_once('-') {
            Some((first, last)) => (port(first)?, port(last)?),
            None => {
                let single = port(text)?;
                (single, single)
            }
        };
        if last < first {
            return Err(format!("the range `{text}` runs backwards"));
        }
        Ok(Self { first, last })
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

impl Serialize for PortRange {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.first == self.last {
            serializer.serialize_u16(self.first)
        } else {
            serializer.serialize_str(&self.to_string())
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Number(u64),
            Text(String),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Number(port) => u16::try_from(port)
                .ok()
                .filter(|port| *port > 0)
                .map(Self::single)
                .ok_or_else(|| serde::de::Error::custom(format!("{port} is not a port"))),
            Raw::Text(text) => Self::parse(&text).map_err(serde::de::Error::custom),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    Pass,
    Drop,
}

impl FirewallMode {
    /// What a rule without an action does: rules saved before actions existed meant this.
    #[must_use]
    pub const fn listed_action(self) -> FirewallAction {
        match self {
            Self::DenySelected => FirewallAction::Drop,
            Self::AllowSelected | Self::NoBlock => FirewallAction::Pass,
        }
    }

    /// What a port no rule covers gets.
    #[must_use]
    pub const fn unlisted_action(self) -> FirewallAction {
        match self {
            Self::AllowSelected => FirewallAction::Drop,
            Self::DenySelected | Self::NoBlock => FirewallAction::Pass,
        }
    }
}

const fn enabled_default() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_enabled(enabled: &bool) -> bool {
    *enabled
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    pub proto: FirewallProto,
    pub ports: PortRange,
    /// CIDRs or single addresses. With sources, the rule applies to them alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// Unset follows the mode, as every rule did before actions existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<FirewallAction>,
    #[serde(default = "enabled_default", skip_serializing_if = "is_enabled")]
    pub enabled: bool,
}

/// The XDP host firewall. While `ssh_port` is unset the mode is stored but nothing is filtered,
/// so that an administrator cannot lock out the way back in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallConfig {
    pub mode: FirewallMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_port: Option<u16>,
    pub rules: Vec<FirewallRule>,
    /// Addresses that pass every rule in every mode, besides `xdp.trusted_networks` and
    /// `panel.allowed_networks`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub admin_networks: Vec<String>,
    pub icmp: IcmpPolicy,
    /// A stricter change from the panel is undone unless confirmed within this time.
    pub confirm_secs: u64,
    /// How long replies to the host's own UDP flows pass after its last packet out.
    pub flow_ttl_secs: u64,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            mode: FirewallMode::NoBlock,
            ssh_port: None,
            rules: Vec::new(),
            admin_networks: Vec::new(),
            icmp: IcmpPolicy::Allow,
            confirm_secs: DEFAULT_CONFIRM_SECS,
            flow_ttl_secs: DEFAULT_FLOW_TTL_SECS,
        }
    }
}

impl FirewallRule {
    #[must_use]
    pub fn effective_action(&self, mode: FirewallMode) -> FirewallAction {
        self.action.unwrap_or(mode.listed_action())
    }

    fn applies(&self, tcp: bool) -> bool {
        self.enabled
            && if tcp {
                self.proto.tcp()
            } else {
                self.proto.udp()
            }
    }

    /// What decides traffic, destructured so that a new field cannot be left out.
    fn key(&self, mode: FirewallMode) -> (FirewallProto, PortRange, &[String], FirewallAction) {
        let Self {
            proto,
            ports,
            sources,
            comment: _,
            action: _,
            enabled: _,
        } = self;
        (*proto, *ports, sources, self.effective_action(mode))
    }
}

/// A prefix of the 128-bit space the datapath keys sources in, IPv4 mapped into ::ffff:0:0/96.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SourcePrefix {
    pub address: u128,
    pub bits: u8,
}

impl SourcePrefix {
    const ALL: Self = Self {
        address: 0,
        bits: 0,
    };

    #[must_use]
    pub fn of(network: IpNetwork) -> Self {
        let (address, bits) = match network {
            IpNetwork::V4(v4) => (
                v4.network_address().to_ipv6_mapped().to_bits(),
                96 + v4.netmask(),
            ),
            IpNetwork::V6(v6) => (v6.network_address().to_bits(), v6.netmask()),
        };
        Self {
            address: address & Self::mask(bits),
            bits,
        }
    }

    const fn mask(bits: u8) -> u128 {
        if bits == 0 {
            0
        } else {
            u128::MAX << (128 - bits as u32)
        }
    }

    fn contains(self, address: u128) -> bool {
        address & Self::mask(self.bits) == self.address
    }

    fn halves(self) -> (Self, Self) {
        let bits = self.bits + 1;
        let high = Self {
            address: self.address | (1u128 << (128 - u32::from(bits))),
            bits,
        };
        (
            Self {
                address: self.address,
                bits,
            },
            high,
        )
    }
}

fn mapped_bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().to_bits(),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

/// Which sources of one port the datapath must find listed: in allow mode those that pass, in
/// deny mode those that are dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listed {
    Nobody,
    Everyone,
    Only(Vec<SourcePrefix>),
}

/// The rules of one port. Rules with sources come first and the longest prefix wins; without a
/// source rule, the rules for every source decide, then the mode. A drop beats a pass at a tie.
struct PortRules {
    mode: FirewallMode,
    base: FirewallAction,
    scoped: std::collections::BTreeMap<SourcePrefix, FirewallAction>,
}

impl PortRules {
    fn new<'a>(mode: FirewallMode, rules: impl Iterator<Item = &'a FirewallRule>) -> Self {
        let mut base = None;
        let mut scoped = std::collections::BTreeMap::new();
        let stronger = |held: Option<FirewallAction>, next: FirewallAction| match held {
            Some(FirewallAction::Drop) => FirewallAction::Drop,
            _ => next,
        };
        for rule in rules {
            let action = rule.effective_action(mode);
            if rule.sources.is_empty() {
                base = Some(stronger(base, action));
            }
            for network in parsed_sources(&rule.sources) {
                let prefix = SourcePrefix::of(network);
                let held = scoped.get(&prefix).copied();
                scoped.insert(prefix, stronger(held, action));
            }
        }
        Self {
            mode,
            base: base.unwrap_or(mode.unlisted_action()),
            scoped,
        }
    }

    fn decide(&self, address: u128) -> FirewallAction {
        self.scoped
            .iter()
            .filter(|(prefix, _)| prefix.contains(address))
            .max_by_key(|(prefix, _)| prefix.bits)
            .map_or(self.base, |(_, action)| *action)
    }

    fn listed(&self) -> Listed {
        let want = self.mode.listed_action();
        let mut out = Vec::new();
        let items: Vec<_> = self.scoped.iter().map(|(p, a)| (*p, *a)).collect();
        walk(SourcePrefix::ALL, self.base, &items, want, &mut out);
        match out.as_slice() {
            [] => Listed::Nobody,
            [only] if only.bits == 0 => Listed::Everyone,
            _ => Listed::Only(out),
        }
    }
}

/// Emits the largest prefixes under `node` whose decision is `want`. `items` are the source
/// rules inside `node`, so each level only looks at its own.
fn walk(
    node: SourcePrefix,
    inherited: FirewallAction,
    items: &[(SourcePrefix, FirewallAction)],
    want: FirewallAction,
    out: &mut Vec<SourcePrefix>,
) {
    let here = items
        .iter()
        .find(|(prefix, _)| *prefix == node)
        .map_or(inherited, |(_, action)| *action);
    let deeper: Vec<_> = items
        .iter()
        .filter(|(prefix, _)| prefix.bits > node.bits)
        .copied()
        .collect();
    if deeper.iter().all(|(_, action)| *action == here) {
        if here == want {
            out.push(node);
        }
        return;
    }
    let (low, high) = node.halves();
    let (left, right): (Vec<_>, Vec<_>) = deeper
        .into_iter()
        .partition(|(prefix, _)| low.contains(prefix.address));
    walk(low, here, &left, want, out);
    walk(high, here, &right, want, out);
}

impl FirewallConfig {
    /// Each run of ports the same enabled rules cover, with what the datapath must list there.
    #[must_use]
    pub fn listed_runs(&self, tcp: bool) -> Vec<(PortRange, Listed)> {
        let rules: Vec<&FirewallRule> =
            self.rules.iter().filter(|rule| rule.applies(tcp)).collect();
        let mut edges: Vec<u32> = rules
            .iter()
            .flat_map(|rule| [u32::from(rule.ports.first), u32::from(rule.ports.last) + 1])
            .collect();
        edges.sort_unstable();
        edges.dedup();
        let mut runs = Vec::new();
        for pair in edges.windows(2) {
            let (Ok(first), Ok(last)) = (u16::try_from(pair[0]), u16::try_from(pair[1] - 1)) else {
                continue;
            };
            let mut covering = rules
                .iter()
                .copied()
                .filter(|rule| rule.ports.contains(first))
                .peekable();
            if covering.peek().is_none() {
                continue;
            }
            let listed = PortRules::new(self.mode, covering).listed();
            if listed != Listed::Nobody {
                runs.push((PortRange { first, last }, listed));
            }
        }
        runs
    }

    /// What the rules decide for `source` on `port`, before always-open ports and admin addresses.
    #[must_use]
    pub fn decide(&self, source: IpAddr, port: u16, tcp: bool) -> FirewallAction {
        PortRules::new(
            self.mode,
            self.rules
                .iter()
                .filter(|rule| rule.applies(tcp) && rule.ports.contains(port)),
        )
        .decide(mapped_bits(source))
    }
}

impl FirewallConfig {
    /// Filtering applies: a blocking mode with an SSH port to keep open.
    #[must_use]
    pub fn enforced(&self) -> bool {
        self.mode != FirewallMode::NoBlock && self.ssh_port.is_some_and(|port| port > 0)
    }

    #[must_use]
    pub fn pending(&self) -> bool {
        self.mode != FirewallMode::NoBlock && !self.enforced()
    }

    /// Whether `next` could refuse something this one lets through, which then needs a
    /// confirmation before it stays.
    #[must_use]
    pub fn is_stricter(&self, next: &Self) -> bool {
        if !next.enforced() {
            return false;
        }
        if !self.enforced() || self.mode != next.mode || self.ssh_port != next.ssh_port {
            return true;
        }
        let icmp_rank = |policy: IcmpPolicy| match policy {
            IcmpPolicy::Allow => 0,
            IcmpPolicy::Limit => 1,
            IcmpPolicy::Deny => 2,
        };
        if icmp_rank(next.icmp) > icmp_rank(self.icmp)
            || self
                .admin_networks
                .iter()
                .any(|network| !next.admin_networks.contains(network))
        {
            return true;
        }
        fn keys(
            config: &FirewallConfig,
        ) -> HashSet<(FirewallProto, PortRange, &[String], FirewallAction)> {
            config
                .rules
                .iter()
                .filter(|rule| rule.enabled)
                .map(|rule| rule.key(config.mode))
                .collect()
        }
        let (before, after) = (keys(self), keys(next));
        // A new drop or a lost pass is the only way a rule change refuses more.
        after
            .iter()
            .any(|key| key.3 == FirewallAction::Drop && !before.contains(key))
            || before
                .iter()
                .any(|key| key.3 == FirewallAction::Pass && !after.contains(key))
    }
}

/// Ports and sources the firewall can never close: the SSH port, this node's own listeners and
/// the declared services, and the administrator's addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AlwaysOpen {
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
    pub admin: Vec<IpNetwork>,
}

impl AlwaysOpen {
    fn holds(&self, address: IpAddr) -> bool {
        let address = match address {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
            IpAddr::V4(_) => address,
        };
        self.admin.iter().any(|network| network.contains(address))
    }
}

fn parsed_sources(sources: &[String]) -> impl Iterator<Item = IpNetwork> {
    sources
        .iter()
        .filter_map(|source| parse_cidr_entry(source.trim()))
}

/// What the datapath decides for a new connection from `source` to `port`, with `open` as L7
/// would write it. Used to refuse a panel change that cuts off the session making it.
#[must_use]
pub fn would_pass(
    firewall: &FirewallConfig,
    open: &AlwaysOpen,
    source: IpAddr,
    port: u16,
    tcp: bool,
) -> bool {
    if !firewall.enforced() || open.holds(source) {
        return true;
    }
    let always = if tcp { &open.tcp } else { &open.udp };
    if always.contains(&port) || firewall.ssh_port == Some(port) && tcp {
        return true;
    }
    let mapped = match source {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(source, IpAddr::V4),
        IpAddr::V4(_) => source,
    };
    if parsed_sources(&firewall.admin_networks).any(|network| network.contains(mapped)) {
        return true;
    }
    firewall.decide(source, port, tcp) == FirewallAction::Pass
}

/// Validates the firewall against the ports that must stay open.
///
/// # Errors
/// A rule that closes an always-open port, malformed sources, or limits past the map sizes.
pub fn validate_firewall(config: &FirewallConfig, open: &AlwaysOpen) -> Result<(), String> {
    if config.rules.len() > MAX_FIREWALL_RULES {
        return Err(format!(
            "xdp.firewall.rules holds more than {MAX_FIREWALL_RULES} rules"
        ));
    }
    if config.ssh_port == Some(0) {
        return Err("xdp.firewall.ssh_port must be a port from 1 to 65535".to_string());
    }
    if config.confirm_secs == 0 || config.confirm_secs > MAX_CONFIRM_SECS {
        return Err(format!(
            "xdp.firewall.confirm_secs must be from 1 to {MAX_CONFIRM_SECS}"
        ));
    }
    if config.flow_ttl_secs == 0 {
        return Err("xdp.firewall.flow_ttl_secs must be at least 1".to_string());
    }
    for entry in &config.admin_networks {
        if parse_cidr_entry(entry.trim()).is_none() {
            return Err(format!(
                "xdp.firewall.admin_networks entry `{entry}` is not an address or a CIDR"
            ));
        }
    }
    let mut source_entries = config.admin_networks.len();
    for tcp in [true, false] {
        for (run, listed) in config.listed_runs(tcp) {
            if let Listed::Only(prefixes) = listed {
                source_entries += prefixes.len() * run.len() as usize;
            }
        }
    }
    for rule in &config.rules {
        for source in &rule.sources {
            if parse_cidr_entry(source.trim()).is_none() {
                return Err(format!(
                    "xdp.firewall rule for {} has a source `{source}` that is not an address or a CIDR",
                    rule.ports
                ));
            }
        }
        if !rule.sources.is_empty() && rule.ports.len() > MAX_SCOPED_PORTS {
            return Err(format!(
                "xdp.firewall rule for {} has sources and covers more than {MAX_SCOPED_PORTS} ports",
                rule.ports
            ));
        }
        if rule.enabled
            && rule.sources.is_empty()
            && rule.effective_action(config.mode) == FirewallAction::Drop
        {
            let closes = |always: &[u16], applies: bool| {
                applies
                    .then(|| always.iter().find(|port| rule.ports.contains(**port)))
                    .flatten()
                    .copied()
            };
            let ssh = config
                .ssh_port
                .filter(|port| rule.proto.tcp() && rule.ports.contains(*port));
            if let Some(port) = ssh
                .or_else(|| closes(&open.tcp, rule.proto.tcp()))
                .or_else(|| closes(&open.udp, rule.proto.udp()))
            {
                return Err(format!(
                    "xdp.firewall cannot close port {port}: it is the SSH port, a listener of this node or a declared service"
                ));
            }
        }
    }
    if source_entries > MAX_SOURCE_ENTRIES {
        return Err(format!(
            "xdp.firewall rules with sources need more than {MAX_SOURCE_ENTRIES} entries"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsRole {
    #[default]
    Authoritative,
    /// Queries pass only from `clients`, so the server is no open resolver.
    Resolver,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardService {
    pub port: u16,
    /// Endpoint networks of the known peers. Empty takes initiations from anywhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsService {
    #[serde(default = "default_dns_port")]
    pub port: u16,
    #[serde(default)]
    pub role: DnsRole,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<String>,
}

const fn default_dns_port() -> u16 {
    53
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FtpService {
    #[serde(default = "default_ftp_port")]
    pub control_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passive_ports: Option<PortRange>,
}

const fn default_ftp_port() -> u16 {
    21
}

/// New connections per minute and source, with a ban after repeated excess. No payload is read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionMeter {
    pub new_per_min: u64,
    pub burst: u64,
    /// Excess connections within `ban_window_secs` that ban the source. `0` never bans.
    pub ban_after: u64,
    pub ban_window_secs: u64,
    pub ban_secs: u64,
}

impl ConnectionMeter {
    const fn ssh() -> Self {
        Self {
            new_per_min: 12,
            burst: 20,
            ban_after: 5,
            ban_window_secs: 60,
            ban_secs: 3_600,
        }
    }

    const fn ftp() -> Self {
        Self {
            new_per_min: 30,
            burst: 30,
            ban_after: 10,
            ban_window_secs: 60,
            ban_secs: 3_600,
        }
    }
}

impl Default for ConnectionMeter {
    fn default() -> Self {
        Self::ssh()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SshService {
    pub port: u16,
    pub new_per_min: u64,
    pub burst: u64,
    pub ban_after: u64,
    pub ban_window_secs: u64,
    pub ban_secs: u64,
}

impl Default for SshService {
    fn default() -> Self {
        let meter = ConnectionMeter::ssh();
        Self {
            port: 22,
            new_per_min: meter.new_per_min,
            burst: meter.burst,
            ban_after: meter.ban_after,
            ban_window_secs: meter.ban_window_secs,
            ban_secs: meter.ban_secs,
        }
    }
}

impl SshService {
    #[must_use]
    pub const fn meter(&self) -> ConnectionMeter {
        ConnectionMeter {
            new_per_min: self.new_per_min,
            burst: self.burst,
            ban_after: self.ban_after,
            ban_window_secs: self.ban_window_secs,
            ban_secs: self.ban_secs,
        }
    }
}

/// Filters for services besides the web stack, on this host or forwarded onward. Each one opens
/// its ports in the firewall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtocolsConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub wireguard: Vec<WireguardService>,
    /// Handshake initiations per second and source, which each cost the host a Noise handshake.
    pub wireguard_handshake_pps: u64,
    pub wireguard_handshake_burst: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<DnsService>,
    pub dns_query_pps: u64,
    pub dns_query_burst: u64,
    /// Drops queries of type ANY, the favourite of reflection attacks.
    pub dns_drop_any: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ftp: Vec<FtpService>,
    pub ftp_meter: ConnectionMeter,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshService>,
}

impl Default for ProtocolsConfig {
    fn default() -> Self {
        Self {
            wireguard: Vec::new(),
            wireguard_handshake_pps: 10,
            wireguard_handshake_burst: 20,
            dns: Vec::new(),
            dns_query_pps: 100,
            dns_query_burst: 200,
            dns_drop_any: false,
            ftp: Vec::new(),
            ftp_meter: ConnectionMeter::ftp(),
            ssh: None,
        }
    }
}

impl ProtocolsConfig {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.wireguard.is_empty()
            && self.dns.is_empty()
            && self.ftp.is_empty()
            && self.ssh.is_none()
    }

    /// The TCP and UDP ports whose packets a filter of these services reads.
    #[must_use]
    pub fn filtered_ports(&self) -> (Vec<u16>, Vec<u16>) {
        let tcp = self
            .ftp
            .iter()
            .map(|service| service.control_port)
            .chain(self.ssh.iter().map(|ssh| ssh.port))
            .collect();
        let udp = self
            .wireguard
            .iter()
            .map(|service| service.port)
            .chain(self.dns.iter().map(|service| service.port))
            .collect();
        (tcp, udp)
    }

    /// The TCP and UDP ports the services listen on, which the firewall keeps open.
    #[must_use]
    pub fn open_ports(&self) -> (Vec<u16>, Vec<u16>) {
        let mut tcp = Vec::new();
        let mut udp: Vec<u16> = self.wireguard.iter().map(|service| service.port).collect();
        for service in &self.dns {
            tcp.push(service.port);
            udp.push(service.port);
        }
        for service in &self.ftp {
            tcp.push(service.control_port);
            if let Some(range) = service.passive_ports {
                tcp.extend(range.ports());
            }
        }
        if let Some(ssh) = &self.ssh {
            tcp.push(ssh.port);
        }
        tcp.sort_unstable();
        tcp.dedup();
        udp.sort_unstable();
        udp.dedup();
        (tcp, udp)
    }
}

fn check_sources(field: &str, sources: &[String]) -> Result<(), String> {
    for source in sources {
        if parse_cidr_entry(source.trim()).is_none() {
            return Err(format!(
                "xdp.protocols.{field} entry `{source}` is not an address or a CIDR"
            ));
        }
    }
    Ok(())
}

fn check_meter(field: &str, meter: &ConnectionMeter) -> Result<(), String> {
    if meter.new_per_min == 0 || meter.burst == 0 {
        return Err(format!(
            "xdp.protocols.{field}: new_per_min and burst must be at least 1"
        ));
    }
    if meter.ban_after > 0 && (meter.ban_secs == 0 || meter.ban_window_secs == 0) {
        return Err(format!(
            "xdp.protocols.{field}: ban_secs and ban_window_secs must be at least 1 when ban_after is set"
        ));
    }
    if meter.ban_secs > super::MAX_AUTO_BAN_SECS {
        return Err(format!(
            "xdp.protocols.{field}.ban_secs must be at most {}",
            super::MAX_AUTO_BAN_SECS
        ));
    }
    Ok(())
}

/// # Errors
/// A port declared twice for one protocol, a bad source, or a rate the filter cannot hold.
pub fn validate_protocols(config: &ProtocolsConfig) -> Result<(), String> {
    let services = config.wireguard.len() + config.dns.len() + config.ftp.len();
    if services > MAX_SERVICES {
        return Err(format!(
            "xdp.protocols declares more than {MAX_SERVICES} services"
        ));
    }
    let mut udp = std::collections::BTreeSet::new();
    let mut tcp = std::collections::BTreeSet::new();
    let claim = |set: &mut std::collections::BTreeSet<u16>, port: u16, what: &str| {
        if port == 0 {
            return Err(format!("xdp.protocols.{what} needs a port from 1 to 65535"));
        }
        if !set.insert(port) {
            return Err(format!(
                "xdp.protocols declares port {port} for more than one service"
            ));
        }
        Ok(())
    };
    for service in &config.wireguard {
        claim(&mut udp, service.port, "wireguard")?;
        check_sources("wireguard.peers", &service.peers)?;
    }
    for service in &config.dns {
        claim(&mut udp, service.port, "dns")?;
        claim(&mut tcp, service.port, "dns")?;
        check_sources("dns.clients", &service.clients)?;
        if service.role == DnsRole::Resolver && service.clients.is_empty() {
            return Err(format!(
                "xdp.protocols.dns on port {} is a resolver and needs its clients",
                service.port
            ));
        }
    }
    for service in &config.ftp {
        claim(&mut tcp, service.control_port, "ftp")?;
        if let Some(range) = service.passive_ports
            && range.len() > 10_000
        {
            return Err("xdp.protocols.ftp.passive_ports covers more than 10000 ports".to_string());
        }
    }
    if let Some(ssh) = &config.ssh {
        claim(&mut tcp, ssh.port, "ssh")?;
        check_meter("ssh", &ssh.meter())?;
    }
    if !config.ftp.is_empty() {
        check_meter("ftp_meter", &config.ftp_meter)?;
    }
    for (rate, burst, name) in [
        (
            config.wireguard_handshake_pps,
            config.wireguard_handshake_burst,
            "wireguard_handshake",
        ),
        (config.dns_query_pps, config.dns_query_burst, "dns_query"),
    ] {
        if rate > 1_000_000 || (rate > 0 && burst < rate) {
            return Err(format!(
                "xdp.protocols.{name}_pps must be at most 1000000 and {name}_burst at least as high"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(proto: FirewallProto, ports: &str, sources: &[&str]) -> FirewallRule {
        FirewallRule {
            proto,
            ports: PortRange::parse(ports).unwrap(),
            sources: sources.iter().map(ToString::to_string).collect(),
            comment: String::new(),
            action: None,
            enabled: true,
        }
    }

    fn enforced(mode: FirewallMode, rules: Vec<FirewallRule>) -> FirewallConfig {
        FirewallConfig {
            mode,
            ssh_port: Some(22),
            rules,
            ..FirewallConfig::default()
        }
    }

    #[test]
    fn ports_read_as_numbers_or_ranges() {
        let rules: Vec<FirewallRule> = serde_json::from_str(
            r#"[{"proto":"tcp","ports":443},{"proto":"udp","ports":"1000-2000","comment":"x"}]"#,
        )
        .unwrap();
        assert_eq!(rules[0].ports, PortRange::single(443));
        assert_eq!(rules[1].ports.len(), 1001);
        assert_eq!(
            serde_json::to_value(&rules[1]).unwrap()["ports"],
            "1000-2000"
        );
        for bad in [r#""0""#, r#""2000-1000""#, "70000", r#""a-b""#] {
            let text = format!(r#"{{"proto":"tcp","ports":{bad}}}"#);
            assert!(
                serde_json::from_str::<FirewallRule>(&text).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn nothing_is_enforced_without_an_ssh_port() {
        let mut firewall = enforced(FirewallMode::AllowSelected, Vec::new());
        assert!(firewall.enforced());
        firewall.ssh_port = None;
        assert!(firewall.pending() && !firewall.enforced());
        let open = AlwaysOpen::default();
        assert!(would_pass(
            &firewall,
            &open,
            "192.0.2.1".parse().unwrap(),
            9000,
            true
        ));
    }

    #[test]
    fn the_datapath_decision_follows_the_mode_and_sources() {
        let open = AlwaysOpen {
            tcp: vec![443],
            udp: vec![443],
            admin: vec![parse_cidr_entry("203.0.113.0/24").unwrap()],
        };
        let allow = enforced(
            FirewallMode::AllowSelected,
            vec![rule(FirewallProto::Tcp, "3306", &["10.8.0.0/24"])],
        );
        let client: IpAddr = "198.51.100.4".parse().unwrap();
        assert!(would_pass(&allow, &open, client, 443, true));
        assert!(would_pass(&allow, &open, client, 22, true));
        assert!(!would_pass(&allow, &open, client, 3306, true));
        assert!(would_pass(
            &allow,
            &open,
            "10.8.0.9".parse().unwrap(),
            3306,
            true
        ));
        assert!(would_pass(
            &allow,
            &open,
            "::ffff:10.8.0.9".parse().unwrap(),
            3306,
            true
        ));
        assert!(would_pass(
            &allow,
            &open,
            "203.0.113.5".parse().unwrap(),
            9,
            false
        ));

        let deny = enforced(
            FirewallMode::DenySelected,
            vec![rule(FirewallProto::Udp, "53", &[])],
        );
        assert!(!would_pass(&deny, &open, client, 53, false));
        assert!(would_pass(&deny, &open, client, 53, true));
    }

    #[test]
    fn deny_selected_refuses_to_close_what_must_stay_open() {
        let open = AlwaysOpen {
            tcp: vec![443, 8443],
            udp: vec![443],
            admin: Vec::new(),
        };
        for (proto, ports) in [
            (FirewallProto::Tcp, "22"),
            (FirewallProto::TcpUdp, "400-500"),
            (FirewallProto::Udp, "443"),
            (FirewallProto::Tcp, "8443"),
        ] {
            let firewall = enforced(FirewallMode::DenySelected, vec![rule(proto, ports, &[])]);
            assert!(validate_firewall(&firewall, &open).is_err(), "{ports}");
        }
        let fine = enforced(
            FirewallMode::DenySelected,
            vec![rule(FirewallProto::Udp, "22", &[])],
        );
        validate_firewall(&fine, &open).unwrap();
        let allow = enforced(
            FirewallMode::AllowSelected,
            vec![rule(FirewallProto::Tcp, "22", &[])],
        );
        validate_firewall(&allow, &open).unwrap();
    }

    #[test]
    fn source_rules_are_bounded() {
        let open = AlwaysOpen::default();
        let wide = enforced(
            FirewallMode::AllowSelected,
            vec![rule(FirewallProto::Tcp, "1-2000", &["10.0.0.0/8"])],
        );
        assert!(validate_firewall(&wide, &open).is_err());
        let bad = enforced(
            FirewallMode::AllowSelected,
            vec![rule(FirewallProto::Tcp, "80", &["nowhere"])],
        );
        assert!(validate_firewall(&bad, &open).is_err());
    }

    #[test]
    fn only_a_change_that_can_refuse_more_needs_a_confirmation() {
        let base = enforced(
            FirewallMode::AllowSelected,
            vec![rule(FirewallProto::Tcp, "8080", &[])],
        );
        let mut more = base.clone();
        more.rules.push(rule(FirewallProto::Udp, "51820", &[]));
        assert!(!base.is_stricter(&more));
        assert!(more.is_stricter(&base));
        let mut commented = base.clone();
        commented.rules[0].comment = "web".into();
        assert!(!base.is_stricter(&commented));
        assert!(FirewallConfig::default().is_stricter(&base));
        assert!(!base.is_stricter(&FirewallConfig::default()));
        let mut deny_icmp = base.clone();
        deny_icmp.icmp = IcmpPolicy::Deny;
        assert!(base.is_stricter(&deny_icmp));

        let deny = enforced(FirewallMode::DenySelected, Vec::new());
        let mut deny_more = deny.clone();
        deny_more.rules.push(rule(FirewallProto::Udp, "53", &[]));
        assert!(deny.is_stricter(&deny_more));
        assert!(!deny_more.is_stricter(&deny));
    }

    #[test]
    fn unparsable_sources_are_skipped_and_order_or_repeats_never_tighten() {
        let open = AlwaysOpen::default();
        let mut allow = enforced(
            FirewallMode::AllowSelected,
            vec![
                rule(FirewallProto::Tcp, "3306", &["junk", " 10.9.0.0/16 "]),
                rule(FirewallProto::Tcp, "5432", &["junk"]),
            ],
        );
        allow.admin_networks = vec!["nowhere".into(), " 198.51.100.0/24 ".into()];
        let pass = |firewall: &FirewallConfig, source: &str, port| {
            would_pass(firewall, &open, source.parse().unwrap(), port, true)
        };
        assert!(pass(&allow, "198.51.100.4", 9));
        assert!(pass(&allow, "::ffff:198.51.100.4", 9));
        assert!(!pass(&allow, "198.51.101.4", 9));
        assert!(pass(&allow, "10.9.1.1", 3306));
        assert!(pass(&allow, "::ffff:10.9.1.1", 3306));
        assert!(!pass(&allow, "10.10.0.1", 3306));
        assert!(!pass(&allow, "10.9.1.1", 5432));
        assert!(!would_pass(
            &allow,
            &open,
            "10.9.1.1".parse().unwrap(),
            3306,
            false
        ));

        let (a, b) = (
            rule(FirewallProto::Tcp, "80", &["10.0.0.0/8"]),
            rule(FirewallProto::Udp, "53", &[]),
        );
        for mode in [FirewallMode::AllowSelected, FirewallMode::DenySelected] {
            let first = enforced(mode, vec![a.clone(), b.clone()]);
            let reordered = enforced(mode, vec![b.clone(), a.clone(), b.clone()]);
            assert!(!first.is_stricter(&reordered), "{mode:?}");
            assert!(!reordered.is_stricter(&first), "{mode:?}");
        }
        let allow = enforced(FirewallMode::AllowSelected, vec![a.clone()]);
        let narrowed = enforced(
            FirewallMode::AllowSelected,
            vec![rule(FirewallProto::Tcp, "80", &["10.1.0.0/16"])],
        );
        assert!(allow.is_stricter(&narrowed));
        let moved = enforced(
            FirewallMode::AllowSelected,
            vec![rule(FirewallProto::TcpUdp, "80", &["10.0.0.0/8"])],
        );
        assert!(allow.is_stricter(&moved));
        let deny = enforced(FirewallMode::DenySelected, vec![a]);
        let ported = enforced(
            FirewallMode::DenySelected,
            vec![rule(FirewallProto::Tcp, "81", &["10.0.0.0/8"])],
        );
        assert!(deny.is_stricter(&ported));
    }

    #[test]
    fn services_claim_their_ports_once() {
        let config: ProtocolsConfig = serde_json::from_str(
            r#"{"wireguard":[{"port":51820,"peers":["198.51.100.0/24"]}],
                "dns":[{"port":53,"role":"resolver","clients":["10.0.0.0/8"]}],
                "ftp":[{"control_port":21,"passive_ports":"50000-50010"}],
                "ssh":{"port":2222,"new_per_min":6}}"#,
        )
        .unwrap();
        validate_protocols(&config).unwrap();
        let (tcp, udp) = config.open_ports();
        assert!(tcp.contains(&2222) && tcp.contains(&50005) && tcp.contains(&53));
        assert_eq!(udp, vec![53, 51820]);
        assert_eq!(config.ssh.as_ref().unwrap().burst, 20);

        let mut twice = config.clone();
        twice.wireguard.push(WireguardService {
            port: 53,
            peers: Vec::new(),
        });
        assert!(validate_protocols(&twice).is_err());
        let mut open_resolver = config;
        open_resolver.dns[0].clients.clear();
        assert!(validate_protocols(&open_resolver).is_err());
    }

    fn acting(mut rule: FirewallRule, action: FirewallAction) -> FirewallRule {
        rule.action = Some(action);
        rule
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn listed_holds(listed: &Listed, source: IpAddr) -> bool {
        match listed {
            Listed::Nobody => false,
            Listed::Everyone => true,
            Listed::Only(prefixes) => prefixes
                .iter()
                .any(|prefix| prefix.contains(mapped_bits(source))),
        }
    }

    fn listed_at(config: &FirewallConfig, port: u16) -> Listed {
        config
            .listed_runs(true)
            .into_iter()
            .find(|(run, _)| run.contains(port))
            .map_or(Listed::Nobody, |(_, listed)| listed)
    }

    #[test]
    fn a_rule_saved_before_actions_reads_and_writes_the_same() {
        let text = r#"{"proto":"tcp","ports":3306,"sources":["10.0.0.0/8"]}"#;
        let rule: FirewallRule = serde_json::from_str(text).unwrap();
        assert_eq!(rule.action, None);
        assert!(rule.enabled);
        assert_eq!(serde_json::to_string(&rule).unwrap(), text);
        assert_eq!(
            rule.effective_action(FirewallMode::AllowSelected),
            FirewallAction::Pass
        );
        assert_eq!(
            rule.effective_action(FirewallMode::DenySelected),
            FirewallAction::Drop
        );
        let off: FirewallRule =
            serde_json::from_str(r#"{"proto":"udp","ports":53,"action":"drop","enabled":false}"#)
                .unwrap();
        assert_eq!(off.action, Some(FirewallAction::Drop));
        assert!(!off.enabled);
    }

    #[test]
    fn a_closed_port_can_pass_listed_sources() {
        let config = enforced(
            FirewallMode::DenySelected,
            vec![
                acting(rule(FirewallProto::Tcp, "3306", &[]), FirewallAction::Drop),
                acting(
                    rule(FirewallProto::Tcp, "3306", &["10.0.0.0/8"]),
                    FirewallAction::Pass,
                ),
            ],
        );
        let open = AlwaysOpen::default();
        assert!(would_pass(&config, &open, address("10.1.2.3"), 3306, true));
        assert!(!would_pass(
            &config,
            &open,
            address("192.0.2.1"),
            3306,
            true
        ));
        assert!(!would_pass(
            &config,
            &open,
            address("2001:db8::1"),
            3306,
            true
        ));
        assert!(would_pass(&config, &open, address("192.0.2.1"), 3307, true));
        let listed = listed_at(&config, 3306);
        assert!(!listed_holds(&listed, address("10.1.2.3")));
        assert!(listed_holds(&listed, address("192.0.2.1")));
        assert!(listed_holds(&listed, address("2001:db8::1")));
    }

    #[test]
    fn an_open_port_can_drop_listed_sources() {
        let config = enforced(
            FirewallMode::AllowSelected,
            vec![
                acting(
                    rule(FirewallProto::TcpUdp, "8000-8010", &[]),
                    FirewallAction::Pass,
                ),
                acting(
                    rule(FirewallProto::Tcp, "8005", &["198.51.100.7"]),
                    FirewallAction::Drop,
                ),
                acting(rule(FirewallProto::Tcp, "8008", &[]), FirewallAction::Drop),
            ],
        );
        let open = AlwaysOpen::default();
        let blocked = address("198.51.100.7");
        let other = address("198.51.100.8");
        assert!(!would_pass(&config, &open, blocked, 8005, true));
        assert!(would_pass(&config, &open, blocked, 8005, false));
        assert!(would_pass(&config, &open, other, 8005, true));
        assert!(would_pass(&config, &open, blocked, 8004, true));
        assert!(!would_pass(&config, &open, other, 8008, true));
        assert!(!would_pass(&config, &open, other, 9000, true));
        assert_eq!(listed_at(&config, 8004), Listed::Everyone);
        assert_eq!(listed_at(&config, 8008), Listed::Nobody);
    }

    #[test]
    fn a_switched_off_rule_does_nothing() {
        let mut off = acting(rule(FirewallProto::Tcp, "3306", &[]), FirewallAction::Drop);
        off.enabled = false;
        let config = enforced(FirewallMode::DenySelected, vec![off]);
        assert!(would_pass(
            &config,
            &AlwaysOpen::default(),
            address("192.0.2.1"),
            3306,
            true
        ));
        assert!(config.listed_runs(true).is_empty());
    }

    #[test]
    fn the_listed_prefixes_match_every_decision() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let pool = [
            "10.0.0.0/8",
            "10.1.0.0/16",
            "10.1.2.3",
            "192.0.2.0/24",
            "192.0.2.128/25",
            "2001:db8::/32",
            "2001:db8:1::/48",
            "0.0.0.0/0",
            "::/0",
        ];
        let probes = [
            "10.0.0.1",
            "10.1.2.3",
            "10.1.9.9",
            "192.0.2.1",
            "192.0.2.200",
            "203.0.113.5",
            "2001:db8::1",
            "2001:db8:1::5",
            "2001:db9::1",
            "::1",
        ];
        for _ in 0..300 {
            let mode = if next() % 2 == 0 {
                FirewallMode::AllowSelected
            } else {
                FirewallMode::DenySelected
            };
            let rules = (0..1 + next() % 5)
                .map(|_| {
                    let sources: Vec<&str> = (0..next() % 3)
                        .map(|_| pool[(next() % pool.len() as u64) as usize])
                        .collect();
                    let mut made = rule(FirewallProto::Tcp, "443", &sources);
                    made.action = match next() % 3 {
                        0 => None,
                        1 => Some(FirewallAction::Pass),
                        _ => Some(FirewallAction::Drop),
                    };
                    made
                })
                .collect();
            let config = enforced(mode, rules);
            let listed = listed_at(&config, 443);
            for probe in probes {
                let source = address(probe);
                assert_eq!(
                    listed_holds(&listed, source),
                    config.decide(source, 443, true) == mode.listed_action(),
                    "{probe} in {config:?}"
                );
            }
        }
    }

    #[test]
    fn a_new_drop_or_a_lost_pass_needs_a_confirmation() {
        let pass = acting(rule(FirewallProto::Tcp, "8080", &[]), FirewallAction::Pass);
        let drop = acting(
            rule(FirewallProto::Tcp, "3306", &["192.0.2.1"]),
            FirewallAction::Drop,
        );
        let base = enforced(FirewallMode::AllowSelected, vec![pass.clone()]);
        let with_drop = enforced(
            FirewallMode::AllowSelected,
            vec![pass.clone(), drop.clone()],
        );
        assert!(base.is_stricter(&with_drop));
        assert!(!with_drop.is_stricter(&base));
        assert!(with_drop.is_stricter(&enforced(FirewallMode::AllowSelected, vec![drop])));
        let mut paused = pass;
        paused.enabled = false;
        assert!(base.is_stricter(&enforced(FirewallMode::AllowSelected, vec![paused])));
    }

    #[test]
    fn a_drop_for_everyone_cannot_close_an_always_open_port() {
        let open = AlwaysOpen {
            tcp: vec![443],
            ..AlwaysOpen::default()
        };
        let config = enforced(
            FirewallMode::AllowSelected,
            vec![acting(
                rule(FirewallProto::Tcp, "400-500", &[]),
                FirewallAction::Drop,
            )],
        );
        assert!(validate_firewall(&config, &open).is_err());
        let scoped = enforced(
            FirewallMode::AllowSelected,
            vec![acting(
                rule(FirewallProto::Tcp, "443", &["192.0.2.1"]),
                FirewallAction::Drop,
            )],
        );
        assert!(validate_firewall(&scoped, &open).is_ok());
    }
}
