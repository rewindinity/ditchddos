//! `xdp.targets`, `xdp.observe`, `xdp.tcp_state`, `xdp.services` and `xdp.signatures`: what the
//! filter does past the host's own presets and limits.

use super::{FirewallProto, PortRange, XdpLimitsConfig, XdpLimitsOverride, validate_limits};
use crate::ipset::{asn_set_name, parse_cidr_entry};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// `PROFILE_SLOTS` in `ditchddos_maps.h` without the host's own.
pub const MAX_TARGETS: usize = 63;
/// `TARGET_RULES`: what one destination prefix can hold.
pub const MAX_RULES_PER_PREFIX: usize = 8;
const MAX_TARGET_PREFIXES: usize = 4_096;
const MAX_TARGET_LIST: usize = 1_024;
const MAX_SERVICE_PORTS: u32 = 1_024;
const MAX_SERVICE_ENTRIES: usize = 256;
const MAX_NAME: usize = 64;
const MAX_PPS: u64 = 10_000_000;
const MAX_BURST: u64 = 1 << 40;

/// Presets that take `observe`, as `ditchddos-xdp status` names them. The ban lists do not: a ban
/// was already decided by whoever wrote it.
pub const OBSERVABLE_PRESETS: [&str; 15] = [
    "geoblock",
    "malicious",
    "asn",
    "anti_amp",
    "tls_anomaly",
    "quic_anomaly",
    "synflood",
    "icmp",
    "fragment",
    "l4_anomaly",
    "byte_rate",
    "firewall",
    "protocol",
    "target",
    "signature",
];

/// Presets a target can switch for itself. Its source lists go by `ignore_host_lists` instead.
pub const TARGET_PRESETS: [&str; 8] = [
    "anti_amp",
    "tls_anomaly",
    "quic_anomaly",
    "synflood",
    "icmp",
    "fragment",
    "l4_anomaly",
    "byte_rate",
];

/// Where a target's traffic goes: a network, and on it a protocol and ports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetMatch {
    /// An address or a CIDR, of this host or of one behind it.
    pub network: String,
    /// `None` is every protocol, and then `ports` has to be empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<FirewallProto>,
    /// Empty is every port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortRange>,
}

/// Source lists of one target. The most specific entry decides, and `allow` wins a tie.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TargetSources {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// Two-letter codes of country sets.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub countries: Vec<String>,
    /// `AS<n>` or `group:<name>`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub asns: Vec<String>,
}

impl TargetSources {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.networks.is_empty() && self.countries.is_empty() && self.asns.is_empty()
    }
}

/// A protected target: its own limits, presets and source lists instead of the host's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TargetProfile {
    pub name: String,
    pub matches: Vec<TargetMatch>,
    /// Counts what would be dropped and lets it pass, whatever the preset.
    pub observe: bool,
    /// Departures from `xdp.limits`, or from its defaults.
    #[serde(skip_serializing_if = "XdpLimitsOverride::is_empty")]
    pub limits: XdpLimitsOverride,
    /// Presets this target switches for itself, out of [`TARGET_PRESETS`].
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub presets: BTreeMap<String, bool>,
    /// The host's country, ASN and bad-network lists do not apply. Bans still do.
    pub ignore_host_lists: bool,
    #[serde(skip_serializing_if = "TargetSources::is_empty")]
    pub deny: TargetSources,
    #[serde(skip_serializing_if = "TargetSources::is_empty")]
    pub allow: TargetSources,
    /// Only sources in `allow` pass.
    pub allow_only: bool,
    /// Under a SYN flood a source behind the SYN proxy proves itself with a cookie and connects
    /// again. For addresses this host forwards, whose connections it cannot finish itself.
    pub syn_reset: bool,
    /// `xdp.tcp_state` does not apply, for traffic whose replies take another way out.
    pub skip_tcp_state: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservableMode {
    #[default]
    Off,
    Observe,
    On,
}

/// Drops TCP segments that belong to no connection of this host nor to one it forwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TcpStateConfig {
    pub mode: ObservableMode,
    /// Unknown segments per second that still pass, so that connections lost in a restart end
    /// with a reset instead of a timeout.
    pub unknown_pps: u64,
    pub unknown_burst: u64,
    /// How long a forwarded connection may be silent and stay known.
    pub flow_idle_secs: u64,
    /// After switching on, only observes for this long and learns the connections that exist.
    pub learn_secs: u64,
}

impl Default for TcpStateConfig {
    fn default() -> Self {
        Self {
            mode: ObservableMode::Off,
            unknown_pps: 100,
            unknown_burst: 200,
            flow_idle_secs: 7_200,
            learn_secs: 300,
        }
    }
}

/// Services whose packets the filter knows the shape of. `ditchddos-l3/docs/services.md` says
/// where each shape and rate comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    /// Source engine and other games with A2S queries.
    Source,
    /// UDP and TCP on one port.
    Fivem,
    /// Java Edition.
    Minecraft,
    /// Bedrock Edition before 26.60 and other RakNet games.
    Raknet,
    /// WebRTC data channels, as Bedrock's NetherNet uses them.
    Webrtc,
    Teamspeak,
    Openvpn,
    Mumble,
    Sip,
    /// Counter-Strike 2, with the queries of `Source`.
    Cs2,
    Csgo,
    /// SCP: Secret Laboratory, which speaks LiteNetLib.
    Scpsl,
    /// Queries over UDP. `xdp.protocols` has resolvers with a client list.
    Dns,
    DnsTcp,
    Tls,
    Http,
    Redis,
    Rdp,
    RdpUdp,
    Wireguard,
    Quic,
    /// Any TCP service.
    Tcp,
    /// Any UDP service.
    Udp,
}

/// Limits of one service, `0` being off.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceRates {
    /// Queries, handshakes or new connections a second from one source.
    pub rate: f64,
    pub burst: u64,
    /// Every packet of one source.
    pub packets: u64,
    pub packets_burst: u64,
    /// What `rate` meters, from every source together.
    pub total: u64,
    pub total_burst: u64,
}

// The rates are finite once validated, so equality is total.
impl Eq for ServiceRates {}

impl ServiceRates {
    const NONE: Self = Self {
        rate: 0.0,
        burst: 0,
        packets: 0,
        packets_burst: 0,
        total: 0,
        total_burst: 0,
    };

    const fn per_source(rate: f64, burst: u64) -> Self {
        Self {
            rate,
            burst,
            ..Self::NONE
        }
    }

    const fn packets(packets: u64, packets_burst: u64) -> Self {
        Self {
            packets,
            packets_burst,
            ..Self::NONE
        }
    }
}

impl ServiceKind {
    pub const ALL: [Self; 23] = [
        Self::Source,
        Self::Fivem,
        Self::Minecraft,
        Self::Raknet,
        Self::Webrtc,
        Self::Teamspeak,
        Self::Openvpn,
        Self::Mumble,
        Self::Sip,
        Self::Cs2,
        Self::Csgo,
        Self::Scpsl,
        Self::Dns,
        Self::DnsTcp,
        Self::Tls,
        Self::Http,
        Self::Redis,
        Self::Rdp,
        Self::RdpUdp,
        Self::Wireguard,
        Self::Quic,
        Self::Tcp,
        Self::Udp,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Fivem => "fivem",
            Self::Minecraft => "minecraft",
            Self::Raknet => "raknet",
            Self::Webrtc => "webrtc",
            Self::Teamspeak => "teamspeak",
            Self::Openvpn => "openvpn",
            Self::Mumble => "mumble",
            Self::Sip => "sip",
            Self::Cs2 => "cs2",
            Self::Csgo => "csgo",
            Self::Scpsl => "scpsl",
            Self::Dns => "dns",
            Self::DnsTcp => "dns_tcp",
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Redis => "redis",
            Self::Rdp => "rdp",
            Self::RdpUdp => "rdp_udp",
            Self::Wireguard => "wireguard",
            Self::Quic => "quic",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    #[must_use]
    pub const fn tcp(self) -> bool {
        self.tcp_only() || matches!(self, Self::Fivem)
    }

    #[must_use]
    pub const fn udp(self) -> bool {
        !self.tcp_only()
    }

    const fn tcp_only(self) -> bool {
        matches!(
            self,
            Self::Minecraft
                | Self::DnsTcp
                | Self::Tls
                | Self::Http
                | Self::Redis
                | Self::Rdp
                | Self::Tcp
        )
    }

    /// The published rates, as `ditchddos-xdp` seeds them. `tcp` is `Fivem`'s second half.
    #[must_use]
    pub const fn default_rates(self, tcp: bool) -> ServiceRates {
        match (self, tcp) {
            (Self::Source | Self::Cs2 | Self::Csgo, _) => ServiceRates::per_source(10.0, 20),
            (Self::Fivem, false) => ServiceRates {
                rate: 1.0,
                burst: 3,
                packets: 600,
                packets_burst: 900,
                total: 2_000,
                total_burst: 4_000,
            },
            (Self::Fivem, true) => ServiceRates {
                rate: 5.0,
                burst: 16,
                total: 20_000,
                total_burst: 40_000,
                ..ServiceRates::NONE
            },
            (Self::Minecraft, _) => ServiceRates::per_source(3.334, 10),
            (Self::Raknet, _) => ServiceRates::packets(400, 600),
            (Self::Teamspeak, _) => ServiceRates::packets(400, 800),
            (Self::Mumble | Self::Udp, _) => ServiceRates::packets(300, 600),
            (Self::Dns, _) => ServiceRates::per_source(100.0, 200),
            (Self::Wireguard, _) => ServiceRates::per_source(2.0, 10),
            (Self::Tcp, _) => ServiceRates::per_source(60.0, 20),
            (Self::Openvpn, _) => ServiceRates::per_source(10.0, 100),
            (Self::Sip, _) => ServiceRates::per_source(8.0, 16),
            (
                Self::Webrtc
                | Self::Scpsl
                | Self::DnsTcp
                | Self::Tls
                | Self::Http
                | Self::Redis
                | Self::Rdp
                | Self::RdpUdp
                | Self::Quic,
                _,
            ) => ServiceRates::NONE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceEntry {
    pub service: ServiceKind,
    pub ports: Vec<PortRange>,
}

/// Service filters by port, on this host or forwarded onward. Each opens its ports in the
/// firewall, as those of `xdp.protocols` do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServicesConfig {
    pub entries: Vec<ServiceEntry>,
    /// Replaces the published rates of a service.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub rates: BTreeMap<ServiceKind, ServiceRates>,
    /// The same for FiveM's TCP side.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fivem_tcp: Option<ServiceRates>,
}

impl ServicesConfig {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn rates_of(&self, kind: ServiceKind, tcp: bool) -> ServiceRates {
        let own = if kind == ServiceKind::Fivem && tcp {
            self.fivem_tcp
        } else {
            self.rates.get(&kind).copied()
        };
        own.unwrap_or_else(|| kind.default_rates(tcp))
    }

    /// The TCP and UDP ports the services use, which the firewall keeps open.
    #[must_use]
    pub fn open_ports(&self) -> (Vec<u16>, Vec<u16>) {
        let ports = |wanted: fn(ServiceKind) -> bool| {
            self.entries
                .iter()
                .filter(|entry| wanted(entry.service))
                .flat_map(|entry| entry.ports.iter().flat_map(|range| range.ports()))
                .collect()
        };
        (ports(ServiceKind::tcp), ports(ServiceKind::udp))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L3SignatureMode {
    #[default]
    Off,
    /// Finds signatures and counts what they match; an operator switches one to drop.
    Suggest,
    /// Drops with what it finds.
    Enforce,
}

/// Signatures of a flood, found in packets the filter lets through while an attack lasts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct L3SignatureConfig {
    pub mode: L3SignatureMode,
    /// How long after the attack a signature stays.
    pub linger_secs: u64,
}

impl Default for L3SignatureConfig {
    fn default() -> Self {
        Self {
            mode: L3SignatureMode::Off,
            linger_secs: 600,
        }
    }
}

fn check_name(what: &str, name: &str) -> Result<(), String> {
    if name.trim().is_empty() || name.len() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(format!("{what} needs a name of 1 to {MAX_NAME} characters"));
    }
    Ok(())
}

pub(super) fn check_target_sources(what: &str, sources: &TargetSources) -> Result<(), String> {
    if sources.networks.len() + sources.countries.len() + sources.asns.len() > MAX_TARGET_LIST {
        return Err(format!("{what} lists more than {MAX_TARGET_LIST} entries"));
    }
    for network in &sources.networks {
        if parse_cidr_entry(network.trim()).is_none() {
            return Err(format!("{what}: `{network}` is not an address or a CIDR"));
        }
    }
    for country in &sources.countries {
        if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(format!(
                "{what}: `{country}` is not a two-letter country code"
            ));
        }
    }
    for asn in &sources.asns {
        if asn_set_name(asn).is_none() {
            return Err(format!("{what}: `{asn}` is not AS<number> or group:<name>"));
        }
    }
    Ok(())
}

/// # Errors
/// More targets, prefixes or ports than the filter holds, or a setting it cannot apply.
pub fn validate_targets(
    targets: &[TargetProfile],
    limits: Option<&XdpLimitsConfig>,
) -> Result<(), String> {
    if targets.len() > MAX_TARGETS {
        return Err(format!("xdp.targets holds at most {MAX_TARGETS} targets"));
    }
    let base = limits.cloned().unwrap_or_default();
    let mut names = BTreeSet::new();
    let mut rules: BTreeMap<String, usize> = BTreeMap::new();
    for target in targets {
        check_name("a target of xdp.targets", &target.name)?;
        let what = format!("xdp.targets `{}`", target.name);
        if !names.insert(target.name.to_lowercase()) {
            return Err(format!("{what} is there twice"));
        }
        if target.matches.is_empty() {
            return Err(format!("{what} matches no network"));
        }
        for matched in &target.matches {
            let Some(network) = parse_cidr_entry(matched.network.trim()) else {
                return Err(format!(
                    "{what}: `{}` is not an address or a CIDR",
                    matched.network
                ));
            };
            if matched.proto.is_none() && !matched.ports.is_empty() {
                return Err(format!("{what}: ports need a protocol"));
            }
            let protocols = matched.proto.map_or(1, |proto| {
                usize::from(proto.tcp()) + usize::from(proto.udp())
            });
            *rules.entry(network.to_string()).or_default() +=
                protocols * matched.ports.len().max(1);
        }
        for preset in target.presets.keys() {
            if !TARGET_PRESETS.contains(&preset.as_str()) {
                return Err(format!(
                    "{what} cannot switch the preset `{preset}`; it can switch {}",
                    TARGET_PRESETS.join(", ")
                ));
            }
        }
        if target.limits.amp_ports.is_some() {
            return Err(format!("{what}: amp_ports belong to the whole host"));
        }
        validate_limits(&target.limits.apply(&base), &format!("{what} limits"))?;
        check_target_sources(&format!("{what} deny"), &target.deny)?;
        check_target_sources(&format!("{what} allow"), &target.allow)?;
        if target.allow_only && target.allow.is_empty() {
            return Err(format!("{what} lets only `allow` pass, which is empty"));
        }
    }
    if rules.len() > MAX_TARGET_PREFIXES {
        return Err(format!(
            "xdp.targets names more than {MAX_TARGET_PREFIXES} networks"
        ));
    }
    if let Some((network, count)) = rules
        .iter()
        .find(|(_, count)| **count > MAX_RULES_PER_PREFIX)
    {
        return Err(format!(
            "xdp.targets needs {count} rules for {network}, and one network takes {MAX_RULES_PER_PREFIX}: a protocol and a port range is one rule"
        ));
    }
    Ok(())
}

/// # Errors
/// A preset that does not exist or cannot only observe.
pub fn validate_observe(presets: &[String]) -> Result<(), String> {
    for preset in presets {
        if !OBSERVABLE_PRESETS.contains(&preset.as_str()) {
            return Err(format!(
                "xdp.observe: `{preset}` cannot only observe; the presets that can are {}",
                OBSERVABLE_PRESETS.join(", ")
            ));
        }
    }
    Ok(())
}

/// # Errors
/// A rate past what the filter can hold, or a period of no length.
pub fn validate_tcp_state(config: &TcpStateConfig) -> Result<(), String> {
    if config.unknown_pps > MAX_PPS || config.unknown_burst > MAX_BURST {
        return Err(format!("xdp.tcp_state.unknown_pps is at most {MAX_PPS}"));
    }
    if config.unknown_pps > 0 && config.unknown_burst < config.unknown_pps {
        return Err(
            "xdp.tcp_state.unknown_burst must be at least xdp.tcp_state.unknown_pps".to_string(),
        );
    }
    if !(60..=7 * 86_400).contains(&config.flow_idle_secs) {
        return Err("xdp.tcp_state.flow_idle_secs must be 60 to 604800".to_string());
    }
    if config.learn_secs > 86_400 {
        return Err("xdp.tcp_state.learn_secs is at most 86400".to_string());
    }
    Ok(())
}

fn check_rates(what: &str, rates: &ServiceRates) -> Result<(), String> {
    if !rates.rate.is_finite() || rates.rate < 0.0 || rates.rate > 1_000_000.0 {
        return Err(format!("{what}.rate must be 0 to 1000000"));
    }
    if rates.packets > MAX_PPS || rates.total > MAX_PPS {
        return Err(format!("{what}.packets and total are at most {MAX_PPS}"));
    }
    if [rates.burst, rates.packets_burst, rates.total_burst]
        .into_iter()
        .any(|burst| burst > MAX_BURST)
    {
        return Err(format!("{what}: a burst is at most {MAX_BURST}"));
    }
    // A bucket that never holds one whole token drops everything.
    if rates.rate > 0.0 && rates.burst == 0
        || rates.packets > 0 && rates.packets_burst < rates.packets
        || rates.total > 0 && rates.total_burst < rates.total
    {
        return Err(format!(
            "{what}: burst must be at least 1, and packets_burst and total_burst at least packets and total"
        ));
    }
    Ok(())
}

/// `claimed` are the TCP and UDP ports `xdp.protocols` already filters.
///
/// # Errors
/// A port declared twice for one protocol, or a rate the filter cannot hold.
pub fn validate_services(
    config: &ServicesConfig,
    claimed: &(Vec<u16>, Vec<u16>),
) -> Result<(), String> {
    if config.entries.len() > MAX_SERVICE_ENTRIES {
        return Err(format!(
            "xdp.services holds at most {MAX_SERVICE_ENTRIES} entries"
        ));
    }
    let mut tcp: BTreeSet<u16> = claimed.0.iter().copied().collect();
    let mut udp: BTreeSet<u16> = claimed.1.iter().copied().collect();
    for entry in &config.entries {
        let name = entry.service.name();
        if entry.ports.is_empty() {
            return Err(format!("xdp.services: {name} names no port"));
        }
        let ports: u32 = entry.ports.iter().map(|range| range.len()).sum();
        if ports > MAX_SERVICE_PORTS {
            return Err(format!(
                "xdp.services: {name} covers more than {MAX_SERVICE_PORTS} ports"
            ));
        }
        for port in entry.ports.iter().flat_map(|range| range.ports()) {
            if entry.service.tcp() && !tcp.insert(port) || entry.service.udp() && !udp.insert(port)
            {
                return Err(format!(
                    "xdp.services: {name} on port {port} has another service filter already"
                ));
            }
        }
    }
    for (kind, rates) in &config.rates {
        check_rates(&format!("xdp.services.rates.{}", kind.name()), rates)?;
    }
    if let Some(rates) = &config.fivem_tcp {
        check_rates("xdp.services.fivem_tcp", rates)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(name: &str, network: &str) -> TargetProfile {
        TargetProfile {
            name: name.to_string(),
            matches: vec![TargetMatch {
                network: network.to_string(),
                proto: None,
                ports: Vec::new(),
            }],
            ..TargetProfile::default()
        }
    }

    #[test]
    fn a_target_reads_with_only_a_name_and_a_network() {
        let parsed: TargetProfile = serde_json::from_str(
            r#"{"name": "game", "matches": [{"network": "10.0.0.5", "proto": "udp", "ports": ["30000-30010", 53]}]}"#,
        )
        .expect("target");
        assert_eq!(
            validate_targets(std::slice::from_ref(&parsed), None),
            Ok(())
        );
        let text = serde_json::to_string(&parsed).unwrap();
        assert_eq!(
            serde_json::from_str::<TargetProfile>(&text).unwrap(),
            parsed
        );
    }

    #[test]
    fn one_port_takes_one_preset_per_protocol() {
        let read = |text: &str| serde_json::from_str::<ServicesConfig>(text).expect("services");
        let free = (Vec::new(), Vec::new());
        let dns = read(
            r#"{"entries": [{"service": "dns", "ports": [53]}, {"service": "dns_tcp", "ports": [53]}]}"#,
        );
        assert_eq!(validate_services(&dns, &free), Ok(()));
        assert_eq!(dns.open_ports(), (vec![53], vec![53]));
        // The DNS filter of `xdp.protocols` reads the same UDP port.
        assert!(validate_services(&dns, &(Vec::new(), vec![53])).is_err());
        let twice = read(
            r#"{"entries": [{"service": "tls", "ports": [443]}, {"service": "tcp", "ports": [443]}]}"#,
        );
        assert!(validate_services(&twice, &free).is_err());
    }

    #[test]
    fn every_preset_is_listed_once_under_the_name_it_is_saved_with() {
        let names: BTreeSet<_> = ServiceKind::ALL.iter().map(|kind| kind.name()).collect();
        assert_eq!(names.len(), ServiceKind::ALL.len());
        for kind in ServiceKind::ALL {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.name());
            assert!(kind.tcp() || kind.udp());
            let rates = kind.default_rates(!kind.udp());
            assert_eq!(check_rates(kind.name(), &rates), Ok(()));
        }
    }

    #[test]
    fn targets_the_filter_cannot_hold_are_refused() {
        let good = target("a", "10.0.0.1");
        for change in [
            (|t| t.name.clear()) as fn(&mut TargetProfile),
            |t| t.matches.clear(),
            |t| t.matches[0].network = "10.0.0".into(),
            |t| t.matches[0].ports = vec![PortRange::single(80)],
            |t| {
                t.presets.insert("geoblock".into(), false);
            },
            |t| t.limits.amp_ports = Some(vec![53]),
            |t| t.limits.syn_burst = Some(1),
            |t| t.allow_only = true,
            |t| t.deny.countries = vec!["Poland".into()],
            |t| t.deny.asns = vec!["ASx".into()],
            |t| {
                t.matches[0].proto = Some(FirewallProto::TcpUdp);
                t.matches[0].ports = (1..=5).map(PortRange::single).collect();
            },
        ] {
            let mut bad = good.clone();
            change(&mut bad);
            assert!(validate_targets(&[bad.clone()], None).is_err(), "{bad:?}");
        }
        assert!(validate_targets(&[good.clone(), good], None).is_err());
    }

    #[test]
    fn ban_lists_cannot_observe() {
        assert!(validate_observe(&["ditchddos".into()]).is_err());
        assert!(validate_observe(&["tcp_state".into()]).is_err());
        assert_eq!(validate_observe(&["synflood".into()]), Ok(()));
    }

    #[test]
    fn a_service_port_has_one_filter() {
        let entry = |service, port| ServiceEntry {
            service,
            ports: vec![PortRange::single(port)],
        };
        let config = |entries| ServicesConfig {
            entries,
            ..ServicesConfig::default()
        };
        let none = (Vec::new(), Vec::new());
        // The Java and the older Bedrock server commonly share the number, one on TCP, one on UDP.
        assert_eq!(
            validate_services(
                &config(vec![
                    entry(ServiceKind::Minecraft, 25565),
                    entry(ServiceKind::Raknet, 25565),
                ]),
                &none
            ),
            Ok(())
        );
        assert!(
            validate_services(
                &config(vec![
                    entry(ServiceKind::Fivem, 30120),
                    entry(ServiceKind::Source, 30120),
                ]),
                &none
            )
            .is_err()
        );
        assert!(
            validate_services(
                &config(vec![entry(ServiceKind::Openvpn, 51820)]),
                &(Vec::new(), vec![51820])
            )
            .is_err()
        );
    }

    #[test]
    fn service_defaults_are_valid_and_mirror_the_cli() {
        let source: String = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../ditchddos-l3/src/ditchddos_xdp_stages.h"
        ))
        .split_whitespace()
        .collect();
        let state = TcpStateConfig::default();
        assert_eq!(validate_tcp_state(&state), Ok(()));
        for (field, value) in [
            ("unknown_pps", state.unknown_pps),
            ("unknown_burst", state.unknown_burst),
            ("flow_idle_secs", state.flow_idle_secs),
        ] {
            assert!(source.contains(&format!(".{field}={value},")), "{field}");
        }
        for (kind, tcp) in ServiceKind::ALL
            .into_iter()
            .map(|kind| (kind, kind == ServiceKind::Minecraft))
            .chain([(ServiceKind::Fivem, true)])
        {
            let rates = kind.default_rates(tcp);
            check_rates(kind.name(), &rates).expect("valid");
            let name = if kind == ServiceKind::Fivem && tcp {
                "fivem_tcp"
            } else {
                kind.name()
            };
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let milli = (rates.rate * 1_000.0).round() as u64;
            let fields: Vec<String> = [
                ("rate_milli", milli),
                ("burst", rates.burst),
                ("all_pps", rates.packets),
                ("all_burst", rates.packets_burst),
                ("total_pps", rates.total),
                ("total_burst", rates.total_burst),
            ]
            .into_iter()
            .filter(|(_, value)| *value > 0)
            .map(|(field, value)| format!(".{field}={value}"))
            .collect();
            let wanted = if fields.is_empty() {
                "{0}".to_string()
            } else {
                format!("{{{}}}", fields.join(","))
            };
            let entry = source
                .split_once(&format!("{{\"{name}\","))
                .map(|(_, rest)| rest.split("}}").next().unwrap_or_default())
                .unwrap_or_default();
            assert!(format!("{entry}}}").ends_with(&wanted), "{name}: {entry}");
        }
    }
}
