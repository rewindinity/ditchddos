use serde::{Deserialize, Serialize};

/// The UDP source ports `ditchddos-xdp attach` seeds as reflectors.
pub const DEFAULT_AMP_PORTS: [u16; 31] = [
    7, 11, 13, 17, 19, 53, 69, 111, 123, 137, 161, 177, 389, 500, 520, 623, 1434, 1900, 3283, 3702,
    5093, 5351, 5353, 5683, 10001, 11211, 27015, 30718, 32414, 33848, 37810,
];

/// The kernel's bucket walks at most this many IPv6 extension headers whatever the limit says.
pub const MAX_V6_EXTENSIONS: u64 = 4;
/// `GUARD_MAX_BAN_SECS` in `ditchddos_maps.h`.
pub const MAX_AUTO_BAN_SECS: u64 = 30 * 86_400;
const MAX_AUTO_BAN_WINDOW_SECS: u64 = 86_400;
/// `LIMIT_MAX_PPS` and `LIMIT_MAX_BURST` in `ditchddos_maps.h`.
const MAX_PPS: u64 = 10_000_000;
const MAX_BURST: u64 = 1 << 50;

/// What L7 writes to `xdp_limits` and `xdp_amp_ports`. Defaults mirror `ditchddos-xdp attach`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct XdpLimitsConfig {
    pub rate_bytes: u64,
    pub rate_burst: u64,
    pub syn_pps: u64,
    pub syn_burst: u64,
    pub icmp_pps: u64,
    pub icmp_burst: u64,
    pub icmp_errors: bool,
    /// Echo requests answered per second from all sources together, so that a random-source
    /// flood, which no per-source bucket catches, is not answered one reply per packet. `0` is off.
    pub icmp_echo_total_pps: u64,
    pub frag_pps: u64,
    pub frag_burst: u64,
    /// `None` follows the kernel's `ip_local_port_range`, read at every sync.
    pub amp_ephemeral: Option<u64>,
    pub v4_prefix: u64,
    pub v6_prefix: u64,
    pub v6_max_ext: u64,
    pub amp_ports: Vec<u16>,
    /// Packets per second of one source, any protocol, under the bandwidth preset. `0` is off.
    pub pps: u64,
    pub pps_burst: u64,
    /// Bans a source whose limit drops pass this many within `auto_ban_window_secs`. `0` is off.
    pub auto_ban_after: u64,
    pub auto_ban_window_secs: u64,
    pub auto_ban_secs: u64,
}

impl Default for XdpLimitsConfig {
    fn default() -> Self {
        Self {
            rate_bytes: 50_000_000,
            rate_burst: 100_000_000,
            syn_pps: 200,
            syn_burst: 400,
            icmp_pps: 100,
            icmp_burst: 200,
            icmp_errors: false,
            icmp_echo_total_pps: 2000,
            frag_pps: 100,
            frag_burst: 200,
            amp_ephemeral: None,
            v4_prefix: 32,
            v6_prefix: 64,
            v6_max_ext: 0,
            amp_ports: DEFAULT_AMP_PORTS.to_vec(),
            pps: 100_000,
            pps_burst: 200_000,
            auto_ban_after: 3000,
            auto_ban_window_secs: 10,
            auto_ban_secs: 600,
        }
    }
}

/// One node's departures from `xdp.limits`, field by field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct XdpLimitsOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_burst: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syn_pps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syn_burst: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icmp_pps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icmp_burst: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icmp_errors: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icmp_echo_total_pps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frag_pps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frag_burst: Option<u64>,
    /// Once `xdp.limits` names a port, a node can no longer return to `ip_local_port_range`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amp_ephemeral: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v4_prefix: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v6_prefix: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v6_max_ext: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amp_ports: Option<Vec<u16>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pps_burst: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_ban_after: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_ban_window_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_ban_secs: Option<u64>,
}

impl XdpLimitsOverride {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    #[must_use]
    pub fn apply(&self, base: &XdpLimitsConfig) -> XdpLimitsConfig {
        XdpLimitsConfig {
            rate_bytes: self.rate_bytes.unwrap_or(base.rate_bytes),
            rate_burst: self.rate_burst.unwrap_or(base.rate_burst),
            syn_pps: self.syn_pps.unwrap_or(base.syn_pps),
            syn_burst: self.syn_burst.unwrap_or(base.syn_burst),
            icmp_pps: self.icmp_pps.unwrap_or(base.icmp_pps),
            icmp_burst: self.icmp_burst.unwrap_or(base.icmp_burst),
            icmp_errors: self.icmp_errors.unwrap_or(base.icmp_errors),
            icmp_echo_total_pps: self.icmp_echo_total_pps.unwrap_or(base.icmp_echo_total_pps),
            frag_pps: self.frag_pps.unwrap_or(base.frag_pps),
            frag_burst: self.frag_burst.unwrap_or(base.frag_burst),
            amp_ephemeral: self.amp_ephemeral.or(base.amp_ephemeral),
            v4_prefix: self.v4_prefix.unwrap_or(base.v4_prefix),
            v6_prefix: self.v6_prefix.unwrap_or(base.v6_prefix),
            v6_max_ext: self.v6_max_ext.unwrap_or(base.v6_max_ext),
            amp_ports: self
                .amp_ports
                .clone()
                .unwrap_or_else(|| base.amp_ports.clone()),
            pps: self.pps.unwrap_or(base.pps),
            pps_burst: self.pps_burst.unwrap_or(base.pps_burst),
            auto_ban_after: self.auto_ban_after.unwrap_or(base.auto_ban_after),
            auto_ban_window_secs: self
                .auto_ban_window_secs
                .unwrap_or(base.auto_ban_window_secs),
            auto_ban_secs: self.auto_ban_secs.unwrap_or(base.auto_ban_secs),
        }
    }
}

/// `None` leaves the maps to `ditchddos-xdp limit` and `amp`. A node override without `xdp.limits`
/// starts from the defaults, so every field is still decided by the configuration.
#[must_use]
pub fn effective_limits(
    shared: Option<&XdpLimitsConfig>,
    node: Option<&XdpLimitsOverride>,
) -> Option<XdpLimitsConfig> {
    match (shared, node) {
        (None, None) => None,
        (shared, node) => {
            let base = shared.cloned().unwrap_or_default();
            Some(node.map_or_else(|| base.clone(), |node| node.apply(&base)))
        }
    }
}

/// A zero burst under a non-zero rate lets one packet through and drops every later one.
pub fn validate_limits(limits: &XdpLimitsConfig, name: &str) -> Result<(), String> {
    for (rate, burst, rate_name, burst_name) in [
        (
            limits.rate_bytes,
            limits.rate_burst,
            "rate_bytes",
            "rate_burst",
        ),
        (limits.syn_pps, limits.syn_burst, "syn_pps", "syn_burst"),
        (limits.icmp_pps, limits.icmp_burst, "icmp_pps", "icmp_burst"),
        (limits.frag_pps, limits.frag_burst, "frag_pps", "frag_burst"),
        (limits.pps, limits.pps_burst, "pps", "pps_burst"),
    ] {
        if rate > 0 && burst < rate {
            return Err(format!(
                "{name}.{burst_name} must be at least {name}.{rate_name} ({rate})"
            ));
        }
    }
    if limits.icmp_echo_total_pps > MAX_PPS {
        return Err(format!("{name}.icmp_echo_total_pps is at most {MAX_PPS}"));
    }
    if limits.pps > MAX_PPS || limits.auto_ban_after > MAX_PPS {
        return Err(format!(
            "{name}.pps and {name}.auto_ban_after are at most {MAX_PPS}"
        ));
    }
    if limits.pps_burst > MAX_BURST {
        return Err(format!("{name}.pps_burst is at most {MAX_BURST}"));
    }
    if limits.auto_ban_after > 0 {
        if !(1..=MAX_AUTO_BAN_WINDOW_SECS).contains(&limits.auto_ban_window_secs) {
            return Err(format!(
                "{name}.auto_ban_window_secs must be 1 to {MAX_AUTO_BAN_WINDOW_SECS}"
            ));
        }
        if !(1..=MAX_AUTO_BAN_SECS).contains(&limits.auto_ban_secs) {
            return Err(format!(
                "{name}.auto_ban_secs must be 1 to {MAX_AUTO_BAN_SECS}"
            ));
        }
    }
    if limits.v4_prefix == 0 || limits.v4_prefix > 32 {
        return Err(format!("{name}.v4_prefix must be 1 to 32"));
    }
    if limits.v6_prefix == 0 || limits.v6_prefix > 128 {
        return Err(format!("{name}.v6_prefix must be 1 to 128"));
    }
    if limits.v6_max_ext > MAX_V6_EXTENSIONS {
        return Err(format!(
            "{name}.v6_max_ext must be 0 to {MAX_V6_EXTENSIONS}; 0 allows the longest chain"
        ));
    }
    if limits.amp_ephemeral.is_some_and(|port| port > 65_535) {
        return Err(format!("{name}.amp_ephemeral must be a port, 0 to 65535"));
    }
    let mut ports = limits.amp_ports.clone();
    ports.sort_unstable();
    if let Some(pair) = ports.windows(2).find(|pair| pair[0] == pair[1]) {
        return Err(format!("{name}.amp_ports lists {} twice", pair[0]));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SynProxyMode {
    Off,
    On,
    #[default]
    Auto,
}

/// What L7 writes to `xdp_synproxy_config`. Defaults mirror `ditchddos-xdp attach`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SynProxyConfig {
    pub mode: SynProxyMode,
    /// SYNs per second to protected ports that switch `auto` on once sustained.
    pub auto_above_pps: u64,
    pub auto_after_secs: u64,
    /// Seconds below half of `auto_above_pps`, without listen-queue pressure, before `auto` turns
    /// the proxy off again.
    pub auto_off_after_secs: u64,
    /// SYN-ACKs per second to sources that never completed a handshake. `0` is unlimited.
    pub synack_max_pps: u64,
    pub synack_burst: u64,
    pub validated_ttl_secs: u64,
    /// SYNs per second and address that skip the proxy once validated. Past it the address gets
    /// cookies again, so a spoofer of a validated address cannot flood the kernel's SYN queue.
    pub validated_syn_pps: u64,
    pub validated_syn_burst: u64,
}

impl Default for SynProxyConfig {
    fn default() -> Self {
        Self {
            mode: SynProxyMode::Auto,
            auto_above_pps: 5_000,
            auto_after_secs: 3,
            auto_off_after_secs: 60,
            synack_max_pps: 100_000,
            synack_burst: 200_000,
            validated_ttl_secs: 3_600,
            validated_syn_pps: 100,
            validated_syn_burst: 200,
        }
    }
}

/// What L7 writes to `xdp_quic_config`. The ports are those of its own QUIC listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct XdpQuicConfig {
    pub enabled: bool,
    /// Initial and 0-RTT packets per second and source whose DCID the client chose. `0` is off.
    pub initial_pps: u64,
    pub initial_burst: u64,
    /// Other versions pass at this rate so that Version Negotiation keeps working. `0` drops them.
    pub unknown_version_pps: u64,
    pub unknown_version_burst: u64,
    /// Packets per second addressed to one connection ID this server issued, from all sources
    /// together: a tag proves who issued the ID, not who uses it.
    pub cid_pps: u64,
    pub cid_burst: u64,
}

impl Default for XdpQuicConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_pps: 100,
            initial_burst: 200,
            unknown_version_pps: 10,
            unknown_version_burst: 20,
            cid_pps: 100_000,
            cid_burst: 200_000,
        }
    }
}

/// A cookie is valid for at most two 64-second steps, and a validated source skips cookies for
/// this long, so a shorter TTL only adds handshakes that lose their options.
const MIN_VALIDATED_TTL_SECS: u64 = 60;

pub fn validate_synproxy(config: &SynProxyConfig) -> Result<(), String> {
    if config.synack_max_pps > 0 && config.synack_burst < config.synack_max_pps {
        return Err(format!(
            "xdp.synproxy.synack_burst must be at least xdp.synproxy.synack_max_pps ({})",
            config.synack_max_pps
        ));
    }
    if config.auto_above_pps == 0 {
        return Err("xdp.synproxy.auto_above_pps must be at least 1".to_string());
    }
    if config.auto_after_secs == 0 || config.auto_off_after_secs == 0 {
        return Err(
            "xdp.synproxy.auto_after_secs and auto_off_after_secs must be at least 1".to_string(),
        );
    }
    if config.validated_syn_pps == 0 || config.validated_syn_burst < config.validated_syn_pps {
        return Err(
            "xdp.synproxy.validated_syn_pps must be at least 1 and validated_syn_burst at least as high"
                .to_string(),
        );
    }
    if config.validated_ttl_secs < MIN_VALIDATED_TTL_SECS {
        return Err(format!(
            "xdp.synproxy.validated_ttl_secs must be at least {MIN_VALIDATED_TTL_SECS}"
        ));
    }
    Ok(())
}

pub fn validate_quic(config: &XdpQuicConfig) -> Result<(), String> {
    if config.cid_pps == 0 || config.cid_burst < config.cid_pps {
        return Err(
            "xdp.quic.cid_pps must be at least 1 and cid_burst at least as high".to_string(),
        );
    }
    for (rate, burst, rate_name, burst_name) in [
        (
            config.initial_pps,
            config.initial_burst,
            "initial_pps",
            "initial_burst",
        ),
        (
            config.unknown_version_pps,
            config.unknown_version_burst,
            "unknown_version_pps",
            "unknown_version_burst",
        ),
    ] {
        if rate > 0 && burst < rate {
            return Err(format!(
                "xdp.quic.{burst_name} must be at least xdp.quic.{rate_name} ({rate})"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_configured_leaves_the_maps_alone() {
        assert_eq!(effective_limits(None, None), None);
    }

    #[test]
    fn a_node_override_replaces_only_its_own_fields() {
        let shared = XdpLimitsConfig {
            syn_pps: 500,
            syn_burst: 1000,
            ..XdpLimitsConfig::default()
        };
        let node = XdpLimitsOverride {
            syn_burst: Some(2000),
            amp_ports: Some(vec![53]),
            ..XdpLimitsOverride::default()
        };

        let limits = effective_limits(Some(&shared), Some(&node)).expect("limits");

        assert_eq!(limits.syn_pps, 500);
        assert_eq!(limits.syn_burst, 2000);
        assert_eq!(limits.amp_ports, [53]);
        assert_eq!(limits.rate_bytes, XdpLimitsConfig::default().rate_bytes);
    }

    #[test]
    fn an_override_alone_starts_from_the_defaults() {
        let node = XdpLimitsOverride {
            v4_prefix: Some(24),
            ..XdpLimitsOverride::default()
        };

        let limits = effective_limits(None, Some(&node)).expect("limits");

        assert_eq!(limits.v4_prefix, 24);
        assert_eq!(limits.syn_pps, XdpLimitsConfig::default().syn_pps);
    }

    #[test]
    fn the_packet_rate_and_automatic_bans_are_validated() {
        let check = |change: fn(&mut XdpLimitsConfig)| {
            let mut limits = XdpLimitsConfig::default();
            change(&mut limits);
            validate_limits(&limits, "xdp.limits")
        };
        assert!(check(|l| l.pps_burst = l.pps - 1).is_err());
        assert!(check(|l| l.pps = 20_000_000).is_err());
        assert!(check(|l| l.auto_ban_window_secs = 0).is_err());
        assert!(check(|l| l.auto_ban_secs = MAX_AUTO_BAN_SECS + 1).is_err());
        assert!(
            check(|l| {
                l.auto_ban_after = 0;
                l.auto_ban_window_secs = 0;
                l.auto_ban_secs = 0;
                l.pps = 0;
                l.pps_burst = 0;
            })
            .is_ok()
        );
    }

    #[test]
    fn the_defaults_pass_validation_and_mirror_the_cli() {
        let defaults = XdpLimitsConfig::default();
        validate_limits(&defaults, "xdp.limits").expect("valid");

        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../ditchddos-l3/src/ditchddos_xdp.c"
        ));
        for (field, value) in [
            ("rate_bytes", defaults.rate_bytes),
            ("rate_burst", defaults.rate_burst),
            ("syn_pps", defaults.syn_pps),
            ("syn_burst", defaults.syn_burst),
            ("icmp_pps", defaults.icmp_pps),
            ("icmp_burst", defaults.icmp_burst),
            ("icmp_echo_total_pps", defaults.icmp_echo_total_pps),
            ("frag_pps", defaults.frag_pps),
            ("frag_burst", defaults.frag_burst),
            ("v4_prefix", defaults.v4_prefix),
            ("v6_prefix", defaults.v6_prefix),
            ("pps", defaults.pps),
            ("pps_burst", defaults.pps_burst),
            ("ban_after", defaults.auto_ban_after),
            ("ban_window_secs", defaults.auto_ban_window_secs),
            ("ban_secs", defaults.auto_ban_secs),
        ] {
            assert!(
                source.contains(&format!(".{field} = {value},")),
                "{field} = {value}"
            );
        }
        let ports: String = DEFAULT_AMP_PORTS
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let compact: String = source.split_whitespace().collect();
        assert!(compact.contains(&ports), "amp ports");
    }

    #[test]
    fn synproxy_and_quic_defaults_are_valid_and_mirror_the_cli() {
        let synproxy = SynProxyConfig::default();
        let quic = XdpQuicConfig::default();
        validate_synproxy(&synproxy).expect("synproxy");
        validate_quic(&quic).expect("quic");

        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../ditchddos-l3/src/ditchddos_xdp.c"
        ));
        for (field, value) in [
            ("validated_ttl_secs", synproxy.validated_ttl_secs),
            ("synack_max_pps", synproxy.synack_max_pps),
            ("synack_burst", synproxy.synack_burst),
            ("initial_pps", quic.initial_pps),
            ("initial_burst", quic.initial_burst),
            ("unknown_version_pps", quic.unknown_version_pps),
            ("unknown_version_burst", quic.unknown_version_burst),
            ("validated_syn_pps", synproxy.validated_syn_pps),
            ("validated_syn_burst", synproxy.validated_syn_burst),
            ("cid_pps", quic.cid_pps),
            ("cid_burst", quic.cid_burst),
        ] {
            assert!(
                source.contains(&format!(".{field} = {value},")),
                "{field} = {value}"
            );
        }
        assert!(source.contains(".mode = SYNPROXY_AUTO,"));
    }

    #[test]
    fn synproxy_settings_are_bounded() {
        for config in [
            SynProxyConfig {
                synack_max_pps: 10,
                synack_burst: 5,
                ..SynProxyConfig::default()
            },
            SynProxyConfig {
                auto_above_pps: 0,
                ..SynProxyConfig::default()
            },
            SynProxyConfig {
                auto_off_after_secs: 0,
                ..SynProxyConfig::default()
            },
            SynProxyConfig {
                validated_ttl_secs: 10,
                ..SynProxyConfig::default()
            },
        ] {
            assert!(validate_synproxy(&config).is_err(), "{config:?}");
        }
        let unlimited = SynProxyConfig {
            synack_max_pps: 0,
            synack_burst: 0,
            ..SynProxyConfig::default()
        };
        validate_synproxy(&unlimited).expect("0 is unlimited");
        assert!(
            validate_quic(&XdpQuicConfig {
                initial_pps: 10,
                initial_burst: 1,
                ..XdpQuicConfig::default()
            })
            .is_err()
        );
    }

    #[test]
    fn a_configuration_without_the_sections_gets_the_defaults() {
        let synproxy: SynProxyConfig = serde_json::from_str(r#"{ "mode": "on" }"#).expect("json");

        assert_eq!(synproxy.mode, SynProxyMode::On);
        assert_eq!(synproxy.synack_max_pps, 100_000);
        assert!(serde_json::from_str::<SynProxyConfig>(r#"{ "mode": "sometimes" }"#).is_err());
        assert!(serde_json::from_str::<XdpQuicConfig>(r#"{ "initial": 1 }"#).is_err());
    }

    #[test]
    fn a_rate_without_room_for_one_burst_is_refused() {
        let limits = XdpLimitsConfig {
            syn_pps: 500,
            syn_burst: 0,
            ..XdpLimitsConfig::default()
        };

        let err = validate_limits(&limits, "xdp.limits").expect_err("refused");

        assert!(err.contains("syn_burst"), "{err}");
    }

    #[test]
    fn a_zero_rate_turns_its_limit_off_whatever_the_burst() {
        let limits = XdpLimitsConfig {
            syn_pps: 0,
            syn_burst: 0,
            ..XdpLimitsConfig::default()
        };

        validate_limits(&limits, "xdp.limits").expect("valid");
    }

    #[test]
    fn prefixes_and_ports_are_bounded() {
        for limits in [
            XdpLimitsConfig {
                v4_prefix: 33,
                ..XdpLimitsConfig::default()
            },
            XdpLimitsConfig {
                v6_prefix: 0,
                ..XdpLimitsConfig::default()
            },
            XdpLimitsConfig {
                v6_max_ext: 5,
                ..XdpLimitsConfig::default()
            },
            XdpLimitsConfig {
                amp_ephemeral: Some(70_000),
                ..XdpLimitsConfig::default()
            },
            XdpLimitsConfig {
                amp_ports: vec![53, 123, 53],
                ..XdpLimitsConfig::default()
            },
        ] {
            assert!(
                validate_limits(&limits, "xdp.limits").is_err(),
                "{limits:?}"
            );
        }
    }

    #[test]
    fn unknown_fields_are_refused_as_typos() {
        assert!(serde_json::from_str::<XdpLimitsConfig>(r#"{ "syn_ppps": 1 }"#).is_err());
        assert!(serde_json::from_str::<XdpLimitsOverride>(r#"{ "syn_ppps": 1 }"#).is_err());
    }

    #[test]
    fn an_empty_override_serializes_as_an_empty_object() {
        let json = serde_json::to_string(&XdpLimitsOverride::default()).expect("json");

        assert_eq!(json, "{}");
        assert!(XdpLimitsOverride::default().is_empty());
    }
}
