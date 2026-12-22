use super::*;

/// L3/L4 XDP firewall presets and `.cidr` sets synchronized into eBPF maps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct XdpConfig {
    pub bpf_pin_dir: PathBuf,
    pub preset_ditchddos: bool,
    pub preset_ratelimit: bool,
    pub preset_geoblock: bool,
    pub preset_malicious: bool,
    pub preset_anti_amp: bool,
    pub preset_tls_anomaly: bool,
    pub preset_quic_anomaly: bool,
    pub preset_synflood: bool,
    pub preset_icmp: bool,
    pub preset_fragment: bool,
    pub preset_l4_anomaly: bool,
    pub preset_byte_rate: bool,
    pub xdp_geoblock_sets: Vec<String>,
    /// Countries let through at L3, so that a geoblock never reaches them and nothing after the match is checked.
    pub xdp_geoblock_pass_sets: Vec<String>,
    pub xdp_malicious_sets: Vec<String>,
    /// Bad-network and custom sets let through at L3, ahead of every drop list.
    pub xdp_malicious_pass_sets: Vec<String>,
    pub preset_asn: bool,
    /// ASN sets dropped under the `asn` preset, named `AS<n>` or `group:<name>`.
    pub xdp_asn_sets: Vec<String>,
    /// ASN sets whitelisted at L3, such as a payment provider that a geoblock would drop.
    pub xdp_asn_pass_sets: Vec<String>,
    /// The administrator's networks, loaded as L3 `trust` on every node together with that node's
    /// `panel.allowed_networks`: no list or ban drops them, while buckets and the SYN proxy still
    /// apply. Bans refuse them and feeds leave them out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_networks: Vec<String>,
    /// WAF and rate-limit bans with more left than this are saved on shutdown and restored on
    /// start. `0` is off.
    pub persist_bans_longer_than_secs: u64,
    /// Written to `xdp_limits` and `xdp_amp_ports` on every node. Without it and without
    /// `node_limits`, those maps keep what `ditchddos-xdp` put there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<crate::config::XdpLimitsConfig>,
    /// This node's departures from `limits`. A node setting, never pushed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_limits: Option<crate::config::XdpLimitsOverride>,
    pub synproxy: crate::config::SynProxyConfig,
    pub quic: crate::config::XdpQuicConfig,
    pub under_attack: crate::config::XdpUnderAttackConfig,
    /// With this or `protocols` set, L7 owns the firewall maps and overwrites what
    /// `ditchddos-xdp firewall` wrote; without both, the CLI keeps them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<crate::config::FirewallConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocols: Option<crate::config::ProtocolsConfig>,
    /// Presets that count what they would drop and let it pass. A preset switched off stays off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub observe: Vec<String>,
    /// As with `firewall`, each of these four belongs to `ditchddos-xdp` until it is set here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<crate::config::TargetProfile>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_state: Option<crate::config::TcpStateConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<crate::config::ServicesConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signatures: Option<crate::config::L3SignatureConfig>,
    /// Interfaces that carry no traffic from outside, such as container bridges. XDP need not run
    /// on them for L7 to leave bans and XDP-only lists to it. A trailing `*` matches any rest of
    /// the name. A node setting.
    pub internal_interfaces: Vec<String>,
}

/// Container and VM bridges and their veth ends: what arrives there was already filtered on the
/// interface that brought it to the host, or comes from the host's own containers.
#[must_use]
pub fn default_internal_interfaces() -> Vec<String> {
    [
        "docker0", "br-*", "veth*", "virbr*", "cni*", "cali*", "flannel*", "cilium_*", "lxcbr*",
        "lxdbr*", "podman*", "kube-*",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Trimmed and deduplicated; refuses what no interface name could match.
pub fn clean_interface_patterns(patterns: Vec<String>) -> Result<Vec<String>, String> {
    let mut cleaned: Vec<String> = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        let pattern = pattern.trim();
        if pattern.is_empty() {
            continue;
        }
        let name = pattern.strip_suffix('*').unwrap_or(pattern);
        // IFNAMSIZ is 16 with the NUL.
        if name.len() > 15
            || !name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@')
            })
        {
            return Err(format!(
                "`{pattern}` is not an interface name or a name ending in *"
            ));
        }
        if !cleaned.iter().any(|known| known == pattern) {
            cleaned.push(pattern.to_owned());
        }
    }
    if cleaned.len() > 64 {
        return Err("at most 64 internal interface names".into());
    }
    Ok(cleaned)
}

#[must_use]
pub fn interface_matches(patterns: &[String], name: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| match pattern.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => pattern == name,
        })
}

impl XdpConfig {
    #[must_use]
    pub fn effective_limits(&self) -> Option<crate::config::XdpLimitsConfig> {
        crate::config::effective_limits(self.limits.as_ref(), self.node_limits.as_ref())
    }
}

impl Default for XdpConfig {
    fn default() -> Self {
        Self {
            bpf_pin_dir: PathBuf::from(crate::layout::DEFAULT_BPF_PIN_DIR),
            preset_ditchddos: true,
            preset_ratelimit: true,
            preset_geoblock: false,
            preset_malicious: true,
            preset_anti_amp: true,
            preset_tls_anomaly: true,
            preset_quic_anomaly: true,
            preset_synflood: true,
            preset_icmp: true,
            preset_fragment: true,
            preset_l4_anomaly: true,
            preset_byte_rate: true,
            xdp_geoblock_sets: Vec::new(),
            xdp_geoblock_pass_sets: Vec::new(),
            xdp_malicious_sets: Vec::new(),
            xdp_malicious_pass_sets: Vec::new(),
            preset_asn: true,
            xdp_asn_sets: Vec::new(),
            xdp_asn_pass_sets: Vec::new(),
            trusted_networks: Vec::new(),
            persist_bans_longer_than_secs: 0,
            limits: None,
            node_limits: None,
            synproxy: crate::config::SynProxyConfig::default(),
            quic: crate::config::XdpQuicConfig::default(),
            under_attack: crate::config::XdpUnderAttackConfig::default(),
            firewall: None,
            protocols: None,
            observe: Vec::new(),
            targets: None,
            tcp_state: None,
            services: None,
            signatures: None,
            internal_interfaces: default_internal_interfaces(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_interface_patterns_match_whole_names_or_a_prefix() {
        let patterns = default_internal_interfaces();
        for internal in ["docker0", "br-3f2a9c1d", "veth12ab", "virbr0", "cni0"] {
            assert!(interface_matches(&patterns, internal), "{internal}");
        }
        for outside in ["eth0", "ens3", "wg0", "docker1", "enp1s0", "bond0"] {
            assert!(!interface_matches(&patterns, outside), "{outside}");
        }

        assert_eq!(
            clean_interface_patterns(vec![
                " wg0 ".into(),
                String::new(),
                "wg0".into(),
                "tap*".into()
            ]),
            Ok(vec!["wg0".to_string(), "tap*".to_string()])
        );
        assert!(clean_interface_patterns(vec!["eth 0".into()]).is_err());
        assert!(clean_interface_patterns(vec!["a-name-far-too-long".into()]).is_err());
        assert!(clean_interface_patterns(vec!["*eth".into()]).is_err());
    }
}
