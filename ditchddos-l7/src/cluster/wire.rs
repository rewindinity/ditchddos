use super::files::FileKind;
use crate::config::{DitchConfig, XdpLimitsOverride};
use crate::xdp::{PresetCount, XdpStatus};
use ring::digest;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

pub(super) const API_PREFIX: &str = "/cluster/v1";

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileDigest {
    pub kind: FileKind,
    pub name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeState {
    pub node_id: String,
    pub config_sha256: String,
    pub domains: usize,
    pub files: Vec<FileDigest>,
    /// Files changed since the last successful reload, which an interrupted sync would otherwise
    /// leave unapplied with nothing left to tell it apart from a node that is up to date.
    pub reload_pending: bool,
    /// Domains with a custom certificate this node could not load: only configuration, `.cidr` files
    /// and templates are synchronized.
    pub missing_certificates: Vec<String>,
    pub xdp_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigReply {
    pub changed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnbanReply {
    pub removed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushReply {
    pub removed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XdpNodeStatus {
    pub node_id: String,
    #[serde(flatten)]
    pub status: XdpStatus,
    /// `false` while `ditchddos-xdp limit` and `amp` decide the limits of this node.
    pub limits_managed: bool,
    pub node_limits: Option<XdpLimitsOverride>,
}

impl XdpNodeStatus {
    #[must_use]
    pub fn new(config: &DitchConfig, status: XdpStatus) -> Self {
        Self {
            node_id: config.node_id.clone(),
            status,
            limits_managed: config.xdp.effective_limits().is_some(),
            node_limits: config.xdp.node_limits.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeyChange {
    pub api_key: String,
}

/// Cumulative, so that a sample the panel misses loses no drops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XdpDrops {
    pub dropped: Option<Vec<PresetCount>>,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, bytes);
    let mut hex = String::with_capacity(64);
    for byte in hash.as_ref() {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// What a panel sends, which leaves its credentials and node settings out.
#[must_use]
pub fn shared_config(config: &DitchConfig) -> DitchConfig {
    config.clone().for_node(&DitchConfig::default())
}

/// Equal for two nodes that differ only in node settings. Goes through [`serde_json::Value`] for its
/// sorted keys: `HashMap` fields serialize in a different order in every process.
pub fn config_fingerprint(config: &DitchConfig) -> Result<String, serde_json::Error> {
    let canonical = serde_json::to_value(shared_config(config))?;
    Ok(sha256_hex(&serde_json::to_vec(&canonical)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClusterConfig, RuleAction, WafAction};
    use serde_json::json;
    use std::collections::HashMap;

    fn domain_with_rules(rules: &[&str]) -> crate::config::DomainConfig {
        let mut domain: crate::config::DomainConfig = serde_json::from_value(json!({
            "domain": "a.example",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
        }))
        .expect("domain");
        domain.waf.geoip_rules = rules
            .iter()
            .map(|code| ((*code).to_string(), RuleAction::from(WafAction::Drop)))
            .collect::<HashMap<_, _>>();
        domain
    }

    #[test]
    fn sha256_matches_a_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn the_fingerprint_ignores_map_iteration_order() {
        let codes: Vec<String> = (0..64).map(|index| format!("C{index}")).collect();
        let forward: Vec<&str> = codes.iter().map(String::as_str).collect();
        let reverse: Vec<&str> = codes.iter().rev().map(String::as_str).collect();
        let config = |rules: &[&str]| DitchConfig {
            domains: vec![domain_with_rules(rules)],
            ..DitchConfig::default()
        };

        assert_eq!(
            config_fingerprint(&config(&forward)).expect("forward"),
            config_fingerprint(&config(&reverse)).expect("reverse")
        );
    }

    #[test]
    fn the_fingerprint_ignores_node_settings() {
        let panel = DitchConfig {
            node_id: "panel".to_string(),
            cluster: ClusterConfig {
                worker_nodes: vec!["https://edge".to_string()],
                ..ClusterConfig::default()
            },
            ..DitchConfig::default()
        };
        let worker = DitchConfig {
            node_id: "edge-1".to_string(),
            ..DitchConfig::default()
        };

        assert_eq!(
            config_fingerprint(&panel).expect("panel"),
            config_fingerprint(&worker).expect("worker")
        );
    }

    #[test]
    fn the_fingerprint_notices_shared_settings() {
        let changed = DitchConfig {
            server_secret_key: "rotated".to_string(),
            ..DitchConfig::default()
        };

        assert_ne!(
            config_fingerprint(&DitchConfig::default()).expect("default"),
            config_fingerprint(&changed).expect("changed")
        );
    }
}
