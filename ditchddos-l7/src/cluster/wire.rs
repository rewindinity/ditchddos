use super::files::FileKind;
use crate::config::{DitchConfig, SyncScope, XdpLimitsOverride};
use crate::xdp::{PresetCount, XdpStatus};
use ring::digest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
    /// What an edge takes from a push; `None` from a node that predates scopes.
    #[serde(default)]
    pub accept: Option<Vec<SyncScope>>,
    /// The source's fingerprint of each scope as this edge last applied it.
    #[serde(default)]
    pub applied: BTreeMap<SyncScope, String>,
    #[serde(default)]
    pub promoted: bool,
    /// Scopes of a push that wait for the operator of this edge.
    #[serde(default)]
    pub held: Vec<SyncScope>,
    /// What this node understands in a push beyond scopes, such as [`FEATURE_DOMAIN_SCOPES`].
    #[serde(default)]
    pub features: Vec<String>,
    /// The release the node runs; `None` from one that predates it.
    #[serde(default)]
    pub version: Option<String>,
    /// When the certificate of the node's cluster API stops being valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_expires_unix: Option<u64>,
    /// The certificate came with a join command, so the panel may renew it.
    #[serde(default)]
    pub tls_renewable: bool,
    /// The node fetches feed files for itself, for a source that sends `fetch_feeds`.
    #[serde(default)]
    pub fetches_feeds: bool,
}

/// The node takes `domain_scopes` with a scoped push.
pub const FEATURE_DOMAIN_SCOPES: &str = "domain_scopes";
/// The node takes a renewed certificate on `PUT tls`.
pub const FEATURE_TLS_RENEW: &str = "tls_renew";
/// The node fetches feeds itself when a push carries `fetch_feeds=1`.
pub const FEATURE_FETCH_FEEDS: &str = "fetch_feeds";

/// The node enforces `access` of a domain. One without it would serve such a domain to everyone.
pub const FEATURE_ACCESS_GATE: &str = "access_gate";

impl NodeState {
    #[must_use]
    pub fn has(&self, feature: &str) -> bool {
        self.features.iter().any(|offered| offered == feature)
    }
}

/// A new certificate for the node's cluster API, issued by the panel's CA. No `Debug`: it holds
/// the private key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRenewal {
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    /// The CAs the node takes the panel's client certificate from, during a CA rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigReply {
    pub changed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held: Vec<SyncScope>,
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

/// What a panel sends, which leaves its credentials and node settings out. A telemetry URL that
/// logs in as the config database's role stays behind too, since that role may rewrite any node's
/// `ditch_configs` row; workers then need a telemetry URL of their own. So does one that reaches
/// the database on this machine only, which on another node names a server that is not there.
#[must_use]
pub fn shared_config(config: &DitchConfig) -> DitchConfig {
    let mut shared = config.clone().for_node(&DitchConfig::default());
    if let Some(telemetry) = config.telemetry.postgres_url.as_deref()
        && (this_machine_only(telemetry)
            || config
                .database_config_url
                .as_deref()
                .is_some_and(|database| same_database_login(telemetry, database)))
    {
        shared.telemetry.postgres_url = None;
    }
    shared
}

/// Whether every host of the URL is a loopback address or a Unix socket. An unparsable URL is
/// shared as before.
fn this_machine_only(raw: &str) -> bool {
    let Ok(config) = raw.trim().parse::<tokio_postgres::Config>() else {
        return false;
    };
    let hosts = config.get_hosts();
    !hosts.is_empty()
        && hosts.iter().all(|host| match host {
            tokio_postgres::config::Host::Tcp(name) => {
                let name = name.trim_start_matches('[').trim_end_matches(']');
                name.eq_ignore_ascii_case("localhost")
                    || name
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|address| address.is_loopback())
            }
            #[cfg(unix)]
            tokio_postgres::config::Host::Unix(_) => true,
        })
}

/// Whether both URLs log in as one role on one server. An unparsable URL is compared as text.
fn same_database_login(a: &str, b: &str) -> bool {
    let login = |raw: &str| {
        raw.trim()
            .parse::<tokio_postgres::Config>()
            .ok()
            .map(|config| {
                (
                    config.get_user().map(str::to_owned),
                    config.get_password().map(<[u8]>::to_vec),
                    format!("{:?}", config.get_hosts()),
                )
            })
    };
    match (login(a), login(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a.trim() == b.trim(),
    }
}

/// Equal for two nodes that differ only in node settings. Goes through [`serde_json::Value`] for its
/// sorted keys: `HashMap` fields serialize in a different order in every process.
pub fn config_fingerprint(config: &DitchConfig) -> Result<String, serde_json::Error> {
    shared_fingerprint(&shared_config(config))
}

/// [`config_fingerprint`] of a config that [`shared_config`] already made.
pub(crate) fn shared_fingerprint(shared: &DitchConfig) -> Result<String, serde_json::Error> {
    let canonical = serde_json::to_value(shared)?;
    Ok(sha256_hex(&serde_json::to_vec(&canonical)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClusterConfig, RuleAction, WafAction};
    use serde_json::json;
    use std::collections::HashMap;

    #[test]
    fn a_telemetry_url_with_the_config_databases_login_is_not_shared() {
        let mut panel = DitchConfig {
            database_config_url: Some("postgres://ditch:secret@db.internal/ditch".to_string()),
            ..DitchConfig::default()
        };
        for same in [
            "postgres://ditch:secret@db.internal/ditch",
            "postgresql://ditch:secret@db.internal/telemetry?sslmode=require",
        ] {
            panel.telemetry.postgres_url = Some(same.to_string());
            let json = serde_json::to_string(&shared_config(&panel)).expect("json");
            assert!(!json.contains("ditch:secret@"), "{same}");
        }

        let own = "postgres://telemetry:other@db.internal/ditch";
        panel.telemetry.postgres_url = Some(own.to_string());
        assert_eq!(
            shared_config(&panel).telemetry.postgres_url.as_deref(),
            Some(own)
        );
    }

    #[test]
    fn a_telemetry_url_of_this_machine_only_is_not_shared() {
        let mut panel = DitchConfig::default();
        for here in [
            "postgres://ditch:secret@127.0.0.1/ditch",
            "postgres://ditch:secret@localhost:5433/ditch",
            "postgresql://ditch:secret@[::1]/ditch",
            "host=/run/postgresql user=ditch dbname=ditch",
        ] {
            panel.telemetry.postgres_url = Some(here.to_string());
            assert_eq!(shared_config(&panel).telemetry.postgres_url, None, "{here}");
        }
        for elsewhere in [
            "postgres://ditch:secret@10.0.0.5/ditch",
            "postgres://ditch:secret@db.internal,127.0.0.1/ditch",
        ] {
            panel.telemetry.postgres_url = Some(elsewhere.to_string());
            assert_eq!(
                shared_config(&panel).telemetry.postgres_url.as_deref(),
                Some(elsewhere)
            );
        }
    }

    #[test]
    fn a_database_row_does_not_move_a_nodes_telemetry() {
        let mut local = DitchConfig::default();
        local.telemetry.postgres_url = Some("postgres://t:t@local/ditch".to_string());
        let mut row = DitchConfig::default();
        row.telemetry.postgres_url = Some("postgres://t:t@elsewhere/ditch".to_string());
        row.telemetry.full_retention_hours = 48;

        let merged = row.clone().for_node_from_database(&local);
        assert_eq!(merged.telemetry.postgres_url, local.telemetry.postgres_url);
        assert_eq!(merged.telemetry.full_retention_hours, 48);
        assert_eq!(
            row.for_node(&local).telemetry.postgres_url.as_deref(),
            Some("postgres://t:t@elsewhere/ditch"),
            "a panel push still carries it"
        );
    }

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

/// The node takes `ca_pem` on `PUT tls`.
pub const FEATURE_CA_ROTATION: &str = "ca_rotation";

/// The node takes `POST leave`.
pub const FEATURE_LEAVE: &str = "leave";

/// What `POST leave` does with the domains the source sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaveRequest {
    pub remove_domains: bool,
}

/// Whether the node fetches feed files itself, as `PUT feeds/mode` sets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedsMode {
    pub fetch: bool,
}
