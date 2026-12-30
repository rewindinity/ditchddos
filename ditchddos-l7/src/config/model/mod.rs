use super::edge::{CorsConfig, HeadersConfig};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::PathBuf;

mod admin;
mod challenge;
mod domain;
mod listeners;
mod waf;
mod xdp;

pub use admin::*;
pub use challenge::*;
pub use domain::*;
pub use listeners::*;
pub use waf::*;
pub use xdp::*;

#[must_use]
pub fn normalize_domain(input: &str) -> Cow<'_, str> {
    let trimmed = input.trim().trim_end_matches('.');
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

/// Matches exact domains or RFC 6125 single-label wildcards (`*.example.com`).
#[must_use]
pub fn matches_domain_pattern(pattern: &str, host: &str) -> bool {
    let pat = normalize_domain(pattern);
    let candidate = normalize_domain(host);

    if pat.is_empty() || candidate.is_empty() {
        return false;
    }

    if pat == candidate {
        return true;
    }

    if let Some(suffix) = pat.strip_prefix("*.") {
        if suffix.is_empty() || candidate.len() <= suffix.len() + 1 {
            return false;
        }
        let split_idx = candidate.len() - suffix.len() - 1;
        if candidate.as_bytes()[split_idx] == b'.' && &candidate[split_idx + 1..] == suffix {
            let label = &candidate[..split_idx];
            return !label.is_empty() && !label.contains('.');
        }
    }

    false
}

/// Written to every generated config before this secret signed anything, so it is public knowledge.
const PLACEHOLDER_SERVER_SECRET: &str = "change-me-in-production-ditchddos-secret-key";
pub const MIN_SERVER_SECRET_BYTES: usize = 32;

/// Root DitchDDoS configuration loaded from `config.json` or PostgreSQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DitchConfig {
    /// `false` runs the first-run setup at the next start. Files written before setup existed
    /// leave it out and count as set up.
    pub setup_completed: bool,
    /// What the node runs when no `--all`, `--waf-only` or `--panel-only` is given.
    pub role: Option<RoleConfig>,
    /// Optional PostgreSQL URL (`ditch_configs` table) for centralized node configuration.
    pub database_config_url: Option<String>,
    /// How often a node rereads its `ditch_configs` row when no change notification arrives.
    pub config_poll_secs: u64,
    pub node_id: String,
    /// Server-wide HMAC secret key used to sign stateless clearance cookies and challenge tokens.
    pub server_secret_key: String,
    pub listeners: ListenerConfig,
    pub ipv6: Ipv6Config,
    pub reports: ReportsConfig,
    pub global_cache_max_bytes: u64,
    pub cache: super::NodeCacheConfig,
    pub telemetry: TelemetryConfig,
    pub cluster: ClusterConfig,
    pub panel: PanelConfig,
    pub metrics: MetricsConfig,
    pub logging: LoggingConfig,
    pub xdp: XdpConfig,
    pub acme: AcmeConfig,
    pub notifications: super::NotificationsConfig,
    /// Where events go besides the panel and the notification channels.
    #[serde(skip_serializing_if = "super::EventExportConfig::is_empty")]
    pub event_export: super::EventExportConfig,
    /// Newer OWASP CRS rules than the bundled ones.
    #[serde(skip_serializing_if = "super::CrsFeedConfig::is_default")]
    pub crs_feed: super::CrsFeedConfig,
    pub feeds: super::FeedsConfig,
    #[serde(default, skip_serializing_if = "super::AgentsConfig::is_empty")]
    pub agents: super::AgentsConfig,
    pub under_attack: super::UnderAttackConfig,
    pub threats: super::ThreatsConfig,
    pub scan_protection: ScanProtectionConfig,
    #[serde(skip_serializing_if = "super::AdaptiveConfig::is_default")]
    pub adaptive: super::AdaptiveConfig,
    #[serde(skip_serializing_if = "super::PentestGuardConfig::is_default")]
    pub pentest_guard: super::PentestGuardConfig,
    #[serde(skip_serializing_if = "super::RepeatBansConfig::is_default")]
    pub repeat_bans: super::RepeatBansConfig,
    #[serde(skip_serializing_if = "super::DefenseConfig::is_default")]
    pub defense: super::DefenseConfig,
    #[serde(skip_serializing_if = "super::HaConfig::is_default")]
    pub ha: super::HaConfig,
    #[serde(skip_serializing_if = "super::TrafficSampleConfig::is_default")]
    pub traffic_sample: super::TrafficSampleConfig,
    /// Of challenge and error pages: `auto` follows the visitor's `Accept-Language`. A domain may
    /// set `challenge.page_language`.
    pub page_language: String,
    /// Added to the built-in JA4 list for every domain, so new tool versions need no release.
    pub ja4_tool_fingerprints: Vec<String>,
    /// Lets feeds, OpenID providers, ntfy and SMTP reach loopback, private and link-local
    /// addresses. Only `config.json` sets it, since API tokens for those areas may pick the URLs.
    pub allow_private_outbound: bool,
    /// TCP and UDP services passed on to a backend.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<super::StreamConfig>,
    pub domains: Vec<DomainConfig>,
}

impl DitchConfig {
    #[must_use]
    pub fn has_strong_server_secret(&self) -> bool {
        self.server_secret_key.len() >= MIN_SERVER_SECRET_BYTES
            && self.server_secret_key != PLACEHOLDER_SERVER_SECRET
    }

    #[must_use]
    pub fn telemetry_postgres_url(&self) -> Option<&str> {
        [&self.telemetry.postgres_url, &self.database_config_url]
            .into_iter()
            .find_map(|url| url.as_deref().filter(|url| !url.trim().is_empty()))
    }

    /// What this configuration becomes on the `local` node, which keeps everything that identifies
    /// it or only makes sense on that machine. The `node_id` above all: nodes sharing one would
    /// overwrite each other's telemetry rows and `ditch_configs` entry.
    #[must_use]
    pub fn for_node(self, local: &Self) -> Self {
        Self {
            setup_completed: local.setup_completed,
            role: local.role,
            database_config_url: local.database_config_url.clone(),
            node_id: local.node_id.clone(),
            allow_private_outbound: local.allow_private_outbound,
            cluster: local.cluster.clone(),
            panel: local.panel.clone(),
            metrics: local.metrics.clone(),
            cache: local.cache.clone(),
            logging: local.logging,
            listeners: ListenerConfig {
                http_bind: local.listeners.http_bind.clone(),
                https_bind: local.listeners.https_bind.clone(),
                panel_bind: local.listeners.panel_bind.clone(),
                ..self.listeners
            },
            ipv6: Ipv6Config {
                prefer: local.ipv6.prefer,
                ..self.ipv6
            },
            reports: local.reports.clone(),
            defense: super::DefenseConfig {
                link: local.defense.link.clone(),
                upstream: local.defense.upstream.clone(),
                ..self.defense
            },
            ha: local.ha.clone(),
            event_export: local.event_export.clone(),
            xdp: XdpConfig {
                bpf_pin_dir: local.xdp.bpf_pin_dir.clone(),
                node_limits: local.xdp.node_limits.clone(),
                internal_interfaces: local.xdp.internal_interfaces.clone(),
                ..self.xdp
            },
            notifications: super::NotificationsConfig {
                discord: local.notifications.discord.clone(),
                ntfy: local.notifications.ntfy.clone(),
                email: local.notifications.email.clone(),
                slack: local.notifications.slack.clone(),
                matrix: local.notifications.matrix.clone(),
                generic_webhooks: local.notifications.generic_webhooks.clone(),
                language: local.notifications.language.clone(),
                blocked_share: local.notifications.blocked_share,
                ..self.notifications
            },
            ..self
        }
    }

    /// [`Self::for_node`] for a `ditch_configs` row, whose writer may be any node holding the
    /// shared database role: it does not get to point this node's telemetry elsewhere either.
    #[must_use]
    pub fn for_node_from_database(self, local: &Self) -> Self {
        let mut merged = self.for_node(local);
        merged
            .telemetry
            .postgres_url
            .clone_from(&local.telemetry.postgres_url);
        merged
    }

    /// Prefers exact domain matches over wildcard patterns.
    #[must_use]
    pub fn find_domain(&self, host: &str) -> Option<&DomainConfig> {
        let canonical = normalize_domain(host);
        if canonical.is_empty() {
            return None;
        }

        self.domains
            .iter()
            .find(|d| normalize_domain(&d.domain) == canonical)
            .or_else(|| {
                self.domains.iter().find(|d| {
                    d.domain.trim().starts_with("*.")
                        && matches_domain_pattern(&d.domain, &canonical)
                })
            })
    }
}

impl Default for DitchConfig {
    fn default() -> Self {
        Self {
            setup_completed: true,
            role: None,
            database_config_url: None,
            config_poll_secs: 60,
            node_id: "default".to_string(),
            server_secret_key: PLACEHOLDER_SERVER_SECRET.to_string(),
            listeners: ListenerConfig::default(),
            ipv6: Ipv6Config::default(),
            reports: ReportsConfig::default(),
            global_cache_max_bytes: 1024 * 1024 * 1024, // 1 GiB
            cache: super::NodeCacheConfig::default(),
            telemetry: TelemetryConfig::default(),
            cluster: ClusterConfig::default(),
            panel: PanelConfig::default(),
            metrics: MetricsConfig::default(),
            logging: LoggingConfig::default(),
            xdp: XdpConfig::default(),
            acme: AcmeConfig::default(),
            notifications: super::NotificationsConfig::default(),
            event_export: super::EventExportConfig::default(),
            crs_feed: super::CrsFeedConfig::default(),
            feeds: super::FeedsConfig::default(),
            agents: super::AgentsConfig::default(),
            under_attack: super::UnderAttackConfig::default(),
            threats: super::ThreatsConfig::default(),
            scan_protection: ScanProtectionConfig::default(),
            adaptive: super::AdaptiveConfig::default(),
            pentest_guard: super::PentestGuardConfig::default(),
            repeat_bans: super::RepeatBansConfig::default(),
            ha: super::HaConfig::default(),
            traffic_sample: super::TrafficSampleConfig::default(),
            defense: super::DefenseConfig::default(),
            page_language: crate::i18n::AUTO.to_owned(),
            ja4_tool_fingerprints: Vec::new(),
            allow_private_outbound: false,
            streams: Vec::new(),
            domains: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_domain_borrows_canonical_and_lowercases_uppercase() {
        let borrowed = normalize_domain("example.com");
        assert!(matches!(borrowed, Cow::Borrowed("example.com")));

        let trailing_dot = normalize_domain("example.com.");
        assert!(matches!(trailing_dot, Cow::Borrowed("example.com")));

        let owned = normalize_domain("Sub.Example.COM.");
        assert!(matches!(owned, Cow::Owned(_)));
        assert_eq!(owned, "sub.example.com");
    }

    #[test]
    fn wildcard_domain_matching_enforces_single_label_rfc6125() {
        assert!(matches_domain_pattern("*.example.com", "api.example.com"));
        assert!(matches_domain_pattern("*.example.com", "API.EXAMPLE.COM."));
        assert!(!matches_domain_pattern("*.example.com", "example.com"));
        assert!(!matches_domain_pattern("*.example.com", "a.b.example.com"));
    }

    #[test]
    fn a_pushed_config_keeps_what_belongs_to_the_node() {
        let local = DitchConfig {
            database_config_url: Some("postgres://worker".to_string()),
            node_id: "edge-1".to_string(),
            listeners: ListenerConfig {
                http_bind: "10.0.0.1:80".to_string(),
                ..ListenerConfig::default()
            },
            cluster: ClusterConfig {
                api_key: Some("worker-key".to_string()),
                ..ClusterConfig::default()
            },
            panel: PanelConfig {
                password_hash: Some("worker-hash".to_string()),
                ..PanelConfig::default()
            },
            metrics: MetricsConfig {
                bind: "127.0.0.1:9200".to_string(),
                ..MetricsConfig::default()
            },
            logging: LoggingConfig {
                format: LogFormat::Json,
            },
            xdp: XdpConfig {
                bpf_pin_dir: PathBuf::from("/custom/bpf"),
                ..XdpConfig::default()
            },
            cache: super::super::NodeCacheConfig {
                disk: Some(super::super::DiskCacheConfig {
                    path: PathBuf::from("/var/cache/ditchddos"),
                    max_bytes: 1 << 30,
                    ram_max_object_bytes: 1 << 20,
                }),
            },
            ..DitchConfig::default()
        };
        let pushed = DitchConfig {
            database_config_url: Some("postgres://panel".to_string()),
            node_id: "panel".to_string(),
            server_secret_key: "shared-secret".to_string(),
            listeners: ListenerConfig {
                http_bind: "0.0.0.0:80".to_string(),
                acme_staging: true,
                ..ListenerConfig::default()
            },
            cluster: ClusterConfig {
                api_key: Some("panel-key".to_string()),
                worker_nodes: vec!["https://10.0.0.1:9443".to_string()],
                ..ClusterConfig::default()
            },
            panel: PanelConfig {
                password_hash: Some("panel-hash".to_string()),
                ..PanelConfig::default()
            },
            xdp: XdpConfig {
                preset_geoblock: true,
                ..XdpConfig::default()
            },
            ..DitchConfig::default()
        };

        let merged = pushed.for_node(&local);

        assert_eq!(merged.node_id, "edge-1");
        assert_eq!(merged.database_config_url, local.database_config_url);
        assert_eq!(merged.cluster, local.cluster);
        assert_eq!(merged.panel, local.panel);
        assert_eq!(merged.metrics, local.metrics);
        assert_eq!(merged.cache, local.cache);
        assert_eq!(merged.logging, local.logging);
        assert_eq!(merged.listeners.http_bind, "10.0.0.1:80");
        assert_eq!(merged.xdp.bpf_pin_dir, PathBuf::from("/custom/bpf"));

        assert_eq!(merged.server_secret_key, "shared-secret");
        assert!(merged.listeners.acme_staging);
        assert!(merged.xdp.preset_geoblock);
    }

    #[test]
    fn stripping_node_settings_leaves_no_credentials_of_the_panel() {
        let panel = DitchConfig {
            database_config_url: Some("postgres://user:password@db/ditch".to_string()),
            cluster: ClusterConfig {
                api_key: Some("panel-key".to_string()),
                ..ClusterConfig::default()
            },
            panel: PanelConfig {
                password_hash: Some("panel-hash".to_string()),
                ..PanelConfig::default()
            },
            metrics: MetricsConfig {
                bearer_token: Some("panel-metrics-token".to_string()),
                ..MetricsConfig::default()
            },
            ..DitchConfig::default()
        };

        let shared = panel.for_node(&DitchConfig::default());
        let json = serde_json::to_string(&shared).expect("json");

        assert!(!json.contains("user:password"));
        assert!(!json.contains("panel-key"));
        assert!(!json.contains("panel-hash"));
        assert!(!json.contains("panel-metrics-token"));
    }

    #[test]
    fn a_config_from_before_internal_interfaces_and_panel_http3_keeps_its_behaviour() {
        let config: DitchConfig = serde_json::from_str(
            r#"{ "node_id": "edge-1", "xdp": { "preset_geoblock": true }, "panel": { "session_ttl_secs": 600 } }"#,
        )
        .expect("old shape");
        assert_eq!(
            config.xdp.internal_interfaces,
            default_internal_interfaces()
        );
        assert!(!config.panel.http3);
        let saved = serde_json::to_value(&config).expect("serialize");
        assert!(saved["panel"].get("http3").is_none());
    }
}
