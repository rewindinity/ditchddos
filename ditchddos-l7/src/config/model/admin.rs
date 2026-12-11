use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoleMode {
    All,
    WafOnly,
    PanelOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    pub mode: RoleMode,
    /// `false` acts as `--no-xdp`.
    #[serde(default = "enabled")]
    pub xdp: bool,
}

const fn enabled() -> bool {
    true
}

/// Attack reports on the panel node. The token is the panel's own, so a push never carries it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReportsConfig {
    /// An ended attack's report is deleted this many days later.
    pub retention_days: u32,
    /// ipinfo.io Lite, asked about clients the local GeoIP and ASN sets do not place.
    pub ipinfo_token: Option<String>,
}

impl Default for ReportsConfig {
    fn default() -> Self {
        Self {
            retention_days: 90,
            ipinfo_token: None,
        }
    }
}

redacted_debug!(ReportsConfig {
    retention_days,
    ipinfo_token: ipinfo_token.as_ref().map(|_| "<redacted>"),
});

impl ReportsConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=3650).contains(&self.retention_days) {
            return Err("reports.retention_days must be 1 to 3650".to_string());
        }
        if self.ipinfo_token.as_ref().is_some_and(|token| {
            !(1..=128).contains(&token.len())
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        }) {
            return Err(
                "reports.ipinfo_token must be 1 to 128 letters, digits, `-` or `_`".to_string(),
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryMode {
    #[default]
    Off,
    Overall,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryConfig {
    pub mode: TelemetryMode,
    /// Falls back to `database_config_url`.
    pub postgres_url: Option<String>,
    /// `0` keeps rows forever.
    pub overall_retention_hours: u32,
    /// `0` keeps rows forever.
    pub full_retention_hours: u32,
    /// Hourly totals per domain and node, for long ranges after `overall_retention_hours`.
    /// `0` keeps them forever.
    pub history_retention_days: u32,
    /// Bounds the event queue, and the log rows held while waiting for the database in all.
    pub channel_capacity: usize,
}

/// Somewhat more than a year, so a year can be compared with the one before it as it ends.
pub const DEFAULT_HISTORY_RETENTION_DAYS: u32 = 400;

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            mode: TelemetryMode::Off,
            postgres_url: None,
            overall_retention_hours: 24,
            full_retention_hours: 24,
            history_retention_days: DEFAULT_HISTORY_RETENTION_DAYS,
            channel_capacity: 65_536,
        }
    }
}

pub const DEFAULT_ADMIN_USERNAME: &str = "admin";

/// Without `tls`, a loopback `listeners.panel_bind` is served in plaintext and any other gets a
/// self-signed certificate.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PanelConfig {
    pub admin_username: String,
    /// Generated on first start, when the password is written to `panel-initial-password`.
    pub password_hash: Option<String>,
    /// Base32, as authenticator apps take it. Set means every sign-in needs a code.
    pub totp_secret: Option<String>,
    /// SHA-256 digests of the unused recovery codes.
    pub totp_recovery_codes: Vec<String>,
    pub session_ttl_secs: u64,
    /// The name or IP address the panel is reached at, which the self-signed certificate names.
    pub host: Option<String>,
    pub tls: Option<PanelTlsConfig>,
    pub appearance: crate::config::PanelAppearance,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub api_tokens: Vec<crate::config::ApiTokenConfig>,
    pub backups: crate::config::BackupScheduleConfig,
    /// Any passkey makes a password sign-in need a second factor, as TOTP does.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<crate::config::PasskeyConfig>,
    /// Addresses or CIDRs that may connect to the panel; empty lets anyone. Loopback always may,
    /// so an SSH tunnel still reaches a panel this shuts out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_networks: Vec<String>,
    /// HTTP/3 on UDP at the panel's port, announced with `Alt-Svc`. Only for a TLS panel. A node
    /// setting that needs a restart.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub http3: bool,
    /// More people who sign in to the panel, each with only the areas and domains given to them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<crate::config::PanelUserConfig>,
}

impl Default for PanelConfig {
    fn default() -> Self {
        Self {
            admin_username: DEFAULT_ADMIN_USERNAME.to_string(),
            password_hash: None,
            totp_secret: None,
            totp_recovery_codes: Vec::new(),
            session_ttl_secs: 12 * 3600,
            host: None,
            tls: None,
            appearance: crate::config::PanelAppearance::default(),
            api_tokens: Vec::new(),
            backups: crate::config::BackupScheduleConfig::default(),
            passkeys: Vec::new(),
            allowed_networks: Vec::new(),
            http3: false,
            users: Vec::new(),
        }
    }
}

redacted_debug!(PanelConfig {
    admin_username,
    password_hash: password_hash.as_ref().map_or("<unset>", |_| "<set>"),
    totp_secret: totp_secret.as_ref().map_or("<unset>", |_| "<set>"),
    totp_recovery_codes: totp_recovery_codes.len(),
    session_ttl_secs,
    host,
    tls,
    appearance,
    api_tokens: api_tokens.len(),
    backups,
    passkeys: passkeys.len(),
    allowed_networks,
    http3,
    users: users.len(),
});

/// Relative paths resolve against the base directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertPairConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum TaggedPanelTls {
    SelfSigned,
    Acme {
        domain: String,
    },
    Custom {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
}

/// A bare `{ "cert_path", "key_path" }`, the form before modes existed, reads as `custom`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PanelTlsConfig {
    /// ECDSA P-256 for `panel.host`, kept under `state/` and replaced 30 days before it expires.
    SelfSigned,
    /// Ordered through the node's ACME manager and answered on `listeners.http_bind`.
    Acme {
        domain: String,
    },
    Custom(CertPairConfig),
}

impl Serialize for PanelTlsConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::SelfSigned => TaggedPanelTls::SelfSigned,
            Self::Acme { domain } => TaggedPanelTls::Acme {
                domain: domain.clone(),
            },
            Self::Custom(pair) => TaggedPanelTls::Custom {
                cert_path: pair.cert_path.clone(),
                key_path: pair.key_path.clone(),
            },
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PanelTlsConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let value = serde_json::Value::deserialize(deserializer)?;
        match value.get("mode") {
            None => {
                return CertPairConfig::deserialize(value)
                    .map(Self::Custom)
                    .map_err(D::Error::custom);
            }
            // Serde lets a unit variant through with any other fields.
            Some(mode)
                if mode == "self_signed" && value.as_object().is_some_and(|o| o.len() > 1) =>
            {
                return Err(D::Error::custom("`self_signed` takes no other fields"));
            }
            Some(_) => {}
        }
        Ok(
            match TaggedPanelTls::deserialize(value).map_err(D::Error::custom)? {
                TaggedPanelTls::SelfSigned => Self::SelfSigned,
                TaggedPanelTls::Acme { domain } => Self::Acme { domain },
                TaggedPanelTls::Custom {
                    cert_path,
                    key_path,
                } => Self::Custom(CertPairConfig {
                    cert_path,
                    key_path,
                }),
            },
        )
    }
}

pub const MIN_METRICS_TOKEN_BYTES: usize = 16;

/// Prometheus endpoint at `/metrics`. Anything but a loopback `bind` requires `tls`. Read at
/// startup, except for the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub bind: String,
    pub bearer_token: Option<String>,
    pub tls: Option<CertPairConfig>,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: "127.0.0.1:9100".to_string(),
            bearer_token: None,
            tls: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

/// Read at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LoggingConfig {
    pub format: LogFormat,
}

pub const MIN_CLUSTER_API_KEY_BYTES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClusterConfig {
    pub api_key: Option<String>,
    /// URLs such as `https://10.0.0.2:9443`. Plain `http` reaches loopback addresses only.
    pub worker_nodes: Vec<String>,
    /// Only `--waf-only` nodes listen here. Anything but a loopback address requires `tls`.
    pub api_bind: String,
    pub sync_interval_secs: u64,
    pub tls: Option<ClusterTlsConfig>,
    /// On a worker, the only networks besides loopback that may connect to `api_bind`. Empty lets
    /// anyone connect, and only a peer that recently presented the key gets the reserved slots.
    pub allowed_networks: Vec<String>,
    /// What this node pushes to each of `worker_nodes` that is another edge, by its URL. A node
    /// not named here gets the whole shared configuration, as a `--waf-only` worker always has.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub peer_scopes: std::collections::BTreeMap<String, Vec<crate::config::SyncScope>>,
    /// On a receiving node, the scopes it takes from a push. A `--waf-only` node without it takes
    /// everything; an `--all` node accepts pushes only with it set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept: Option<Vec<crate::config::SyncScope>>,
    /// Config paths always taken from this node, such as `domains.*.mode.backends`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub local_paths: Vec<String>,
    /// Per node of `peer_scopes`, by its URL: a name for the panel, which domains it gets, and
    /// domains that get other scopes than the node's own.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub peers: std::collections::BTreeMap<String, PeerOptions>,
    /// Domains this node keeps to itself: no node gets them, whatever it is set to get.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub local_domains: Vec<String>,
    /// Where nodes that fetch from this one (`pull://<name>` in `worker_nodes`) connect.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pull_listener: Option<PullListener>,
    /// On a node that fetches from its source instead of being reached by it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<PullSource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullListener {
    pub bind: String,
    /// The host name or address nodes dial, which this node's certificate is issued for.
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullSource {
    /// Such as `https://203.0.113.5:9443`; checked against the CA in `cluster.tls.ca_path`.
    pub url: String,
    /// The name the source knows this node by, `pull://<name>` there.
    pub name: String,
}

impl ClusterConfig {
    /// Whether `domain` (normalized) stays on this node only.
    #[must_use]
    pub fn is_local_domain(&self, domain: &str) -> bool {
        self.local_domains
            .iter()
            .any(|local| crate::config::normalize_domain(local) == domain)
    }
}

impl ClusterConfig {
    /// Forgets the choices for nodes no longer in `worker_nodes`, and the domain choices of nodes
    /// that take the whole configuration, which cannot honour them.
    pub fn prune_peers(&mut self) {
        let nodes = &self.worker_nodes;
        self.peer_scopes.retain(|url, _| nodes.contains(url));
        let scoped = &self.peer_scopes;
        self.peers.retain(|url, _| nodes.contains(url));
        for (url, peer) in &mut self.peers {
            if !scoped.contains_key(url) {
                peer.domains = None;
                peer.domain_scopes.clear();
            }
        }
        self.peers.retain(|_, peer| *peer != PeerOptions::default());
    }
}

/// What a scoped push to one node carries beyond its scopes. Empty is every domain with the
/// node's scopes, which is what a node had before these options existed.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PeerOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The key this node alone accepts, in place of `cluster.api_key`, so that one node's key
    /// opens no other node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// `None` sends every domain. A domain left out that the node took from here is removed there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    /// Domain-level scopes for single domains, in place of the node's.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub domain_scopes: std::collections::BTreeMap<String, Vec<crate::config::SyncScope>>,
}

impl std::fmt::Debug for PeerOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerOptions")
            .field("name", &self.name)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("domains", &self.domains)
            .field("domain_scopes", &self.domain_scopes)
            .finish()
    }
}

impl ClusterConfig {
    /// The name the panel gives the node at `url`, or the URL itself.
    #[must_use]
    pub fn display_name(&self, url: &str) -> String {
        self.peers
            .get(url)
            .and_then(|peer| peer.name.clone())
            .unwrap_or_else(|| url.to_owned())
    }

    /// The key this node sends to the node at `url`.
    #[must_use]
    pub fn key_for(&self, url: &str) -> Option<&str> {
        self.peers
            .get(url)
            .and_then(|peer| peer.api_key.as_deref())
            .or(self.api_key.as_deref())
    }
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            api_key: None,
            worker_nodes: Vec::new(),
            api_bind: "127.0.0.1:9443".to_string(),
            sync_interval_secs: 60,
            tls: None,
            allowed_networks: Vec::new(),
            peer_scopes: std::collections::BTreeMap::new(),
            accept: None,
            local_paths: Vec::new(),
            peers: std::collections::BTreeMap::new(),
            local_domains: Vec::new(),
            pull_listener: None,
            source: None,
        }
    }
}

/// On a worker, the pair serves the API and `ca_path` turns on mTLS. On a panel, the pair is the
/// client certificate and `ca_path` verifies workers, falling back to the system roots. Relative
/// paths resolve against the base directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ClusterTlsConfig {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub ca_path: Option<PathBuf>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panel_tls_takes_three_modes_and_the_form_before_them() {
        let parse = |json: serde_json::Value| serde_json::from_value::<PanelTlsConfig>(json);
        let pair = CertPairConfig {
            cert_path: "panel.pem".into(),
            key_path: "panel.key".into(),
        };

        assert_eq!(
            parse(serde_json::json!({ "mode": "self_signed" })).expect("self-signed"),
            PanelTlsConfig::SelfSigned
        );
        assert_eq!(
            parse(serde_json::json!({ "mode": "acme", "domain": "panel.example.com" }))
                .expect("acme"),
            PanelTlsConfig::Acme {
                domain: "panel.example.com".into()
            }
        );
        let custom = PanelTlsConfig::Custom(pair.clone());
        assert_eq!(
            parse(serde_json::json!({ "mode": "custom", "cert_path": "panel.pem", "key_path": "panel.key" }))
                .expect("custom"),
            custom
        );
        assert_eq!(
            parse(serde_json::json!({ "cert_path": "panel.pem", "key_path": "panel.key" }))
                .expect("legacy"),
            custom
        );
        assert_eq!(
            serde_json::to_value(&custom).expect("serialize"),
            serde_json::json!({ "mode": "custom", "cert_path": "panel.pem", "key_path": "panel.key" })
        );
        for broken in [
            serde_json::json!({ "mode": "selfsigned" }),
            serde_json::json!({ "mode": "acme" }),
            serde_json::json!({ "mode": "self_signed", "domain": "x" }),
        ] {
            assert!(parse(broken.clone()).is_err(), "{broken}");
        }
    }

    #[test]
    fn panel_and_reports_print_the_same_debug_output() {
        let panel = PanelConfig {
            password_hash: Some("pbkdf2-sha256$1$aa$bb".into()),
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            totp_recovery_codes: vec!["code".into(); 3],
            ..PanelConfig::default()
        };
        let reports = ReportsConfig {
            ipinfo_token: Some("ipinfo-secret".into()),
            ..ReportsConfig::default()
        };

        let printed = [
            format!("{panel:?}"),
            format!("{:?}", PanelConfig::default()),
            format!("{reports:?}"),
            format!("{:?}", ReportsConfig::default()),
        ];
        let panel_tail = r#"session_ttl_secs: 43200, host: None, tls: None, appearance: PanelAppearance { theme: Dark, accent: Orange, language: None }, api_tokens: 0, backups: BackupScheduleConfig { every_hours: 0, keep: 14, include_sets: true, include_templates: true }, passkeys: 0, allowed_networks: [], http3: false, users: 0 }"#;
        assert_eq!(
            printed,
            [
                format!(
                    r#"PanelConfig {{ admin_username: "admin", password_hash: "<set>", totp_secret: "<set>", totp_recovery_codes: 3, {panel_tail}"#
                ),
                format!(
                    r#"PanelConfig {{ admin_username: "admin", password_hash: "<unset>", totp_secret: "<unset>", totp_recovery_codes: 0, {panel_tail}"#
                ),
                r#"ReportsConfig { retention_days: 90, ipinfo_token: Some("<redacted>") }"#
                    .to_string(),
                "ReportsConfig { retention_days: 90, ipinfo_token: None }".to_string(),
            ]
        );
    }

    #[test]
    fn panel_secrets_stay_out_of_debug_output() {
        let panel = PanelConfig {
            password_hash: Some("pbkdf2-sha256$1$aa$bb".into()),
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            ..PanelConfig::default()
        };
        let shown = format!("{panel:?}");
        assert!(!shown.contains("pbkdf2"), "{shown}");
        assert!(!shown.contains("JBSWY3DP"), "{shown}");
        assert_eq!(DitchConfig::default().listeners.panel_bind, "0.0.0.0:8998");
    }

    #[test]
    fn metrics_and_logging_default_to_loopback_and_text() {
        let config: DitchConfig = serde_json::from_str("{}").expect("empty config");

        assert!(config.metrics.enabled);
        assert_eq!(config.metrics.bind, "127.0.0.1:9100");
        assert_eq!(config.logging.format, LogFormat::Text);

        let json: DitchConfig =
            serde_json::from_str(r#"{ "logging": { "format": "json" } }"#).expect("json logs");
        assert_eq!(json.logging.format, LogFormat::Json);
        assert!(
            serde_json::from_str::<DitchConfig>(r#"{ "logging": { "format": "xml" } }"#).is_err()
        );
    }

    #[test]
    fn telemetry_prefers_its_own_url_and_ignores_blank_ones() {
        let config = |telemetry: Option<&str>, database: Option<&str>| DitchConfig {
            database_config_url: database.map(str::to_string),
            telemetry: TelemetryConfig {
                postgres_url: telemetry.map(str::to_string),
                ..TelemetryConfig::default()
            },
            ..DitchConfig::default()
        };

        let both = config(Some("postgres://stats"), Some("postgres://configs"));
        assert_eq!(both.telemetry_postgres_url(), Some("postgres://stats"));

        let shared = config(None, Some("postgres://configs"));
        assert_eq!(shared.telemetry_postgres_url(), Some("postgres://configs"));

        let blank = config(Some("  "), Some("postgres://configs"));
        assert_eq!(blank.telemetry_postgres_url(), Some("postgres://configs"));

        assert_eq!(config(None, Some(" ")).telemetry_postgres_url(), None);
    }

    #[test]
    fn a_telemetry_section_from_before_hourly_history_keeps_a_year_of_it() {
        let old: DitchConfig = serde_json::from_str(
            r#"{ "telemetry": { "mode": "overall", "overall_retention_hours": 48,
                 "full_retention_hours": 24, "channel_capacity": 1024 } }"#,
        )
        .expect("a v0.0.4 telemetry section");
        assert_eq!(old.telemetry.overall_retention_hours, 48);
        assert_eq!(
            old.telemetry.history_retention_days,
            DEFAULT_HISTORY_RETENTION_DAYS
        );
    }
}
