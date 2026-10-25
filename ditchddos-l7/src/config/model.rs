use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

/// Root DitchDDoS configuration loaded from `config.json` or PostgreSQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DitchConfig {
    /// Optional PostgreSQL URL (`ditch_configs` table) for centralized node configuration.
    pub database_config_url: Option<String>,
    pub node_id: String,
    /// Server-wide HMAC secret key used to sign stateless clearance cookies and challenge tokens.
    pub server_secret_key: String,
    pub listeners: ListenerConfig,
    pub global_cache_max_bytes: u64,
    pub telemetry: TelemetryConfig,
    pub cluster: ClusterConfig,
    pub xdp: XdpConfig,
    pub domains: Vec<DomainConfig>,
}

impl Default for DitchConfig {
    fn default() -> Self {
        Self {
            database_config_url: None,
            node_id: "default".to_string(),
            server_secret_key: "change-me-in-production-ditchddos-secret-key".to_string(),
            listeners: ListenerConfig::default(),
            global_cache_max_bytes: 1024 * 1024 * 1024, // 1 GiB
            telemetry: TelemetryConfig::default(),
            cluster: ClusterConfig::default(),
            xdp: XdpConfig::default(),
            domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListenerConfig {
    pub http_bind: String,
    pub https_bind: String,
    pub panel_bind: String,
    pub acme_contact_email: Option<String>,
    pub acme_staging: bool,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            http_bind: "0.0.0.0:80".to_string(),
            https_bind: "0.0.0.0:443".to_string(),
            panel_bind: "127.0.0.1:8080".to_string(),
            acme_contact_email: None,
            acme_staging: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainConfig {
    pub domain: String,
    pub mode: DomainMode,
    #[serde(default)]
    pub protocols: ProtocolConfig,
    #[serde(default)]
    pub tls: TlsCertConfig,
    #[serde(default)]
    pub limits: DomainLimits,
    #[serde(default)]
    pub optimization: OptimizationConfig,
    #[serde(default)]
    pub uptime_monitor: UptimeMonitorConfig,
    #[serde(default)]
    pub waf: DomainWafConfig,
    #[serde(default)]
    pub error_pages: ErrorPageConfig,
    #[serde(default)]
    pub challenge: ChallengeConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DomainMode {
    Proxy { backend_url: String },
    Static { root_dir: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtocolConfig {
    pub http1: bool,
    pub http2: bool,
    pub http3: bool,
    pub tls12: bool,
    pub tls13: bool,
}

impl Default for ProtocolConfig {
    fn default() -> Self {
        Self {
            http1: true,
            http2: true,
            http3: true,
            tls12: true,
            tls13: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TlsCertConfig {
    #[default]
    Acme,
    Custom {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainLimits {
    pub max_request_body_size: u64,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub write_timeout_ms: u64,
    pub max_ws_connections_per_ip: u32,
    pub max_ws_frames_per_sec: u32,
    pub max_ws_frame_size: usize,
}

impl Default for DomainLimits {
    fn default() -> Self {
        Self {
            max_request_body_size: 2 * 1024 * 1024, // 2 MiB
            connect_timeout_ms: 5_000,
            read_timeout_ms: 30_000,
            write_timeout_ms: 30_000,
            max_ws_connections_per_ip: 15,
            max_ws_frames_per_sec: 60,
            max_ws_frame_size: 64 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OptimizationConfig {
    pub cache_enabled: bool,
    pub cache_ttl_secs: u64,
    pub override_cache_control: bool,
    pub cached_extensions: Vec<String>,
    pub gzip_enabled: bool,
    pub gzip_min_bytes: usize,
}

impl Default for OptimizationConfig {
    fn default() -> Self {
        Self {
            cache_enabled: true,
            cache_ttl_secs: 3600,
            override_cache_control: false,
            cached_extensions: vec![
                ".css".into(),
                ".js".into(),
                ".png".into(),
                ".jpg".into(),
                ".webp".into(),
                ".woff2".into(),
                ".svg".into(),
                ".ico".into(),
            ],
            gzip_enabled: true,
            gzip_min_bytes: 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MonitorVerifyMode {
    #[default]
    IpOnly,
    UaOnly,
    IpAndUa,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UptimeMonitorConfig {
    pub enabled: bool,
    pub verify_mode: MonitorVerifyMode,
    pub healthcheck_path: String,
    pub cache_ttl_secs: u64,
}

impl Default for UptimeMonitorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            verify_mode: MonitorVerifyMode::IpOnly,
            healthcheck_path: "/".to_string(),
            cache_ttl_secs: 5,
        }
    }
}

/// Verdict returned by a WAF rule (`full-drop` also bans the IP at the L3/L4 XDP layer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WafAction {
    #[default]
    Pass,
    Drop,
    FullDrop,
    Challenge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainWafConfig {
    pub ip_whitelist: Vec<String>,
    pub ip_blacklist: Vec<String>,
    pub malicious_ipset_action: WafAction,
    pub full_drop_ban_secs: u64,
    pub geoip_rules: HashMap<String, WafAction>,
    pub geoip_default_action: WafAction,
    pub anti_bot: AntiBotConfig,
    pub path_filter: PathFilterConfig,
    pub rate_limit: RateLimitConfig,
}

impl Default for DomainWafConfig {
    fn default() -> Self {
        Self {
            ip_whitelist: Vec::new(),
            ip_blacklist: Vec::new(),
            malicious_ipset_action: WafAction::FullDrop,
            full_drop_ban_secs: 3600,
            geoip_rules: HashMap::new(),
            geoip_default_action: WafAction::Pass,
            anti_bot: AntiBotConfig::default(),
            path_filter: PathFilterConfig::default(),
            rate_limit: RateLimitConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AntiBotConfig {
    pub crawlers_action: WafAction,
    pub scanners_action: WafAction,
    pub seo_action: WafAction,
    pub ai_scrapers_action: WafAction,
    pub cli_tools_action: WafAction,
    pub ja4_mismatch_action: WafAction,
}

impl Default for AntiBotConfig {
    fn default() -> Self {
        Self {
            crawlers_action: WafAction::Pass,
            scanners_action: WafAction::FullDrop,
            seo_action: WafAction::Drop,
            ai_scrapers_action: WafAction::Drop,
            cli_tools_action: WafAction::Challenge,
            ja4_mismatch_action: WafAction::Drop,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathMatchType {
    Exact,
    Prefix,
    Regex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomPathRule {
    pub id: String,
    pub match_type: PathMatchType,
    pub pattern: String,
    #[serde(default)]
    pub allowed_sources: Vec<String>,
    pub action: WafAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PathFilterConfig {
    pub builtin_security_filters: bool,
    pub builtin_action: WafAction,
    pub custom_rules: Vec<CustomPathRule>,
}

impl Default for PathFilterConfig {
    fn default() -> Self {
        Self {
            builtin_security_filters: true,
            builtin_action: WafAction::FullDrop,
            custom_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub window_secs: u64,
    pub soft_limit_requests: u64,
    pub soft_limit_action: WafAction,
    pub hard_limit_requests: u64,
    pub hard_limit_ban_secs: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_secs: 10,
            soft_limit_requests: 100,
            soft_limit_action: WafAction::Challenge,
            hard_limit_requests: 300,
            hard_limit_ban_secs: 3600,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ErrorPageConfig {
    EmptyBody,
    #[default]
    DefaultTemplate,
    CustomHtml {
        templates: HashMap<u16, PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeType {
    #[default]
    JsPow,
    TotalBasic,
    Math,
    Color,
    Balloons,
    Turnstile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChallengeConfig {
    pub active_type: ChallengeType,
    pub clearance_cookie_ttl_secs: u64,
    pub pow_difficulty_zeros: u8,
    pub min_solve_time_ms: u64,
    pub turnstile_site_key: Option<String>,
    pub turnstile_secret_key: Option<String>,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            active_type: ChallengeType::JsPow,
            clearance_cookie_ttl_secs: 1800,
            pow_difficulty_zeros: 4,
            min_solve_time_ms: 400,
            turnstile_site_key: None,
            turnstile_secret_key: None,
        }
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
    pub postgres_url: Option<String>,
    pub overall_retention_hours: u32,
    pub full_retention_hours: u32,
    pub channel_capacity: usize,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            mode: TelemetryMode::Off,
            postgres_url: None,
            overall_retention_hours: 24,
            full_retention_hours: 24,
            channel_capacity: 65_536,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ClusterConfig {
    pub api_key: Option<String>,
    pub worker_nodes: Vec<String>,
}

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
    pub xdp_geoblock_sets: Vec<String>,
    pub xdp_malicious_sets: Vec<String>,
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
            xdp_geoblock_sets: Vec::new(),
            xdp_malicious_sets: Vec::new(),
        }
    }
}
