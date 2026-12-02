use super::edge::{CorsConfig, HeadersConfig};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::PathBuf;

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
    /// Of challenge and error pages: `auto` follows the visitor's `Accept-Language`. A domain may
    /// set `challenge.page_language`.
    pub page_language: String,
    /// Added to the built-in JA4 list for every domain, so new tool versions need no release.
    pub ja4_tool_fingerprints: Vec<String>,
    /// Lets feeds, User-Agent sources, ntfy and SMTP reach loopback, private and link-local
    /// addresses. Only `config.json` sets it, since API tokens for those areas may pick the URLs.
    pub allow_private_outbound: bool,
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
            page_language: crate::i18n::AUTO.to_owned(),
            ja4_tool_fingerprints: Vec::new(),
            allow_private_outbound: false,
            domains: Vec::new(),
        }
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListenerConfig {
    pub http_bind: String,
    pub https_bind: String,
    pub panel_bind: String,
    pub acme_contact_email: Option<String>,
    pub acme_staging: bool,
    /// Open TCP connections across both TCP listeners. `None` derives it from `RLIMIT_NOFILE`.
    pub max_connections: Option<usize>,
    /// Counted across HTTP/1.1, HTTP/2 and QUIC, per address or IPv6 `/64`. `0` is unlimited.
    pub max_connections_per_ip: usize,
    pub connection_flood_ban: ConnectionFloodBan,
    pub http1: Http1Limits,
    pub http2: Http2Limits,
    pub quic: QuicLimits,
    /// CIDRs, or names of sets in `ipsets/proxies/`. Only a peer in here may name the client, and
    /// such peers are exempt from `max_connections_per_ip`.
    pub trusted_proxies: Vec<String>,
    pub client_ip_header: ClientIpHeader,
    pub proxy_protocol: ProxyProtocolConfig,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            http_bind: "0.0.0.0:80".to_string(),
            https_bind: "0.0.0.0:443".to_string(),
            panel_bind: "0.0.0.0:8998".to_string(),
            acme_contact_email: None,
            acme_staging: false,
            max_connections: None,
            max_connections_per_ip: 256,
            connection_flood_ban: ConnectionFloodBan::default(),
            http1: Http1Limits::default(),
            http2: Http2Limits::default(),
            quic: QuicLimits::default(),
            trusted_proxies: Vec::new(),
            client_ip_header: ClientIpHeader::default(),
            proxy_protocol: ProxyProtocolConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ipv6Config {
    /// Rate limits, connection caps, scanner and trust tracking count an IPv6 prefix this long as
    /// one client, and automatic bans cover it. `128` keeps every address apart.
    pub client_prefix: u8,
    /// Rate limits and the path scanner also count each wider prefix of this length, with limits
    /// `network_factor` times higher, so a host rotating through many client prefixes inside one
    /// allocation still reaches them. Off when not shorter than `client_prefix`.
    pub network_prefix: u8,
    /// `0` turns the wider count off.
    pub network_factor: u64,
    /// Node setting: the metrics and cluster listeners on `0.0.0.0` also take IPv6 on one
    /// dual-stack socket, and upstreams, feeds and notifications dial IPv6 first. The panel and the
    /// public HTTP, HTTPS and QUIC listeners take IPv6 either way. Listeners need a restart.
    pub prefer: bool,
}

impl Default for Ipv6Config {
    fn default() -> Self {
        Self {
            client_prefix: crate::net::DEFAULT_CLIENT_PREFIX_V6,
            network_prefix: crate::net::DEFAULT_NETWORK_PREFIX_V6,
            network_factor: crate::net::DEFAULT_NETWORK_FACTOR,
            prefer: false,
        }
    }
}

impl Ipv6Config {
    pub fn validate(&self) -> Result<(), String> {
        let min = crate::net::MIN_CLIENT_PREFIX_V6;
        if !(min..=128).contains(&self.client_prefix) {
            return Err(format!("ipv6.client_prefix must be {min} to 128"));
        }
        if !(min..=128).contains(&self.network_prefix) {
            return Err(format!("ipv6.network_prefix must be {min} to 128"));
        }
        let max = crate::net::MAX_NETWORK_FACTOR;
        if self.network_factor > max {
            return Err(format!("ipv6.network_factor must be 0 to {max}"));
        }
        Ok(())
    }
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

/// The one header a trusted proxy writes. Honouring both would let a client forge the one its proxy
/// passes through untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ClientIpHeader {
    #[default]
    XForwardedFor,
    Forwarded,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocolMode {
    #[default]
    Off,
    V1,
    V2,
    Any,
}

/// Accepted only from `trusted_proxies`, which must then always send it. A single mode applies to
/// both TCP listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(from = "ProxyProtocolSetting")]
pub struct ProxyProtocolConfig {
    pub http: ProxyProtocolMode,
    pub https: ProxyProtocolMode,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ProxyProtocolSetting {
    Both(ProxyProtocolMode),
    PerListener {
        #[serde(default)]
        http: ProxyProtocolMode,
        #[serde(default)]
        https: ProxyProtocolMode,
    },
}

impl From<ProxyProtocolSetting> for ProxyProtocolConfig {
    fn from(setting: ProxyProtocolSetting) -> Self {
        match setting {
            ProxyProtocolSetting::Both(mode) => Self {
                http: mode,
                https: mode,
            },
            ProxyProtocolSetting::PerListener { http, https } => Self { http, https },
        }
    }
}

/// Bans an address under the `ratelimit` preset once the connections refused to it within
/// [`CONNECTION_FLOOD_WINDOW_SECS`] reach `factor` times `max_connections_per_ip`. `0` is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionFloodBan {
    pub factor: u32,
    pub ban_secs: u64,
}

pub const CONNECTION_FLOOD_WINDOW_SECS: u64 = 10;

impl Default for ConnectionFloodBan {
    fn default() -> Self {
        Self {
            factor: 0,
            ban_secs: 600,
        }
    }
}

/// `0` turns a timeout or count off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Http1Limits {
    /// From the first byte of a request head, and for the first request from the end of the TLS
    /// handshake.
    pub header_read_timeout_secs: u64,
    /// With no request in flight and no new request started.
    pub keep_alive_timeout_secs: u64,
    pub max_requests_per_connection: u64,
}

impl Default for Http1Limits {
    fn default() -> Self {
        Self {
            header_read_timeout_secs: 10,
            keep_alive_timeout_secs: 30,
            max_requests_per_connection: 1000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Http2Limits {
    pub max_concurrent_streams: u32,
    /// Streams the client reset before they were accepted (rapid reset).
    pub max_pending_accept_reset_streams: usize,
    /// Streams the server had to reset because of client errors (MadeYouReset).
    pub max_local_error_reset_streams: usize,
    pub max_header_list_size: u32,
    /// With no stream open. `0` is off.
    pub idle_timeout_secs: u64,
    /// Non-ACK frames per second; one over closes the connection. `0` is unlimited.
    pub max_settings_per_sec: u32,
    pub max_pings_per_sec: u32,
    pub max_resets_per_sec: u32,
}

impl Default for Http2Limits {
    fn default() -> Self {
        Self {
            max_concurrent_streams: 128,
            max_pending_accept_reset_streams: 20,
            max_local_error_reset_streams: 256,
            max_header_list_size: 16 * 1024,
            idle_timeout_secs: 60,
            max_settings_per_sec: 10,
            max_pings_per_sec: 10,
            max_resets_per_sec: 100,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QuicLimits {
    pub max_concurrent_bidi_streams: u32,
    /// HTTP/3 needs three for the control and QPACK streams, so less is raised to three.
    pub max_concurrent_uni_streams: u32,
    pub idle_timeout_secs: u64,
    /// Handshakes in progress above which unvalidated clients must answer a `Retry` first. `0` is
    /// off.
    pub retry_above_handshakes: usize,
}

impl Default for QuicLimits {
    fn default() -> Self {
        Self {
            max_concurrent_bidi_streams: 128,
            max_concurrent_uni_streams: 3,
            idle_timeout_secs: 30,
            retry_above_handshakes: 256,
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
    #[serde(default)]
    pub cors: CorsConfig,
    #[serde(default)]
    pub headers: HeadersConfig,
}

impl DomainConfig {
    /// Answers to a type the domain no longer demands are refused, so switching types retires the
    /// tokens still in circulation.
    /// Whether a client may be served `kind` here, which with the managed challenge includes the
    /// captcha it falls back to.
    #[must_use]
    pub fn offers_challenge(&self, kind: ChallengeType) -> bool {
        self.offers_exactly(kind)
            || (kind == self.challenge.managed_fallback
                && kind != ChallengeType::Managed
                && self.offers_exactly(ChallengeType::Managed))
    }

    /// [`Self::offers_challenge`] for every type at once.
    #[must_use]
    pub fn offered_challenges(&self) -> OfferedChallenges {
        OfferedChallenges(
            ChallengeType::ALL
                .into_iter()
                .filter(|kind| self.offers_challenge(*kind))
                .fold(0, |bits, kind| bits | 1 << kind.id()),
        )
    }

    fn offers_exactly(&self, kind: ChallengeType) -> bool {
        self.challenge.active_type == kind
            || self
                .waf
                .active_under_attack
                .as_ref()
                .is_some_and(|active| active.challenge == kind)
            || self
                .waf
                .rule_actions()
                .any(|rule| rule.action == WafAction::Challenge && rule.challenge == Some(kind))
    }
}

/// The challenge types a domain offers, from [`DomainConfig::offered_challenges`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OfferedChallenges(u8);

impl OfferedChallenges {
    #[must_use]
    pub const fn contains(self, kind: ChallengeType) -> bool {
        self.0 & 1 << kind.id() != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DomainMode {
    Proxy(ProxyConfig),
    Static { root_dir: PathBuf },
}

impl DomainMode {
    #[must_use]
    pub fn proxy(backend_url: impl Into<String>) -> Self {
        Self::Proxy(ProxyConfig {
            backend_url: backend_url.into(),
            ..ProxyConfig::default()
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Balancing {
    /// Weighted.
    #[default]
    RoundRobin,
    LeastConnections,
    /// The same client, or IPv6 `/64`, keeps its backend while that backend is up.
    IpHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendConfig {
    pub url: String,
    #[serde(default = "default_backend_weight")]
    pub weight: u32,
    /// Used only while every primary backend is down.
    #[serde(default)]
    pub backup: bool,
}

const fn default_backend_weight() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    /// A single primary backend of weight 1, which `backends` may join.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub backend_url: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub backends: Vec<BackendConfig>,
    pub balancing: Balancing,
    /// Consecutive connect errors, timeouts or `5xx` that take a backend out for
    /// `fail_cooldown_secs`. `0` turns passive checks off.
    pub max_fails: u32,
    pub fail_cooldown_secs: u64,
    /// A periodic `GET` that takes a backend out while it fails. Off without a path.
    pub health_path: Option<String>,
    pub health_interval_secs: u64,
    pub verify_tls: bool,
    /// PEM roots that replace the system store for HTTPS backends.
    pub ca_path: Option<PathBuf>,
    /// Server name sent to HTTPS backends instead of their host.
    pub sni: Option<String>,
    /// Speaks HTTP/2 to HTTPS backends that select it through ALPN.
    pub http2: bool,
    /// Idle HTTP/1.1 connections kept per backend. `0` closes each connection after its request.
    pub keepalive_connections: usize,
    /// Proxy headers such as `X-Forwarded-Port` or `X-Original-URL` that this backend still gets
    /// from clients other than trusted proxies. The rest are removed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pass_client_headers: Vec<String>,
    /// Requests in flight to one backend. More wait up to `connect_timeout_ms` for one to end,
    /// then get `503`. `0` is unlimited.
    pub max_requests_per_backend: u32,
    /// Requests in flight from one client (an IPv4 address or an `ipv6.client_prefix` network) to
    /// this domain's backends. More get `503` at once. `0` is unlimited.
    pub max_requests_per_client: u32,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            backend_url: String::new(),
            backends: Vec::new(),
            balancing: Balancing::default(),
            max_fails: 3,
            fail_cooldown_secs: 10,
            health_path: None,
            health_interval_secs: 10,
            verify_tls: true,
            ca_path: None,
            sni: None,
            http2: true,
            keepalive_connections: crate::proxy::pool::DEFAULT_POOL_MAX_IDLE_PER_ORIGIN,
            pass_client_headers: Vec::new(),
            max_requests_per_backend: 0,
            max_requests_per_client: 256,
        }
    }
}

impl ProxyConfig {
    /// `(url, weight, backup)` of every backend, `backend_url` first.
    pub fn members(&self) -> impl Iterator<Item = (&str, u32, bool)> {
        let single =
            (!self.backend_url.trim().is_empty()).then_some((self.backend_url.as_str(), 1, false));
        single.into_iter().chain(
            self.backends
                .iter()
                .map(|backend| (backend.url.as_str(), backend.weight, backend.backup)),
        )
    }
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TlsCertConfig {
    /// Fields left out follow the global `acme` settings.
    Acme {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auto_renew: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        renew_before_days: Option<u32>,
    },
    Custom {
        cert_path: PathBuf,
        key_path: PathBuf,
        /// Sends both files to workers, over TLS cluster connections only, since the key is
        /// private. Only files directly in `certs/custom/` can be sent.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        sync_to_workers: bool,
    },
}

impl TlsCertConfig {
    /// The file names a panel sends to workers for this domain.
    #[must_use]
    pub fn synced_files(&self) -> Option<[String; 2]> {
        match self {
            Self::Custom {
                sync_to_workers: true,
                ..
            } => self.custom_files(),
            _ => None,
        }
    }

    /// The certificate and key names, where both are files directly in `certs/custom/`.
    #[must_use]
    pub fn custom_files(&self) -> Option<[String; 2]> {
        let Self::Custom {
            cert_path,
            key_path,
            ..
        } = self
        else {
            return None;
        };
        let plain = |path: &PathBuf| {
            let mut components = path.components();
            match (components.next(), components.next()) {
                (Some(std::path::Component::Normal(name)), None) => {
                    name.to_str().map(str::to_owned)
                }
                _ => None,
            }
        };
        Some([plain(cert_path)?, plain(key_path)?])
    }
}

impl Default for TlsCertConfig {
    fn default() -> Self {
        Self::Acme {
            auto_renew: None,
            renew_before_days: None,
        }
    }
}

pub const MAX_RENEW_BEFORE_DAYS: u32 = 365;

/// Let's Encrypt account and renewal settings shared by every domain in `acme` TLS mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AcmeConfig {
    /// Off, a certificate is issued once and renewed only on request. A missing one is still
    /// issued.
    pub auto_renew: bool,
    /// A window the CA suggests through ARI takes precedence.
    pub renew_before_days: u32,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            auto_renew: true,
            renew_before_days: 7,
        }
    }
}

/// What the renewal worker follows for one domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenewalPolicy {
    pub auto_renew: bool,
    pub renew_before_days: u32,
}

impl AcmeConfig {
    /// `None` for a domain that does not take its certificate from ACME.
    #[must_use]
    pub fn policy_for(&self, tls: &TlsCertConfig) -> Option<RenewalPolicy> {
        match tls {
            TlsCertConfig::Acme {
                auto_renew,
                renew_before_days,
            } => Some(RenewalPolicy {
                auto_renew: auto_renew.unwrap_or(self.auto_renew),
                renew_before_days: renew_before_days.unwrap_or(self.renew_before_days),
            }),
            TlsCertConfig::Custom { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainLimits {
    pub max_request_body_size: u64,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    /// Also how long a response may wait for its client to take the next part of it; past that
    /// the connection is closed, or the HTTP/3 stream reset. `0` is unlimited.
    pub write_timeout_ms: u64,
    /// How long one response may take to send, however steadily it moves. `0` is unlimited.
    pub max_response_secs: u64,
    /// A request body must arrive at this average rate once `body_grace_secs` have passed, or it
    /// gets a 408 and the connection is closed. `read_timeout_ms` alone only bounds the gap
    /// between two pieces, which a byte a second never reaches. `0` is unlimited.
    pub body_min_rate_bytes: u64,
    /// Also how long a response may be taken at any pace before `send_min_rate_bytes` applies.
    pub body_grace_secs: u64,
    /// A client must take a response at this average rate, measured over each 30 seconds spent
    /// waiting on it; below it the connection is closed, or the HTTP/3 stream reset. Time spent
    /// waiting on the backend does not count. `0` is unlimited.
    pub send_min_rate_bytes: u64,
    pub max_ws_connections_per_ip: u32,
    pub max_ws_frames_per_sec: u32,
    pub max_ws_frame_size: usize,
    /// Overrides `listeners.http2.max_concurrent_streams` and
    /// `listeners.quic.max_concurrent_bidi_streams` for connections whose SNI names this domain.
    pub max_concurrent_streams: Option<u32>,
}

impl Default for DomainLimits {
    fn default() -> Self {
        Self {
            max_request_body_size: 2 * 1024 * 1024, // 2 MiB
            connect_timeout_ms: 5_000,
            read_timeout_ms: 30_000,
            write_timeout_ms: 30_000,
            max_response_secs: 0,
            body_min_rate_bytes: 512,
            body_grace_secs: 10,
            send_min_rate_bytes: 1024,
            max_ws_connections_per_ip: 15,
            max_ws_frames_per_sec: 60,
            max_ws_frame_size: 64 * 1024,
            max_concurrent_streams: None,
        }
    }
}

/// A minimum rate above this would refuse ordinary uploads and downloads over a slow link.
const MAX_MIN_RATE_BYTES: u64 = 100 * 1024 * 1024;
const MAX_GRACE_SECS: u64 = 3600;

impl DomainLimits {
    pub fn validate(&self, domain: &str) -> Result<(), String> {
        if self.body_min_rate_bytes > MAX_MIN_RATE_BYTES {
            return Err(format!(
                "{domain}: limits.body_min_rate_bytes must be at most {MAX_MIN_RATE_BYTES}, or 0 for unlimited"
            ));
        }
        if self.send_min_rate_bytes > MAX_MIN_RATE_BYTES {
            return Err(format!(
                "{domain}: limits.send_min_rate_bytes must be at most {MAX_MIN_RATE_BYTES}, or 0 for unlimited"
            ));
        }
        if self.body_grace_secs > MAX_GRACE_SECS {
            return Err(format!(
                "{domain}: limits.body_grace_secs must be at most {MAX_GRACE_SECS}"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OptimizationConfig {
    pub cache_enabled: bool,
    pub cache_ttl_secs: u64,
    pub override_cache_control: bool,
    pub cached_extensions: Vec<String>,
    /// Switches all response compression.
    pub gzip_enabled: bool,
    pub gzip_min_bytes: usize,
    /// Cached responses are also kept in these codings for clients that accept them.
    pub brotli_enabled: bool,
    pub zstd_enabled: bool,
    pub cache: super::CacheConfig,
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
            brotli_enabled: true,
            zstd_enabled: true,
            cache: super::CacheConfig::default(),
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

impl WafAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Drop => "drop",
            Self::FullDrop => "full-drop",
            Self::Challenge => "challenge",
        }
    }
}

/// Written as `"full-drop"`, `{ "action": "full-drop", "ban_secs": 86400 }` or
/// `{ "action": "challenge", "challenge": "turnstile" }`. Without `ban_secs`, a `full-drop` bans for
/// the domain's `full_drop_ban_secs`; without `challenge`, a `challenge` serves the domain's
/// `active_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(try_from = "RuleActionRepr", into = "RuleActionRepr")]
pub struct RuleAction {
    pub action: WafAction,
    pub ban_secs: Option<u64>,
    pub challenge: Option<ChallengeType>,
}

impl From<WafAction> for RuleAction {
    fn from(action: WafAction) -> Self {
        Self {
            action,
            ban_secs: None,
            challenge: None,
        }
    }
}

impl RuleAction {
    #[must_use]
    pub const fn challenge(challenge: ChallengeType) -> Self {
        Self {
            action: WafAction::Challenge,
            ban_secs: None,
            challenge: Some(challenge),
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum RuleActionRepr {
    Plain(WafAction),
    Detailed {
        action: WafAction,
        #[serde(skip_serializing_if = "Option::is_none")]
        ban_secs: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        challenge: Option<ChallengeType>,
    },
}

impl TryFrom<RuleActionRepr> for RuleAction {
    type Error = String;

    fn try_from(repr: RuleActionRepr) -> Result<Self, String> {
        match repr {
            RuleActionRepr::Plain(action) => Ok(action.into()),
            RuleActionRepr::Detailed {
                action,
                challenge: Some(_),
                ..
            } if action != WafAction::Challenge => Err(format!(
                "`challenge` names a challenge type, which only the `challenge` action serves, \
                 not `{}`",
                action.as_str()
            )),
            RuleActionRepr::Detailed {
                action,
                ban_secs,
                challenge,
            } => Ok(Self {
                action,
                ban_secs,
                challenge,
            }),
        }
    }
}

impl From<RuleAction> for RuleActionRepr {
    fn from(rule: RuleAction) -> Self {
        if rule.ban_secs.is_none() && rule.challenge.is_none() {
            return Self::Plain(rule.action);
        }
        Self::Detailed {
            action: rule.action,
            ban_secs: rule.ban_secs,
            challenge: rule.challenge,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainWafConfig {
    #[serde(skip_serializing_if = "super::WafMode::is_basic")]
    pub mode: super::WafMode,
    /// Run in order, in `advanced` mode only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub expression_rules: Vec<super::ExpressionRule>,
    pub ip_whitelist: Vec<String>,
    pub ip_blacklist: Vec<String>,
    /// Applies to every malicious set that `malicious_rules` does not name, so `pass` here limits a
    /// domain to the sets it lists.
    pub malicious_ipset_action: RuleAction,
    pub malicious_rules: HashMap<String, RuleAction>,
    pub full_drop_ban_secs: u64,
    pub geoip_rules: HashMap<String, RuleAction>,
    pub geoip_default_action: RuleAction,
    /// Keyed by `AS<n>` or `group:<name>`. Checked after the malicious sets and before GeoIP.
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub asn_rules: HashMap<String, RuleAction>,
    pub anti_bot: AntiBotConfig,
    pub path_filter: PathFilterConfig,
    pub rate_limit: RateLimitConfig,
    #[serde(skip_serializing_if = "ScanProtectionOverride::is_empty")]
    pub scan_protection: ScanProtectionOverride,
    #[serde(skip_serializing_if = "super::UnderAttackOverride::is_empty")]
    pub under_attack: super::UnderAttackOverride,
    /// Set only in the configuration the request path sees while the mode is on for the domain.
    /// Never read from or written to a file.
    #[serde(skip)]
    pub active_under_attack: Option<ActiveUnderAttack>,
    /// Forwards everything without WAF rules, challenges or Under Attack. Bans still apply.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub paused: bool,
    /// What happens to the signatures found for an attack on this domain.
    #[serde(skip_serializing_if = "AutoSignatureConfig::is_default")]
    pub auto_signatures: AutoSignatureConfig,
    /// API paths, their contract, authentication and limits per caller.
    #[serde(skip_serializing_if = "super::ApiConfig::is_default")]
    pub api: super::ApiConfig,
    /// The OWASP CRS subset with anomaly scoring.
    #[serde(skip_serializing_if = "super::CrsConfig::is_default")]
    pub crs: super::CrsConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureMode {
    Off,
    /// Shown in the panel with their expected hit rate, applied only once enabled there.
    #[default]
    Suggest,
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAction {
    #[default]
    Challenge,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AutoSignatureConfig {
    pub mode: SignatureMode,
    pub action: SignatureAction,
}

impl AutoSignatureConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// When the mode turned on for a domain, what turned it on, and what it demands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveUnderAttack {
    pub since: u64,
    pub manual: bool,
    pub challenge: ChallengeType,
}

impl DomainWafConfig {
    pub fn rule_actions(&self) -> impl Iterator<Item = &RuleAction> {
        let bots = &self.anti_bot;
        let rate = &self.rate_limit;
        [
            &self.malicious_ipset_action,
            &self.geoip_default_action,
            &bots.crawlers_action,
            &bots.scanners_action,
            &bots.seo_action,
            &bots.ai_scrapers_action,
            &bots.cli_tools_action,
            &bots.ja4_mismatch_action,
            &self.path_filter.builtin_action,
            &self.path_filter.lfi.action,
            &rate.soft_limit_action,
        ]
        .into_iter()
        .chain(self.malicious_rules.values())
        .chain(self.geoip_rules.values())
        .chain(self.asn_rules.values())
        .chain(
            self.path_filter
                .custom_rules
                .iter()
                .map(|rule| &rule.action),
        )
        .chain(rate.path_rules.iter().map(|rule| &rule.soft_limit_action))
        .chain(bots.custom_user_agents.iter().map(|rule| &rule.action))
        .chain([
            &bots.unverified_crawler_action,
            &self.path_filter.sqli.action,
            &self.path_filter.xss.action,
        ])
    }
}

impl Default for DomainWafConfig {
    fn default() -> Self {
        Self {
            mode: super::WafMode::Basic,
            expression_rules: Vec::new(),
            ip_whitelist: Vec::new(),
            ip_blacklist: Vec::new(),
            malicious_ipset_action: WafAction::FullDrop.into(),
            malicious_rules: HashMap::new(),
            full_drop_ban_secs: 3600,
            geoip_rules: HashMap::new(),
            geoip_default_action: WafAction::Pass.into(),
            asn_rules: HashMap::new(),
            anti_bot: AntiBotConfig::default(),
            path_filter: PathFilterConfig::default(),
            rate_limit: RateLimitConfig::default(),
            scan_protection: ScanProtectionOverride::default(),
            under_attack: super::UnderAttackOverride::default(),
            active_under_attack: None,
            paused: false,
            auto_signatures: AutoSignatureConfig::default(),
            api: super::ApiConfig::default(),
            crs: super::CrsConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AntiBotConfig {
    pub crawlers_action: RuleAction,
    pub scanners_action: RuleAction,
    pub seo_action: RuleAction,
    pub ai_scrapers_action: RuleAction,
    pub cli_tools_action: RuleAction,
    pub ja4_mismatch_action: RuleAction,
    /// Added to the built-in list and to [`DitchConfig::ja4_tool_fingerprints`]. Takes a full JA4 or
    /// just `{b}_{c}`; either way the ALPN and SNI flags of section `a` are not compared.
    pub ja4_tool_fingerprints: Vec<String>,
    /// Checked in order before the built-in categories; the first match decides.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub custom_user_agents: Vec<CustomUserAgentRule>,
    /// For a User-Agent that names a search crawler from an address outside every `bots` IP set.
    /// Only applies once at least one such set is loaded, so that no crawler is refused for want
    /// of a list.
    pub unverified_crawler_action: RuleAction,
    /// Actions for User-Agent categories without a field of their own: `uptime_monitor`,
    /// `other_bot` and every custom category. A category without an entry passes.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub agent_rules: std::collections::BTreeMap<String, RuleAction>,
}

/// The built-in User-Agent categories that [`AntiBotConfig`] gives a field of their own.
pub const AGENT_CATEGORIES_WITH_FIELDS: [&str; 5] =
    ["search_crawler", "seo", "ai_crawler", "malicious", "tool"];

impl AntiBotConfig {
    pub fn validate(&self, scope: &str) -> Result<(), String> {
        for category in self.agent_rules.keys() {
            crate::agents::check_category(category).map_err(|reason| {
                format!("{scope}: anti_bot.agent_rules `{category}`: {reason}")
            })?;
            if AGENT_CATEGORIES_WITH_FIELDS.contains(&category.as_str()) {
                return Err(format!(
                    "{scope}: anti_bot.agent_rules `{category}`: this category has its own action field"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomUserAgentRule {
    pub id: String,
    pub pattern: String,
    #[serde(default)]
    pub match_type: UserAgentMatch,
    pub action: RuleAction,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserAgentMatch {
    /// Case-insensitive substring.
    #[default]
    Contains,
    Exact,
    /// Case-insensitive.
    Regex,
}

impl Default for AntiBotConfig {
    fn default() -> Self {
        Self {
            crawlers_action: WafAction::Pass.into(),
            scanners_action: WafAction::FullDrop.into(),
            seo_action: WafAction::Drop.into(),
            ai_scrapers_action: WafAction::Drop.into(),
            cli_tools_action: WafAction::Challenge.into(),
            ja4_mismatch_action: WafAction::Drop.into(),
            ja4_tool_fingerprints: Vec::new(),
            custom_user_agents: Vec::new(),
            unverified_crawler_action: WafAction::Pass.into(),
            agent_rules: std::collections::BTreeMap::new(),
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
    pub action: RuleAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PathFilterConfig {
    pub builtin_security_filters: bool,
    pub builtin_action: RuleAction,
    pub custom_rules: Vec<CustomPathRule>,
    pub lfi: LfiConfig,
    pub sqli: InjectionConfig,
    pub xss: InjectionConfig,
}

/// The SQL injection and cross-site scripting filters. Off by default: unlike traversal, their
/// patterns can appear in honest input, such as a forum post about SQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InjectionConfig {
    pub enabled: bool,
    pub action: RuleAction,
    pub inspect_path: bool,
    pub inspect_query: bool,
    pub inspect_cookies: bool,
    /// Buffers at most this much of a form body before it is forwarded. `0` leaves bodies alone.
    pub inspect_form_body_bytes: u64,
}

impl Default for InjectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: WafAction::Drop.into(),
            inspect_path: true,
            inspect_query: true,
            inspect_cookies: false,
            inspect_form_body_bytes: 0,
        }
    }
}

impl Default for PathFilterConfig {
    fn default() -> Self {
        Self {
            builtin_security_filters: true,
            builtin_action: WafAction::FullDrop.into(),
            custom_rules: Vec::new(),
            lfi: LfiConfig::default(),
            sqli: InjectionConfig::default(),
            xss: InjectionConfig::default(),
        }
    }
}

/// The largest form body prefix the LFI filter may hold back from the backend.
pub const MAX_LFI_BODY_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LfiConfig {
    pub enabled: bool,
    pub action: RuleAction,
    pub inspect_query: bool,
    /// Buffers at most this much of a form body before it is forwarded. `0` leaves bodies alone.
    pub inspect_form_body_bytes: u64,
    pub inspect_cookies: bool,
    /// Normalized like corpus lines, so `C:\app\secrets.ini` and `/srv/app/.env.prod` both work.
    pub extra_targets: Vec<String>,
}

impl Default for LfiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            action: WafAction::FullDrop.into(),
            inspect_query: true,
            inspect_form_body_bytes: 0,
            inspect_cookies: false,
            extra_targets: Vec::new(),
        }
    }
}

settings_with_override! {
    /// Bans a client that collects too many `404 Not Found` answers, which is what a path scanner
    /// does.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScanProtectionConfig;
    /// A domain's departures from the global `scan_protection`, field by field.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScanProtectionOverride;
    pub fn resolve;
    enabled: bool = true,
    threshold: u64 = 50,
    window_secs: u64 = 60,
    ban_secs: u64 = 3600,
}

impl ScanProtectionConfig {
    pub fn validate(&self, scope: &str) -> Result<(), String> {
        if self.enabled && (self.threshold == 0 || self.window_secs == 0 || self.ban_secs == 0) {
            return Err(format!(
                "{scope}: threshold, window_secs and ban_secs must each be at least 1"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub window_secs: u64,
    pub soft_limit_requests: u64,
    pub soft_limit_action: RuleAction,
    pub hard_limit_requests: u64,
    pub hard_limit_ban_secs: u64,
    pub path_rules: Vec<PathRateLimitRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathRateLimitRule {
    pub id: String,
    pub match_type: PathMatchType,
    pub pattern: String,
    pub window_secs: u64,
    pub soft_limit_requests: u64,
    pub soft_limit_action: RuleAction,
    pub hard_limit_requests: u64,
    pub hard_limit_ban_secs: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_secs: 10,
            soft_limit_requests: 100,
            soft_limit_action: WafAction::Challenge.into(),
            hard_limit_requests: 300,
            hard_limit_ban_secs: 3600,
            path_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ErrorPageConfig {
    EmptyBody,
    DefaultTemplate {
        #[serde(default)]
        show_client_ip: bool,
    },
    /// Relative template paths resolve against `templates/errors/`. Placeholders: `{{status}}`,
    /// `{{reason}}`, `{{description}}`, `{{ray_id}}`, `{{client_ip}}`.
    CustomHtml {
        #[serde(deserialize_with = "deserialize_status_keys")]
        templates: HashMap<u16, PathBuf>,
    },
}

impl Default for ErrorPageConfig {
    fn default() -> Self {
        Self::DefaultTemplate {
            show_client_ip: false,
        }
    }
}

/// A tagged enum buffers its content, which loses `serde_json`'s parsing of numeric map keys.
fn deserialize_status_keys<'de, D>(deserializer: D) -> Result<HashMap<u16, PathBuf>, D::Error>
where
    D: Deserializer<'de>,
{
    HashMap::<String, PathBuf>::deserialize(deserializer)?
        .into_iter()
        .map(|(status, path)| match status.parse() {
            Ok(code) => Ok((code, path)),
            Err(_) => Err(D::Error::custom(format!(
                "invalid HTTP status `{status}` in error page templates"
            ))),
        })
        .collect()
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
    /// Browser signals scored by the server with a light proof of work: most people pass without
    /// any action, a doubtful result gets `managed_fallback`.
    Managed,
}

impl ChallengeType {
    pub const ALL: [Self; 7] = [
        Self::JsPow,
        Self::TotalBasic,
        Self::Math,
        Self::Color,
        Self::Balloons,
        Self::Turnstile,
        Self::Managed,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JsPow => "js_pow",
            Self::TotalBasic => "total_basic",
            Self::Math => "math",
            Self::Color => "color",
            Self::Balloons => "balloons",
            Self::Turnstile => "turnstile",
            Self::Managed => "managed",
        }
    }

    /// Stable across releases, because cookies and salts carry it.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::JsPow => 0,
            Self::TotalBasic => 1,
            Self::Math => 2,
            Self::Color => 3,
            Self::Balloons => 4,
            Self::Turnstile => 5,
            Self::Managed => 6,
        }
    }

    #[must_use]
    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.id() == id)
    }
}

/// Challenge levels from the easiest up, each naming every type it holds. Types on one level clear
/// each other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Vec<ChallengeType>>", into = "Vec<Vec<ChallengeType>>")]
pub struct ChallengeTiers(Vec<Vec<ChallengeType>>);

impl ChallengeTiers {
    #[must_use]
    pub fn rank(&self, kind: ChallengeType) -> usize {
        self.0
            .iter()
            .position(|level| level.contains(&kind))
            .unwrap_or_default()
    }
}

impl Default for ChallengeTiers {
    fn default() -> Self {
        use ChallengeType::{Balloons, Color, JsPow, Managed, Math, TotalBasic, Turnstile};
        Self(vec![
            vec![JsPow],
            vec![Managed, TotalBasic],
            vec![Math, Color],
            vec![Balloons, Turnstile],
        ])
    }
}

/// A type left out would have no rank, so a cookie for it could neither be compared nor trusted.
impl TryFrom<Vec<Vec<ChallengeType>>> for ChallengeTiers {
    type Error = String;

    fn try_from(mut levels: Vec<Vec<ChallengeType>>) -> Result<Self, String> {
        // Tiers written before the managed challenge existed rank it beside the proof of work's
        // next level, as the default does.
        if !levels
            .iter()
            .flatten()
            .any(|kind| *kind == ChallengeType::Managed)
        {
            let at = usize::from(levels.len() > 1);
            if let Some(level) = levels.get_mut(at) {
                level.insert(0, ChallengeType::Managed);
            }
        }
        if levels.iter().any(Vec::is_empty) {
            return Err("a challenge tier must name at least one type".to_string());
        }
        for kind in ChallengeType::ALL {
            let listed = levels
                .iter()
                .flatten()
                .filter(|listed| **listed == kind)
                .count();
            if listed != 1 {
                return Err(format!(
                    "challenge tiers must name `{}` exactly once, not {listed} times",
                    kind.as_str()
                ));
            }
        }
        Ok(Self(levels))
    }
}

impl From<ChallengeTiers> for Vec<Vec<ChallengeType>> {
    fn from(tiers: ChallengeTiers) -> Self {
        tiers.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChallengeConfig {
    /// Served by every `challenge` action that names no type.
    pub active_type: ChallengeType,
    /// Requires a JS proof-of-work before a Captcha page is served. Ignored for `js_pow`.
    pub pow_first_tier: bool,
    pub tiers: ChallengeTiers,
    /// Refuses a clearance on the transport it was not earned on, as before HTTP/3 upgrades were
    /// allowed to keep one.
    pub clearance_strict_transport: bool,
    pub clearance_cookie_ttl_secs: u64,
    pub pow_difficulty_zeros: u8,
    pub min_solve_time_ms: u64,
    pub turnstile_site_key: Option<String>,
    pub turnstile_secret_key: Option<String>,
    /// Of this domain's challenge and error pages; `None` follows the global `page_language`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_language: Option<String>,
    /// The interactive challenge a doubtful managed check falls back to.
    pub managed_fallback: ChallengeType,
}

impl ChallengeConfig {
    #[must_use]
    pub fn satisfies(&self, solved: ChallengeType, demanded: ChallengeType) -> bool {
        self.tiers.rank(solved) >= self.tiers.rank(demanded)
    }

    /// Returns the site key and the secret key, each of which is useless without the other.
    #[must_use]
    pub fn usable_turnstile_keys<'a>(&'a self) -> Option<(&'a str, &'a str)> {
        let usable = |key: &'a Option<String>| key.as_deref().filter(|key| !key.trim().is_empty());
        Some((
            usable(&self.turnstile_site_key)?,
            usable(&self.turnstile_secret_key)?,
        ))
    }
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            active_type: ChallengeType::JsPow,
            pow_first_tier: false,
            tiers: ChallengeTiers::default(),
            clearance_strict_transport: false,
            clearance_cookie_ttl_secs: 1800,
            pow_difficulty_zeros: 4,
            min_solve_time_ms: 400,
            turnstile_site_key: None,
            turnstile_secret_key: None,
            page_language: None,
            managed_fallback: ChallengeType::Balloons,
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
    /// Falls back to `database_config_url`.
    pub postgres_url: Option<String>,
    /// `0` keeps rows forever.
    pub overall_retention_hours: u32,
    /// `0` keeps rows forever.
    pub full_retention_hours: u32,
    /// Bounds the event queue, and the log rows held while waiting for the database in all.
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
    pub appearance: super::PanelAppearance,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub api_tokens: Vec<super::ApiTokenConfig>,
    pub backups: super::BackupScheduleConfig,
    /// Any passkey makes a password sign-in need a second factor, as TOTP does.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<super::PasskeyConfig>,
    /// Addresses or CIDRs that may connect to the panel; empty lets anyone. Loopback always may,
    /// so an SSH tunnel still reaches a panel this shuts out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_networks: Vec<String>,
    /// HTTP/3 on UDP at the panel's port, announced with `Alt-Svc`. Only for a TLS panel. A node
    /// setting that needs a restart.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub http3: bool,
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
            appearance: super::PanelAppearance::default(),
            api_tokens: Vec::new(),
            backups: super::BackupScheduleConfig::default(),
            passkeys: Vec::new(),
            allowed_networks: Vec::new(),
            http3: false,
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
    pub peer_scopes: std::collections::BTreeMap<String, Vec<super::SyncScope>>,
    /// On a receiving node, the scopes it takes from a push. A `--waf-only` node without it takes
    /// everything; an `--all` node accepts pushes only with it set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept: Option<Vec<super::SyncScope>>,
    /// Config paths always taken from this node, such as `domains.*.mode.backends`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub local_paths: Vec<String>,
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
    pub limits: Option<super::XdpLimitsConfig>,
    /// This node's departures from `limits`. A node setting, never pushed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_limits: Option<super::XdpLimitsOverride>,
    pub synproxy: super::SynProxyConfig,
    pub quic: super::XdpQuicConfig,
    pub under_attack: super::XdpUnderAttackConfig,
    /// With this or `protocols` set, L7 owns the firewall maps and overwrites what
    /// `ditchddos-xdp firewall` wrote; without both, the CLI keeps them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<super::FirewallConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocols: Option<super::ProtocolsConfig>,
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
    pub fn effective_limits(&self) -> Option<super::XdpLimitsConfig> {
        super::effective_limits(self.limits.as_ref(), self.node_limits.as_ref())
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
            synproxy: super::SynProxyConfig::default(),
            quic: super::XdpQuicConfig::default(),
            under_attack: super::XdpUnderAttackConfig::default(),
            firewall: None,
            protocols: None,
            internal_interfaces: default_internal_interfaces(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_protection_override_replaces_only_the_fields_it_sets() {
        fn copy<T: Copy>(value: T) -> (T, T) {
            (value, value)
        }
        let global = ScanProtectionConfig {
            threshold: 7,
            ..ScanProtectionConfig::default()
        };
        let domain: ScanProtectionOverride =
            serde_json::from_str(r#"{ "enabled": false, "ban_secs": 5 }"#).expect("json");

        let (resolved, _) = copy(domain.resolve(&global));
        let _ = copy(domain);

        assert_eq!(
            resolved,
            ScanProtectionConfig {
                enabled: false,
                threshold: 7,
                window_secs: 60,
                ban_secs: 5,
            }
        );
        assert!(!domain.is_empty());
        assert!(ScanProtectionOverride::default().is_empty());
        assert_eq!(
            serde_json::to_string(&domain).expect("json"),
            r#"{"enabled":false,"ban_secs":5}"#
        );
        assert_eq!(
            serde_json::to_string(&ScanProtectionConfig::default()).expect("json"),
            r#"{"enabled":true,"threshold":50,"window_secs":60,"ban_secs":3600}"#
        );
        assert!(serde_json::from_str::<ScanProtectionOverride>(r#"{ "treshold": 1 }"#).is_err());
        assert!(serde_json::from_str::<ScanProtectionConfig>(r#"{ "treshold": 1 }"#).is_err());
    }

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

    fn parse_rule(json: &str) -> Result<RuleAction, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn rule_actions_parse_from_either_form() {
        assert_eq!(
            parse_rule(r#""full-drop""#).expect("plain"),
            RuleAction::from(WafAction::FullDrop)
        );
        assert_eq!(
            parse_rule(r#"{ "action": "full-drop", "ban_secs": 86400 }"#).expect("detailed"),
            RuleAction {
                action: WafAction::FullDrop,
                ban_secs: Some(86_400),
                challenge: None,
            }
        );
        assert_eq!(
            parse_rule(r#"{ "action": "drop" }"#).expect("no duration"),
            RuleAction::from(WafAction::Drop)
        );
    }

    #[test]
    fn rule_actions_reject_typos_instead_of_dropping_a_ban_duration() {
        for json in [
            r#""ful-drop""#,
            r#"{ "action": "full-drop", "ban_sec": 60 }"#,
            r#"{ "ban_secs": 60 }"#,
            r#"{ "action": "full-drop", "ban_secs": -1 }"#,
        ] {
            assert!(parse_rule(json).is_err(), "{json}");
        }
    }

    #[test]
    fn a_challenge_action_may_name_its_type_and_no_other_action_may() {
        assert_eq!(
            parse_rule(r#"{ "action": "challenge", "challenge": "turnstile" }"#).expect("named"),
            RuleAction::challenge(ChallengeType::Turnstile)
        );
        let err = parse_rule(r#"{ "action": "drop", "challenge": "math" }"#).expect_err("drop");
        assert!(
            err.to_string().contains("only the `challenge` action"),
            "{err}"
        );
        assert!(parse_rule(r#"{ "action": "challenge", "challenge": "sudoku" }"#).is_err());

        let named = RuleAction::challenge(ChallengeType::Balloons);
        let saved = serde_json::to_string(&named).expect("serialize");
        assert_eq!(saved, r#"{"action":"challenge","challenge":"balloons"}"#);
        assert_eq!(parse_rule(&saved).expect("round trip"), named);
    }

    #[test]
    fn tiers_rank_types_and_must_name_each_exactly_once() {
        let challenge = ChallengeConfig::default();
        assert!(challenge.satisfies(ChallengeType::Color, ChallengeType::Math));
        assert!(challenge.satisfies(ChallengeType::Turnstile, ChallengeType::JsPow));
        assert!(!challenge.satisfies(ChallengeType::Math, ChallengeType::Balloons));
        assert!(!challenge.satisfies(ChallengeType::JsPow, ChallengeType::TotalBasic));

        let reordered: ChallengeConfig = serde_json::from_str(
            r#"{ "tiers": [["total_basic", "js_pow"], ["turnstile"], ["math", "color", "balloons"]] }"#,
        )
        .expect("reordered");
        assert!(reordered.satisfies(ChallengeType::Balloons, ChallengeType::Turnstile));
        assert!(reordered.satisfies(ChallengeType::JsPow, ChallengeType::TotalBasic));
        assert!(!reordered.satisfies(ChallengeType::Turnstile, ChallengeType::Math));
        assert!(
            reordered.satisfies(ChallengeType::Managed, ChallengeType::Turnstile),
            "tiers from before the managed challenge rank it on their second level"
        );

        for broken in [
            r#"{ "tiers": [["js_pow"], ["total_basic"], ["math", "color"], ["balloons"]] }"#,
            r#"{ "tiers": [["js_pow", "js_pow"], ["total_basic", "math", "color", "balloons", "turnstile"]] }"#,
            r#"{ "tiers": [[], ["js_pow", "total_basic", "math", "color", "balloons", "turnstile"]] }"#,
        ] {
            assert!(
                serde_json::from_str::<ChallengeConfig>(broken).is_err(),
                "{broken}"
            );
        }
    }

    #[test]
    fn challenge_type_ids_are_stable_and_round_trip() {
        let ids: Vec<u8> = ChallengeType::ALL.iter().map(|kind| kind.id()).collect();
        assert_eq!(ids, [0, 1, 2, 3, 4, 5, 6]);
        for kind in ChallengeType::ALL {
            assert_eq!(ChallengeType::from_id(kind.id()), Some(kind));
            assert_eq!(
                serde_json::to_string(&kind).expect("json"),
                format!("\"{}\"", kind.as_str())
            );
        }
        assert_eq!(ChallengeType::from_id(7), None);
    }

    #[test]
    fn a_domain_offers_its_active_type_and_every_type_a_rule_names() {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
            "challenge": { "active_type": "math" },
            "waf": {
                "geoip_rules": { "DE": { "action": "challenge", "challenge": "turnstile" } },
                "rate_limit": { "soft_limit_action": { "action": "challenge", "challenge": "balloons" } },
            },
        }))
        .expect("domain");

        for offered in [
            ChallengeType::Math,
            ChallengeType::Turnstile,
            ChallengeType::Balloons,
        ] {
            assert!(domain.offers_challenge(offered), "{offered:?}");
        }
        assert!(!domain.offers_challenge(ChallengeType::JsPow));
        domain.waf.geoip_rules.clear();
        assert!(!domain.offers_challenge(ChallengeType::Turnstile));
    }

    #[test]
    fn the_offered_set_agrees_with_asking_for_each_type() {
        let domain = |challenge: serde_json::Value, waf: serde_json::Value| -> DomainConfig {
            serde_json::from_value(serde_json::json!({
                "domain": "example.com",
                "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
                "challenge": challenge,
                "waf": waf,
            }))
            .expect("domain")
        };
        let mut domains = vec![
            domain(serde_json::json!({}), serde_json::json!({})),
            domain(
                serde_json::json!({ "active_type": "math" }),
                serde_json::json!({
                    "geoip_rules": { "DE": { "action": "challenge", "challenge": "turnstile" } },
                    "asn_rules": { "AS64500": { "action": "challenge", "challenge": "color" } },
                }),
            ),
            domain(
                serde_json::json!({ "active_type": "managed", "managed_fallback": "balloons" }),
                serde_json::json!({}),
            ),
            domain(
                serde_json::json!({ "active_type": "turnstile", "managed_fallback": "math" }),
                serde_json::json!({
                    "rate_limit": { "soft_limit_action": { "action": "challenge", "challenge": "managed" } },
                }),
            ),
        ];
        let mut attacked = domains[1].clone();
        attacked.waf.active_under_attack = Some(ActiveUnderAttack {
            since: 1,
            manual: true,
            challenge: ChallengeType::JsPow,
        });
        domains.push(attacked);

        for domain in &domains {
            let offered = domain.offered_challenges();
            for kind in ChallengeType::ALL {
                assert_eq!(offered.contains(kind), domain.offers_challenge(kind), "{kind:?}");
            }
        }
    }

    #[test]
    fn rule_actions_keep_the_short_form_when_saved_without_a_duration() {
        let plain = RuleAction::from(WafAction::Challenge);
        let detailed = RuleAction {
            action: WafAction::FullDrop,
            ban_secs: Some(60),
            challenge: None,
        };

        assert_eq!(
            serde_json::to_string(&plain).expect("plain"),
            r#""challenge""#
        );
        let saved = serde_json::to_string(&detailed).expect("detailed");
        assert_eq!(parse_rule(&saved).expect("round trip"), detailed);
    }

    #[test]
    fn existing_waf_configs_still_parse_and_keep_their_meaning() {
        let waf: DomainWafConfig = serde_json::from_str(
            r#"{
                "malicious_ipset_action": "drop",
                "geoip_rules": { "PL": "pass", "DK": "full-drop" },
                "geoip_default_action": "challenge",
                "anti_bot": { "scanners_action": "drop" },
                "path_filter": {
                    "builtin_action": "drop",
                    "custom_rules": [{
                        "id": "a", "match_type": "prefix", "pattern": "/a/*", "action": "drop"
                    }]
                }
            }"#,
        )
        .expect("config written before rule durations existed");

        assert_eq!(waf.malicious_ipset_action, WafAction::Drop.into());
        assert!(waf.malicious_rules.is_empty());
        assert_eq!(waf.geoip_rules["DK"], WafAction::FullDrop.into());
        assert_eq!(
            waf.path_filter.custom_rules[0].action,
            WafAction::Drop.into()
        );
    }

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
        let panel_tail = r#"session_ttl_secs: 43200, host: None, tls: None, appearance: PanelAppearance { theme: Dark, accent: Orange, language: None }, api_tokens: 0, backups: BackupScheduleConfig { every_hours: 0, keep: 14, include_sets: true, include_templates: true }, passkeys: 0, allowed_networks: [], http3: false }"#;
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
    fn waf_action_names_match_their_config_spelling() {
        for action in [
            WafAction::Pass,
            WafAction::Drop,
            WafAction::FullDrop,
            WafAction::Challenge,
        ] {
            assert_eq!(
                serde_json::to_string(&action).expect("json"),
                format!("\"{}\"", action.as_str())
            );
        }
    }

    #[test]
    fn a_domain_overrides_the_global_renewal_settings_field_by_field() {
        let acme = AcmeConfig {
            auto_renew: false,
            renew_before_days: 10,
        };
        let parse = |json: serde_json::Value| -> TlsCertConfig {
            serde_json::from_value(json).expect("tls")
        };

        let legacy = parse(serde_json::json!({ "mode": "acme" }));
        assert_eq!(legacy, TlsCertConfig::default());
        assert_eq!(
            serde_json::to_value(&legacy).expect("json"),
            serde_json::json!({ "mode": "acme" })
        );
        assert_eq!(
            acme.policy_for(&legacy),
            Some(RenewalPolicy {
                auto_renew: false,
                renew_before_days: 10
            })
        );

        let own = parse(serde_json::json!({ "mode": "acme", "auto_renew": true }));
        assert_eq!(
            acme.policy_for(&own),
            Some(RenewalPolicy {
                auto_renew: true,
                renew_before_days: 10
            })
        );
        let custom = parse(serde_json::json!({
            "mode": "custom", "cert_path": "a.pem", "key_path": "a.key"
        }));
        assert_eq!(acme.policy_for(&custom), None);

        let config: DitchConfig = serde_json::from_str("{}").expect("empty");
        assert_eq!(config.acme, AcmeConfig::default());
        assert!(config.acme.auto_renew);
        assert_eq!(config.acme.renew_before_days, 7);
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

    fn parse_error_pages(json: &str) -> Result<ErrorPageConfig, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn every_error_page_mode_parses_from_json() {
        assert_eq!(
            parse_error_pages(r#"{ "mode": "empty_body" }"#).expect("empty_body"),
            ErrorPageConfig::EmptyBody
        );
        assert_eq!(
            parse_error_pages(r#"{ "mode": "default_template" }"#).expect("default_template"),
            ErrorPageConfig::default()
        );
        assert_eq!(
            parse_error_pages(r#"{ "mode": "default_template", "show_client_ip": true }"#)
                .expect("default_template with the IP"),
            ErrorPageConfig::DefaultTemplate {
                show_client_ip: true
            }
        );
        assert_eq!(
            parse_error_pages(
                r#"{ "mode": "custom_html", "templates": { "403": "a.html", "429": "b/c.html" } }"#
            )
            .expect("custom_html"),
            ErrorPageConfig::CustomHtml {
                templates: HashMap::from([
                    (403, PathBuf::from("a.html")),
                    (429, PathBuf::from("b/c.html")),
                ])
            }
        );
    }

    #[test]
    fn error_page_modes_survive_a_config_save_and_load() {
        for error_pages in [
            ErrorPageConfig::EmptyBody,
            ErrorPageConfig::DefaultTemplate {
                show_client_ip: true,
            },
            ErrorPageConfig::CustomHtml {
                templates: HashMap::from([(502, PathBuf::from("502.html"))]),
            },
        ] {
            let saved = serde_json::to_string(&error_pages).expect("serialize");

            assert_eq!(parse_error_pages(&saved).expect(&saved), error_pages);
        }
    }

    #[test]
    fn error_pages_with_a_bad_status_or_mode_are_rejected() {
        let bad_key = parse_error_pages(r#"{ "mode": "custom_html", "templates": { "x": "a" } }"#)
            .expect_err("non-numeric status");
        assert!(bad_key.to_string().contains("invalid HTTP status `x`"));

        assert!(parse_error_pages(r#"{ "mode": "custom_html" }"#).is_err());
        assert!(parse_error_pages(r#"{ "mode": "nope" }"#).is_err());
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
