use super::*;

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
    /// Checked after the WAF, before the cache and the backend.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<RedirectRule>,
    #[serde(default, skip_serializing_if = "WaitingRoomConfig::is_default")]
    pub waiting_room: WaitingRoomConfig,
    #[serde(default, skip_serializing_if = "crate::config::GrpcConfig::is_default")]
    pub grpc: crate::config::GrpcConfig,
    /// Requests with the answer they must get. Saving the domain in the panel runs them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_tests: Vec<crate::config::RuleTestCase>,
    /// Who may reach the domain at all.
    #[serde(
        default,
        skip_serializing_if = "crate::config::AccessConfig::is_default"
    )]
    pub access: crate::config::AccessConfig,
}

pub const MAX_REDIRECTS: usize = 256;

/// `to` may hold `$1` to `$9` from a regex, and `{host}`, `{path}`, `{query}` and `{request_uri}`
/// (the path and query) of the request. A prefix rule appends what follows the prefix: `/old` to
/// `/new` sends `/old/a` to `/new/a`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectRule {
    pub from: String,
    #[serde(default, skip_serializing_if = "RouteMatch::is_prefix")]
    pub match_type: RouteMatch,
    pub to: String,
    /// `301`, `302`, `303`, `307` or `308`.
    #[serde(default = "default_redirect_status")]
    pub status: u16,
    /// Appends the request's query to a `to` that has none.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub keep_query: bool,
}

const fn default_redirect_status() -> u16 {
    301
}

const fn default_true() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_true(value: &bool) -> bool {
    *value
}

/// Lets a set number of visitors in at once and queues the rest on a page that asks again until
/// a place frees up. Counted on each node apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WaitingRoomConfig {
    pub enabled: bool,
    /// Visitors inside at once on one node.
    pub max_active: u32,
    /// A visitor stays inside this long after their last request.
    pub session_secs: u64,
    /// How often the queue page asks again.
    pub refresh_secs: u32,
    /// Path prefixes that never wait, such as health checks, webhooks or an API.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exempt_paths: Vec<String>,
}

impl Default for WaitingRoomConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_active: 500,
            session_secs: 300,
            refresh_secs: 15,
            exempt_paths: Vec::new(),
        }
    }
}

impl WaitingRoomConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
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
    /// Paths served by backends of their own, as nginx `location` blocks with `proxy_pass` do.
    /// A request no route matches goes to `backend_url` and `backends`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<ProxyRoute>,
}

pub const MAX_PROXY_ROUTES: usize = 64;

/// Exact paths first, then regexes in order, then the longest prefix, as nginx picks a `location`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRoute {
    /// A prefix such as `/api` covers `/api` and everything under `/api/`, an exact path only
    /// itself, and a regex any path it matches. Compared with case, against the normalized path.
    pub path: String,
    #[serde(default, skip_serializing_if = "RouteMatch::is_prefix")]
    pub match_type: RouteMatch,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub backend_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backends: Vec<BackendConfig>,
    /// The domain's balancing when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balancing: Option<Balancing>,
    /// The domain's health check path when left out; an empty string turns checks off here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_path: Option<String>,
    /// Takes a prefix off before forwarding: `/api/users` reaches the backend as `/users`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strip_prefix: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMatch {
    #[default]
    Prefix,
    Exact,
    Regex,
}

impl RouteMatch {
    #[must_use]
    pub fn is_prefix(&self) -> bool {
        *self == Self::Prefix
    }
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
            routes: Vec::new(),
        }
    }
}

impl ProxyConfig {
    /// The settings a route's backends use: the domain's, with the route's backends and overrides.
    #[must_use]
    pub fn for_route(&self, route: &ProxyRoute) -> Self {
        Self {
            backend_url: route.backend_url.clone(),
            backends: route.backends.clone(),
            balancing: route.balancing.unwrap_or(self.balancing),
            health_path: match &route.health_path {
                Some(path) if path.trim().is_empty() => None,
                Some(path) => Some(path.clone()),
                None => self.health_path.clone(),
            },
            routes: Vec::new(),
            ..self.clone()
        }
    }

    /// The settings of the backends no route claims.
    #[must_use]
    pub fn without_routes(&self) -> Self {
        Self {
            routes: Vec::new(),
            ..self.clone()
        }
    }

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
    /// No certificate yet: the domain answers over plain HTTP, and a TLS handshake for it fails
    /// until a certificate is uploaded or ACME is switched on.
    #[serde(rename = "none")]
    NoCertificate,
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
            TlsCertConfig::Custom { .. } | TlsCertConfig::NoCertificate => None,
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
    pub cache: crate::config::CacheConfig,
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
            cache: crate::config::CacheConfig::default(),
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
