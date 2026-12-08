use super::*;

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
    /// Offers the hybrid X25519MLKEM768 key exchange on every TLS connection of the node, so
    /// traffic recorded now stays unreadable to a future quantum computer. Read at start.
    pub post_quantum: bool,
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
            post_quantum: true,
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
