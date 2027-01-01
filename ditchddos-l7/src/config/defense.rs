//! What a node measures of its link and does about attacks no filter on the node can stop.

use ip_network::IpNetwork;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// RFC 7999: drop everything to this prefix.
pub const BLACKHOLE_COMMUNITY: &str = "65535:666";
/// RFC 6666.
const DISCARD_NEXT_HOP_V6: Ipv6Addr = Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 1);

const MAX_PEERS: usize = 8;
const MAX_HTTP: usize = 8;
const MAX_NETWORKS: usize = 256;
const MAX_COMMUNITIES: usize = 32;
const MAX_HEADERS: usize = 16;
const MAX_TEMPLATE_BYTES: usize = 8192;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DefenseConfig {
    /// This node's own link.
    #[serde(skip_serializing_if = "is_default")]
    pub link: LinkConfig,
    #[serde(skip_serializing_if = "is_default")]
    pub carpet: CarpetConfig,
    #[serde(skip_serializing_if = "is_default")]
    pub escalation: EscalationConfig,
    /// This node's own routers and providers.
    #[serde(skip_serializing_if = "is_default")]
    pub upstream: UpstreamConfig,
    #[serde(skip_serializing_if = "is_default")]
    pub shared_bans: SharedBansConfig,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

impl DefenseConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        is_default(self)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.link.validate()?;
        self.carpet.validate()?;
        self.escalation.validate()?;
        self.upstream.validate()?;
        self.shared_bans.validate()
    }
}

/// `observe` decides and records without acting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseMode {
    Off,
    #[default]
    Observe,
    Enforce,
}

fn in_range<T: PartialOrd + std::fmt::Display>(
    name: &str,
    value: T,
    low: T,
    high: T,
) -> Result<(), String> {
    if value < low || value > high {
        return Err(format!("{name} is between {low} and {high}"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LinkConfig {
    pub enabled: bool,
    /// Empty measures every physical interface.
    pub interfaces: Vec<String>,
    /// What the provider sells, which is often less than the port's speed. `None` takes the speed
    /// the driver reports, which a virtual machine's often does not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity_mbps: Option<u64>,
    /// The packets a second the machine or provider can take. `None` alarms on bits only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity_pps: Option<u64>,
    pub alarm_percent: u8,
    /// From here on only the provider can help.
    pub saturated_percent: u8,
    pub alarm_after_secs: u32,
    pub clear_after_secs: u32,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interfaces: Vec::new(),
            capacity_mbps: None,
            capacity_pps: None,
            alarm_percent: 70,
            saturated_percent: 95,
            alarm_after_secs: 5,
            clear_after_secs: 60,
        }
    }
}

impl LinkConfig {
    fn validate(&self) -> Result<(), String> {
        if self.interfaces.len() > 32
            || self.interfaces.iter().any(|name| {
                name.is_empty()
                    || name.len() > 15
                    || name == "."
                    || name == ".."
                    || name.contains(|c: char| c == '/' || c.is_whitespace() || c.is_control())
            })
        {
            return Err(
                "defense.link.interfaces holds up to 32 interface names, such as eth0".to_string(),
            );
        }
        if self
            .capacity_mbps
            .is_some_and(|mbps| mbps == 0 || mbps > 10_000_000)
        {
            return Err("defense.link.capacity_mbps is between 1 and 10000000".to_string());
        }
        if self.capacity_pps.is_some_and(|pps| pps == 0) {
            return Err("defense.link.capacity_pps is at least 1, or left out".to_string());
        }
        in_range("defense.link.alarm_percent", self.alarm_percent, 1, 100)?;
        in_range(
            "defense.link.saturated_percent",
            self.saturated_percent,
            1,
            100,
        )?;
        if self.saturated_percent < self.alarm_percent {
            return Err(
                "defense.link.saturated_percent must not be below alarm_percent".to_string(),
            );
        }
        in_range(
            "defense.link.alarm_after_secs",
            self.alarm_after_secs,
            1,
            600,
        )?;
        in_range(
            "defense.link.clear_after_secs",
            self.clear_after_secs,
            1,
            86_400,
        )
    }
}

/// An attack spread over a whole network, where no single address stands out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CarpetConfig {
    /// Has XDP count what arrives for each destination address, which also names the targets of
    /// the link's traffic. It costs a map lookup per packet.
    pub enabled: bool,
    pub v4_prefix: u8,
    pub v6_prefix: u8,
    /// A network below both is never an attack.
    pub min_mbps: u64,
    pub min_pps: u64,
    /// Over the network's own usual traffic.
    pub baseline_multiplier: u32,
    /// Fewer addresses under fire than this are an ordinary attack.
    pub min_addresses: u32,
    /// Above this share for one address, the attack is on that address.
    pub max_address_percent: u8,
}

impl Default for CarpetConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            v4_prefix: 24,
            v6_prefix: 48,
            min_mbps: 100,
            min_pps: 50_000,
            baseline_multiplier: 4,
            min_addresses: 8,
            max_address_percent: 50,
        }
    }
}

impl CarpetConfig {
    fn validate(&self) -> Result<(), String> {
        in_range("defense.carpet.v4_prefix", self.v4_prefix, 16, 30)?;
        in_range("defense.carpet.v6_prefix", self.v6_prefix, 32, 124)?;
        in_range("defense.carpet.min_mbps", self.min_mbps, 1, 10_000_000)?;
        in_range("defense.carpet.min_pps", self.min_pps, 1, 10_000_000_000)?;
        in_range(
            "defense.carpet.baseline_multiplier",
            self.baseline_multiplier,
            1,
            1000,
        )?;
        in_range("defense.carpet.min_addresses", self.min_addresses, 2, 4096)?;
        in_range(
            "defense.carpet.max_address_percent",
            self.max_address_percent,
            5,
            100,
        )
    }
}

/// How far the node may go by itself, in this order.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    #[default]
    Observe,
    Limit,
    Challenge,
    Ban,
    /// The provider is asked to drop the traffic, as `defense.upstream` allows.
    Upstream,
}

impl Step {
    pub const ALL: [Self; 5] = [
        Self::Observe,
        Self::Limit,
        Self::Challenge,
        Self::Ban,
        Self::Upstream,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Limit => "limit",
            Self::Challenge => "challenge",
            Self::Ban => "ban",
            Self::Upstream => "upstream",
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Observe => Self::Limit,
            Self::Limit => Self::Challenge,
            Self::Challenge => Self::Ban,
            Self::Ban | Self::Upstream => Self::Upstream,
        }
    }

    #[must_use]
    pub const fn previous(self) -> Self {
        match self {
            Self::Observe | Self::Limit => Self::Observe,
            Self::Challenge => Self::Limit,
            Self::Ban => Self::Challenge,
            Self::Upstream => Self::Ban,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EscalationConfig {
    /// While enforced, automatic Under Attack mode waits for the `challenge` step.
    pub mode: DefenseMode,
    pub max_step: Step,
    /// How long an attack must keep getting through before the next step.
    pub step_up_after_secs: u32,
    /// How long it must be calm before one step back.
    pub step_down_after_secs: u32,
}

impl Default for EscalationConfig {
    fn default() -> Self {
        Self {
            mode: DefenseMode::Observe,
            max_step: Step::Upstream,
            step_up_after_secs: 30,
            step_down_after_secs: 300,
        }
    }
}

impl EscalationConfig {
    fn validate(&self) -> Result<(), String> {
        in_range(
            "defense.escalation.step_up_after_secs",
            self.step_up_after_secs,
            5,
            3600,
        )?;
        in_range(
            "defense.escalation.step_down_after_secs",
            self.step_down_after_secs,
            10,
            86_400,
        )
    }
}

/// `suggest` waits for an operator to approve each request to the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamMode {
    #[default]
    Off,
    Suggest,
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamMethod {
    /// The provider's routers drop only what matches the attack.
    Flowspec,
    /// A request to a provider's API, or one that moves DNS to another node.
    Http,
    /// The provider drops everything to the address, which saves the rest of the link.
    Blackhole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamConfig {
    pub mode: UpstreamMode,
    /// The networks this node may ask to have filtered. Nothing outside them is ever announced.
    pub own_networks: Vec<String>,
    /// Never announced, nor any network that covers one of them.
    pub never: Vec<String>,
    /// What to try, in this order; the next one when the link stays saturated.
    pub methods: Vec<UpstreamMethod>,
    pub next_method_after_secs: u32,
    pub max_active: u32,
    /// Nobody can measure what the provider drops, so a request ends by itself and comes back
    /// only if the attack does, then for twice as long.
    pub ttl_secs: u64,
    pub max_ttl_secs: u64,
    /// What a FlowSpec rule leaves of traffic that may also be wanted, such as plain UDP. `0` drops
    /// it. Reflected floods and fragments are always dropped.
    pub flowspec_rate_mbps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bgp: Option<BgpConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub http: Vec<HttpMitigationConfig>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            mode: UpstreamMode::Off,
            own_networks: Vec::new(),
            never: Vec::new(),
            methods: vec![UpstreamMethod::Flowspec, UpstreamMethod::Http],
            next_method_after_secs: 60,
            max_active: 16,
            ttl_secs: 600,
            max_ttl_secs: 4 * 3600,
            flowspec_rate_mbps: 10,
            bgp: None,
            http: Vec::new(),
        }
    }
}

/// Documentation and private ranges are as good as any here: a lab has nothing else.
fn parse_networks(name: &str, raw: &[String]) -> Result<Vec<IpNetwork>, String> {
    if raw.len() > MAX_NETWORKS {
        return Err(format!("{name} holds at most {MAX_NETWORKS} networks"));
    }
    raw.iter()
        .map(|raw| {
            crate::ipset::parse_cidr_entry(raw.trim())
                .ok_or_else(|| format!("{name}: `{raw}` is not a network such as 192.0.2.0/24"))
        })
        .collect()
}

impl UpstreamConfig {
    #[must_use]
    pub fn own(&self) -> Vec<IpNetwork> {
        parse_networks("", &self.own_networks).unwrap_or_default()
    }

    #[must_use]
    pub fn untouchable(&self) -> Vec<IpNetwork> {
        parse_networks("", &self.never).unwrap_or_default()
    }

    fn validate(&self) -> Result<(), String> {
        let own = parse_networks("defense.upstream.own_networks", &self.own_networks)?;
        parse_networks("defense.upstream.never", &self.never)?;
        for network in &own {
            let shortest = if network.is_ipv4() { 8 } else { 19 };
            if network.netmask() < shortest {
                return Err(format!(
                    "defense.upstream.own_networks: `{network}` is too broad to be your own"
                ));
            }
        }
        if self.mode != UpstreamMode::Off {
            if own.is_empty() {
                return Err(
                    "defense.upstream needs own_networks: the addresses it may act on".to_string(),
                );
            }
            if self.methods.is_empty() {
                return Err("defense.upstream.methods must name at least one method".to_string());
            }
            if self.bgp.is_none() && self.http.is_empty() {
                return Err("defense.upstream needs a BGP peer or an HTTP request".to_string());
            }
        }
        if self.methods.iter().collect::<BTreeSet<_>>().len() != self.methods.len() {
            return Err("defense.upstream.methods names a method twice".to_string());
        }
        in_range(
            "defense.upstream.next_method_after_secs",
            self.next_method_after_secs,
            10,
            3600,
        )?;
        in_range("defense.upstream.max_active", self.max_active, 1, 1000)?;
        in_range("defense.upstream.ttl_secs", self.ttl_secs, 60, 86_400)?;
        in_range(
            "defense.upstream.max_ttl_secs",
            self.max_ttl_secs,
            self.ttl_secs,
            7 * 86_400,
        )?;
        in_range(
            "defense.upstream.flowspec_rate_mbps",
            self.flowspec_rate_mbps,
            0,
            1_000_000,
        )?;
        if let Some(bgp) = &self.bgp {
            bgp.validate()?;
        }
        if self.http.len() > MAX_HTTP {
            return Err(format!(
                "defense.upstream.http holds at most {MAX_HTTP} requests"
            ));
        }
        let mut names = BTreeSet::new();
        for http in &self.http {
            http.validate()?;
            if !names.insert(&http.name) {
                return Err(format!("defense.upstream.http names `{}` twice", http.name));
            }
        }
        Ok(())
    }
}

/// This node as a BGP speaker that only announces. The peer is a local BIRD, FRR, GoBGP or
/// ExaBGP, or the provider's own router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpConfig {
    pub local_as: u32,
    pub router_id: Ipv4Addr,
    pub peers: Vec<BgpPeerConfig>,
    #[serde(default = "default_hold_time")]
    pub hold_time_secs: u16,
    /// On blackhole routes: `65535:666`, or what the provider documents.
    #[serde(default = "default_blackhole_communities")]
    pub blackhole_communities: Vec<String>,
    /// Where a blackhole route points. The peer usually rewrites it, but it has to be one that the
    /// peer can resolve. `None` is `router_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_v4: Option<Ipv4Addr>,
    /// `None` is the discard prefix `100::1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_v6: Option<Ipv6Addr>,
}

const fn default_hold_time() -> u16 {
    90
}

fn default_blackhole_communities() -> Vec<String> {
    vec![BLACKHOLE_COMMUNITY.to_string()]
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpPeerConfig {
    pub address: IpAddr,
    #[serde(default = "default_bgp_port")]
    pub port: u16,
    pub remote_as: u32,
    /// TCP MD5 signatures, RFC 2385.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// The address to connect from, when the peer expects a certain one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<IpAddr>,
    /// Sends with a TTL of 255 for a peer that uses RFC 5082 security.
    #[serde(default)]
    pub ttl_security: bool,
}

redacted_debug!(BgpPeerConfig {
    address,
    port,
    remote_as,
    password: password.is_some(),
    source,
    ttl_security,
});

const fn default_bgp_port() -> u16 {
    179
}

impl BgpPeerConfig {
    #[must_use]
    pub const fn socket(&self) -> SocketAddr {
        SocketAddr::new(self.address, self.port)
    }
}

/// `a:b` with 16-bit halves, or `a:b:c` with 32-bit parts for a large community.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Community {
    Standard(u16, u16),
    Large(u32, u32, u32),
}

impl std::str::FromStr for Community {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, String> {
        let refused =
            || format!("`{raw}` is not a BGP community such as 65535:666 or 4200000000:666:0");
        let parts: Vec<&str> = raw.trim().split(':').collect();
        match parts.as_slice() {
            [a, b] => Ok(Self::Standard(
                a.parse().map_err(|_| refused())?,
                b.parse().map_err(|_| refused())?,
            )),
            [a, b, c] => Ok(Self::Large(
                a.parse().map_err(|_| refused())?,
                b.parse().map_err(|_| refused())?,
                c.parse().map_err(|_| refused())?,
            )),
            _ => Err(refused()),
        }
    }
}

impl BgpConfig {
    #[must_use]
    pub fn communities(&self) -> Vec<Community> {
        self.blackhole_communities
            .iter()
            .filter_map(|raw| raw.parse().ok())
            .collect()
    }

    #[must_use]
    pub fn blackhole_next_hop_v4(&self) -> Ipv4Addr {
        self.next_hop_v4.unwrap_or(self.router_id)
    }

    #[must_use]
    pub fn blackhole_next_hop_v6(&self) -> Ipv6Addr {
        self.next_hop_v6.unwrap_or(DISCARD_NEXT_HOP_V6)
    }

    fn validate(&self) -> Result<(), String> {
        let name = "defense.upstream.bgp";
        // Private and documentation numbers are allowed: a session to one's own daemon uses them.
        for (what, asn) in std::iter::once(("local_as", self.local_as)).chain(
            self.peers
                .iter()
                .map(|peer| ("peers.remote_as", peer.remote_as)),
        ) {
            if matches!(asn, 0 | 23456 | u32::MAX) {
                return Err(format!("{name}.{what}: {asn} is reserved"));
            }
        }
        if self.router_id.is_unspecified() || self.router_id.is_broadcast() {
            return Err(format!(
                "{name}.router_id must be an IPv4 address of this node"
            ));
        }
        if self.peers.is_empty() || self.peers.len() > MAX_PEERS {
            return Err(format!(
                "{name}.peers holds between 1 and {MAX_PEERS} peers"
            ));
        }
        in_range(
            &format!("{name}.hold_time_secs"),
            self.hold_time_secs,
            9,
            3600,
        )?;
        if self.blackhole_communities.len() > MAX_COMMUNITIES {
            return Err(format!(
                "{name}.blackhole_communities holds at most {MAX_COMMUNITIES}"
            ));
        }
        for raw in &self.blackhole_communities {
            raw.parse::<Community>()
                .map_err(|err| format!("{name}.blackhole_communities: {err}"))?;
        }
        let mut seen = BTreeSet::new();
        for peer in &self.peers {
            if peer.port == 0 || peer.address.is_unspecified() || peer.address.is_multicast() {
                return Err(format!(
                    "{name}.peers: `{}` cannot be a peer",
                    peer.socket()
                ));
            }
            if !seen.insert(peer.socket()) {
                return Err(format!("{name}.peers names {} twice", peer.socket()));
            }
            if peer
                .source
                .is_some_and(|source| source.is_ipv4() != peer.address.is_ipv4())
            {
                return Err(format!(
                    "{name}.peers: `source` must be of the same IP version as {}",
                    peer.address
                ));
            }
            if let Some(password) = &peer.password
                && (password.is_empty()
                    || password.len() > 80
                    || !password.bytes().all(|byte| byte.is_ascii_graphic()))
            {
                return Err(format!(
                    "{name}.peers: a password is 1 to 80 printable ASCII characters"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    #[default]
    Post,
    Put,
    Patch,
    Delete,
}

/// In `url` and `body`, `{address}`, `{network}`, `{prefix_len}`, `{id}`, `{node}`, `{ttl_secs}`,
/// `{mbps}` and `{reason}` are filled in, and in the `stop` request `{captured}`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpCallConfig {
    #[serde(default)]
    pub method: HttpMethod,
    pub url: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
}

redacted_debug!(HttpCallConfig {
    method,
    url,
    headers: headers.keys(),
    body: body.len(),
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpMitigationConfig {
    pub name: String,
    pub start: HttpCallConfig,
    pub stop: HttpCallConfig,
    /// Where in the JSON reply to `start` the provider's own id is, such as `result.id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<String>,
    /// Only for an attack on one address. Off, a whole network may be named too.
    #[serde(default)]
    pub single_address: bool,
}

pub const HTTP_PLACEHOLDERS: [&str; 9] = [
    "address",
    "network",
    "prefix_len",
    "id",
    "node",
    "ttl_secs",
    "mbps",
    "reason",
    "captured",
];

/// The `{names}` of a template. JSON braces are followed by a quote or a space, never by a bare
/// name and `}`.
fn placeholders(template: &str) -> impl Iterator<Item = &str> {
    template.split('{').skip(1).filter_map(|rest| {
        let (name, _) = rest.split_once('}')?;
        (!name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
            .then_some(name)
    })
}

impl HttpMitigationConfig {
    fn validate(&self) -> Result<(), String> {
        let name = "defense.upstream.http";
        if self.name.is_empty()
            || self.name.len() > 64
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!(
                "{name}.name is 1 to 64 letters, digits, dots, dashes and underscores"
            ));
        }
        let name = format!("{name} `{}`", self.name);
        for (which, call) in [("start", &self.start), ("stop", &self.stop)] {
            let host = call
                .url
                .split_once("://")
                .filter(|(scheme, _)| matches!(*scheme, "http" | "https"))
                .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default());
            if host.is_none_or(|host| host.is_empty() || host.contains(['{', '@'])) {
                return Err(format!(
                    "{name}: {which}.url must be an http(s) URL with a fixed host and no user name"
                ));
            }
            if call.url.len() > 2048 || call.body.len() > MAX_TEMPLATE_BYTES {
                return Err(format!("{name}: {which} is too long"));
            }
            if call.headers.len() > MAX_HEADERS
                || call.headers.iter().any(|(key, value)| {
                    http::HeaderName::try_from(key.as_str()).is_err()
                        || http::HeaderValue::try_from(value.as_str()).is_err()
                })
            {
                return Err(format!("{name}: {which}.headers holds an invalid header"));
            }
            for used in placeholders(&call.url).chain(placeholders(&call.body)) {
                if !HTTP_PLACEHOLDERS.contains(&used) || (which == "start" && used == "captured") {
                    return Err(format!("{name}: {which} uses the unknown `{{{used}}}`"));
                }
            }
            if self.capture.is_none()
                && placeholders(&call.url)
                    .chain(placeholders(&call.body))
                    .any(|used| used == "captured")
            {
                return Err(format!("{name}: `{{captured}}` needs `capture`"));
            }
        }
        if self.capture.as_ref().is_some_and(|path| {
            path.is_empty() || path.len() > 256 || path.split('.').any(str::is_empty)
        }) {
            return Err(format!("{name}: capture is a path such as result.id"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SharedBansConfig {
    pub mode: DefenseMode,
    /// Also bans for too many requests. One busy office behind a single address looks the same on
    /// every node, so these stay local by default.
    pub include_rate_limits: bool,
    /// What a node takes from the others, so that a mistake on one cannot ban half the internet.
    pub max_per_minute: u32,
    /// The longest a ban from another node lasts here.
    pub max_ban_secs: u64,
}

impl Default for SharedBansConfig {
    fn default() -> Self {
        Self {
            mode: DefenseMode::Off,
            include_rate_limits: false,
            max_per_minute: 300,
            max_ban_secs: 86_400,
        }
    }
}

impl SharedBansConfig {
    fn validate(&self) -> Result<(), String> {
        in_range(
            "defense.shared_bans.max_per_minute",
            self.max_per_minute,
            1,
            100_000,
        )?;
        in_range(
            "defense.shared_bans.max_ban_secs",
            self.max_ban_secs,
            60,
            30 * 86_400,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DitchConfig;

    fn lab() -> UpstreamConfig {
        serde_json::from_value(serde_json::json!({
            "mode": "enforce",
            "own_networks": ["198.51.100.0/24", "2001:db8:10::/48"],
            "never": ["198.51.100.1"],
            "bgp": {
                "local_as": 64512, "router_id": "192.0.2.2",
                "peers": [{"address": "192.0.2.1", "remote_as": 4_200_000_001u32, "password": "lab-secret"}],
            },
            "http": [{
                "name": "scrub",
                "start": {"url": "https://api.example/on", "body": "{\"ip\":\"{address}\",\"for\":{ttl_secs}}"},
                "stop": {"method": "DELETE", "url": "https://api.example/on/{captured}"},
                "capture": "result.id",
            }],
        }))
        .expect("config")
    }

    #[test]
    fn a_config_from_before_this_section_does_nothing_new() {
        let config: DitchConfig = serde_json::from_str("{}").expect("config");
        assert!(config.defense.is_default());
        assert_eq!(config.defense.upstream.mode, UpstreamMode::Off);
        assert_eq!(config.defense.escalation.mode, DefenseMode::Observe);
        assert_eq!(config.defense.shared_bans.mode, DefenseMode::Off);
        assert!(!config.defense.carpet.enabled);
        assert!(config.defense.validate().is_ok());
        let saved = serde_json::to_value(&config).expect("json");
        assert!(saved.get("defense").is_none());
    }

    #[test]
    fn private_as_numbers_and_documentation_networks_make_a_lab() {
        lab().validate().expect("valid");
        assert!(!format!("{:?}", lab()).contains("lab-secret"));
    }

    #[test]
    fn what_would_reach_too_far_is_refused() {
        let refused = |change: fn(&mut UpstreamConfig), why: &str| {
            let mut config = lab();
            change(&mut config);
            let err = config.validate().expect_err(why);
            assert!(err.contains(why), "{err}");
        };
        refused(|c| c.own_networks.clear(), "own_networks");
        refused(|c| c.own_networks = vec!["0.0.0.0/0".into()], "too broad");
        refused(|c| c.never = vec!["everything".into()], "never");
        refused(
            |c| {
                c.bgp = None;
                c.http.clear();
            },
            "BGP peer or an HTTP request",
        );
        refused(|c| c.bgp.as_mut().unwrap().local_as = 23456, "reserved");
        refused(
            |c| c.bgp.as_mut().unwrap().blackhole_communities = vec!["70000:1".into()],
            "community",
        );
        refused(
            |c| c.http[0].start.url = "https://{address}/x".into(),
            "fixed host",
        );
        refused(|c| c.http[0].start.body = "{captured}".into(), "captured");
        refused(
            |c| c.http[0].stop.url = "https://api.example/{nope}".into(),
            "nope",
        );
        refused(|c| c.http[0].capture = None, "needs `capture`");
    }

    #[test]
    fn a_node_keeps_its_own_link_and_routers() {
        let mut local = DitchConfig::default();
        local.defense.link.capacity_mbps = Some(1000);
        local.defense.upstream = lab();
        let mut pushed = DitchConfig::default();
        pushed.defense.carpet.enabled = true;
        pushed.defense.link.capacity_mbps = Some(5);
        let merged = pushed.for_node(&local);
        assert_eq!(merged.defense.link.capacity_mbps, Some(1000));
        assert_eq!(merged.defense.upstream, lab());
        assert!(merged.defense.carpet.enabled);
    }
}
