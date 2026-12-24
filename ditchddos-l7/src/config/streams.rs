//! TCP and UDP services passed on to a backend as they are: SSH, databases, mail, game servers.

use super::shield::{TargetSources, check_target_sources};
use super::{DitchConfig, ProxyProtocolMode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::SocketAddr;

pub const MAX_STREAMS: usize = 64;
const MAX_BACKENDS: usize = 16;
const TCP_IDLE_SECS: u64 = 3600;
const UDP_IDLE_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamProtocol {
    #[default]
    Tcp,
    Udp,
}

impl StreamProtocol {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StreamConfig {
    pub name: String,
    pub enabled: bool,
    pub protocol: StreamProtocol,
    /// Where clients connect, as `0.0.0.0:2222`.
    pub bind: String,
    /// `host:port`, taken in turn; one that does not answer is passed over.
    pub backends: Vec<String>,
    /// Tells the backend who the client is. Over UDP every datagram carries a v2 header.
    pub proxy_protocol: ProxyProtocolMode,
    pub max_connections: usize,
    /// Open connections of one client; `0` for no limit.
    pub per_client: usize,
    /// New connections of one client in a minute; `0` for no limit.
    pub new_per_minute: u32,
    pub connect_timeout_secs: u64,
    /// Without traffic either way; an hour for TCP and a minute for UDP when left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u64>,
    /// With entries here, nobody else connects.
    #[serde(skip_serializing_if = "TargetSources::is_empty")]
    pub allow: TargetSources,
    #[serde(skip_serializing_if = "TargetSources::is_empty")]
    pub deny: TargetSources,
    /// The `node_id` of the nodes that run it; every node with a proxy when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            protocol: StreamProtocol::Tcp,
            bind: String::new(),
            backends: Vec::new(),
            proxy_protocol: ProxyProtocolMode::Off,
            max_connections: 1000,
            per_client: 20,
            new_per_minute: 60,
            connect_timeout_secs: 5,
            idle_timeout_secs: None,
            allow: TargetSources::default(),
            deny: TargetSources::default(),
            nodes: Vec::new(),
        }
    }
}

impl StreamConfig {
    #[must_use]
    pub fn runs_on(&self, node_id: &str) -> bool {
        self.enabled && (self.nodes.is_empty() || self.nodes.iter().any(|node| node == node_id))
    }

    #[must_use]
    pub fn idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.idle_timeout_secs.unwrap_or(match self.protocol {
            StreamProtocol::Tcp => TCP_IDLE_SECS,
            StreamProtocol::Udp => UDP_IDLE_SECS,
        }))
    }

    #[must_use]
    pub fn address(&self) -> Option<SocketAddr> {
        self.bind.trim().parse().ok()
    }
}

/// The streams this node opens to others, by protocol.
pub(crate) fn stream_ports(
    config: &DitchConfig,
    protocol: StreamProtocol,
) -> impl Iterator<Item = u16> + '_ {
    config
        .streams
        .iter()
        .filter(move |stream| stream.protocol == protocol && stream.runs_on(&config.node_id))
        .filter_map(StreamConfig::address)
        .filter(|address| !address.ip().is_loopback())
        .map(|address| address.port())
}

/// `host:port`, with an IPv6 host in brackets.
#[must_use]
pub fn stream_backend(raw: &str) -> Option<(String, u16)> {
    let (host, port) = raw.trim().rsplit_once(':')?;
    let port = port.parse().ok().filter(|port| *port != 0)?;
    let host = match host.strip_prefix('[') {
        Some(rest) => rest
            .strip_suffix(']')
            .filter(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok())?,
        None if host.contains(':') => return None,
        None => host,
    };
    let valid = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'));
    valid.then(|| (host.to_owned(), port))
}

fn clash(a: &SocketAddr, b: &SocketAddr) -> bool {
    a.port() == b.port() && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

/// Refuses a stream that is not among `before` on the port nodes that fetch connect to, or on the
/// panel's HTTP/3 port. Not part of [`validate_streams`], since a configuration from before this
/// check must still load.
///
/// # Errors
/// Names the stream and the listener that has its port.
pub(crate) fn check_added_streams(
    config: &DitchConfig,
    before: &[StreamConfig],
) -> Result<(), String> {
    let pull = config.cluster.pull_listener.as_ref();
    let pull = pull.and_then(|listener| listener.bind.parse::<SocketAddr>().ok());
    let panel = config.panel.http3.then_some(&config.listeners.panel_bind);
    let panel = panel.and_then(|bind| bind.parse::<SocketAddr>().ok());
    for stream in &config.streams {
        if before.contains(stream) || !stream.runs_on(&config.node_id) {
            continue;
        }
        let (taken, by) = match stream.protocol {
            StreamProtocol::Tcp => (pull, "cluster.pull_listener"),
            StreamProtocol::Udp => (panel, "listeners.panel_bind"),
        };
        if let (Some(taken), Some(address)) = (taken, stream.address())
            && clash(&taken, &address)
        {
            return Err(format!(
                "streams `{}`: port {} belongs to {by}",
                stream.name,
                address.port()
            ));
        }
    }
    Ok(())
}

/// # Errors
/// A stream that could not run, or that would take another listener's port.
pub fn validate_streams(config: &DitchConfig) -> Result<(), String> {
    if config.streams.len() > MAX_STREAMS {
        return Err(format!("streams holds at most {MAX_STREAMS} entries"));
    }
    let listeners = &config.listeners;
    let mut taken: Vec<(SocketAddr, StreamProtocol, &str)> = Vec::new();
    let own = [
        (&listeners.http_bind, "listeners.http_bind"),
        (&listeners.https_bind, "listeners.https_bind"),
        (&listeners.panel_bind, "listeners.panel_bind"),
        (&config.cluster.api_bind, "cluster.api_bind"),
        (&config.metrics.bind, "metrics.bind"),
    ];
    for (bind, name) in own {
        if let Ok(address) = bind.parse() {
            taken.push((address, StreamProtocol::Tcp, name));
        }
    }
    if let Ok(address) = listeners.https_bind.parse() {
        taken.push((address, StreamProtocol::Udp, "listeners.https_bind"));
    }
    let mut names = BTreeSet::new();
    for (index, stream) in config.streams.iter().enumerate() {
        let name = stream.name.trim();
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(
                "streams: a name is 1 to 64 letters, digits, dots, dashes and underscores"
                    .to_string(),
            );
        }
        let what = format!("streams `{name}`");
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(format!("{what} is there twice"));
        }
        let address = stream
            .address()
            .filter(|address| address.port() != 0)
            .ok_or_else(|| format!("{what}: bind must be an address with a port"))?;
        let clashes = |other: &SocketAddr| clash(other, &address);
        if let Some((_, _, by)) = taken
            .iter()
            .find(|(other, protocol, _)| *protocol == stream.protocol && clashes(other))
        {
            return Err(format!("{what}: port {} belongs to {by}", address.port()));
        }
        let shares_a_node = |other: &StreamConfig| {
            other.nodes.is_empty()
                || stream.nodes.is_empty()
                || other.nodes.iter().any(|node| stream.nodes.contains(node))
        };
        if let Some(other) = config.streams[..index].iter().find(|other| {
            other.protocol == stream.protocol
                && shares_a_node(other)
                && other.address().is_some_and(|other| clashes(&other))
        }) {
            return Err(format!(
                "{what}: port {} belongs to the stream `{}`",
                address.port(),
                other.name
            ));
        }
        if stream.backends.is_empty() || stream.backends.len() > MAX_BACKENDS {
            return Err(format!("{what} needs 1 to {MAX_BACKENDS} backends"));
        }
        for backend in &stream.backends {
            let Some((host, port)) = stream_backend(backend) else {
                return Err(format!("{what}: `{backend}` is not host:port"));
            };
            let itself = port == address.port()
                && (host.eq_ignore_ascii_case("localhost")
                    || host
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback() || ip == address.ip()));
            if itself {
                return Err(format!("{what}: `{backend}` is the stream itself"));
            }
        }
        match (stream.proxy_protocol, stream.protocol) {
            (ProxyProtocolMode::Any, _) => {
                return Err(format!("{what}: proxy_protocol must be off, v1 or v2"));
            }
            (ProxyProtocolMode::V1, StreamProtocol::Udp) => {
                return Err(format!("{what}: PROXY protocol v1 does not carry UDP"));
            }
            _ => {}
        }
        if !(1..=1_000_000).contains(&stream.max_connections) {
            return Err(format!("{what}: max_connections must be 1 to 1000000"));
        }
        if !(1..=60).contains(&stream.connect_timeout_secs) {
            return Err(format!("{what}: connect_timeout_secs must be 1 to 60"));
        }
        if !(1..=7 * 86_400).contains(&stream.idle_timeout().as_secs()) {
            return Err(format!("{what}: idle_timeout_secs must be 1 to 604800"));
        }
        check_target_sources(&what, &stream.allow)?;
        check_target_sources(&what, &stream.deny)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(streams: serde_json::Value) -> DitchConfig {
        serde_json::from_value(serde_json::json!({ "streams": streams })).expect("config")
    }

    #[test]
    fn backends_are_host_and_port() {
        assert_eq!(stream_backend("10.0.0.2:22"), Some(("10.0.0.2".into(), 22)));
        assert_eq!(stream_backend("[fd00::2]:22"), Some(("fd00::2".into(), 22)));
        for wrong in ["10.0.0.2", "fd00::2:22", "a b:22", ":22", "host:0", "[x]:1"] {
            assert_eq!(stream_backend(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_port_has_one_owner() {
        let ssh =
            serde_json::json!({"name": "ssh", "bind": "0.0.0.0:2222", "backends": ["10.0.0.2:22"]});
        validate_streams(&config(serde_json::json!([ssh]))).expect("valid");

        let with = |change: serde_json::Value| {
            let mut other = ssh.clone();
            other["name"] = "other".into();
            for (key, value) in change.as_object().expect("object") {
                other[key] = value.clone();
            }
            validate_streams(&config(serde_json::json!([ssh, other])))
        };
        assert!(with(serde_json::json!({})).is_err());
        assert!(with(serde_json::json!({"protocol": "udp"})).is_ok());
        assert!(with(serde_json::json!({"bind": "0.0.0.0:443"})).is_err());
        assert!(with(serde_json::json!({"bind": "0.0.0.0:443", "protocol": "udp"})).is_err());
        assert!(
            with(serde_json::json!({"bind": "0.0.0.0:2223", "backends": ["127.0.0.1:2223"]}))
                .is_err()
        );
        assert!(
            with(serde_json::json!({
                "bind": "0.0.0.0:2223", "protocol": "udp", "proxy_protocol": "v1"
            }))
            .is_err()
        );
    }

    #[test]
    fn nodes_choose_where_a_stream_runs() {
        let mut stream = StreamConfig::default();
        assert!(stream.runs_on("pl"));
        stream.nodes = vec!["de".to_string()];
        assert!(!stream.runs_on("pl"));
        assert!(stream.runs_on("de"));
    }

    #[test]
    fn a_new_stream_keeps_off_the_ports_of_fetching_nodes_and_the_panels_http3() {
        let mut taking = config(serde_json::json!([
            {"name": "tcp", "bind": "0.0.0.0:9443", "backends": ["10.0.0.2:1"]},
        ]));
        taking.cluster.api_bind = "127.0.0.1:9444".into();
        assert!(check_added_streams(&taking, &[]).is_ok());
        taking.cluster.pull_listener = Some(crate::config::PullListener {
            bind: "0.0.0.0:9443".into(),
            address: "203.0.113.5".into(),
        });
        assert!(check_added_streams(&taking, &[]).is_err());
        assert!(check_added_streams(&taking, &taking.streams).is_ok());
        validate_streams(&taking).expect("a configuration from before the check loads");

        let mut panel = config(serde_json::json!([
            {"name": "udp", "bind": "0.0.0.0:8998", "protocol": "udp", "backends": ["10.0.0.2:1"]},
        ]));
        panel.listeners.panel_bind = "0.0.0.0:8998".into();
        assert!(check_added_streams(&panel, &[]).is_ok());
        panel.panel.http3 = true;
        assert!(check_added_streams(&panel, &[]).is_err());
    }
}
