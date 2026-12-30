use super::{BanTarget, is_too_broad};
use crate::config::DitchConfig;
use crate::ipset::parse_cidr_entry;
use crate::xdp::XdpMaps;
use ip_network::IpNetwork;
use std::net::{IpAddr, SocketAddr};

/// What a ban must not cover without `force`, each with the reason shown to the operator.
#[derive(Debug, Clone, Default)]
pub struct ProtectedNetworks(Vec<(IpNetwork, String)>);

impl ProtectedNetworks {
    /// `maps` contributes what `ditchddos-xdp attach` whitelisted on this node, and `operator` is
    /// the address the request came from.
    #[must_use]
    pub fn gather(
        config: &DitchConfig,
        maps: Option<&XdpMaps>,
        node_addresses: &[IpAddr],
        operator: Option<IpAddr>,
    ) -> Self {
        let mut protected = Self::default();
        for raw in ["127.0.0.0/8", "0.0.0.0/8", "::1/128", "::/128"] {
            protected.add(raw.parse().ok(), "loopback or unspecified addresses");
        }

        if let Some(maps) = maps {
            match maps.l3_whitelist() {
                Ok(networks) => {
                    for network in networks.iter() {
                        protected.add(Some(*network), "address space whitelisted at L3");
                    }
                }
                Err(err) => tracing::warn!(%err, "Failed to read the L3 whitelist for a ban check"),
            }
        }

        for ip in node_addresses {
            protected.add(
                Some(IpNetwork::from(ip.to_canonical())),
                "an address of this node",
            );
        }
        let listeners = &config.listeners;
        for bind in [
            &listeners.http_bind,
            &listeners.https_bind,
            &listeners.panel_bind,
        ] {
            if let Ok(addr) = bind.parse::<SocketAddr>()
                && !addr.ip().is_unspecified()
            {
                protected.add(Some(IpNetwork::from(addr.ip())), "a listener of this node");
            }
        }
        for proxy in &listeners.trusted_proxies {
            protected.add(parse_network(proxy), "a trusted proxy");
        }
        for network in admin_networks(config) {
            protected.add(Some(network), "a trusted administrator network");
        }
        for url in &config.cluster.worker_nodes {
            protected.add(url_host_ip(url).map(IpNetwork::from), "a cluster node");
        }
        for network in cluster_peer_networks(config) {
            protected.add(Some(network), "a network allowed to call the cluster API");
        }
        for ip in backend_addresses(config) {
            protected.add(Some(IpNetwork::from(ip)), "a backend of a domain");
        }
        for ip in known_resolvers() {
            protected.add(Some(IpNetwork::from(ip)), "a DNS resolver of this node");
        }
        if let Some(operator) = operator {
            protected.add(
                Some(IpNetwork::from(operator.to_canonical())),
                "your own address",
            );
        }
        protected
    }

    fn add(&mut self, network: Option<IpNetwork>, reason: &str) {
        if let Some(network) = network {
            self.0.push((network, reason.to_string()));
        }
    }

    pub fn networks(&self) -> impl Iterator<Item = IpNetwork> + '_ {
        self.0.iter().map(|(network, _)| *network)
    }

    #[must_use]
    pub fn conflict(&self, target: BanTarget) -> Option<String> {
        self.0
            .iter()
            .find(|(network, _)| target.overlaps(*network))
            .map(|(network, reason)| format!("`{target}` covers {reason} (`{network}`)"))
    }
}

/// `xdp.trusted_networks` and this node's panel allow list, sorted and without duplicates. An
/// entry too broad to ban is left out, so that an allow list of `0.0.0.0/0` trusts nobody.
#[must_use]
pub fn admin_networks(config: &DitchConfig) -> Vec<IpNetwork> {
    let mut networks: Vec<IpNetwork> = config
        .xdp
        .trusted_networks
        .iter()
        .chain(&config.panel.allowed_networks)
        .filter_map(|raw| parse_cidr_entry(raw.trim()))
        .filter(|network| !is_too_broad(network))
        .collect();
    networks.sort_unstable();
    networks.dedup();
    networks
}

/// Whether `ip` lies in an administrator network, which no automatic ban may cover. XDP skips such
/// a ban while the network is trusted, so it looks harmless, but it drops the administrator from
/// every port as soon as the allow list changes, and L7 enforces it whenever XDP does not.
#[must_use]
pub fn is_admin_address(config: &DitchConfig, ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    admin_networks(config)
        .iter()
        .any(|network| network.contains(ip))
}

/// What the in-kernel source guard must never ban, written as L3 trust: the administrator
/// networks, and the trusted proxies, cluster peers, IP-literal backends and resolvers a manual ban
/// needs `force` for. A forged source would otherwise get any of them banned. Trust keeps the
/// buckets and stateless checks, so these sources are still rate-limited.
#[must_use]
pub fn guard_exempt_networks(config: &DitchConfig, resolvers: &[IpAddr]) -> Vec<IpNetwork> {
    let mut networks = firewall_exempt_networks(config);
    networks.extend(
        resolvers
            .iter()
            .map(|ip| IpNetwork::from(ip.to_canonical())),
    );
    networks.extend(
        config
            .listeners
            .trusted_proxies
            .iter()
            .filter_map(|raw| parse_network(raw.trim())),
    );
    networks.retain(|network| !is_too_broad(network));
    networks.sort_unstable();
    networks.dedup();
    networks
}

/// Those of [`guard_exempt_networks`] that also pass the host firewall: the administrator networks,
/// the cluster and the backends. A proxy or a resolver is someone else's host, which has no
/// business at a port the firewall closes.
#[must_use]
pub fn firewall_exempt_networks(config: &DitchConfig) -> Vec<IpNetwork> {
    let mut networks = admin_networks(config);
    networks.extend(cluster_peer_networks(config));
    // VRRP is an IP protocol of its own, which a firewall that opens chosen ports refuses.
    networks.extend(
        config
            .ha
            .vrrp
            .iter()
            .flat_map(|vrrp| &vrrp.peers)
            .map(|peer| IpNetwork::from(*peer)),
    );
    networks.extend(backend_addresses(config).map(IpNetwork::from));
    networks.extend(
        config
            .cluster
            .worker_nodes
            .iter()
            .filter_map(|url| url_host_ip(url))
            .map(|ip| IpNetwork::from(ip.to_canonical())),
    );
    networks.retain(|network| !is_too_broad(network));
    networks.sort_unstable();
    networks.dedup();
    networks
}

/// `cluster.allowed_networks`: on a worker, where the panel calls from.
fn cluster_peer_networks(config: &DitchConfig) -> impl Iterator<Item = IpNetwork> + '_ {
    config
        .cluster
        .allowed_networks
        .iter()
        .filter_map(|raw| parse_cidr_entry(raw.trim()))
        .filter(|network| !is_too_broad(network))
}

/// Backends written as IP literals; a host name is resolved per connection and not followed here.
fn backend_addresses(config: &DitchConfig) -> impl Iterator<Item = IpAddr> + '_ {
    config
        .domains
        .iter()
        .filter_map(|domain| match &domain.mode {
            crate::config::DomainMode::Proxy(proxy) => Some(proxy),
            _ => None,
        })
        .flat_map(|proxy| proxy.members())
        .filter_map(|(url, _, _)| url_host_ip(url))
        .map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
}

static KNOWN_RESOLVERS: std::sync::Mutex<Vec<IpAddr>> = std::sync::Mutex::new(Vec::new());

/// Reads the nameservers of `/etc/resolv.conf`, apart from local stubs, and remembers them for
/// [`known_resolvers`]. Blocking.
#[must_use]
pub fn system_resolvers() -> Vec<IpAddr> {
    let resolvers = std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default();
    *KNOWN_RESOLVERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = resolvers.clone();
    resolvers
}

/// What [`system_resolvers`] last read, without touching the disk.
#[must_use]
pub fn known_resolvers() -> Vec<IpAddr> {
    KNOWN_RESOLVERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    let mut resolvers: Vec<IpAddr> = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| {
            // A link-local IPv6 resolver may carry a zone, which an address cannot hold.
            let raw = rest.trim().split('%').next()?;
            raw.parse::<IpAddr>().ok()
        })
        .map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .collect();
    resolvers.sort_unstable();
    resolvers.dedup();
    resolvers
}

fn parse_network(raw: &str) -> Option<IpNetwork> {
    raw.parse::<BanTarget>().ok().map(BanTarget::network)
}

pub(crate) fn url_host_ip(url: &str) -> Option<IpAddr> {
    let authority = url.split_once("://")?.1.split('/').next()?;
    let host = match authority.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?.0,
        None => authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host),
    };
    host.parse().ok()
}

/// The addresses of this host's interfaces. Empty if they cannot be listed.
#[must_use]
pub fn local_addresses() -> Vec<IpAddr> {
    let mut addresses = Vec::new();
    #[cfg(unix)]
    // SAFETY: `getifaddrs` hands back a list that stays valid until `freeifaddrs`, and every
    // `ifa_addr` is checked for null and read according to its own family.
    unsafe {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&raw mut list) != 0 {
            return addresses;
        }
        let mut cursor = list;
        while !cursor.is_null() {
            let entry = &*cursor;
            if !entry.ifa_addr.is_null() {
                match i32::from((*entry.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let sin = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                        addresses.push(IpAddr::from(sin.sin_addr.s_addr.to_ne_bytes()));
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*entry.ifa_addr.cast::<libc::sockaddr_in6>();
                        addresses.push(IpAddr::from(sin6.sin6_addr.s6_addr));
                    }
                    _ => {}
                }
            }
            cursor = entry.ifa_next;
        }
        libc::freeifaddrs(list);
    }
    addresses
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(raw: &str) -> BanTarget {
        raw.parse().expect("target")
    }

    #[test]
    fn loopback_listeners_proxies_nodes_and_the_operator_are_protected() {
        let mut config = DitchConfig::default();
        config.listeners.https_bind = "203.0.113.10:443".to_string();
        config.listeners.trusted_proxies = vec!["198.51.100.0/28".to_string(), "cdn".to_string()];
        config.cluster.worker_nodes = vec![
            "https://192.0.2.40:9443".to_string(),
            "https://[2001:db8::40]:9443".to_string(),
            "https://edge.example.com:9443".to_string(),
        ];
        let node = ["192.0.2.99".parse().expect("ip")];
        let protected = ProtectedNetworks::gather(
            &config,
            None,
            &node,
            Some("203.0.113.77".parse().expect("ip")),
        );

        for (raw, reason) in [
            ("127.0.0.1", "loopback"),
            ("::1", "loopback"),
            ("203.0.113.0/24", "listener"),
            ("198.51.100.5", "trusted proxy"),
            ("192.0.2.40", "cluster node"),
            ("2001:db8::/32", "cluster node"),
            ("192.0.2.99", "this node"),
            ("203.0.113.77", "your own"),
        ] {
            let conflict = protected.conflict(target(raw)).unwrap_or_default();
            assert!(conflict.contains(reason), "{raw}: {conflict:?}");
        }
        for free in ["192.0.2.41", "198.51.100.16/28", "10.9.0.0/16"] {
            assert_eq!(protected.conflict(target(free)), None, "{free}");
        }
    }

    #[test]
    fn trusted_and_panel_networks_are_protected_unless_too_broad() {
        let mut config = DitchConfig::default();
        config.xdp.trusted_networks =
            vec!["198.51.100.7".to_string(), " 192.0.2.0/24 ".to_string()];
        config.panel.allowed_networks = vec![
            "192.0.2.0/24".to_string(),
            "2001:db8:5::/48".to_string(),
            "0.0.0.0/0".to_string(),
        ];
        let admin: Vec<String> = admin_networks(&config)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            admin,
            ["192.0.2.0/24", "198.51.100.7/32", "2001:db8:5::/48"]
        );

        let protected = ProtectedNetworks::gather(&config, None, &[], None);
        let conflict = protected
            .conflict(target("198.51.100.0/24"))
            .unwrap_or_default();
        assert!(conflict.contains("trusted administrator"), "{conflict:?}");
        assert!(protected.conflict(target("2001:db8:5:1::9")).is_some());
        assert_eq!(protected.conflict(target("203.0.113.0/24")), None);
    }

    #[test]
    fn the_source_guard_spares_trusted_proxies_and_cluster_nodes() {
        let mut config = DitchConfig::default();
        config.xdp.trusted_networks = vec!["192.0.2.0/24".to_string()];
        config.listeners.trusted_proxies = vec![
            "203.0.113.0/24".to_string(),
            "198.51.100.9".to_string(),
            "cloudflare".to_string(),
            "0.0.0.0/0".to_string(),
        ];
        config.cluster.worker_nodes = vec![
            "https://10.0.0.2:9443".to_string(),
            "https://edge:9443".to_string(),
        ];
        config.cluster.allowed_networks = vec!["10.9.0.1".to_string(), "::/0".to_string()];
        config.domains = vec![
            serde_json::from_value(serde_json::json!({
                "domain": "example.com",
                "mode": {
                    "type": "proxy",
                    "backend_url": "http://198.51.100.40:8080",
                    "backends": [{ "url": "https://origin.example" }, { "url": "http://[2001:db8::40]" }]
                }
            }))
            .expect("domain"),
        ];
        let resolvers = ["9.9.9.9".parse().expect("ip")];
        let exempt: Vec<String> = guard_exempt_networks(&config, &resolvers)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            exempt,
            [
                "9.9.9.9/32",
                "10.0.0.2/32",
                "10.9.0.1/32",
                "192.0.2.0/24",
                "198.51.100.9/32",
                "198.51.100.40/32",
                "203.0.113.0/24",
                "2001:db8::40/128"
            ]
        );
        config.ha = serde_json::from_value(serde_json::json!({ "vrrp": {
            "addresses": ["198.18.0.10/24"], "interface": "eth0", "router_id": 51,
            "priority": 100, "peers": ["10.0.0.7"], "source": "10.0.0.6",
        } }))
        .expect("ha");
        let passing: Vec<String> = firewall_exempt_networks(&config)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            passing,
            [
                "10.0.0.2/32",
                "10.0.0.7/32",
                "10.9.0.1/32",
                "192.0.2.0/24",
                "198.51.100.40/32",
                "2001:db8::40/128"
            ]
        );
    }

    #[test]
    fn resolvers_are_read_without_local_stubs_or_zones() {
        let text = "# comment\nnameserver 127.0.0.53\nnameserver 1.1.1.1\n\
                    nameserver fe80::1%eth0\nsearch example\nnameserver 1.1.1.1\n";
        let resolvers: Vec<String> = parse_resolv_conf(text)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(resolvers, ["1.1.1.1", "fe80::1"]);
    }

    #[test]
    fn interface_addresses_decode_in_host_byte_order() {
        assert!(local_addresses().iter().any(IpAddr::is_loopback));
    }

    #[test]
    fn hosts_are_read_from_node_urls() {
        assert_eq!(
            url_host_ip("https://10.0.0.2:9443"),
            "10.0.0.2".parse().ok()
        );
        assert_eq!(
            url_host_ip("https://[fd00::2]:9443/x"),
            "fd00::2".parse().ok()
        );
        assert_eq!(url_host_ip("http://10.0.0.3"), "10.0.0.3".parse().ok());
        assert_eq!(url_host_ip("https://edge:9443"), None);
    }
}
