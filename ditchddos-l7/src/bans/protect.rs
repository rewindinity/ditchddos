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
            match maps.cidr_entries() {
                Ok(entries) => {
                    for (network, rule) in entries {
                        if rule.exempts() && !rule.is_managed() {
                            protected.add(Some(network), "address space whitelisted at L3");
                        }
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
    fn this_hosts_interfaces_include_loopback() {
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
