use super::Panel;
use super::auth::credential;
use crate::ipset::parse_cidr_entry;
use crate::server::admin::Admission;
use std::net::IpAddr;

/// Refuses an entry that is not an address or a CIDR.
pub(crate) fn check_allowed_networks(entries: &[String]) -> Result<(), String> {
    for entry in entries {
        if parse_cidr_entry(entry.trim()).is_none() {
            return Err(format!(
                "`panel.allowed_networks` entry `{entry}` is not an address or a CIDR"
            ));
        }
    }
    Ok(())
}

/// Loopback always passes, so a panel that shuts its administrator out stays reachable through
/// an SSH tunnel.
pub(crate) fn network_allows(entries: &[String], peer: IpAddr) -> bool {
    let peer = peer.to_canonical();
    peer.is_loopback()
        || entries.is_empty()
        || entries
            .iter()
            .filter_map(|entry| parse_cidr_entry(entry.trim()))
            .any(|network| network.contains(peer))
}

/// The network an address belongs to as an allow-list entry: the address itself for IPv4, its
/// `ipv6.client_prefix` network for IPv6.
pub(crate) fn own_network(peer: IpAddr) -> String {
    match crate::net::client_bucket(peer.to_canonical()) {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("{v6}/{}", crate::net::client_prefix_v6()),
    }
}

impl Admission for Panel {
    fn allows(&self, peer: IpAddr) -> bool {
        network_allows(&self.context.engine.load().panel.allowed_networks, peer)
    }

    fn is_known(&self, peer: IpAddr) -> bool {
        let bound = credential(&self.context.engine.load().panel);
        self.sessions.held_from(peer, &bound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("ip")
    }

    #[test]
    fn an_empty_list_lets_anyone_in_and_a_list_only_its_networks_and_loopback() {
        assert!(network_allows(&[], ip("203.0.113.9")));

        let list = vec!["198.51.100.0/24".to_string(), "2001:db8::/48".to_string()];
        assert!(network_allows(&list, ip("198.51.100.7")));
        assert!(network_allows(&list, ip("::ffff:198.51.100.7")));
        assert!(network_allows(&list, ip("2001:db8:0:1::5")));
        assert!(network_allows(&list, ip("127.0.0.1")));
        assert!(network_allows(&list, ip("::1")));
        assert!(!network_allows(&list, ip("203.0.113.9")));
        assert!(!network_allows(&list, ip("2001:db9::1")));
    }

    #[test]
    fn a_list_of_nothing_but_bad_entries_lets_only_loopback_in() {
        let list = vec!["not-a-network".to_string()];

        assert!(!network_allows(&list, ip("203.0.113.9")));
        assert!(network_allows(&list, ip("127.0.0.1")));
        assert!(check_allowed_networks(&list).is_err());
        assert!(
            check_allowed_networks(&["192.0.2.1".to_string(), "2001:db8::/32".to_string()]).is_ok()
        );
    }

    #[test]
    fn an_address_is_offered_as_its_own_network() {
        assert_eq!(own_network(ip("192.0.2.7")), "192.0.2.7");
        assert_eq!(own_network(ip("2001:db8:1:2:3:4:5:6")), "2001:db8:1:2::/64");
    }
}
