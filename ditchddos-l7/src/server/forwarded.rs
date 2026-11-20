use super::metadata::{ClientAddress, ConnectionMetadata};
use crate::config::{ClientIpHeader, DitchConfig};
use crate::ipset::{IpSetCategory, IpSetManager, parse_cidr_entry, strip_cidr_suffix};
use crate::proxy::{X_FORWARDED_FOR, headers_contain_token};
use arc_swap::ArcSwapOption;
use http::HeaderMap;
use http::header::{CONNECTION, FORWARDED};
use ip_network_table::IpNetworkTable;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Bounds the work a long forged chain can cause, far above any real proxy chain.
const MAX_HOPS: usize = 32;

struct TrustedProxies {
    config: Arc<DitchConfig>,
    networks: IpNetworkTable<()>,
    sets: Vec<String>,
}

impl TrustedProxies {
    /// An entry that is not a network names a set, so a typo trusts nobody rather than everybody.
    fn compile(config: &Arc<DitchConfig>) -> Self {
        let mut networks = IpNetworkTable::new();
        let mut sets = Vec::new();
        for entry in &config.listeners.trusted_proxies {
            let entry = entry.trim();
            match parse_cidr_entry(entry) {
                Some(network) => {
                    networks.insert(network, ());
                }
                None => sets.push(strip_cidr_suffix(entry).to_ascii_lowercase()),
            }
        }
        Self {
            config: Arc::clone(config),
            networks,
            sets,
        }
    }

    fn is_empty(&self) -> bool {
        self.networks.is_empty() && self.sets.is_empty()
    }
}

#[derive(Default)]
pub(crate) struct ClientResolver {
    ip_sets: Option<IpSetManager>,
    cache: ArcSwapOption<TrustedProxies>,
    /// After a reload one worker compiles and the rest wait for its result.
    compiling: std::sync::Mutex<()>,
}

impl ClientResolver {
    pub(crate) fn new(ip_sets: Option<IpSetManager>) -> Self {
        Self {
            ip_sets,
            cache: ArcSwapOption::empty(),
            compiling: std::sync::Mutex::new(()),
        }
    }

    fn cached(&self, config: &Arc<DitchConfig>) -> Option<Arc<TrustedProxies>> {
        self.cache
            .load()
            .as_ref()
            .filter(|compiled| Arc::ptr_eq(&compiled.config, config))
            .map(Arc::clone)
    }

    fn trusted(&self, config: &Arc<DitchConfig>) -> Arc<TrustedProxies> {
        if let Some(compiled) = self.cached(config) {
            return compiled;
        }
        let _compiling = self
            .compiling
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(compiled) = self.cached(config) {
            return compiled;
        }
        let compiled = Arc::new(TrustedProxies::compile(config));
        self.cache.store(Some(Arc::clone(&compiled)));
        compiled
    }

    fn contains(&self, trusted: &TrustedProxies, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if trusted.networks.longest_match(ip).is_some() {
            return true;
        }
        if trusted.sets.is_empty() {
            return false;
        }
        self.ip_sets.as_ref().is_some_and(|sets| {
            sets.load().lookup(ip).sets().any(|set| {
                set.category == IpSetCategory::Proxies
                    && trusted
                        .sets
                        .iter()
                        .any(|name| set.name.eq_ignore_ascii_case(name))
            })
        })
    }

    pub(crate) fn is_trusted(&self, config: &Arc<DitchConfig>, ip: IpAddr) -> bool {
        let trusted = self.trusted(config);
        !trusted.is_empty() && self.contains(&trusted, ip)
    }

    /// Walks from the TCP peer towards the client and stops at the first hop that is not a
    /// trusted proxy, so that whatever a client wrote further left is never believed.
    pub(crate) fn resolve(
        &self,
        connection: &ConnectionMetadata,
        headers: &HeaderMap,
        config: &Arc<DitchConfig>,
    ) -> ClientAddress {
        let mut client = ClientAddress::direct(connection);
        let trusted = self.trusted(config);
        if trusted.is_empty() || !self.contains(&trusted, client.ip) {
            return client;
        }

        let peer = connection.peer_addr.ip().to_canonical();
        let mut hops = if client.hops.is_empty() {
            vec![client.ip]
        } else {
            std::mem::take(&mut client.hops)
        };
        let mut trusted_to_the_end = true;
        let mut outer = Vec::new();
        for hop in header_hops(headers, config.listeners.client_ip_header) {
            let Some(hop) = hop else {
                break;
            };
            outer.push(hop);
            if !self.contains(&trusted, hop) {
                trusted_to_the_end = false;
                break;
            }
        }
        if !outer.is_empty() {
            outer.reverse();
            outer.append(&mut hops);
            hops = outer;
        }

        client.ip = hops[0];
        client.proxy = (client.ip != peer).then_some(peer);
        client.is_trusted_proxy = trusted_to_the_end;
        client.hops = if hops.len() > 1 { hops } else { Vec::new() };
        client
    }
}

/// Right to left. `None` is a hop that is not an address, past which nothing can be trusted.
fn header_hops(
    headers: &HeaderMap,
    header: ClientIpHeader,
) -> impl Iterator<Item = Option<IpAddr>> + '_ {
    let name = match header {
        ClientIpHeader::None => None,
        // A client could otherwise have a proxy drop it as hop-by-hop after it was read.
        ClientIpHeader::XForwardedFor
            if headers_contain_token(headers, &CONNECTION, "x-forwarded-for") =>
        {
            None
        }
        ClientIpHeader::XForwardedFor => Some(X_FORWARDED_FOR),
        ClientIpHeader::Forwarded => Some(FORWARDED),
    };
    // A line that is not text reads as one empty element, which ends the walk.
    name.into_iter()
        .flat_map(|name| headers.get_all(name).iter().rev())
        .flat_map(|value| value.to_str().unwrap_or_default().rsplit(','))
        .take(MAX_HOPS)
        .map(move |entry| match header {
            ClientIpHeader::Forwarded => forwarded_for(entry).and_then(parse_node),
            _ => parse_node(entry),
        })
}

/// The `for` parameter of one `Forwarded` element (RFC 7239).
fn forwarded_for(element: &str) -> Option<&str> {
    element.split(';').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("for")
            .then(|| value.trim())
    })
}

/// An address with an optional port, IPv6 in brackets when it has one, and optionally quoted.
fn parse_node(raw: &str) -> Option<IpAddr> {
    let raw = raw.trim();
    let raw = raw
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(raw);
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip.to_canonical());
    }
    if let Some(bracketed) = raw.strip_prefix('[') {
        let (inner, _) = bracketed.split_once(']')?;
        return inner.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    }
    raw.parse::<SocketAddr>()
        .ok()
        .map(|addr| addr.ip().to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn config(trusted: &[&str], header: ClientIpHeader) -> Arc<DitchConfig> {
        let mut config = DitchConfig::default();
        config.listeners.trusted_proxies = trusted.iter().map(ToString::to_string).collect();
        config.listeners.client_ip_header = header;
        Arc::new(config)
    }

    fn connection(peer: &str) -> ConnectionMetadata {
        ConnectionMetadata::plaintext(
            SocketAddr::new(peer.parse().expect("peer"), 4000),
            "127.0.0.1:443".parse().expect("local"),
        )
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).expect("value"));
        }
        map
    }

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("ip")
    }

    fn resolve(
        trusted: &[&str],
        header: ClientIpHeader,
        peer: &str,
        pairs: &[(&'static str, &str)],
    ) -> ClientAddress {
        ClientResolver::default().resolve(
            &connection(peer),
            &headers(pairs),
            &config(trusted, header),
        )
    }

    #[test]
    fn without_trusted_proxies_the_peer_is_the_client_whatever_it_claims() {
        let client = resolve(
            &[],
            ClientIpHeader::XForwardedFor,
            "198.51.100.7",
            &[("x-forwarded-for", "203.0.113.9")],
        );

        assert_eq!(client.ip, ip("198.51.100.7"));
        assert_eq!(client.proxy, None);
        assert!(client.hops.is_empty());
    }

    #[test]
    fn an_untrusted_peer_cannot_name_a_client() {
        let client = resolve(
            &["10.0.0.0/8"],
            ClientIpHeader::XForwardedFor,
            "198.51.100.7",
            &[("x-forwarded-for", "203.0.113.9")],
        );

        assert_eq!(client.ip, ip("198.51.100.7"));
    }

    #[test]
    fn the_rightmost_untrusted_hop_is_the_client() {
        let client = resolve(
            &["10.0.0.0/8"],
            ClientIpHeader::XForwardedFor,
            "10.0.0.2",
            &[
                ("x-forwarded-for", "1.1.1.1, 203.0.113.9"),
                ("x-forwarded-for", "10.0.0.1"),
            ],
        );

        assert_eq!(client.ip, ip("203.0.113.9"));
        assert_eq!(client.proxy, Some(ip("10.0.0.2")));
        assert!(!client.is_trusted_proxy);
        assert_eq!(
            client.hops,
            [ip("203.0.113.9"), ip("10.0.0.1"), ip("10.0.0.2")]
        );
    }

    #[test]
    fn a_chain_of_trusted_hops_only_is_marked_so_it_is_never_banned() {
        let client = resolve(
            &["10.0.0.0/8"],
            ClientIpHeader::XForwardedFor,
            "10.0.0.2",
            &[("x-forwarded-for", "10.0.0.1")],
        );

        assert_eq!(client.ip, ip("10.0.0.1"));
        assert!(client.is_trusted_proxy);
    }

    #[test]
    fn garbage_stops_the_walk_at_the_last_trusted_hop() {
        let client = resolve(
            &["10.0.0.0/8"],
            ClientIpHeader::XForwardedFor,
            "10.0.0.2",
            &[("x-forwarded-for", "203.0.113.9, unknown")],
        );

        assert_eq!(client.ip, ip("10.0.0.2"));
        assert!(client.is_trusted_proxy);
    }

    #[test]
    fn forwarded_elements_are_read_with_quotes_ports_and_ipv6() {
        for (value, expected) in [
            ("for=192.0.2.60;proto=http;by=203.0.113.43", "192.0.2.60"),
            (r#"for="[2001:db8:cafe::17]:4711""#, "2001:db8:cafe::17"),
            ("For=\"192.0.2.61:8080\"", "192.0.2.61"),
            ("for=192.0.2.1, for=192.0.2.62", "192.0.2.62"),
        ] {
            let client = resolve(
                &["10.0.0.0/8"],
                ClientIpHeader::Forwarded,
                "10.0.0.2",
                &[("forwarded", value)],
            );
            assert_eq!(client.ip, ip(expected), "{value}");
        }
    }

    #[test]
    fn only_the_configured_header_is_read() {
        let pairs = [
            ("x-forwarded-for", "203.0.113.1"),
            ("forwarded", "for=203.0.113.2"),
        ];

        let by_xff = resolve(
            &["10.0.0.0/8"],
            ClientIpHeader::XForwardedFor,
            "10.0.0.2",
            &pairs,
        );
        let by_forwarded = resolve(
            &["10.0.0.0/8"],
            ClientIpHeader::Forwarded,
            "10.0.0.2",
            &pairs,
        );
        let by_none = resolve(&["10.0.0.0/8"], ClientIpHeader::None, "10.0.0.2", &pairs);

        assert_eq!(by_xff.ip, ip("203.0.113.1"));
        assert_eq!(by_forwarded.ip, ip("203.0.113.2"));
        assert_eq!(by_none.ip, ip("10.0.0.2"));
    }

    #[test]
    fn an_xff_header_nominated_as_hop_by_hop_is_ignored() {
        let client = resolve(
            &["10.0.0.0/8"],
            ClientIpHeader::XForwardedFor,
            "10.0.0.2",
            &[
                ("x-forwarded-for", "203.0.113.9"),
                ("connection", "x-forwarded-for"),
            ],
        );

        assert_eq!(client.ip, ip("10.0.0.2"));
    }

    #[test]
    fn a_proxy_protocol_client_is_where_the_walk_continues() {
        let connection = connection("10.0.0.2")
            .with_proxied_client(Some("10.0.0.9:5000".parse().expect("client")));
        let resolver = ClientResolver::default();
        let config = config(&["10.0.0.0/8"], ClientIpHeader::XForwardedFor);

        let direct = resolver.resolve(&connection, &HeaderMap::new(), &config);
        let forwarded = resolver.resolve(
            &connection,
            &headers(&[("x-forwarded-for", "203.0.113.9")]),
            &config,
        );

        assert_eq!(direct.ip, ip("10.0.0.9"));
        assert_eq!(direct.proxy, Some(ip("10.0.0.2")));
        assert_eq!(forwarded.ip, ip("203.0.113.9"));
        assert_eq!(
            forwarded.hops,
            [ip("203.0.113.9"), ip("10.0.0.9"), ip("10.0.0.2")]
        );
    }

    #[test]
    fn mapped_addresses_match_ipv4_ranges() {
        let client = resolve(
            &["10.0.0.0/8"],
            ClientIpHeader::XForwardedFor,
            "::ffff:10.0.0.2",
            &[("x-forwarded-for", "::ffff:203.0.113.9")],
        );

        assert_eq!(client.ip, ip("203.0.113.9"));
    }

    #[test]
    fn a_misspelled_set_name_trusts_nobody() {
        let client = resolve(
            &["no-such-set"],
            ClientIpHeader::XForwardedFor,
            "10.0.0.2",
            &[("x-forwarded-for", "203.0.113.9")],
        );

        assert_eq!(client.ip, ip("10.0.0.2"));
    }
}
