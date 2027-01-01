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

    fn with_trusted<R>(
        &self,
        config: &Arc<DitchConfig>,
        f: impl FnOnce(&TrustedProxies) -> R,
    ) -> R {
        let cached = self.cache.load();
        if let Some(compiled) = cached
            .as_ref()
            .filter(|compiled| Arc::ptr_eq(&compiled.config, config))
        {
            return f(compiled);
        }
        drop(cached);
        f(&self.compile(config))
    }

    fn compile(&self, config: &Arc<DitchConfig>) -> Arc<TrustedProxies> {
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
        self.with_trusted(config, |trusted| {
            !trusted.is_empty() && self.contains(trusted, ip)
        })
    }

    /// Walks from the TCP peer towards the client and stops at the first hop that is not a
    /// trusted proxy, so that whatever a client wrote further left is never believed. An
    /// unreadable hop inside the trusted part of the chain is refused: taking the proxy as the
    /// client would either exempt the sender from bans or let it get the proxy banned.
    pub(crate) fn resolve(
        &self,
        connection: &ConnectionMetadata,
        headers: &HeaderMap,
        config: &Arc<DitchConfig>,
    ) -> Result<ClientAddress, UnreadableChain> {
        self.with_trusted(config, |trusted| {
            self.resolve_with(trusted, connection, headers, config)
        })
    }

    fn resolve_with(
        &self,
        trusted: &TrustedProxies,
        connection: &ConnectionMetadata,
        headers: &HeaderMap,
        config: &DitchConfig,
    ) -> Result<ClientAddress, UnreadableChain> {
        let mut client = ClientAddress::direct(connection);
        if trusted.is_empty() || !self.contains(trusted, client.ip) {
            return Ok(client);
        }

        client.sender_trusted = true;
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
                return Err(UnreadableChain);
            };
            outer.push(hop);
            if !self.contains(trusted, hop) {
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
        Ok(client)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnreadableChain;

/// Right to left. `None` is a hop that is not an address, past which nothing can be trusted.
fn header_hops(
    headers: &HeaderMap,
    header: ClientIpHeader,
) -> impl Iterator<Item = Option<IpAddr>> + '_ {
    let mut name = match header {
        ClientIpHeader::None => None,
        ClientIpHeader::XForwardedFor => Some(X_FORWARDED_FOR),
        ClientIpHeader::Forwarded => Some(FORWARDED),
    };
    // A client could otherwise have a proxy drop it as hop-by-hop after it was read.
    let hop_by_hop = header == ClientIpHeader::XForwardedFor
        && headers.contains_key(X_FORWARDED_FOR)
        && headers_contain_token(headers, &CONNECTION, "x-forwarded-for");
    if hop_by_hop {
        name = None;
    }
    // Split before decoding, so that bytes a client wrote spoil only its own elements and never
    // the hop a proxy appended to the same line.
    let elements = name
        .into_iter()
        .flat_map(|name| headers.get_all(name).iter().rev())
        .flat_map(|value| value.as_bytes().rsplit(|&byte| byte == b','))
        .map(|element| std::str::from_utf8(element).unwrap_or_default());
    std::iter::once("")
        .filter(move |_| hop_by_hop)
        .chain(elements)
        .take(MAX_HOPS)
        .map(move |entry| match header {
            ClientIpHeader::Forwarded => forwarded_for(entry).and_then(parse_node),
            _ => parse_node(entry),
        })
}

/// The `for` parameter of one `Forwarded` element (RFC 7239).
pub(crate) fn forwarded_for(element: &str) -> Option<&str> {
    element.split(';').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("for")
            .then(|| value.trim())
    })
}

/// An address with an optional port, IPv6 in brackets when it has one, and optionally quoted.
pub(crate) fn parse_node(raw: &str) -> Option<IpAddr> {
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
        ClientResolver::default()
            .resolve(&connection(peer), &headers(pairs), &config(trusted, header))
            .expect("readable chain")
    }

    fn resolve_raw(pairs: &[(&'static str, &[u8])]) -> Result<ClientAddress, UnreadableChain> {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_bytes(value).expect("value"));
        }
        ClientResolver::default().resolve(
            &connection("10.0.0.2"),
            &map,
            &config(&["10.0.0.0/8"], ClientIpHeader::XForwardedFor),
        )
    }

    #[test]
    fn one_resolver_follows_each_new_snapshot() {
        let resolver = ClientResolver::default();
        let peer = connection("10.0.0.2");
        let claim = headers(&[("x-forwarded-for", "203.0.113.9")]);
        let trusting = config(&["10.0.0.0/8"], ClientIpHeader::XForwardedFor);
        let distrusting = config(&["192.0.2.0/24"], ClientIpHeader::XForwardedFor);
        let resolve = |config: &Arc<DitchConfig>| resolver.resolve(&peer, &claim, config);

        for _ in 0..2 {
            let client = resolve(&trusting).expect("readable");
            assert_eq!(client.ip, ip("203.0.113.9"));
            assert_eq!(client.hops, [ip("203.0.113.9"), ip("10.0.0.2")]);
            assert!(resolver.is_trusted(&trusting, ip("10.1.2.3")));
        }
        let client = resolve(&distrusting).expect("readable");
        assert_eq!(client.ip, ip("10.0.0.2"));
        assert!(client.hops.is_empty());
        assert!(!resolver.is_trusted(&distrusting, ip("10.1.2.3")));
        assert_eq!(resolve(&trusting).expect("readable").ip, ip("203.0.113.9"));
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
    fn garbage_inside_the_trusted_chain_is_refused() {
        assert_eq!(
            resolve_raw(&[("x-forwarded-for", b"203.0.113.9, unknown")]),
            Err(UnreadableChain)
        );
        assert_eq!(
            resolve_raw(&[("x-forwarded-for", b"203.0.113.9, unknown, 10.0.0.1")]),
            Err(UnreadableChain)
        );
    }

    #[test]
    fn client_bytes_outside_ascii_do_not_hide_the_hop_a_proxy_appended() {
        for value in [&b"\xff, 203.0.113.9"[..], b"caf\xc3\xa9, 203.0.113.9"] {
            let client = resolve_raw(&[("x-forwarded-for", value)]).expect("readable chain");
            assert_eq!(client.ip, ip("203.0.113.9"));
            assert!(!client.is_trusted_proxy);
        }
    }

    #[test]
    fn garbage_left_of_the_client_is_never_read() {
        let client =
            resolve_raw(&[("x-forwarded-for", b"unknown, 203.0.113.9")]).expect("readable chain");
        assert_eq!(client.ip, ip("203.0.113.9"));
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
    fn an_xff_header_nominated_as_hop_by_hop_is_refused() {
        assert_eq!(
            resolve_raw(&[
                ("x-forwarded-for", b"203.0.113.9"),
                ("connection", b"x-forwarded-for"),
            ]),
            Err(UnreadableChain)
        );
        let client = resolve_raw(&[("connection", b"x-forwarded-for")]).expect("no chain");
        assert_eq!(client.ip, ip("10.0.0.2"));
        assert!(client.is_trusted_proxy);
    }

    #[test]
    fn a_proxy_protocol_client_is_where_the_walk_continues() {
        let connection = connection("10.0.0.2")
            .with_proxied_client(Some("10.0.0.9:5000".parse().expect("client")));
        let resolver = ClientResolver::default();
        let config = config(&["10.0.0.0/8"], ClientIpHeader::XForwardedFor);

        let direct = resolver
            .resolve(&connection, &HeaderMap::new(), &config)
            .expect("no chain");
        let forwarded = resolver
            .resolve(
                &connection,
                &headers(&[("x-forwarded-for", "203.0.113.9")]),
                &config,
            )
            .expect("readable chain");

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
