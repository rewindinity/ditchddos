use crate::config::DitchConfig;
use arc_swap::ArcSwap;
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use ip_network::IpNetwork;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

pub const DEFAULT_CLIENT_PREFIX_V6: u8 = 64;
pub const MIN_CLIENT_PREFIX_V6: u8 = 32;
pub const DEFAULT_NETWORK_PREFIX_V6: u8 = 48;
pub const DEFAULT_NETWORK_FACTOR: u64 = 16;
pub const MAX_NETWORK_FACTOR: u64 = 1 << 20;
/// RFC 8305's recommended pause before the next address is tried alongside the previous one.
const CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(250);
const LISTEN_BACKLOG: i32 = 1024;

static CLIENT_PREFIX_V6: AtomicU8 = AtomicU8::new(DEFAULT_CLIENT_PREFIX_V6);
static NETWORK_PREFIX_V6: AtomicU8 = AtomicU8::new(DEFAULT_NETWORK_PREFIX_V6);
static NETWORK_FACTOR: AtomicU64 = AtomicU64::new(DEFAULT_NETWORK_FACTOR);
static PREFER_IPV6: AtomicBool = AtomicBool::new(false);
static KEEP_NARROW: LazyLock<ArcSwap<Vec<IpNetwork>>> = LazyLock::new(ArcSwap::default);

/// Process-wide, like the metrics registry: rate limiters, ban sinks and dialers have no
/// configuration at hand, and a node runs one configuration at a time.
pub fn apply(config: &DitchConfig) {
    CLIENT_PREFIX_V6.store(config.ipv6.client_prefix, Ordering::Relaxed);
    NETWORK_PREFIX_V6.store(config.ipv6.network_prefix, Ordering::Relaxed);
    NETWORK_FACTOR.store(config.ipv6.network_factor, Ordering::Relaxed);
    PREFER_IPV6.store(config.ipv6.prefer, Ordering::Relaxed);
    let keep_narrow = never_widened_over(config, &crate::bans::local_addresses());
    KEEP_NARROW.store(Arc::new(keep_narrow));
}

#[must_use]
pub fn client_prefix_v6() -> u8 {
    CLIENT_PREFIX_V6.load(Ordering::Relaxed)
}

#[must_use]
pub fn prefers_ipv6() -> bool {
    PREFER_IPV6.load(Ordering::Relaxed)
}

#[must_use]
pub fn mask_v6(ip: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let prefix = u32::from(prefix.min(128));
    let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
    Ipv6Addr::from(u128::from(ip) & mask)
}

/// What counts as one client: an IPv4 address, or the IPv6 prefix a subscriber is given, since
/// every address inside it is free to rotate.
#[must_use]
pub fn client_bucket(ip: IpAddr) -> IpAddr {
    client_bucket_with(ip, client_prefix_v6())
}

#[must_use]
pub fn client_bucket_with(ip: IpAddr, prefix_v6: u8) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(mask_v6(v6, prefix_v6)),
        v4 => v4,
    }
}

/// The wider IPv6 prefix `ip` belongs to and the factor its limits are multiplied by, or `None`
/// when no wider count applies.
#[must_use]
pub fn network_bucket(ip: IpAddr) -> Option<(IpAddr, u64)> {
    network_bucket_with(
        ip,
        client_prefix_v6(),
        NETWORK_PREFIX_V6.load(Ordering::Relaxed),
        NETWORK_FACTOR.load(Ordering::Relaxed),
    )
}

fn network_bucket_with(
    ip: IpAddr,
    client_prefix: u8,
    network_prefix: u8,
    factor: u64,
) -> Option<(IpAddr, u64)> {
    let IpAddr::V6(v6) = ip.to_canonical() else {
        return None;
    };
    (factor > 0 && network_prefix < client_prefix)
        .then(|| (IpAddr::V6(mask_v6(v6, network_prefix)), factor))
}

/// How wide an automatic ban of `ip` is: `None` for the address alone, or the client prefix
/// unless that prefix reaches this node, a cluster node or a trusted proxy.
#[must_use]
pub fn ban_prefix(ip: IpAddr) -> Option<u8> {
    ban_prefix_with(ip, client_prefix_v6(), &KEEP_NARROW.load())
}

fn ban_prefix_with(ip: IpAddr, prefix: u8, keep_narrow: &[IpNetwork]) -> Option<u8> {
    let IpAddr::V6(v6) = ip.to_canonical() else {
        return None;
    };
    if prefix >= 128 {
        return None;
    }
    let network = IpNetwork::new_truncate(v6, prefix).ok()?;
    let reaches = keep_narrow
        .iter()
        .any(|protected| network.contains(protected.network_address()) || protected.contains(v6));
    (!reaches).then_some(prefix)
}

fn never_widened_over(config: &DitchConfig, node_addresses: &[IpAddr]) -> Vec<IpNetwork> {
    let mut networks: Vec<IpNetwork> = node_addresses
        .iter()
        .map(|ip| IpNetwork::from(ip.to_canonical()))
        .collect();
    let listeners = &config.listeners;
    for bind in [
        &listeners.http_bind,
        &listeners.https_bind,
        &listeners.panel_bind,
    ] {
        if let Ok(addr) = bind.parse::<SocketAddr>()
            && !addr.ip().is_unspecified()
        {
            networks.push(IpNetwork::from(addr.ip().to_canonical()));
        }
    }
    networks.extend(
        listeners
            .trusted_proxies
            .iter()
            .filter_map(|raw| raw.parse::<crate::bans::BanTarget>().ok())
            .map(crate::bans::BanTarget::network),
    );
    networks.extend(
        config
            .cluster
            .worker_nodes
            .iter()
            .filter_map(|url| crate::bans::url_host_ip(url))
            .map(IpNetwork::from),
    );
    networks.retain(IpNetwork::is_ipv6);
    networks
}

/// An IPv4 client of a dual-stack socket arrives as `::ffff:a.b.c.d`.
#[must_use]
pub fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// Connects to every address `host` resolves to in turn, starting the next attempt when the
/// previous one has not connected within 250 ms (RFC 8305), so a broken route of one family
/// costs a moment rather than the whole connect timeout.
pub async fn connect_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    let addresses = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::net::lookup_host((host, port)).await?.collect(),
    };
    race(order(addresses, prefers_ipv6())).await
}

const RESOLVE_TTL: Duration = Duration::from_secs(10);
const RESOLVE_CACHE_MAX: usize = 1024;

type Resolved = dashmap::DashMap<(String, u16), (Instant, Vec<SocketAddr>)>;

fn resolved() -> &'static Resolved {
    static RESOLVED: std::sync::OnceLock<Resolved> = std::sync::OnceLock::new();
    RESOLVED.get_or_init(Resolved::default)
}

/// [`connect_tcp`] with the resolver's answer kept for [`RESOLVE_TTL`]. A failed connect forgets
/// the answer, so a host that moved is resolved again on the next attempt.
pub async fn connect_tcp_cached(host: &str, port: u16) -> io::Result<TcpStream> {
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return TcpStream::connect(canonical(SocketAddr::new(ip, port))).await;
    }

    let key = (host.to_owned(), port);
    let cache = resolved();
    let known = cache
        .get(&key)
        .filter(|entry| entry.0.elapsed() < RESOLVE_TTL)
        .map(|entry| entry.1.clone());
    let addresses = match known {
        Some(addresses) => addresses,
        None => {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
            let ordered = order(found, prefers_ipv6());
            if cache.len() >= RESOLVE_CACHE_MAX {
                cache.clear();
            }
            cache.insert(key.clone(), (Instant::now(), ordered.clone()));
            ordered
        }
    };
    let connected = race(addresses).await;
    if connected.is_err() {
        cache.remove(&key);
    }
    connected
}

/// Alternates the families, beginning with IPv6 when it is preferred and otherwise with the
/// resolver's first answer, which already follows the host's RFC 6724 policy.
fn order(addresses: Vec<SocketAddr>, prefer_ipv6: bool) -> Vec<SocketAddr> {
    let mut unique: Vec<SocketAddr> = Vec::with_capacity(addresses.len());
    for addr in addresses {
        let addr = canonical(addr);
        if !unique.contains(&addr) {
            unique.push(addr);
        }
    }
    let first_v6 = prefer_ipv6 || unique.first().is_some_and(SocketAddr::is_ipv6);
    let (first, second): (Vec<SocketAddr>, Vec<SocketAddr>) = unique
        .into_iter()
        .partition(|addr| addr.is_ipv6() == first_v6);
    let mut ordered = Vec::with_capacity(first.len() + second.len());
    let (mut first, mut second) = (first.into_iter(), second.into_iter());
    loop {
        match (first.next(), second.next()) {
            (None, None) => break,
            (a, b) => ordered.extend(a.into_iter().chain(b)),
        }
    }
    ordered
}

async fn race(addresses: Vec<SocketAddr>) -> io::Result<TcpStream> {
    let mut waiting = addresses.into_iter();
    let mut attempts = FuturesUnordered::new();
    let mut last_error = None;
    loop {
        if attempts.is_empty() {
            match waiting.next() {
                Some(addr) => attempts.push(TcpStream::connect(addr)),
                None => {
                    return Err(last_error.unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "the host has no address")
                    }));
                }
            }
        }
        let more = waiting.len() > 0;
        tokio::select! {
            Some(result) = attempts.next() => match result {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    last_error = Some(err);
                    if let Some(addr) = waiting.next() {
                        attempts.push(TcpStream::connect(addr));
                    }
                }
            },
            () = tokio::time::sleep(CONNECTION_ATTEMPT_DELAY), if more => {
                if let Some(addr) = waiting.next() {
                    attempts.push(TcpStream::connect(addr));
                }
            }
        }
    }
}

/// `[::]` always takes IPv4 too, whatever `net.ipv6.bindv6only` says, and with `prefer_ipv6` so
/// does `0.0.0.0`, unless this kernel has no IPv6.
pub fn listen_tcp(addr: SocketAddr, prefer_ipv6: bool) -> io::Result<std::net::TcpListener> {
    listening(open(addr, Type::STREAM, Protocol::TCP, prefer_ipv6, false)?)
}

fn listening(socket: Socket) -> io::Result<std::net::TcpListener> {
    socket.listen(LISTEN_BACKLOG)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// `count` sockets on one address, each with its own accept queue, so that accepting scales past
/// one core. The kernel spreads connections over them by address and port.
pub fn listen_group(
    addr: SocketAddr,
    prefer_ipv6: bool,
    count: usize,
) -> io::Result<Vec<tokio::net::TcpListener>> {
    if count <= 1 {
        let listener = listen_tcp(addr, prefer_ipv6)?;
        return Ok(vec![tokio::net::TcpListener::from_std(listener)?]);
    }
    // `SO_REUSEPORT` would join a port another instance of this user holds instead of failing.
    // Port `0` needs no check: the kernel never picks a port that is in use for it.
    if addr.port() != 0 {
        drop(open(addr, Type::STREAM, Protocol::TCP, prefer_ipv6, false)?);
    }
    let first = open(addr, Type::STREAM, Protocol::TCP, prefer_ipv6, true)?;
    let bound = first
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("the listener has no IP address"))?;
    let only_v6 = if bound.is_ipv6() {
        Some(first.only_v6()?)
    } else {
        None
    };
    let mut group = Vec::with_capacity(count);
    group.push(tokio::net::TcpListener::from_std(listening(first)?)?);
    for _ in 1..count {
        let socket = bind(bound, Type::STREAM, Protocol::TCP, only_v6, true)?;
        group.push(tokio::net::TcpListener::from_std(listening(socket)?)?);
    }
    Ok(group)
}

pub async fn listen(addr: SocketAddr, prefer_ipv6: bool) -> io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::from_std(listen_tcp(addr, prefer_ipv6)?)
}

pub fn bind_udp(addr: SocketAddr, prefer_ipv6: bool) -> io::Result<std::net::UdpSocket> {
    Ok(open(addr, Type::DGRAM, Protocol::UDP, prefer_ipv6, false)?.into())
}

fn open(
    addr: SocketAddr,
    kind: Type,
    protocol: Protocol,
    prefer: bool,
    shared: bool,
) -> io::Result<Socket> {
    let dual = match addr.ip() {
        IpAddr::V6(ip) if ip.is_unspecified() => Some(addr),
        IpAddr::V4(ip) if ip.is_unspecified() && prefer => Some(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            addr.port(),
        )),
        _ => None,
    };
    if let Some(dual) = dual {
        match bind(dual, kind, protocol, Some(false), shared) {
            Ok(socket) => return Ok(socket),
            Err(err) if addr.is_ipv4() && no_ipv6(&err) => {
                tracing::info!(%addr, "IPv6 is unavailable, so this listener takes IPv4 only");
            }
            Err(err) => return Err(err),
        }
    }
    bind(addr, kind, protocol, None, shared)
}

fn bind(
    addr: SocketAddr,
    kind: Type,
    protocol: Protocol,
    only_v6: Option<bool>,
    shared: bool,
) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
    if let Some(only_v6) = only_v6 {
        socket.set_only_v6(only_v6)?;
    }
    #[cfg(unix)]
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    #[cfg(unix)]
    if shared {
        socket.set_reuse_port(true)?;
    }
    socket.bind(&addr.into())?;
    Ok(socket)
}

fn no_ipv6(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL | libc::EPROTONOSUPPORT)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(raw: &str) -> SocketAddr {
        raw.parse().expect("socket address")
    }

    #[tokio::test]
    async fn a_resolved_host_is_remembered_until_a_connect_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("address").port();
        let key = ("localhost".to_owned(), port);

        connect_tcp_cached("localhost", port)
            .await
            .expect("connect");
        assert!(resolved().contains_key(&key));
        connect_tcp_cached("localhost", port)
            .await
            .expect("connect from the cache");

        drop(listener);
        assert!(connect_tcp_cached("localhost", port).await.is_err());
        assert!(!resolved().contains_key(&key), "a failure resolves afresh");
    }

    #[tokio::test]
    async fn a_listener_group_shares_one_port_and_still_refuses_a_busy_one() {
        let group = listen_group(addr("127.0.0.1:0"), false, 4).expect("group");
        let bound = group[0].local_addr().expect("address");
        assert_eq!(group.len(), 4);
        assert!(
            group
                .iter()
                .all(|listener| listener.local_addr().ok() == Some(bound))
        );

        let (accepted, mut streams) = tokio::sync::mpsc::unbounded_channel();
        for listener in group {
            let accepted = accepted.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let _ = accepted.send(stream);
                }
            });
        }
        let mut clients = Vec::new();
        for _ in 0..32 {
            clients.push(TcpStream::connect(bound).await.expect("connect"));
            assert!(streams.recv().await.is_some());
        }

        assert!(listen_tcp(bound, false).is_err());
        assert!(listen_group(bound, false, 4).is_err());
    }

    #[test]
    fn a_prefix_keeps_only_its_leading_bits() {
        let ip: Ipv6Addr = "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().expect("ip");
        assert_eq!(
            mask_v6(ip, 64),
            "2001:db8:1:2::".parse::<Ipv6Addr>().expect("ip")
        );
        assert_eq!(
            mask_v6(ip, 48),
            "2001:db8:1::".parse::<Ipv6Addr>().expect("ip")
        );
        assert_eq!(
            mask_v6(ip, 56),
            "2001:db8:1::".parse::<Ipv6Addr>().expect("ip")
        );
        assert_eq!(mask_v6(ip, 128), ip);
        assert_eq!(mask_v6(ip, 0), Ipv6Addr::UNSPECIFIED);
    }

    #[test]
    fn mapped_clients_count_as_ipv4_and_ipv6_as_their_prefix() {
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().expect("ip");
        assert_eq!(
            client_bucket_with(mapped, 64),
            "192.0.2.7".parse::<IpAddr>().expect("ip")
        );
        let v6: IpAddr = "2001:db8:1:2:3::9".parse().expect("ip");
        assert_eq!(
            client_bucket_with(v6, 48),
            "2001:db8:1::".parse::<IpAddr>().expect("ip")
        );
        assert_eq!(client_bucket_with(v6, 128), v6);
    }

    #[test]
    fn the_wider_count_covers_ipv6_prefixes_shorter_than_a_client() {
        let ip = |raw: &str| raw.parse::<IpAddr>().expect("ip");
        assert_eq!(
            network_bucket_with(ip("2001:db8:1:2::5"), 64, 48, 16),
            Some((ip("2001:db8:1::"), 16))
        );
        assert_eq!(
            network_bucket_with(ip("::ffff:192.0.2.1"), 64, 48, 16),
            None
        );
        assert_eq!(network_bucket_with(ip("2001:db8::1"), 48, 48, 16), None);
        assert_eq!(network_bucket_with(ip("2001:db8::1"), 64, 48, 0), None);
    }

    #[test]
    fn a_ban_stays_narrow_where_its_prefix_would_reach_a_protected_address() {
        let attacker: IpAddr = "2001:db8:1:2::bad".parse().expect("ip");
        assert_eq!(ban_prefix_with(attacker, 64, &[]), Some(64));
        assert_eq!(ban_prefix_with(attacker, 128, &[]), None);
        assert_eq!(
            ban_prefix_with("192.0.2.1".parse().expect("ip"), 64, &[]),
            None
        );

        let neighbour = IpNetwork::from("2001:db8:1:2::1".parse::<IpAddr>().expect("ip"));
        assert_eq!(ban_prefix_with(attacker, 64, &[neighbour]), None);
        let elsewhere = IpNetwork::from("2001:db8:1:3::1".parse::<IpAddr>().expect("ip"));
        assert_eq!(ban_prefix_with(attacker, 64, &[elsewhere]), Some(64));
        let proxies: IpNetwork = "2001:db8::/32".parse().expect("network");
        assert_eq!(ban_prefix_with(attacker, 64, &[proxies]), None);
    }

    #[test]
    fn protected_addresses_come_from_the_node_its_cluster_and_its_proxies() {
        let mut config = DitchConfig::default();
        config.listeners.trusted_proxies =
            vec!["2001:db8:aa::/48".to_string(), "proxies".to_string()];
        config.cluster.worker_nodes = vec!["https://[2001:db8:bb::7]:9443".to_string()];
        config.listeners.https_bind = "[2001:db8:cc::1]:443".to_string();
        let node: IpAddr = "2001:db8:dd::1".parse().expect("ip");

        let networks: Vec<String> =
            never_widened_over(&config, &[node, "10.0.0.1".parse().expect("ip")])
                .iter()
                .map(ToString::to_string)
                .collect();

        assert_eq!(
            networks,
            [
                "2001:db8:dd::1/128",
                "2001:db8:cc::1/128",
                "2001:db8:aa::/48",
                "2001:db8:bb::7/128"
            ]
        );
    }

    #[test]
    fn families_alternate_from_the_preferred_one() {
        let resolved = vec![
            addr("192.0.2.1:80"),
            addr("192.0.2.2:80"),
            addr("[2001:db8::1]:80"),
            addr("[2001:db8::2]:80"),
            addr("192.0.2.1:80"),
        ];

        assert_eq!(
            order(resolved.clone(), true),
            [
                addr("[2001:db8::1]:80"),
                addr("192.0.2.1:80"),
                addr("[2001:db8::2]:80"),
                addr("192.0.2.2:80"),
            ]
        );
        assert_eq!(
            order(resolved, false),
            [
                addr("192.0.2.1:80"),
                addr("[2001:db8::1]:80"),
                addr("192.0.2.2:80"),
                addr("[2001:db8::2]:80"),
            ]
        );
        assert_eq!(
            order(vec![addr("[::ffff:192.0.2.9]:80")], true),
            [addr("192.0.2.9:80")]
        );
    }

    #[tokio::test]
    async fn an_address_that_never_answers_does_not_hold_up_the_next() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let live = listener.local_addr().expect("addr");
        // TEST-NET-1 is never routed, so the first attempt hangs or fails.
        let silent = addr("192.0.2.1:9");

        let started = std::time::Instant::now();
        let stream = tokio::time::timeout(Duration::from_secs(5), race(vec![silent, live]))
            .await
            .expect("not stuck behind the silent address")
            .expect("connected");

        assert_eq!(stream.peer_addr().expect("peer"), live);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn a_dual_stack_listener_takes_ipv4_clients_as_mapped_addresses() {
        let Ok(listener) = listen(addr("0.0.0.0:0"), true).await else {
            return;
        };
        let local = listener.local_addr().expect("addr");
        if local.is_ipv4() {
            // This kernel has no IPv6; the fallback is what is under test then.
            return;
        }

        let client = TcpStream::connect(("127.0.0.1", local.port()))
            .await
            .expect("an IPv4 client reaches the [::] listener");
        let (_, peer) = listener.accept().await.expect("accept");

        assert_eq!(canonical(peer), client.local_addr().expect("local"));
        let v6 = TcpStream::connect(("::1", local.port())).await;
        assert!(v6.is_ok(), "{v6:?}");
    }

    #[tokio::test]
    async fn a_plain_ipv4_bind_stays_ipv4_without_the_preference() {
        let listener = listen(addr("127.0.0.1:0"), true).await.expect("listener");
        assert!(listener.local_addr().expect("addr").is_ipv4());
        let listener = listen(addr("0.0.0.0:0"), false).await.expect("listener");
        assert!(listener.local_addr().expect("addr").is_ipv4());
    }
}
