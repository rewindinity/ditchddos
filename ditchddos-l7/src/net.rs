use crate::config::DitchConfig;
use arc_swap::ArcSwap;
use futures_util::StreamExt;
use futures_util::future::{BoxFuture, FutureExt, Shared};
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
static ALLOW_PRIVATE_OUTBOUND: AtomicBool = AtomicBool::new(false);
static KEEP_NARROW: LazyLock<ArcSwap<Vec<IpNetwork>>> = LazyLock::new(ArcSwap::default);

/// Process-wide, like the metrics registry: rate limiters, ban sinks and dialers have no
/// configuration at hand, and a node runs one configuration at a time.
pub fn apply(config: &DitchConfig) {
    CLIENT_PREFIX_V6.store(config.ipv6.client_prefix, Ordering::Relaxed);
    NETWORK_PREFIX_V6.store(config.ipv6.network_prefix, Ordering::Relaxed);
    NETWORK_FACTOR.store(config.ipv6.network_factor, Ordering::Relaxed);
    PREFER_IPV6.store(config.ipv6.prefer, Ordering::Relaxed);
    ALLOW_PRIVATE_OUTBOUND.store(config.allow_private_outbound, Ordering::Relaxed);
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

/// Reachable from the internet at large: not loopback, private, CGNAT, link-local, ULA, multicast
/// or reserved, including IPv4 embedded in the NAT64 prefix.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (b & 0xc0) == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b & 0xfe) == 18))
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [.., high, low] = segments;
                return is_public(IpAddr::V4(std::net::Ipv4Addr::from(
                    (u32::from(high) << 16) | u32::from(low),
                )));
            }
            if segments[0] == 0x2002 {
                // 6to4 carries the packet to the IPv4 address it holds.
                return is_public(IpAddr::V4(std::net::Ipv4Addr::from(
                    (u32::from(segments[1]) << 16) | u32::from(segments[2]),
                )));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || segments[..6] == [0; 6]
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xffc0) == 0xfec0
                || segments[..3] == [0x64, 0xff9b, 1])
        }
    }
}

/// [`connect_tcp`] for destinations an API token may choose: feeds, User-Agent sources, ntfy and
/// SMTP. Checked after resolution, so neither a name nor a redirect can point inward, unless
/// `allow_private_outbound` is set.
pub async fn connect_tcp_outbound(host: &str, port: u16) -> io::Result<TcpStream> {
    if ALLOW_PRIVATE_OUTBOUND.load(Ordering::Relaxed)
        || (cfg!(test) && PRIVATE_OUTBOUND_IN_TESTS.load(Ordering::Relaxed))
    {
        return connect_tcp(host, port).await;
    }
    connect_tcp_public(host, port).await
}

/// Apart from the configured flag, which other tests reset through [`apply`].
static PRIVATE_OUTBOUND_IN_TESTS: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
pub(crate) fn allow_private_outbound_in_tests() {
    PRIVATE_OUTBOUND_IN_TESTS.store(true, Ordering::Relaxed);
}

async fn connect_tcp_public(host: &str, port: u16) -> io::Result<TcpStream> {
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    let addresses: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::net::lookup_host((host, port)).await?.collect(),
    };
    let public: Vec<SocketAddr> = addresses
        .into_iter()
        .filter(|addr| is_public(addr.ip()))
        .collect();
    if public.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a public address; set `allow_private_outbound` in config.json to reach it",
        ));
    }
    race(order(public, prefers_ipv6())).await
}

const RESOLVE_TTL: Duration = Duration::from_secs(10);
const RESOLVE_CACHE_MAX: usize = 1024;

/// How long a failed lookup answers for the next ones. Short, so that a backend comes back within
/// about a second of its name.
const RESOLVE_FAILURE_TTL: Duration = Duration::from_secs(1);

/// When the lookup ended and what it found. An [`io::Error`] cannot be cloned for every waiter.
type Answer = (Instant, Result<Vec<SocketAddr>, (io::ErrorKind, String)>);
/// One lookup under way or finished. Everyone who needs the name waits for the same one: each
/// occupies a blocking thread until the resolver gives up, long after its callers have, and those
/// threads also serve files and compression for every other domain.
type Lookup = Shared<BoxFuture<'static, Answer>>;
type Resolved = dashmap::DashMap<(String, u16), Lookup>;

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

    let addresses = resolve_cached(host, port).await?;
    let connected = race(addresses).await;
    if connected.is_err() {
        // A lookup under way was started after the answer that failed here, so it stays.
        resolved().remove_if(&(host.to_owned(), port), |_, lookup| {
            lookup.peek().is_some()
        });
    }
    connected
}

/// The addresses of `host` in the order to try them, from an answer at most [`RESOLVE_TTL`] old.
pub(crate) async fn resolve_cached(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![canonical(SocketAddr::new(ip, port))]);
    }
    resolve_shared(resolved(), (host.to_owned(), port), |key| async move {
        let found: Vec<SocketAddr> = tokio::net::lookup_host(key).await?.collect();
        Ok(order(found, prefers_ipv6()))
    })
    .await
}

fn is_fresh((ended, found): &Answer) -> bool {
    let ttl = match found {
        Ok(_) => RESOLVE_TTL,
        Err(_) => RESOLVE_FAILURE_TTL,
    };
    ended.elapsed() < ttl
}

fn is_current(lookup: &Lookup) -> bool {
    lookup.peek().is_none_or(is_fresh)
}

async fn resolve_shared<F>(
    cache: &Resolved,
    key: (String, u16),
    look_up: impl Fn((String, u16)) -> F,
) -> io::Result<Vec<SocketAddr>>
where
    F: Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
{
    loop {
        let current = cache
            .get(&key)
            .filter(|lookup| is_current(lookup))
            .map(|lookup| lookup.clone());
        let lookup = match current {
            Some(lookup) => lookup,
            None => start_lookup(cache, &key, &look_up),
        };
        let answer = lookup.await;
        // One whose callers had all given up may have ended long ago, unseen until now.
        if is_fresh(&answer) {
            return answer
                .1
                .map_err(|(kind, message)| io::Error::new(kind, message));
        }
    }
}

/// Decided under the entry's lock, so that callers arriving together start one lookup.
fn start_lookup<F>(
    cache: &Resolved,
    key: &(String, u16),
    look_up: impl Fn((String, u16)) -> F,
) -> Lookup
where
    F: Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
{
    if cache.len() >= RESOLVE_CACHE_MAX {
        cache.retain(|_, lookup| lookup.peek().is_none());
    }
    let entry = match cache.entry(key.clone()) {
        dashmap::Entry::Occupied(held) if is_current(held.get()) => return held.get().clone(),
        entry => entry,
    };
    let running = look_up(key.clone());
    // A task of its own, so that it notes when it ended even if nobody waits any more.
    let task = tokio::spawn(async move {
        let found = running.await;
        let found = found.map_err(|err| (err.kind(), err.to_string()));
        (Instant::now(), found)
    });
    let lookup = async move {
        task.await.unwrap_or_else(|err| {
            let failed = (io::ErrorKind::Other, err.to_string());
            (Instant::now(), Err(failed))
        })
    }
    .boxed()
    .shared();
    entry.insert(lookup.clone());
    lookup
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
    shared_group(addr, Type::STREAM, Protocol::TCP, prefer_ipv6, count)?
        .into_iter()
        .map(|socket| tokio::net::TcpListener::from_std(listening(socket)?))
        .collect()
}

/// [`listen_group`] for datagrams: each client's reach one socket, in the order they came.
pub(crate) fn bind_udp_group(
    addr: SocketAddr,
    prefer_ipv6: bool,
    count: usize,
) -> io::Result<Vec<tokio::net::UdpSocket>> {
    let sockets = if count <= 1 {
        vec![open(addr, Type::DGRAM, Protocol::UDP, prefer_ipv6, false)?]
    } else {
        shared_group(addr, Type::DGRAM, Protocol::UDP, prefer_ipv6, count)?
    };
    sockets
        .into_iter()
        .map(|socket| {
            socket.set_nonblocking(true)?;
            tokio::net::UdpSocket::from_std(socket.into())
        })
        .collect()
}

fn shared_group(
    addr: SocketAddr,
    kind: Type,
    protocol: Protocol,
    prefer_ipv6: bool,
    count: usize,
) -> io::Result<Vec<Socket>> {
    // `SO_REUSEPORT` would join a port another instance of this user holds instead of failing.
    // Port `0` needs no check: the kernel never picks a port that is in use for it.
    if addr.port() != 0 {
        drop(open(addr, kind, protocol, prefer_ipv6, false)?);
    }
    let first = open(addr, kind, protocol, prefer_ipv6, true)?;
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
    group.push(first);
    for _ in 1..count {
        group.push(bind(bound, kind, protocol, only_v6, true)?);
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

/// Without descriptors or memory `accept` fails at once, and it would again on the next turn.
const ACCEPT_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(100);
const ACCEPT_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Default)]
pub(crate) struct AcceptErrors {
    logged: Option<std::time::Instant>,
    unlogged: u64,
}

impl AcceptErrors {
    /// Waits out an exhausted resource instead of spinning on it, and logs at most once a second.
    pub(crate) async fn handle(&mut self, err: &std::io::Error, listener: &'static str) {
        let exhausted = matches!(
            err.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        );
        let now = std::time::Instant::now();
        if self
            .logged
            .is_none_or(|at| now.duration_since(at) >= ACCEPT_LOG_INTERVAL)
        {
            tracing::warn!(
                error = %err,
                listener,
                exhausted,
                also_failed = self.unlogged,
                "Failed to accept a connection"
            );
            self.logged = Some(now);
            self.unlogged = 0;
        } else {
            self.unlogged += 1;
        }
        if exhausted {
            tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
        }
    }
}

/// The panel, cluster API and metrics listeners of this process. A backend is never let reach
/// them: the edge connects from this host, so a domain's backend pointed at one would hand its
/// clients a way past the panel's allow list.
static ADMIN_LISTENERS: std::sync::Mutex<Vec<SocketAddr>> = std::sync::Mutex::new(Vec::new());

pub(crate) fn register_admin_listener(addr: SocketAddr) {
    let mut listeners = ADMIN_LISTENERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !listeners.contains(&addr) {
        listeners.push(addr);
    }
}

/// Whether a connection to `peer` reaches one of [`register_admin_listener`]'s listeners.
pub(crate) fn is_admin_listener(peer: SocketAddr) -> bool {
    let peer = canonical(peer);
    let listeners: Vec<SocketAddr> = ADMIN_LISTENERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .copied()
        .filter(|listener| listener.port() == peer.port())
        .collect();
    if listeners.is_empty() {
        return false;
    }
    let local = || {
        peer.ip().is_loopback()
            || peer.ip().is_unspecified()
            || crate::bans::local_addresses()
                .iter()
                .any(|ip| ip.to_canonical() == peer.ip())
    };
    listeners.iter().any(|listener| {
        let listener = canonical(*listener);
        listener.ip() == peer.ip() || (listener.ip().is_unspecified() && local())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_listeners_are_recognized_by_port_and_local_address() {
        register_admin_listener(addr("127.0.0.1:47611"));
        register_admin_listener(addr("0.0.0.0:47612"));
        assert!(is_admin_listener(addr("127.0.0.1:47611")));
        assert!(!is_admin_listener(addr("127.0.0.1:47613")));
        assert!(
            is_admin_listener(addr("127.0.0.1:47612")),
            "a wildcard bind on loopback"
        );
        assert!(is_admin_listener(addr("[::ffff:127.0.0.1]:47612")));
        assert!(
            !is_admin_listener(addr("203.0.113.9:47612")),
            "not this host"
        );
    }

    #[test]
    fn only_addresses_the_internet_can_reach_are_public() {
        for public in [
            "203.0.113.9",
            "8.8.8.8",
            "2606:4700::1111",
            "64:ff9b::808:808",
        ] {
            assert!(is_public(public.parse().expect("ip")), "{public}");
        }
        for inward in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "64:ff9b::a9fe:a9fe",
            "2002:a00:1::1",
            "2002:7f00:1::",
            "64:ff9b:1::a00:1",
            "fec0::1",
        ] {
            assert!(!is_public(inward.parse().expect("ip")), "{inward}");
        }
    }

    #[tokio::test]
    async fn token_chosen_destinations_never_reach_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("address").port();
        for host in ["127.0.0.1", "localhost", "[::1]"] {
            let err = connect_tcp_public(host, port).await.expect_err("refused");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{host}");
        }
    }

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
    async fn callers_share_a_lookup_that_outlives_them_and_its_failure() {
        use std::sync::atomic::AtomicUsize;

        let cache = Resolved::default();
        let started = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let resolve = || {
            let (started, release) = (Arc::clone(&started), Arc::clone(&release));
            resolve_shared(&cache, ("backend.test".to_owned(), 80), move |_| {
                let (started, release) = (Arc::clone(&started), Arc::clone(&release));
                async move {
                    started.fetch_add(1, Ordering::Relaxed);
                    let _permit = release.acquire().await;
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "no DNS server answered",
                    ))
                }
            })
        };

        for _ in 0..5 {
            let waiting = futures_util::future::join_all((0..100).map(|_| resolve()));
            assert!(
                tokio::time::timeout(Duration::from_millis(10), waiting)
                    .await
                    .is_err(),
                "still resolving"
            );
        }
        assert_eq!(started.load(Ordering::Relaxed), 1);

        release.add_permits(1);
        for _ in 0..3 {
            let err = resolve().await.expect_err("failed");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(err.to_string(), "no DNS server answered");
        }
        assert_eq!(started.load(Ordering::Relaxed), 1, "the failure is kept");

        tokio::time::sleep(RESOLVE_FAILURE_TTL).await;
        assert!(resolve().await.is_err());
        assert_eq!(started.load(Ordering::Relaxed), 2, "but not for long");

        // Abandoned, then failing unseen: the next caller must not get that old answer.
        release.forget_permits(1);
        tokio::time::sleep(RESOLVE_FAILURE_TTL).await;
        let abandoned = tokio::time::timeout(Duration::from_millis(10), resolve()).await;
        assert!(abandoned.is_err());
        release.add_permits(1);
        tokio::time::sleep(RESOLVE_FAILURE_TTL + Duration::from_millis(50)).await;
        assert!(resolve().await.is_err());
        assert_eq!(started.load(Ordering::Relaxed), 4);
    }

    #[tokio::test]
    async fn a_datagram_group_keeps_each_client_on_one_socket() {
        use std::io::Read as _;
        let group = bind_udp_group(addr("127.0.0.1:0"), false, 4).expect("group");
        let bound = group[0].local_addr().expect("address");
        assert!(bind_udp_group(bound, false, 4).is_err(), "a taken port");

        let mut holders = std::collections::HashSet::new();
        for _ in 0..32 {
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("client");
            for _ in 0..3 {
                client.send_to(b"x", bound).await.expect("send");
            }
            let mut buf = [0; 8];
            let got: Vec<usize> = group
                .iter()
                .map(|socket| {
                    // Straight from the socket: `try_recv` would wait for the reactor's word.
                    let socket = socket2::SockRef::from(socket);
                    std::iter::from_fn(|| (&*socket).read(&mut buf).ok()).count()
                })
                .collect();
            assert_eq!(got.iter().filter(|&&count| count > 0).count(), 1, "{got:?}");
            assert_eq!(got.iter().sum::<usize>(), 3);
            holders.insert(got.iter().position(|&count| count > 0));
        }
        assert!(holders.len() > 1, "clients spread over the sockets");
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
