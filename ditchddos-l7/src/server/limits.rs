use crate::config::{CONNECTION_FLOOD_WINDOW_SECS, ListenerConfig};
use crate::waf::{BanPreset, BanRequest, BanSink, NoopBanSink, rate_bucket};
use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tracing::{info, warn};

/// Kept free for files, IP sets, the panel and the cluster API.
const RESERVED_DESCRIPTORS: usize = 256;
const MIN_DERIVED_CONNECTIONS: usize = 64;
/// Measured with 2000 idle TLS connections: about 50 KiB each over HTTP/1.1 and 37 KiB over
/// HTTP/2, before any response buffers.
const CONNECTION_BYTES: u64 = 64 * 1024;
/// Open connections may take this share of the node's memory, the cgroup's limit where one is set.
const CONNECTION_MEMORY_SHARE: u64 = 2;
/// Past this share of the budget, idle and header timeouts are halved; below the second, restored.
const PRESSURE_ON: (usize, usize) = (3, 4);
const PRESSURE_OFF: (usize, usize) = (7, 10);

/// Whether open connections fill most of the budget, so idle ones should make room sooner.
#[derive(Default)]
pub(crate) struct Pressure {
    on: AtomicBool,
    /// Wakes idle connections so that they pick up the new timeouts.
    pub(crate) changed: tokio::sync::Notify,
}

impl Pressure {
    pub(crate) fn is_on(&self) -> bool {
        self.on.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn force(&self, on: bool) {
        self.set(on, 0, 0);
    }

    fn set(&self, on: bool, open: usize, max: usize) {
        if self.on.swap(on, Ordering::AcqRel) == on {
            return;
        }
        if on {
            warn!(
                open,
                max, "Open connections near the budget; halving idle and header timeouts"
            );
        } else {
            info!(
                open,
                max, "Open connections back under the budget; usual timeouts"
            );
        }
        self.changed.notify_waiters();
    }
}

/// The connection budget in force: `listeners.max_connections`, or what the open file limit and
/// memory allow.
#[must_use]
pub fn effective_max_connections(listeners: &ListenerConfig) -> usize {
    listeners
        .max_connections
        .unwrap_or_else(derived_max_connections)
}

/// One permit for every static file a request streams and every backend socket opened for one.
/// HTTP/2 and HTTP/3 streams multiply these past what counting connections bounds, so they get
/// the descriptors that client connections, capped at the other half, leave.
pub(crate) fn descriptors() -> &'static Arc<Semaphore> {
    static PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    PERMITS.get_or_init(|| Arc::new(Semaphore::new(descriptor_total())))
}

fn descriptor_total() -> usize {
    static TOTAL: OnceLock<usize> = OnceLock::new();
    *TOTAL.get_or_init(|| {
        soft_nofile()
            .saturating_sub(RESERVED_DESCRIPTORS)
            .saturating_sub(derived_max_connections())
            .max(MIN_DERIVED_CONNECTIONS)
    })
}

/// The descriptors one client bucket may hold for static files at once, so that one client's
/// HTTP/2 or HTTP/3 streams of slow reads cannot take what every other client needs. Backend
/// sockets are bounded per client by `max_requests_per_client` instead, as a pooled socket
/// outlives the request that opened it.
fn client_descriptor_share() -> usize {
    static SHARE: OnceLock<usize> = OnceLock::new();
    *SHARE.get_or_init(|| (descriptor_total() / 8).max(16))
}

fn descriptor_holders() -> &'static DashMap<IpAddr, usize> {
    static HOLDERS: OnceLock<DashMap<IpAddr, usize>> = OnceLock::new();
    HOLDERS.get_or_init(DashMap::new)
}

/// A descriptor permit counted against its client's share until dropped.
pub(crate) struct ClientDescriptor {
    _permit: tokio::sync::OwnedSemaphorePermit,
    client: IpAddr,
}

impl Drop for ClientDescriptor {
    fn drop(&mut self) {
        if let dashmap::Entry::Occupied(mut held) = descriptor_holders().entry(self.client) {
            *held.get_mut() -= 1;
            if *held.get() == 0 {
                held.remove();
            }
        }
    }
}

/// `None` when the node is out of descriptors or the client holds its share.
pub(crate) fn client_descriptor(client: IpAddr) -> Option<ClientDescriptor> {
    client_descriptor_within(client, client_descriptor_share())
}

fn client_descriptor_within(client: IpAddr, share: usize) -> Option<ClientDescriptor> {
    let client = rate_bucket(client.to_canonical());
    let mut held = descriptor_holders().entry(client).or_insert(0);
    let permit = if *held < share {
        Arc::clone(descriptors()).try_acquire_owned().ok()
    } else {
        None
    };
    let Some(permit) = permit else {
        let empty = *held == 0;
        drop(held);
        if empty {
            descriptor_holders().remove_if(&client, |_, held| *held == 0);
        }
        return None;
    };
    *held += 1;
    Some(ClientDescriptor {
        _permit: permit,
        client,
    })
}

fn soft_nofile() -> usize {
    nofile_limit().map_or(1024, |limit| {
        usize::try_from(limit.rlim_cur.min(1 << 22)).unwrap_or(1 << 22)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Total,
    PerIp,
}

struct PerIp {
    active: usize,
    refused: u64,
    window_start: Instant,
}

/// Open connections of one transport, held to `listeners.max_connections`.
struct Budget {
    open: AtomicUsize,
    /// What the last admission was held to, for leaving pressure as connections close.
    max: AtomicUsize,
    pressure: Arc<Pressure>,
}

impl Budget {
    fn new() -> Self {
        Self {
            open: AtomicUsize::new(0),
            max: AtomicUsize::new(usize::MAX),
            pressure: Arc::default(),
        }
    }

    fn take(&self, max: usize) -> Result<(), Refusal> {
        self.max.store(max, Ordering::Relaxed);
        let open = self.open.fetch_add(1, Ordering::AcqRel);
        if open >= max {
            self.open.fetch_sub(1, Ordering::AcqRel);
            return Err(Refusal::Total);
        }
        if !self.pressure.is_on()
            && (open + 1).saturating_mul(PRESSURE_ON.1) >= max.saturating_mul(PRESSURE_ON.0)
        {
            self.pressure.set(true, open + 1, max);
        }
        Ok(())
    }

    fn release(&self) {
        let open = self.open.fetch_sub(1, Ordering::AcqRel) - 1;
        let max = self.max.load(Ordering::Relaxed);
        if self.pressure.is_on() && open * PRESSURE_OFF.1 < max.saturating_mul(PRESSURE_OFF.0) {
            self.pressure.set(false, open, max);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Tcp,
    Quic,
}

/// TCP and QUIC have equal budgets of their own, so that a flood over one cannot keep visitors
/// from reaching the node over the other.
pub(crate) struct ConnectionLimiter {
    tcp: Budget,
    quic: Budget,
    per_ip: DashMap<IpAddr, PerIp>,
    handshakes: AtomicUsize,
    derived_max: usize,
    bans: Arc<dyn BanSink>,
}

impl Default for ConnectionLimiter {
    fn default() -> Self {
        Self::new(Arc::new(NoopBanSink))
    }
}

impl ConnectionLimiter {
    pub(crate) fn new(bans: Arc<dyn BanSink>) -> Self {
        Self {
            tcp: Budget::new(),
            quic: Budget::new(),
            per_ip: DashMap::new(),
            handshakes: AtomicUsize::new(0),
            derived_max: derived_max_connections(),
            bans,
        }
    }

    const fn budget(&self, transport: Transport) -> &Budget {
        match transport {
            Transport::Tcp => &self.tcp,
            Transport::Quic => &self.quic,
        }
    }

    pub(crate) fn admit_tcp(
        self: &Arc<Self>,
        ip: IpAddr,
        limits: &ListenerConfig,
        trusted_proxy: bool,
    ) -> Result<ConnectionSlot, Refusal> {
        self.admit(Transport::Tcp, ip, limits, trusted_proxy)
    }

    /// A trusted proxy carries many clients, so it is counted only toward the total.
    fn admit(
        self: &Arc<Self>,
        transport: Transport,
        ip: IpAddr,
        limits: &ListenerConfig,
        trusted_proxy: bool,
    ) -> Result<ConnectionSlot, Refusal> {
        self.budget(transport)
            .take(limits.max_connections.unwrap_or(self.derived_max))?;
        // From here on the slot gives the budget back when it is dropped.
        let mut slot = ConnectionSlot {
            limiter: Arc::clone(self),
            bucket: None,
            transport,
            live: None,
        };
        if !trusted_proxy {
            slot.bucket = self.take_ip(ip, limits)?;
        }
        Ok(slot)
    }

    /// Whether the QUIC budget is spent, for refusing a connection before its handshake.
    pub(crate) fn quic_is_full(&self, limits: &ListenerConfig) -> bool {
        self.quic.open.load(Ordering::Acquire) >= limits.max_connections.unwrap_or(self.derived_max)
    }

    /// A QUIC Initial can carry a spoofed source, so this neither takes a slot nor counts toward a
    /// ban: either would let anyone lock a victim's address out.
    pub(crate) fn has_room(&self, ip: IpAddr, limits: &ListenerConfig) -> bool {
        let limit = limits.max_connections_per_ip;
        limit == 0
            || crate::emergency::bypassed()
            || self
                .per_ip
                .get(&rate_bucket(ip.to_canonical()))
                .is_none_or(|entry| entry.active < limit)
    }

    /// For a QUIC connection whose handshake proved the address.
    pub(crate) fn admit_quic(
        self: &Arc<Self>,
        ip: IpAddr,
        limits: &ListenerConfig,
        trusted_proxy: bool,
    ) -> Result<ConnectionSlot, Refusal> {
        self.admit(Transport::Quic, ip, limits, trusted_proxy)
    }

    fn take_ip(&self, ip: IpAddr, limits: &ListenerConfig) -> Result<Option<IpAddr>, Refusal> {
        let limit = limits.max_connections_per_ip;
        if limit == 0 || crate::emergency::bypassed() {
            return Ok(None);
        }

        let ip = ip.to_canonical();
        let bucket = rate_bucket(ip);
        let mut entry = self.per_ip.entry(bucket).or_insert_with(|| PerIp {
            active: 0,
            refused: 0,
            window_start: Instant::now(),
        });
        if entry.active < limit {
            entry.active += 1;
            return Ok(Some(bucket));
        }

        let flood = limits.connection_flood_ban;
        let now = Instant::now();
        if now.duration_since(entry.window_start)
            >= Duration::from_secs(CONNECTION_FLOOD_WINDOW_SECS)
        {
            entry.window_start = now;
            entry.refused = 0;
        }
        entry.refused += 1;
        let threshold = u64::from(flood.factor).saturating_mul(limit as u64);
        if flood.factor > 0 && flood.ban_secs > 0 && entry.refused >= threshold {
            entry.refused = 0;
            drop(entry);
            warn!(%ip, refused = threshold, "Banning an address for a connection flood");
            self.bans.ban_for_rule(
                BanRequest {
                    ip,
                    duration: Duration::from_secs(flood.ban_secs),
                    preset: BanPreset::RateLimit,
                },
                "connection-flood",
            );
        }
        Err(Refusal::PerIp)
    }

    pub(crate) fn begin_handshake(self: &Arc<Self>) -> HandshakeGuard {
        self.handshakes.fetch_add(1, Ordering::AcqRel);
        HandshakeGuard(Arc::clone(self))
    }

    pub(crate) fn handshakes(&self) -> usize {
        self.handshakes.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn active(&self, ip: IpAddr) -> usize {
        self.per_ip
            .get(&rate_bucket(ip))
            .map_or(0, |entry| entry.active)
    }
}

/// Held for as long as the connection's socket lives, including after an HTTP/1.1 upgrade.
pub(crate) struct ConnectionSlot {
    limiter: Arc<ConnectionLimiter>,
    bucket: Option<IpAddr>,
    transport: Transport,
    live: Option<super::live::LiveGuard>,
}

impl ConnectionSlot {
    pub(crate) fn pressure(&self) -> Arc<Pressure> {
        Arc::clone(&self.limiter.budget(self.transport).pressure)
    }

    /// Keeps the connection in the live list for as long as the socket lives.
    pub(crate) fn hold(&mut self, live: super::live::LiveGuard) {
        self.live = Some(live);
    }

    /// Counts the connection toward the client a PROXY protocol header named.
    pub(crate) fn claim_client(
        &mut self,
        ip: IpAddr,
        limits: &ListenerConfig,
    ) -> Result<(), Refusal> {
        if self.bucket.is_none() {
            self.bucket = self.limiter.take_ip(ip, limits)?;
        }
        Ok(())
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.limiter.budget(self.transport).release();
        if let Some(bucket) = self.bucket {
            self.limiter.per_ip.remove_if_mut(&bucket, |_, entry| {
                entry.active -= 1;
                entry.active == 0
            });
        }
    }
}

pub(crate) struct HandshakeGuard(Arc<ConnectionLimiter>);

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        self.0.handshakes.fetch_sub(1, Ordering::AcqRel);
    }
}

fn nofile_limit() -> Option<libc::rlimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` only writes the struct it is given.
    (unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } == 0).then_some(limit)
}

/// A proxied connection also holds a backend socket, so half of what the reserve leaves, and no
/// more than memory holds.
fn derived_max_connections() -> usize {
    let by_files = soft_nofile().saturating_sub(RESERVED_DESCRIPTORS) / 2;
    let by_memory = memory_bytes().map_or(usize::MAX, |bytes| {
        usize::try_from(bytes / CONNECTION_MEMORY_SHARE / CONNECTION_BYTES).unwrap_or(usize::MAX)
    });
    by_files.min(by_memory).max(MIN_DERIVED_CONNECTIONS)
}

/// The cgroup's `memory.max` when set, else the host's memory.
fn memory_bytes() -> Option<u64> {
    let cgroup = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|groups| {
            let path = groups.lines().find_map(|line| line.strip_prefix("0::"))?;
            std::fs::read_to_string(format!("/sys/fs/cgroup{}/memory.max", path.trim())).ok()
        })
        .and_then(|max| max.trim().parse::<u64>().ok());
    cgroup.or_else(|| {
        let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
        let line = meminfo.lines().find(|line| line.starts_with("MemTotal:"))?;
        let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some(kib * 1024)
    })
}

/// Raises the soft `RLIMIT_NOFILE` to the hard limit. The default soft limit of 1024 would cap the
/// derived `listeners.max_connections` far below what the host allows.
pub fn raise_nofile_limit() {
    let Some(mut limit) = nofile_limit() else {
        return;
    };
    if limit.rlim_cur >= limit.rlim_max {
        return;
    }
    let previous = limit.rlim_cur;
    limit.rlim_cur = limit.rlim_max;
    // SAFETY: `setrlimit` only reads the struct it is given.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) } == 0 {
        info!(
            previous,
            current = limit.rlim_cur,
            "Raised the open file limit"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_holds_at_most_its_share_of_descriptors() {
        let client: IpAddr = "2001:db8:44::1".parse().expect("ip");
        let held: Vec<ClientDescriptor> = (0..3)
            .map(|_| client_descriptor_within(client, 3).expect("within the share"))
            .collect();
        let same_network: IpAddr = "2001:db8:44::2".parse().expect("ip");
        assert!(client_descriptor_within(same_network, 3).is_none());
        let other: IpAddr = "198.51.100.44".parse().expect("ip");
        drop(client_descriptor_within(other, 3).expect("others are unaffected"));
        drop(held);
        assert!(client_descriptor_within(client, 3).is_some());
        assert!(!descriptor_holders().contains_key(&rate_bucket(other)));
    }
    use crate::config::ConnectionFloodBan;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingSink(Mutex<Vec<BanRequest>>);

    impl BanSink for RecordingSink {
        fn ban(&self, request: BanRequest) {
            self.0.lock().expect("lock").push(request);
        }
    }

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("ip")
    }

    fn limits(total: usize, per_ip: usize) -> ListenerConfig {
        ListenerConfig {
            max_connections: Some(total),
            max_connections_per_ip: per_ip,
            ..ListenerConfig::default()
        }
    }

    #[test]
    fn the_total_cap_refuses_and_frees_on_drop() {
        let limiter = Arc::new(ConnectionLimiter::default());
        let limits = limits(2, 0);

        let first = limiter
            .admit_tcp(ip("192.0.2.1"), &limits, false)
            .expect("first");
        let _second = limiter
            .admit_tcp(ip("192.0.2.2"), &limits, false)
            .expect("second");
        assert_eq!(
            limiter.admit_tcp(ip("192.0.2.3"), &limits, false).err(),
            Some(Refusal::Total)
        );

        drop(first);
        assert!(limiter.admit_tcp(ip("192.0.2.3"), &limits, false).is_ok());
    }

    #[test]
    fn quic_has_a_total_of_its_own_that_leaves_tcp_alone() {
        let limiter = Arc::new(ConnectionLimiter::default());
        let limits = limits(2, 0);

        let first = limiter
            .admit_quic(ip("192.0.2.1"), &limits, false)
            .expect("first");
        assert!(!limiter.quic_is_full(&limits));
        let _second = limiter
            .admit_quic(ip("192.0.2.2"), &limits, true)
            .expect("second");
        assert!(limiter.quic_is_full(&limits));
        assert_eq!(
            limiter.admit_quic(ip("192.0.2.3"), &limits, false).err(),
            Some(Refusal::Total)
        );
        assert!(first.pressure().is_on());

        let tcp = limiter
            .admit_tcp(ip("192.0.2.4"), &limits, false)
            .expect("TCP keeps its own budget");
        assert!(!tcp.pressure().is_on());

        drop(first);
        assert!(limiter.admit_quic(ip("192.0.2.3"), &limits, false).is_ok());
    }

    #[test]
    fn a_refusal_per_address_gives_the_total_back() {
        let limiter = Arc::new(ConnectionLimiter::default());
        let limits = limits(10, 1);
        let _held = limiter
            .admit_quic(ip("192.0.2.1"), &limits, false)
            .expect("held");
        for _ in 0..20 {
            assert_eq!(
                limiter.admit_quic(ip("192.0.2.1"), &limits, false).err(),
                Some(Refusal::PerIp)
            );
        }
        assert_eq!(limiter.quic.open.load(Ordering::Acquire), 1);
    }

    #[test]
    fn three_quarters_of_the_budget_turns_pressure_on_and_seven_tenths_off() {
        let limiter = Arc::new(ConnectionLimiter::default());
        let limits = limits(20, 0);
        let mut held: Vec<ConnectionSlot> = (0..14)
            .map(|n| {
                limiter
                    .admit_tcp(ip(&format!("192.0.2.{n}")), &limits, false)
                    .expect("admitted")
            })
            .collect();
        assert!(!limiter.tcp.pressure.is_on());
        held.push(
            limiter
                .admit_tcp(ip("192.0.2.200"), &limits, false)
                .expect("fifteenth"),
        );
        assert!(limiter.tcp.pressure.is_on());

        held.truncate(14);
        assert!(limiter.tcp.pressure.is_on(), "held until well under");
        held.truncate(13);
        assert!(!limiter.tcp.pressure.is_on());
    }

    #[test]
    fn the_derived_budget_is_bounded_by_memory_and_files() {
        let derived = derived_max_connections();
        assert!(derived >= MIN_DERIVED_CONNECTIONS);
        assert!(derived <= soft_nofile().max(MIN_DERIVED_CONNECTIONS));
        if let Some(bytes) = memory_bytes() {
            let by_memory = bytes / CONNECTION_MEMORY_SHARE / CONNECTION_BYTES;
            assert!(derived as u64 <= by_memory.max(MIN_DERIVED_CONNECTIONS as u64));
        }
        assert_eq!(effective_max_connections(&limits(7, 0)), 7);
        assert_eq!(
            effective_max_connections(&ListenerConfig::default()),
            derived
        );
    }

    #[test]
    fn the_per_ip_cap_spans_tcp_and_quic_and_an_ipv6_64() {
        let limiter = Arc::new(ConnectionLimiter::default());
        let limits = limits(100, 2);

        let tcp = limiter
            .admit_tcp(ip("2001:db8::1"), &limits, false)
            .expect("tcp");
        let _quic = limiter
            .admit_quic(ip("2001:db8::2"), &limits, false)
            .expect("quic");
        assert!(!limiter.has_room(ip("2001:db8::3"), &limits));
        assert_eq!(
            limiter.admit_tcp(ip("2001:db8::4"), &limits, false).err(),
            Some(Refusal::PerIp)
        );
        assert!(
            limiter
                .admit_tcp(ip("2001:db8:0:1::1"), &limits, false)
                .is_ok()
        );

        drop(tcp);
        assert!(limiter.has_room(ip("2001:db8::3"), &limits));
        assert_eq!(limiter.tcp.open.load(Ordering::Acquire), 0);
    }

    #[test]
    fn a_mapped_address_shares_the_count_of_its_ipv4_form() {
        let limiter = Arc::new(ConnectionLimiter::default());
        let limits = limits(100, 1);

        let _held = limiter
            .admit_tcp(ip("::ffff:192.0.2.1"), &limits, false)
            .expect("held");

        assert!(limiter.admit_tcp(ip("192.0.2.1"), &limits, false).is_err());
        assert_eq!(limiter.active(ip("192.0.2.1")), 1);
    }

    #[test]
    fn entries_disappear_with_their_last_connection() {
        let limiter = Arc::new(ConnectionLimiter::default());
        let limits = limits(100, 4);

        let slots: Vec<_> = (0..3)
            .map(|_| {
                limiter
                    .admit_tcp(ip("192.0.2.1"), &limits, false)
                    .expect("slot")
            })
            .collect();
        assert_eq!(limiter.active(ip("192.0.2.1")), 3);
        drop(slots);

        assert!(limiter.per_ip.is_empty());
    }

    #[test]
    fn refusals_reaching_the_factor_ban_the_address_once() {
        let sink = Arc::new(RecordingSink::default());
        let limiter = Arc::new(ConnectionLimiter::new(sink.clone()));
        let mut limits = limits(100, 2);
        limits.connection_flood_ban = ConnectionFloodBan {
            factor: 3,
            ban_secs: 90,
        };
        let _held: Vec<_> = (0..2)
            .map(|_| {
                limiter
                    .admit_tcp(ip("192.0.2.9"), &limits, false)
                    .expect("slot")
            })
            .collect();

        for _ in 0..5 {
            assert!(limiter.admit_tcp(ip("192.0.2.9"), &limits, false).is_err());
        }
        assert!(sink.0.lock().expect("lock").is_empty());
        assert!(limiter.admit_tcp(ip("192.0.2.9"), &limits, false).is_err());

        assert_eq!(
            *sink.0.lock().expect("lock"),
            [BanRequest {
                ip: ip("192.0.2.9"),
                duration: Duration::from_secs(90),
                preset: BanPreset::RateLimit,
            }]
        );
    }

    #[test]
    fn quic_checks_before_the_handshake_never_ban() {
        let sink = Arc::new(RecordingSink::default());
        let limiter = Arc::new(ConnectionLimiter::new(sink.clone()));
        let mut limits = limits(100, 1);
        limits.connection_flood_ban.factor = 1;
        let _held = limiter
            .admit_quic(ip("192.0.2.9"), &limits, false)
            .expect("slot");

        for _ in 0..10 {
            assert!(!limiter.has_room(ip("192.0.2.9"), &limits));
        }

        assert!(sink.0.lock().expect("lock").is_empty());
    }

    #[test]
    fn a_trusted_proxy_counts_only_toward_the_total_and_its_clients_per_ip() {
        let limiter = Arc::new(ConnectionLimiter::default());
        let limits = limits(100, 1);

        let mut first = limiter
            .admit_tcp(ip("10.0.0.2"), &limits, true)
            .expect("first");
        let mut second = limiter
            .admit_tcp(ip("10.0.0.2"), &limits, true)
            .expect("second");
        assert_eq!(limiter.tcp.open.load(Ordering::Acquire), 2);

        first
            .claim_client(ip("203.0.113.9"), &limits)
            .expect("client");
        assert_eq!(
            second.claim_client(ip("203.0.113.9"), &limits),
            Err(Refusal::PerIp)
        );
        assert!(second.claim_client(ip("203.0.113.10"), &limits).is_ok());
        drop(first);

        assert_eq!(limiter.active(ip("203.0.113.9")), 0);
    }

    #[test]
    fn handshakes_are_counted_while_their_guard_lives() {
        let limiter = Arc::new(ConnectionLimiter::default());

        let first = limiter.begin_handshake();
        let _second = limiter.begin_handshake();
        assert_eq!(limiter.handshakes(), 2);
        drop(first);

        assert_eq!(limiter.handshakes(), 1);
    }

    #[test]
    fn the_derived_cap_leaves_room_for_backend_sockets() {
        let derived = derived_max_connections();
        let soft = nofile_limit().expect("getrlimit").rlim_cur;

        assert!(derived >= MIN_DERIVED_CONNECTIONS);
        assert!(derived as u64 <= (soft / 2).max(MIN_DERIVED_CONNECTIONS as u64));
    }
}
