//! Passes TCP connections and UDP conversations on to a backend, with the same bans, IP sets and
//! limits per client as websites get.

mod header;
mod tcp;
mod udp;

use crate::config::{
    ConfigEngine, ProxyProtocolMode, StreamConfig, StreamProtocol, TargetSources, stream_backend,
};
use crate::ipset::{IpSetLookup, IpSetManager, asn_set_name, parse_cidr_entry};
use crate::server::metadata::ClientAddress;
use crate::waf::WafEngine;
use dashmap::DashMap;
use ip_network::IpNetwork;
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

/// A port that is taken, or an address that is not there yet, is tried again this often.
const RETRY: Duration = Duration::from_secs(10);
/// Pause before a stream whose task panicked opens again, so that it cannot spin.
const REOPEN: Duration = Duration::from_secs(1);
/// A backend that did not answer is passed over for this long while another one can serve.
const BACKEND_REST: Duration = Duration::from_secs(10);
/// Clients whose new connections are counted; past it only the stream's own limit holds.
const MAX_COUNTED_CLIENTS: usize = 1 << 16;
/// Each core gets a socket of a UDP stream, up to this many descriptors per stream.
const MAX_UDP_SOCKETS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Accepted,
    Banned,
    Source,
    Limit,
    Rate,
    Backend,
}

impl Outcome {
    pub(crate) const ALL: [Self; 6] = [
        Self::Accepted,
        Self::Banned,
        Self::Source,
        Self::Limit,
        Self::Rate,
        Self::Backend,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Banned => "banned",
            Self::Source => "source",
            Self::Limit => "limit",
            Self::Rate => "rate",
            Self::Backend => "backend",
        }
    }
}

/// Kept for the life of the process, so that a changed stream goes on counting.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) open: AtomicUsize,
    outcomes: [AtomicU64; Outcome::ALL.len()],
    pub(crate) from_clients: AtomicU64,
    pub(crate) to_clients: AtomicU64,
    error: Mutex<Option<String>>,
}

impl Counters {
    pub(crate) fn count(&self, outcome: Outcome) {
        self.outcomes[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn outcome(&self, outcome: Outcome) -> u64 {
        self.outcomes[outcome as usize].load(Ordering::Relaxed)
    }

    fn set_error(&self, error: Option<String>) {
        if let Ok(mut held) = self.error.lock() {
            *held = error;
        }
    }
}

static COUNTERS: LazyLock<DashMap<String, Arc<Counters>>> = LazyLock::new(DashMap::new);

fn counters(name: &str) -> Arc<Counters> {
    Arc::clone(&COUNTERS.entry(name.to_owned()).or_default())
}

/// The counters of the streams of `config` that run on this node.
pub(crate) fn running_counters(
    config: &crate::config::DitchConfig,
) -> Vec<(String, Arc<Counters>)> {
    config
        .streams
        .iter()
        .filter(|stream| stream.runs_on(&config.node_id))
        .filter_map(|stream| {
            let counters = COUNTERS.get(&stream.name)?;
            Some((stream.name.clone(), Arc::clone(&counters)))
        })
        .collect()
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StreamStatus {
    /// Of the streams that run here; `None` elsewhere.
    pub error: Option<String>,
    pub open: usize,
    pub results: BTreeMap<&'static str, u64>,
    pub bytes_from_clients: u64,
    pub bytes_to_clients: u64,
}

/// What this node's streams do, by name. Empty on a node without a proxy.
#[must_use]
pub fn status(config: &crate::config::DitchConfig) -> BTreeMap<String, StreamStatus> {
    running_counters(config)
        .into_iter()
        .map(|(name, counters)| {
            let status = StreamStatus {
                error: counters.error.lock().ok().and_then(|error| error.clone()),
                open: counters.open.load(Ordering::Relaxed),
                results: Outcome::ALL
                    .into_iter()
                    .map(|outcome| (outcome.as_str(), counters.outcome(outcome)))
                    .collect(),
                bytes_from_clients: counters.from_clients.load(Ordering::Relaxed),
                bytes_to_clients: counters.to_clients.load(Ordering::Relaxed),
            };
            (name, status)
        })
        .collect()
}

struct Sources {
    networks: Vec<IpNetwork>,
    countries: Vec<String>,
    asns: Vec<String>,
}

impl Sources {
    fn new(sources: &TargetSources) -> Self {
        Self {
            networks: sources
                .networks
                .iter()
                .filter_map(|network| parse_cidr_entry(network.trim()))
                .collect(),
            countries: sources.countries.clone(),
            asns: sources
                .asns
                .iter()
                .filter_map(|asn| asn_set_name(asn))
                .collect(),
        }
    }

    fn is_empty(&self) -> bool {
        self.networks.is_empty() && self.countries.is_empty() && self.asns.is_empty()
    }

    fn hold(&self, ip: IpAddr, sets: Option<&IpSetLookup<'_>>) -> bool {
        self.networks.iter().any(|network| network.contains(ip))
            || sets.is_some_and(|sets| {
                sets.country().is_some_and(|country| {
                    self.countries
                        .iter()
                        .any(|listed| listed.eq_ignore_ascii_case(country))
                }) || (!self.asns.is_empty()
                    && sets.asn_sets().any(|set| {
                        self.asns
                            .iter()
                            .any(|listed| listed.eq_ignore_ascii_case(&set.name))
                    }))
            })
    }
}

struct Backend {
    host: String,
    port: u16,
    rests_until: Mutex<Option<Instant>>,
}

impl Backend {
    fn rests(&self) -> bool {
        self.rests_until
            .lock()
            .is_ok_and(|until| until.is_some_and(|until| until > Instant::now()))
    }

    fn answered(&self, answered: bool) {
        if let Ok(mut until) = self.rests_until.lock() {
            *until = (!answered).then(|| Instant::now() + BACKEND_REST);
        }
    }
}

/// One running stream.
struct Stream {
    config: StreamConfig,
    allow: Sources,
    deny: Sources,
    backends: Vec<Backend>,
    next: AtomicUsize,
    counters: Arc<Counters>,
    /// Counted here and not in `counters`, which outlive the stream while old connections drain.
    open: AtomicUsize,
    clients: DashMap<IpAddr, usize>,
    /// When the minute of a client began, and its new connections since.
    recent: DashMap<IpAddr, (Instant, u32)>,
    /// Entries in `recent`, since `DashMap::len` locks every shard in turn.
    recent_len: AtomicUsize,
    engine: ConfigEngine,
    waf: WafEngine,
    ip_sets: Option<IpSetManager>,
}

/// A client's place in the stream, free again once dropped.
struct Place {
    stream: Arc<Stream>,
    client: IpAddr,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.stream.open.fetch_sub(1, Ordering::Relaxed);
        self.stream.counters.open.fetch_sub(1, Ordering::Relaxed);
        if let dashmap::Entry::Occupied(mut held) = self.stream.clients.entry(self.client) {
            *held.get_mut() -= 1;
            if *held.get() == 0 {
                held.remove();
            }
        }
    }
}

impl Stream {
    fn new(config: StreamConfig, shared: &Shared) -> Self {
        Self {
            allow: Sources::new(&config.allow),
            deny: Sources::new(&config.deny),
            backends: config
                .backends
                .iter()
                .filter_map(|backend| stream_backend(backend))
                .map(|(host, port)| Backend {
                    host,
                    port,
                    rests_until: Mutex::default(),
                })
                .collect(),
            next: AtomicUsize::new(0),
            counters: counters(&config.name),
            open: AtomicUsize::new(0),
            clients: DashMap::new(),
            recent: DashMap::new(),
            recent_len: AtomicUsize::new(0),
            engine: shared.engine.clone(),
            waf: shared.waf.clone(),
            ip_sets: shared.ip_sets.clone(),
            config,
        }
    }

    /// Counts what it refuses. An accepted client is counted once its backend answers.
    fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Place> {
        self.admit_or(ip, || false)
    }

    /// `make_room` is asked, when only the stream's own limit is in the way, to end a connection
    /// in favour of this one.
    fn admit_or(self: &Arc<Self>, ip: IpAddr, make_room: impl FnOnce() -> bool) -> Option<Place> {
        match self.judge(ip, make_room) {
            Ok(place) => Some(place),
            Err(outcome) => {
                self.counters.count(outcome);
                None
            }
        }
    }

    fn is_banned(&self, ip: IpAddr) -> bool {
        let client = ClientAddress {
            ip,
            proxy: None,
            is_trusted_proxy: false,
            sender_trusted: false,
            hops: Vec::new(),
        };
        self.waf.ban_at_l7(&client, &self.engine.load()).is_some()
    }

    fn judge(
        self: &Arc<Self>,
        ip: IpAddr,
        make_room: impl FnOnce() -> bool,
    ) -> Result<Place, Outcome> {
        let ip = ip.to_canonical();
        if self.is_banned(ip) {
            return Err(Outcome::Banned);
        }
        if !self.allow.is_empty() || !self.deny.is_empty() {
            let snapshot = self.ip_sets.as_ref().map(IpSetManager::snapshot);
            let sets = snapshot.as_ref().map(|snapshot| snapshot.lookup(ip));
            if !self.allow.is_empty() && !self.allow.hold(ip, sets.as_ref())
                || self.deny.hold(ip, sets.as_ref())
            {
                return Err(Outcome::Source);
            }
        }
        let client = crate::net::client_bucket(ip);
        let limited = !crate::emergency::bypassed();
        if limited && !self.within_rate(client) {
            return Err(Outcome::Rate);
        }
        let mut held = self.clients.entry(client).or_insert(0);
        let too_many = limited && self.config.per_client > 0 && *held >= self.config.per_client;
        let full = self.open.fetch_add(1, Ordering::Relaxed) >= self.config.max_connections;
        *held += 1;
        drop(held);
        self.counters.open.fetch_add(1, Ordering::Relaxed);
        let place = Place {
            stream: Arc::clone(self),
            client,
        };
        if too_many || (full && !make_room()) {
            return Err(Outcome::Limit);
        }
        Ok(place)
    }

    fn within_rate(&self, client: IpAddr) -> bool {
        let limit = self.config.new_per_minute;
        if limit == 0 {
            return true;
        }
        const MINUTE: Duration = Duration::from_secs(60);
        let now = Instant::now();
        let mut recent = match self.recent.entry(client) {
            dashmap::Entry::Occupied(entry) => entry.into_ref(),
            dashmap::Entry::Vacant(_)
                if self.recent_len.load(Ordering::Relaxed) >= MAX_COUNTED_CLIENTS =>
            {
                return true;
            }
            dashmap::Entry::Vacant(entry) => {
                self.recent_len.fetch_add(1, Ordering::Relaxed);
                entry.insert((now, 0))
            }
        };
        if now.duration_since(recent.0) >= MINUTE {
            *recent = (now, 0);
        }
        recent.1 = recent.1.saturating_add(1);
        recent.1 <= limit
    }

    /// Forgets the clients whose minute is over.
    fn sweep(&self) {
        let mut removed = 0;
        self.recent.retain(|_, (began, _)| {
            let keep = began.elapsed() < Duration::from_secs(60);
            removed += usize::from(!keep);
            keep
        });
        self.recent_len.fetch_sub(removed, Ordering::Relaxed);
    }

    /// In turn, the ones that failed lately last.
    fn backends_in_turn(&self) -> impl Iterator<Item = &Backend> {
        let (only, several) = match self.backends.as_slice() {
            [only] => (Some(only), Vec::new()),
            _ => (None, self.several_in_turn()),
        };
        only.into_iter().chain(several)
    }

    fn several_in_turn(&self) -> Vec<&Backend> {
        let first = self.next.fetch_add(1, Ordering::Relaxed);
        let count = self.backends.len();
        let mut order: Vec<&Backend> = (0..count)
            .map(|offset| &self.backends[(first.wrapping_add(offset)) % count])
            .collect();
        order.sort_by_key(|backend| backend.rests());
        order
    }

    fn header(&self, client: SocketAddr, local: SocketAddr) -> Vec<u8> {
        let transport = self.config.protocol;
        match self.config.proxy_protocol {
            ProxyProtocolMode::V1 => header::v1(client, local),
            ProxyProtocolMode::V2 => header::v2(client, local, transport),
            ProxyProtocolMode::Off | ProxyProtocolMode::Any => Vec::new(),
        }
    }
}

struct Shared {
    engine: ConfigEngine,
    waf: WafEngine,
    ip_sets: Option<IpSetManager>,
}

struct Running {
    config: StreamConfig,
    /// Closes the listener, and every connection of a stream that is gone.
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Runs the streams of the configuration in force until `shutdown`.
pub(crate) fn spawn(
    engine: ConfigEngine,
    waf: WafEngine,
    ip_sets: Option<IpSetManager>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let changed = Arc::new(Notify::new());
    let shared = Shared {
        engine: engine.clone(),
        waf,
        ip_sets,
    };
    let mut updates = engine.subscribe();
    crate::supervise::spawn_critical("streams", async move {
        let mut running: BTreeMap<String, Running> = BTreeMap::new();
        loop {
            reconcile(&shared, &mut running, &changed).await;
            tokio::select! {
                update = updates.changed() => if update.is_err() { break },
                () = changed.notified() => {}
                _ = shutdown.changed() => break,
            }
        }
        for stream in running.into_values() {
            stop(stream).await;
        }
    })
}

async fn stop(stream: Running) {
    let _ = stream.stop.send(true);
    let _ = stream.task.await;
}

async fn reconcile(
    shared: &Shared,
    running: &mut BTreeMap<String, Running>,
    changed: &Arc<Notify>,
) {
    let config = shared.engine.snapshot();
    let wanted: BTreeMap<&str, &StreamConfig> = config
        .streams
        .iter()
        .filter(|stream| stream.runs_on(&config.node_id))
        .map(|stream| (stream.name.as_str(), stream))
        .collect();
    // All that goes leaves first, since a new stream may take over its port.
    let gone: Vec<String> = running
        .iter()
        .filter(|(name, stream)| {
            stream.task.is_finished() || wanted.get(name.as_str()) != Some(&&stream.config)
        })
        .map(|(name, _)| name.clone())
        .collect();
    for name in gone {
        if let Some(stream) = running.remove(&name) {
            stop(stream).await;
        }
    }
    for (name, wanted) in wanted {
        if running.contains_key(name) {
            continue;
        }
        match start(shared, wanted, changed) {
            Ok(stream) => {
                counters(name).set_error(None);
                tracing::info!(stream = name, bind = %wanted.bind, protocol = wanted.protocol.as_str(), "Stream open");
                running.insert(name.to_owned(), stream);
            }
            Err(err) => {
                tracing::warn!(stream = name, bind = %wanted.bind, %err, "Could not open a stream");
                counters(name).set_error(Some(err.to_string()));
                let changed = Arc::clone(changed);
                tokio::spawn(async move {
                    tokio::time::sleep(RETRY).await;
                    changed.notify_one();
                });
            }
        }
    }
}

/// Has the stream opened again when its task ends without being told to, as a panic ends it.
struct Reopen {
    name: String,
    stopped: watch::Receiver<bool>,
    changed: Arc<Notify>,
}

impl Drop for Reopen {
    fn drop(&mut self) {
        if *self.stopped.borrow() {
            return;
        }
        // Without a runtime the process is on its way out.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        tracing::error!(stream = %self.name, "A stream ended by itself; opening it again");
        let changed = Arc::clone(&self.changed);
        runtime.spawn(async move {
            tokio::time::sleep(REOPEN).await;
            changed.notify_one();
        });
    }
}

fn start(
    shared: &Shared,
    config: &StreamConfig,
    changed: &Arc<Notify>,
) -> std::io::Result<Running> {
    let address = config
        .address()
        .ok_or_else(|| std::io::Error::other("not an address"))?;
    let stream = Arc::new(Stream::new(config.clone(), shared));
    let (stop, stopped) = watch::channel(false);
    let sweeper = Arc::clone(&stream);
    let mut sweep_until = stopped.clone();
    let serve: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = match config.protocol {
        StreamProtocol::Tcp => {
            let listener =
                tokio::net::TcpListener::from_std(crate::net::listen_tcp(address, true)?)?;
            Box::pin(tcp::serve(stream, listener, stopped))
        }
        StreamProtocol::Udp => {
            let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
            let count = cores.min(MAX_UDP_SOCKETS);
            let sockets = crate::net::bind_udp_group(address, true, count)?;
            Box::pin(udp::serve(stream, sockets, stopped))
        }
    };
    let reopen = Reopen {
        name: config.name.clone(),
        stopped: stop.subscribe(),
        changed: Arc::clone(changed),
    };
    let task = tokio::spawn(async move {
        let _reopen = reopen;
        tokio::select! {
            () = serve => {}
            () = async {
                loop {
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_secs(30)) => sweeper.sweep(),
                        _ = sweep_until.changed() => std::future::pending().await,
                    }
                }
            } => {}
        }
    });
    Ok(Running {
        config: config.clone(),
        stop,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_panics_opens_again_and_one_that_was_stopped_does_not() {
        for told_to_stop in [false, true] {
            let changed = Arc::new(Notify::new());
            let (stop, stopped) = watch::channel(false);
            let reopen = Reopen {
                name: "game".to_string(),
                stopped,
                changed: Arc::clone(&changed),
            };
            let _ = stop.send(told_to_stop);
            let ended = tokio::spawn(async move {
                let _reopen = reopen;
                assert!(told_to_stop, "the panic of a serving task");
            })
            .await;
            assert_eq!(ended.is_err(), !told_to_stop);
            let woken = tokio::time::timeout(2 * REOPEN, changed.notified()).await;
            assert_eq!(woken.is_ok(), !told_to_stop);
        }
    }
}
