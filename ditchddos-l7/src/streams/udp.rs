use super::{Outcome, Place, Stream};
use crate::net::AcceptErrors;
use socket2::SockRef;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

const MAX_DATAGRAM: usize = 65_535;
/// Datagrams of one client that wait for its backend; more are lost, as on a full link.
const QUEUE: usize = 64;
/// And their bytes, enough for a full queue of ordinary packets.
const QUEUE_BYTES: usize = 128 * 1024;
/// Datagrams taken in a row before other work gets a turn.
const BATCH: usize = 64;
const BAN_CHECK: Duration = Duration::from_secs(10);
/// A full stream gives the place of a session that never proved its address to a new client. A
/// real client gets this long first, enough for an answer to reach it and its next datagram to
/// come back.
const UNPROVEN_FOR: Duration = Duration::from_millis(250);
/// Sessions told to leave that have not ended yet, which is how far past its limit a stream goes.
const MAX_LEAVING: usize = 64;

type Sessions = HashMap<SocketAddr, Arc<Link>, foldhash::fast::RandomState>;

thread_local! {
    /// Shared by the sessions of a worker thread, since none of them holds it across an await.
    static REPLY: RefCell<Box<[u8]>> = RefCell::new(vec![0; MAX_DATAGRAM].into_boxed_slice());
}

/// The kernel gives each client to one of `sockets`, so that forwarding scales past one core and
/// a client's datagrams keep their order.
pub(super) async fn serve(
    stream: Arc<Stream>,
    sockets: Vec<UdpSocket>,
    stop: watch::Receiver<bool>,
) {
    let newcomers = Arc::<Mutex<Newcomers>>::default();
    let mut tasks = JoinSet::new();
    for socket in sockets {
        tasks.spawn(serve_socket(
            Arc::clone(&stream),
            Arc::new(socket),
            Arc::clone(&newcomers),
            stop.clone(),
        ));
    }
    while tasks.join_next().await.is_some() {}
}

async fn serve_socket(
    stream: Arc<Stream>,
    socket: Arc<UdpSocket>,
    newcomers: Arc<Mutex<Newcomers>>,
    mut stop: watch::Receiver<bool>,
) {
    let Ok(local) = socket.local_addr() else {
        return;
    };
    let mut table = Table {
        stream,
        socket: Arc::clone(&socket),
        local,
        sessions: Sessions::default(),
        newcomers,
        tasks: JoinSet::new(),
    };
    let mut errors = AcceptErrors::default();
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    loop {
        let ready = tokio::select! {
            ready = socket.readable() => ready,
            Some(ended) = table.tasks.join_next() => {
                if let Ok(link) = ended {
                    table.ended(&link);
                }
                continue;
            }
            _ = stop.changed() => break,
        };
        let mut failed = ready.err();
        let now = Instant::now();
        for _ in 0..BATCH {
            if failed.is_some() {
                break;
            }
            match socket.try_recv_from(&mut buffer) {
                Ok((length, client)) => table.take(client, &buffer[..length], now),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => failed = Some(err),
            }
        }
        if let Some(err) = failed {
            errors.handle(&err, "stream").await;
        }
    }
    table.tasks.shutdown().await;
}

struct Table {
    stream: Arc<Stream>,
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    sessions: Sessions,
    newcomers: Arc<Mutex<Newcomers>>,
    tasks: JoinSet<Arc<Link>>,
}

/// The sessions of a stream that have not proved their address, over all of its sockets.
#[derive(Default)]
struct Newcomers {
    /// Oldest first. A session that proved its address since is passed over when its turn comes.
    unproven: VecDeque<Arc<Link>>,
    leaving: usize,
}

impl Table {
    fn take(&mut self, client: SocketAddr, datagram: &[u8], now: Instant) {
        if let Some(link) = self.sessions.get(&client)
            && link.forward(datagram, now, &self.stream)
        {
            return;
        }
        let admitted = self
            .stream
            .admit_or(client.ip(), || self.newcomers().make_room(now));
        let Some(place) = admitted else { return };
        let link = Arc::new(Link::new(
            client,
            self.stream.header(client, self.local),
            now,
        ));
        link.forward(datagram, now, &self.stream);
        self.sessions.insert(client, Arc::clone(&link));
        let open = self.stream.open.load(Ordering::Relaxed);
        self.newcomers().remember(&link, open);
        let socket = Arc::clone(&self.socket);
        self.tasks.spawn(async move {
            let _ended = Ended(&link);
            run(&place, &link, &socket).await;
            Arc::clone(&link)
        });
    }

    fn newcomers(&self) -> std::sync::MutexGuard<'_, Newcomers> {
        self.newcomers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn ended(&mut self, link: &Arc<Link>) {
        if link.told_to_leave.load(Ordering::Relaxed) {
            let mut newcomers = self.newcomers();
            newcomers.leaving = newcomers.leaving.saturating_sub(1);
        }
        // A later datagram may have started another session of the same client.
        if self
            .sessions
            .get(&link.client)
            .is_some_and(|held| Arc::ptr_eq(held, link))
        {
            self.sessions.remove(&link.client);
        }
    }
}

impl Newcomers {
    /// Keeps the queue in proportion to the open sessions.
    fn remember(&mut self, link: &Arc<Link>, open: usize) {
        if self.unproven.len() > 2 * open + 64 {
            self.unproven.retain(|link| link.is_unproven());
        }
        self.unproven.push_back(Arc::clone(link));
    }

    /// Ends the oldest session whose client never sent anything after an answer, as every session
    /// of a forged address is. Otherwise a few forged datagrams a second would keep a stream full.
    fn make_room(&mut self, now: Instant) -> bool {
        if self.leaving >= MAX_LEAVING {
            return false;
        }
        while let Some(oldest) = self.unproven.front() {
            if oldest.is_unproven() {
                if now.saturating_duration_since(oldest.opened) < UNPROVEN_FOR {
                    return false;
                }
                oldest.told_to_leave.store(true, Ordering::Relaxed);
                oldest.closed.store(true, Ordering::Release);
                oldest.leave.notify_one();
                self.leaving += 1;
                self.unproven.pop_front();
                return true;
            }
            self.unproven.pop_front();
        }
        false
    }
}

/// A session as both the listener, which sends the client's datagrams on, and its own task, which
/// sends the answers back, see it.
struct Link {
    client: SocketAddr,
    /// Goes ahead of every datagram; empty without the PROXY protocol.
    header: Vec<u8>,
    opened: Instant,
    backend: OnceLock<UdpSocket>,
    /// What came before the backend was there.
    waiting: Mutex<Waiting>,
    /// Milliseconds since `opened`, of the last datagram either way.
    active: AtomicU64,
    answered: AtomicBool,
    /// The client sent something after an answer, so it receives what is sent to its address.
    proven: AtomicBool,
    closed: AtomicBool,
    told_to_leave: AtomicBool,
    leave: Notify,
}

#[derive(Default)]
struct Waiting {
    datagrams: Vec<Vec<u8>>,
    bytes: usize,
}

impl Waiting {
    fn hold(&mut self, datagram: &[u8]) {
        if self.datagrams.len() < QUEUE && self.bytes + datagram.len() <= QUEUE_BYTES {
            self.bytes += datagram.len();
            self.datagrams.push(datagram.to_vec());
        }
    }
}

struct Ended<'a>(&'a Link);

impl Drop for Ended<'_> {
    fn drop(&mut self) {
        self.0.closed.store(true, Ordering::Release);
    }
}

impl Link {
    fn new(client: SocketAddr, header: Vec<u8>, now: Instant) -> Self {
        Self {
            client,
            header,
            opened: now,
            backend: OnceLock::new(),
            waiting: Mutex::default(),
            active: AtomicU64::new(0),
            answered: AtomicBool::new(false),
            proven: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            told_to_leave: AtomicBool::new(false),
            leave: Notify::new(),
        }
    }

    fn is_unproven(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && !self.proven.load(Ordering::Relaxed)
    }

    fn touch(&self, now: Instant) {
        let since = now.saturating_duration_since(self.opened).as_millis();
        self.active
            .store(u64::try_from(since).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    fn idle_at(&self, idle: Duration) -> Instant {
        self.opened + Duration::from_millis(self.active.load(Ordering::Relaxed)) + idle
    }

    /// False once the session has ended, so that the datagram starts another.
    fn forward(&self, datagram: &[u8], now: Instant, stream: &Stream) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        self.touch(now);
        if self.answered.load(Ordering::Relaxed) && !self.proven.load(Ordering::Relaxed) {
            self.proven.store(true, Ordering::Relaxed);
        }
        if let Some(backend) = self.backend.get() {
            self.send(backend, datagram, stream);
            return true;
        }
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        // Set under the lock, after what waited went out.
        match self.backend.get() {
            Some(backend) => self.send(backend, datagram, stream),
            None => waiting.hold(datagram),
        }
        true
    }

    /// Never waits: a full send buffer loses the datagram, as a full link would.
    fn send(&self, backend: &UdpSocket, datagram: &[u8], stream: &Stream) {
        let socket = SockRef::from(backend);
        let sent = if self.header.is_empty() {
            socket.send(datagram)
        } else {
            socket.send_vectored(&[IoSlice::new(&self.header), IoSlice::new(datagram)])
        };
        if sent.is_ok() {
            stream
                .counters
                .from_clients
                .fetch_add(datagram.len() as u64, Ordering::Relaxed);
        }
    }

    fn connected(&self, backend: UdpSocket, stream: &Stream) -> Option<&UdpSocket> {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        for datagram in std::mem::take(&mut waiting.datagrams) {
            self.send(&backend, &datagram, stream);
        }
        let _ = self.backend.set(backend);
        drop(waiting);
        self.backend.get()
    }
}

async fn connect(stream: &Stream) -> Option<UdpSocket> {
    let limit = Duration::from_secs(stream.config.connect_timeout_secs);
    for backend in stream.backends_in_turn() {
        let resolved = tokio::time::timeout(
            limit,
            crate::net::resolve_cached(&backend.host, backend.port),
        )
        .await;
        let Some(address) = resolved
            .ok()
            .and_then(Result::ok)
            .and_then(|found| found.first().copied())
        else {
            backend.answered(false);
            continue;
        };
        if crate::net::is_admin_listener(address) {
            tracing::warn!(
                stream = %stream.config.name,
                "A stream's backend is this node's own panel, cluster API or metrics listener"
            );
            return None;
        }
        let any: IpAddr = if address.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        if let Ok(socket) = UdpSocket::bind(SocketAddr::new(any, 0)).await
            && socket.connect(address).await.is_ok()
        {
            return Some(socket);
        }
        backend.answered(false);
    }
    None
}

async fn run(place: &Place, link: &Link, socket: &UdpSocket) {
    let stream = &place.stream;
    let backend = tokio::select! {
        backend = connect(stream) => backend,
        () = link.leave.notified() => {
            stream.counters.count(Outcome::Limit);
            return;
        }
    };
    let Some(backend) = backend.and_then(|backend| link.connected(backend, stream)) else {
        stream.counters.count(Outcome::Backend);
        return;
    };
    stream.counters.count(Outcome::Accepted);
    let idle = stream.config.idle_timeout();
    let mut ban_check = Instant::now() + BAN_CHECK;
    // Set anew only when it fires, not for every datagram.
    let timer = tokio::time::sleep_until(link.idle_at(idle).min(ban_check));
    tokio::pin!(timer);
    loop {
        tokio::select! {
            ready = backend.readable() => {
                if ready.is_err() {
                    return;
                }
                // Answers wait for the public socket rather than being lost, so that the
                // backend's own socket buffer fills instead.
                if let Some(held) = answer(link, backend, socket, stream)
                    && socket.send_to(&held, link.client).await.is_ok()
                {
                    stream
                        .counters
                        .to_clients
                        .fetch_add(held.len() as u64, Ordering::Relaxed);
                }
            }
            () = link.leave.notified() => {
                stream.counters.count(Outcome::Limit);
                return;
            }
            () = &mut timer => {
                let now = Instant::now();
                if now >= link.idle_at(idle) {
                    return;
                }
                if now >= ban_check {
                    if stream.is_banned(link.client.ip().to_canonical()) {
                        return;
                    }
                    ban_check = now + BAN_CHECK;
                }
                timer.as_mut().reset(link.idle_at(idle).min(ban_check));
            }
        }
    }
}

/// Sends what the backend answered on to the client. Returns a datagram the public socket had no
/// room for.
fn answer(
    link: &Link,
    backend: &UdpSocket,
    socket: &UdpSocket,
    stream: &Stream,
) -> Option<Vec<u8>> {
    REPLY.with_borrow_mut(|reply| {
        let mut bytes = 0;
        let mut any = false;
        let mut held = None;
        for _ in 0..BATCH {
            let length = match backend.try_recv(reply) {
                Ok(length) => length,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                // An ICMP error about an earlier datagram; the backend may be restarting.
                Err(_) => continue,
            };
            any = true;
            match socket.try_send_to(&reply[..length], link.client) {
                Ok(_) => bytes += length as u64,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    held = Some(reply[..length].to_vec());
                    break;
                }
                Err(_) => {}
            }
        }
        if any {
            link.answered.store(true, Ordering::Relaxed);
            link.touch(Instant::now());
            stream
                .counters
                .to_clients
                .fetch_add(bytes, Ordering::Relaxed);
        }
        held
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_waits_for_a_backend_is_capped_in_bytes() {
        let mut waiting = Waiting::default();
        for _ in 0..QUEUE + 1 {
            waiting.hold(&[0; 1_472]);
        }
        assert_eq!(waiting.datagrams.len(), QUEUE, "ordinary packets fill it");

        let mut waiting = Waiting::default();
        for _ in 0..QUEUE {
            waiting.hold(&[0; MAX_DATAGRAM]);
        }
        assert_eq!(waiting.datagrams.len(), QUEUE_BYTES / MAX_DATAGRAM);
    }
}
