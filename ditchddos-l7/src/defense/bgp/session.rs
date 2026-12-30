use super::message::{self, Message, Open, decode};
use super::{Family, Route};
use crate::config::{BgpConfig, BgpPeerConfig};
use serde::Serialize;
use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};
use tracing::{info, warn};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const OPEN_TIMEOUT: Duration = Duration::from_secs(20);
/// A peer that reads nothing for this long holds a withdrawal back, so it is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(20);
const FIRST_RETRY: Duration = Duration::from_secs(2);
const LAST_RETRY: Duration = Duration::from_secs(60);
/// A session up for this long starts over with short retries.
const SETTLED: Duration = Duration::from_secs(60);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerState {
    #[default]
    Connecting,
    Established,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct PeerStatus {
    pub address: String,
    pub remote_as: u32,
    pub state: PeerState,
    /// Unix seconds of the last change of `state`.
    pub since: u64,
    pub flowspec_v4: bool,
    pub flowspec_v6: bool,
    pub ipv6: bool,
    /// Routes this peer holds from this node.
    pub announced: usize,
    #[serde(default)]
    pub last_error: Option<String>,
}

/// What a session tells about itself: its status, and the families the peer agreed to.
type Watched = (Arc<Mutex<PeerStatus>>, Arc<Mutex<Vec<Family>>>);

/// A message, or why the session ends and the NOTIFICATION that says so.
type Received = Result<Message, (String, Option<(u8, u8)>)>;

struct Peer {
    config: BgpPeerConfig,
    speaker: Arc<BgpConfig>,
    routes: watch::Receiver<Arc<BTreeSet<Route>>>,
    stop: watch::Receiver<bool>,
    status: Arc<Mutex<PeerStatus>>,
    families: Arc<Mutex<Vec<Family>>>,
}

/// One task per peer. Every peer gets every route its session can carry.
pub struct BgpSpeaker {
    config: Arc<BgpConfig>,
    routes: watch::Sender<Arc<BTreeSet<Route>>>,
    stop: watch::Sender<bool>,
    peers: Vec<Watched>,
    tasks: Vec<JoinHandle<()>>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl BgpSpeaker {
    /// Needs a tokio runtime.
    #[must_use]
    pub fn start(config: BgpConfig) -> Self {
        let config = Arc::new(config);
        let (routes, routes_seen) = watch::channel(Arc::default());
        let (stop, stopped) = watch::channel(false);
        let mut peers = Vec::new();
        let mut tasks = Vec::new();
        for peer in &config.peers {
            let status = Arc::new(Mutex::new(PeerStatus {
                address: peer.socket().to_string(),
                remote_as: peer.remote_as,
                state: PeerState::Connecting,
                since: crate::challenge::unix_now(),
                flowspec_v4: false,
                flowspec_v6: false,
                ipv6: false,
                announced: 0,
                last_error: None,
            }));
            let families = Arc::default();
            peers.push((Arc::clone(&status), Arc::clone(&families)));
            let task = Peer {
                config: peer.clone(),
                speaker: Arc::clone(&config),
                routes: routes_seen.clone(),
                stop: stopped.clone(),
                status,
                families,
            };
            tasks.push(tokio::spawn(task.run()));
        }
        Self {
            config,
            routes,
            stop,
            peers,
            tasks,
        }
    }

    #[must_use]
    pub fn config(&self) -> &BgpConfig {
        &self.config
    }

    /// Replaces what every peer should hold.
    pub fn announce(&self, routes: BTreeSet<Route>) {
        self.routes.send_if_modified(|current| {
            let changed = **current != routes;
            if changed {
                *current = Arc::new(routes);
            }
            changed
        });
    }

    #[must_use]
    pub fn status(&self) -> Vec<PeerStatus> {
        self.peers
            .iter()
            .map(|(status, _)| locked(status).clone())
            .collect()
    }

    /// Whether some peer is up that takes such routes.
    #[must_use]
    pub fn carries(&self, family: Family) -> bool {
        self.peers
            .iter()
            .any(|(_, families)| locked(families).contains(&family))
    }

    /// Ends every session, which withdraws what it carried.
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        for mut task in self.tasks {
            if timeout(SHUTDOWN_GRACE, &mut task).await.is_err() {
                task.abort();
            }
        }
    }
}

/// How one session ended.
enum End {
    Stopped,
    Failed(String),
}

impl From<io::Error> for End {
    fn from(err: io::Error) -> Self {
        Self::Failed(err.to_string())
    }
}

impl Peer {
    async fn run(mut self) {
        let mut retry = FIRST_RETRY;
        loop {
            let started = Instant::now();
            let end = self.session().await;
            self.down();
            let reason = match end {
                End::Stopped => return,
                End::Failed(reason) => reason,
            };
            let news = {
                let mut status = locked(&self.status);
                let news = status.last_error.as_deref() != Some(&reason);
                status.last_error = Some(reason.clone());
                news
            };
            if news {
                warn!(peer = %self.config.socket(), %reason, "BGP session is down");
            }
            if started.elapsed() >= SETTLED {
                retry = FIRST_RETRY;
            }
            tokio::select! {
                () = tokio::time::sleep(retry) => {}
                _ = self.stop.changed() => return,
            }
            retry = (retry * 2).min(LAST_RETRY);
        }
    }

    fn down(&self) {
        locked(&self.families).clear();
        let mut status = locked(&self.status);
        if status.state == PeerState::Established {
            status.state = PeerState::Connecting;
            status.since = crate::challenge::unix_now();
        }
        status.announced = 0;
    }

    async fn session(&mut self) -> End {
        let mut stop = self.stop.clone();
        let opened = async {
            let mut stream = timeout(CONNECT_TIMEOUT, connect(&self.config))
                .await
                .map_err(|_| "the connection timed out".to_string())?
                .map_err(|err| err.to_string())?;
            let (peer, buffered) = timeout(OPEN_TIMEOUT, self.handshake(&mut stream))
                .await
                .map_err(|_| "the peer did not open the session in time".to_string())??;
            Ok::<_, String>((stream, peer, buffered))
        };
        let (stream, peer, buffered) = tokio::select! {
            opened = opened => match opened {
                Ok(opened) => opened,
                Err(reason) => return End::Failed(reason),
            },
            _ = stop.wait_for(|stop| *stop) => return End::Stopped,
        };
        self.established(stream, &peer, buffered).await
    }

    async fn handshake(&self, stream: &mut TcpStream) -> Result<(Open, Vec<u8>), String> {
        let ours = Open {
            asn: self.speaker.local_as,
            hold_time_secs: self.speaker.hold_time_secs,
            router_id: self.speaker.router_id,
            families: Family::ALL.to_vec(),
            four_octet_as: true,
        };
        let failed = |err: io::Error| err.to_string();
        stream
            .write_all(&message::open(&ours))
            .await
            .map_err(failed)?;

        let mut buffer = Vec::new();
        let mut opened: Option<Open> = None;
        loop {
            while let Some((message, length)) = match decode(&buffer) {
                Ok(decoded) => decoded,
                Err(err) => {
                    let (code, subcode) = err.notification();
                    let _ = stream
                        .write_all(&message::notification(code, subcode))
                        .await;
                    return Err(err.to_string());
                }
            } {
                buffer.drain(..length);
                match (message, &opened) {
                    (Message::Open(peer), None) => {
                        if let Err((code, subcode, reason)) = self.acceptable(&peer) {
                            let _ = stream
                                .write_all(&message::notification(code, subcode))
                                .await;
                            return Err(reason);
                        }
                        stream
                            .write_all(&message::keepalive())
                            .await
                            .map_err(failed)?;
                        opened = Some(peer);
                    }
                    (Message::Keepalive, Some(peer)) => return Ok((peer.clone(), buffer)),
                    (Message::Notification { code, subcode }, _) => {
                        return Err(explain(code, subcode));
                    }
                    _ => {
                        let _ = stream.write_all(&message::notification(5, 0)).await;
                        return Err("the peer sent a message out of order".to_string());
                    }
                }
            }
            if stream.read_buf(&mut buffer).await.map_err(failed)? == 0 {
                return Err("the peer closed the connection".to_string());
            }
        }
    }

    fn acceptable(&self, peer: &Open) -> Result<(), (u8, u8, String)> {
        if peer.asn != self.config.remote_as {
            return Err((
                2,
                2,
                format!(
                    "the peer is AS{}, not AS{}",
                    peer.asn, self.config.remote_as
                ),
            ));
        }
        if !peer.four_octet_as {
            return Err((
                2,
                7,
                "the peer does not support 32-bit AS numbers".to_string(),
            ));
        }
        if matches!(peer.hold_time_secs, 1 | 2) {
            return Err((2, 6, "the peer's hold time is too short".to_string()));
        }
        Ok(())
    }

    async fn established(&mut self, stream: TcpStream, peer: &Open, buffered: Vec<u8>) -> End {
        {
            *locked(&self.families) = peer.families.clone();
            let mut status = locked(&self.status);
            status.state = PeerState::Established;
            status.since = crate::challenge::unix_now();
            status.last_error = None;
            status.flowspec_v4 = peer.families.contains(&Family::FlowspecV4);
            status.flowspec_v6 = peer.families.contains(&Family::FlowspecV6);
            status.ipv6 = peer.families.contains(&Family::Ipv6);
        }
        info!(
            peer = %self.config.socket(), remote_as = peer.asn, families = ?peer.families,
            "BGP session established"
        );
        // A zero from either side switches the timers off.
        let hold = u64::from(self.speaker.hold_time_secs.min(peer.hold_time_secs));
        let hold = (hold > 0).then(|| Duration::from_secs(hold));

        let (read, mut write) = stream.into_split();
        let (messages, mut received) = mpsc::channel(16);
        let reader = tokio::spawn(read_messages(read, buffered, messages));
        let end = self.exchange(&mut write, &mut received, peer, hold).await;
        reader.abort();
        if matches!(end, End::Stopped) {
            // Cease, administrative shutdown.
            let _ = timeout(WRITE_TIMEOUT, write.write_all(&message::notification(6, 2))).await;
        }
        end
    }

    async fn exchange(
        &mut self,
        write: &mut OwnedWriteHalf,
        received: &mut mpsc::Receiver<Received>,
        peer: &Open,
        hold: Option<Duration>,
    ) -> End {
        let external = self.config.remote_as != self.speaker.local_as;
        let mut sent: BTreeSet<Route> = BTreeSet::new();
        let mut heard = Instant::now();
        let mut keepalive = tokio::time::interval(hold.unwrap_or(Duration::from_secs(3600)) / 3);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await;
        self.routes.mark_changed();
        loop {
            let hold_ends = heard + hold.unwrap_or(Duration::from_secs(86_400));
            tokio::select! {
                changed = self.routes.changed() => {
                    if changed.is_err() {
                        return End::Stopped;
                    }
                    let wanted = Arc::clone(&self.routes.borrow_and_update());
                    let mut bytes = Vec::new();
                    for gone in sent.iter().rev().filter(|route| !wanted.contains(route)) {
                        bytes.extend_from_slice(&message::withdraw(gone));
                    }
                    let mut next = BTreeSet::new();
                    for route in wanted.iter() {
                        if !peer.families.contains(&route.family()) {
                            continue;
                        }
                        if !sent.contains(route) {
                            bytes.extend_from_slice(&message::announce(
                                route,
                                &self.speaker,
                                external,
                            ));
                        }
                        next.insert(*route);
                    }
                    if let Err(end) = send(write, &bytes).await {
                        return end;
                    }
                    sent = next;
                    locked(&self.status).announced = sent.len();
                }
                message = received.recv() => match message {
                    Some(Ok(Message::Notification { code, subcode })) => {
                        return End::Failed(explain(code, subcode));
                    }
                    Some(Ok(Message::Open(_))) => {
                        let _ = send(write, &message::notification(5, 0)).await;
                        return End::Failed("the peer opened the session twice".to_string());
                    }
                    Some(Ok(_)) => heard = Instant::now(),
                    Some(Err((reason, notification))) => {
                        if let Some((code, subcode)) = notification {
                            let _ = send(write, &message::notification(code, subcode)).await;
                        }
                        return End::Failed(reason);
                    }
                    None => return End::Failed("the peer closed the connection".to_string()),
                },
                _ = keepalive.tick(), if hold.is_some() => {
                    if let Err(end) = send(write, &message::keepalive()).await {
                        return end;
                    }
                }
                () = tokio::time::sleep_until(hold_ends), if hold.is_some() => {
                    let _ = send(write, &message::notification(4, 0)).await;
                    return End::Failed("the peer went silent".to_string());
                }
                _ = self.stop.changed() => return End::Stopped,
            }
        }
    }
}

async fn send(write: &mut OwnedWriteHalf, bytes: &[u8]) -> Result<(), End> {
    if bytes.is_empty() {
        return Ok(());
    }
    timeout(WRITE_TIMEOUT, write.write_all(bytes))
        .await
        .map_err(|_| End::Failed("the peer stopped reading".to_string()))?
        .map_err(End::from)
}

async fn read_messages(
    mut read: OwnedReadHalf,
    mut buffer: Vec<u8>,
    messages: mpsc::Sender<Received>,
) {
    loop {
        loop {
            match decode(&buffer) {
                Ok(Some((message, length))) => {
                    buffer.drain(..length);
                    if messages.send(Ok(message)).await.is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let _ = messages
                        .send(Err((err.to_string(), Some(err.notification()))))
                        .await;
                    return;
                }
            }
        }
        match read.read_buf(&mut buffer).await {
            Ok(0) => return,
            Ok(_) => {}
            Err(err) => {
                let _ = messages.send(Err((err.to_string(), None))).await;
                return;
            }
        }
    }
}

fn explain(code: u8, subcode: u8) -> String {
    let what = match (code, subcode) {
        (2, 2) => "it expects another AS number from this node",
        (2, 3) => "it refuses this node's router ID",
        (2, _) => "it refuses this node's OPEN message",
        (3, _) => "it found an error in a route",
        (4, _) => "it heard nothing in time",
        (6, 1) => "it reached its limit of routes from this node",
        (6, 2) => "it was shut down by its operator",
        (6, 3) => "its operator removed this session",
        (6, 5) => "it rejected the connection",
        _ => "it reported an error",
    };
    format!("the peer ended the session: {what} (code {code}/{subcode})")
}

async fn connect(peer: &BgpPeerConfig) -> io::Result<TcpStream> {
    let socket = if peer.address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(source) = peer.source {
        socket.bind(SocketAddr::new(source, 0))?;
    }
    // Class CS6, as routers mark BGP: a full link drops it last where the provider honours it.
    let class: libc::c_int = 0xc0;
    if peer.address.is_ipv4() {
        set_option(&socket, libc::IPPROTO_IP, libc::IP_TOS, &class)?;
    } else {
        set_option(&socket, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &class)?;
    }
    if peer.ttl_security {
        let ttl: libc::c_int = 255;
        if peer.address.is_ipv4() {
            set_option(&socket, libc::IPPROTO_IP, libc::IP_TTL, &ttl)?;
        } else {
            set_option(&socket, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, &ttl)?;
        }
    }
    if let Some(password) = &peer.password {
        set_option(
            &socket,
            libc::IPPROTO_TCP,
            TCP_MD5SIG,
            &TcpMd5Sig::new(peer.socket(), password.as_bytes()),
        )?;
    }
    let stream = socket.connect(peer.socket()).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

const TCP_MD5SIG: libc::c_int = 14;
const MD5_KEY_BYTES: usize = 80;

/// `struct tcp_md5sig` of `<linux/tcp.h>`.
#[repr(C)]
struct TcpMd5Sig {
    /// A `sockaddr_storage`, whose alignment the first field gives.
    address: [u64; 16],
    flags: u8,
    prefix_len: u8,
    key_len: u16,
    ifindex: libc::c_int,
    key: [u8; MD5_KEY_BYTES],
}

impl TcpMd5Sig {
    fn new(peer: SocketAddr, password: &[u8]) -> Self {
        let mut raw = [0u8; 128];
        let port = peer.port().to_be_bytes();
        raw[2..4].copy_from_slice(&port);
        let family = match peer {
            SocketAddr::V4(peer) => {
                raw[4..8].copy_from_slice(&peer.ip().octets());
                libc::AF_INET
            }
            SocketAddr::V6(peer) => {
                raw[8..24].copy_from_slice(&peer.ip().octets());
                libc::AF_INET6
            }
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        raw[..2].copy_from_slice(&(family as u16).to_ne_bytes());
        let mut address = [0u64; 16];
        for (word, bytes) in address.iter_mut().zip(raw.as_chunks::<8>().0) {
            *word = u64::from_ne_bytes(*bytes);
        }
        let mut key = [0u8; MD5_KEY_BYTES];
        let length = password.len().min(MD5_KEY_BYTES);
        key[..length].copy_from_slice(&password[..length]);
        Self {
            address,
            flags: 0,
            prefix_len: 0,
            #[allow(clippy::cast_possible_truncation)]
            key_len: length as u16,
            ifindex: 0,
            key,
        }
    }
}

fn set_option<T>(
    socket: &TcpSocket,
    level: libc::c_int,
    name: libc::c_int,
    value: &T,
) -> io::Result<()> {
    // SAFETY: `value` is a live, fully initialised plain C value of the length given.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            std::ptr::from_ref(value).cast(),
            libc::socklen_t::try_from(size_of::<T>()).expect("a small option"),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defense::bgp::{FlowMatch, FlowRule};
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    fn config(port: u16) -> BgpConfig {
        serde_json::from_value(serde_json::json!({
            "local_as": 64512, "router_id": "192.0.2.2", "hold_time_secs": 9,
            "peers": [{"address": "127.0.0.1", "port": port, "remote_as": 4_200_000_001u32}],
        }))
        .expect("config")
    }

    async fn next(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> (Message, Vec<u8>) {
        loop {
            if let Some((message, length)) = decode(buffer).expect("a valid message") {
                let raw = buffer.drain(..length).collect();
                return (message, raw);
            }
            assert!(stream.read_buf(buffer).await.expect("read") > 0, "closed");
        }
    }

    async fn update(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Vec<u8> {
        loop {
            if let (Message::Update, raw) = next(stream, buffer).await {
                return raw;
            }
        }
    }

    async fn accept(
        listener: &TcpListener,
        asn: u32,
        families: Vec<Family>,
    ) -> (TcpStream, Vec<u8>) {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buffer = Vec::new();
        let (first, _) = next(&mut stream, &mut buffer).await;
        assert!(matches!(first, Message::Open(open) if open.asn == 64512));
        let open = Open {
            asn,
            hold_time_secs: 9,
            router_id: Ipv4Addr::new(192, 0, 2, 1),
            families,
            four_octet_as: true,
        };
        stream.write_all(&message::open(&open)).await.expect("open");
        stream
            .write_all(&message::keepalive())
            .await
            .expect("keepalive");
        (stream, buffer)
    }

    #[tokio::test]
    async fn a_peer_gets_the_routes_it_can_carry_and_their_withdrawal() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let speaker = BgpSpeaker::start(config(listener.local_addr().expect("addr").port()));
        let blackhole = Route::Blackhole("198.51.100.7/32".parse().expect("network"));
        let flow = Route::Flow(FlowRule {
            destination: "198.51.100.0/24".parse().expect("network"),
            matches: FlowMatch::UdpFrom { port: 53 },
            rate_bytes: 0,
        });
        speaker.announce(BTreeSet::from([blackhole, flow]));

        let (mut stream, mut buffer) = accept(&listener, 4_200_000_001, vec![Family::Ipv4]).await;
        let raw = update(&mut stream, &mut buffer).await;
        assert!(raw.ends_with(&[32, 198, 51, 100, 7]));
        for _ in 0..100 {
            if speaker.status()[0].announced == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            speaker.status()[0].announced,
            1,
            "no FlowSpec on this session"
        );
        assert!(speaker.carries(Family::Ipv4) && !speaker.carries(Family::FlowspecV4));

        speaker.announce(BTreeSet::new());
        let raw = update(&mut stream, &mut buffer).await;
        assert_eq!(&raw[19..], [0, 5, 32, 198, 51, 100, 7, 0, 0]);

        let ended = tokio::spawn(async move {
            loop {
                if let (Message::Notification { code, subcode }, _) =
                    next(&mut stream, &mut buffer).await
                {
                    return (code, subcode);
                }
            }
        });
        speaker.shutdown().await;
        assert_eq!(ended.await.expect("ended"), (6, 2));
    }

    #[tokio::test]
    async fn a_peer_of_another_as_is_turned_away() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let speaker = BgpSpeaker::start(config(listener.local_addr().expect("addr").port()));
        let (mut stream, mut buffer) = accept(&listener, 64499, vec![Family::Ipv4]).await;
        let (message, _) = next(&mut stream, &mut buffer).await;
        assert_eq!(
            message,
            Message::Notification {
                code: 2,
                subcode: 2
            }
        );
        for _ in 0..100 {
            if speaker.status()[0].last_error.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let status = &speaker.status()[0];
        assert_eq!(status.state, PeerState::Connecting);
        assert!(status.last_error.as_deref().unwrap().contains("AS64499"));
        speaker.shutdown().await;
    }
}
