use super::{Outcome, Place, Stream};
use crate::net::AcceptErrors;
use dashmap::DashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

const MAX_DATAGRAM: usize = 65_535;
/// Datagrams of one client that wait for its backend; more are lost, as on a full link.
const QUEUE: usize = 64;
const BAN_CHECK: Duration = Duration::from_secs(10);

type Sessions = Arc<DashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>;

pub(super) async fn serve(stream: Arc<Stream>, socket: UdpSocket, mut stop: watch::Receiver<bool>) {
    let socket = Arc::new(socket);
    let Ok(local) = socket.local_addr() else {
        return;
    };
    let sessions = Sessions::default();
    let mut tasks = JoinSet::new();
    let mut errors = AcceptErrors::default();
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    loop {
        let (length, client) = tokio::select! {
            received = socket.recv_from(&mut buffer) => match received {
                Ok(received) => received,
                Err(err) => {
                    errors.handle(&err, "stream").await;
                    continue;
                }
            },
            Some(_) = tasks.join_next() => continue,
            _ = stop.changed() => break,
        };
        let datagram = &buffer[..length];
        let known = sessions.get(&client).map(|session| session.clone());
        if let Some(session) = known {
            match session.try_send(datagram.to_vec()) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                // It ended a moment ago, so this datagram starts another.
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        let Some(place) = stream.admit(client.ip()) else {
            continue;
        };
        let (sender, queue) = mpsc::channel(QUEUE);
        let _ = sender.try_send(datagram.to_vec());
        sessions.insert(client, sender);
        let session = Session {
            place,
            client,
            local,
            socket: Arc::clone(&socket),
        };
        let sessions = Arc::clone(&sessions);
        tasks.spawn(async move {
            let mut queue = queue;
            session.run(&mut queue).await;
            queue.close();
            sessions.remove_if(&client, |_, sender| sender.is_closed());
        });
    }
    tasks.shutdown().await;
}

struct Session {
    place: Place,
    client: SocketAddr,
    local: SocketAddr,
    socket: Arc<UdpSocket>,
}

async fn connect(stream: &Stream) -> Option<UdpSocket> {
    let limit = Duration::from_secs(stream.config.connect_timeout_secs);
    for backend in stream.backends_in_turn() {
        let resolved = tokio::time::timeout(
            limit,
            tokio::net::lookup_host((backend.host.as_str(), backend.port)),
        )
        .await;
        let Some(address) = resolved
            .ok()
            .and_then(Result::ok)
            .and_then(|mut found| found.next())
        else {
            backend.answered(false);
            continue;
        };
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

impl Session {
    async fn run(&self, queue: &mut mpsc::Receiver<Vec<u8>>) {
        let stream = &self.place.stream;
        let counters = &stream.counters;
        let Some(backend) = connect(stream).await else {
            counters.count(Outcome::Backend);
            return;
        };
        counters.count(Outcome::Accepted);
        let header = stream.header(self.client, self.local);
        let idle = stream.config.idle_timeout();
        let mut deadline = Instant::now() + idle;
        let mut ban_check = Instant::now() + BAN_CHECK;
        let mut reply = vec![0u8; MAX_DATAGRAM];
        loop {
            tokio::select! {
                datagram = queue.recv() => {
                    let Some(datagram) = datagram else { return };
                    let sent = if header.is_empty() {
                        backend.send(&datagram).await
                    } else {
                        backend.send(&[header.as_slice(), &datagram].concat()).await
                    };
                    if sent.is_ok() {
                        counters
                            .from_clients
                            .fetch_add(datagram.len() as u64, Ordering::Relaxed);
                    }
                    deadline = Instant::now() + idle;
                }
                received = backend.recv(&mut reply) => {
                    // An ICMP error about an earlier datagram; the backend may be restarting.
                    let Ok(length) = received else { continue };
                    if self.socket.send_to(&reply[..length], self.client).await.is_ok() {
                        counters.to_clients.fetch_add(length as u64, Ordering::Relaxed);
                    }
                    deadline = Instant::now() + idle;
                }
                () = tokio::time::sleep_until(deadline.min(ban_check)) => {
                    if Instant::now() >= deadline {
                        return;
                    }
                    if stream.is_banned(self.client.ip().to_canonical()) {
                        return;
                    }
                    ban_check = Instant::now() + BAN_CHECK;
                }
            }
        }
    }
}
