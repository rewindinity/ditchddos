use super::{Outcome, Place, Stream};
use crate::net::AcceptErrors;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;

/// What one read takes at first, and at most once a transfer keeps filling it.
const PIECE: usize = 16 * 1024;
const MAX_PIECE: usize = 128 * 1024;
/// How often a connection looks whether its client was banned meanwhile.
const BAN_CHECK: Duration = Duration::from_secs(10);

pub(super) async fn serve(
    stream: Arc<Stream>,
    listener: TcpListener,
    mut stop: watch::Receiver<bool>,
) {
    let mut errors = AcceptErrors::default();
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((client, peer)) => {
                    if let Some(place) = stream.admit(peer.ip()) {
                        connections.spawn(relay(place, client));
                    }
                }
                Err(err) => errors.handle(&err, "stream").await,
            },
            Some(_) = connections.join_next() => {}
            _ = stop.changed() => break,
        }
    }
    drop(listener);
    connections.shutdown().await;
}

async fn connect(stream: &Stream) -> Option<TcpStream> {
    let limit = Duration::from_secs(stream.config.connect_timeout_secs);
    for backend in stream.backends_in_turn() {
        let connected = tokio::time::timeout(
            limit,
            crate::net::connect_tcp_cached(&backend.host, backend.port),
        )
        .await;
        let err = match connected {
            Ok(Ok(tcp)) => {
                if tcp.peer_addr().is_ok_and(crate::net::is_admin_listener) {
                    tracing::warn!(
                        stream = %stream.config.name,
                        "A stream's backend is this node's own panel, cluster API or metrics listener"
                    );
                    return None;
                }
                backend.answered(true);
                return Some(tcp);
            }
            Ok(Err(err)) => err.to_string(),
            Err(_) => "timed out".to_string(),
        };
        backend.answered(false);
        tracing::debug!(
            stream = %stream.config.name, host = %backend.host, port = backend.port, %err,
            "A stream's backend did not answer"
        );
    }
    None
}

async fn relay(place: Place, client: TcpStream) {
    let stream = &place.stream;
    let counters = &stream.counters;
    let Ok(peer) = client.peer_addr() else { return };
    let Ok(local) = client.local_addr() else {
        return;
    };
    let Some(mut backend) = connect(stream).await else {
        counters.count(Outcome::Backend);
        return;
    };
    let header = stream.header(peer, local);
    if !header.is_empty() && backend.write_all(&header).await.is_err() {
        counters.count(Outcome::Backend);
        return;
    }
    counters.count(Outcome::Accepted);
    let _ = client.set_nodelay(true);
    let _ = backend.set_nodelay(true);

    let (client_read, client_write) = client.into_split();
    let (backend_read, backend_write) = backend.into_split();
    let began = Instant::now();
    // Milliseconds since `began`, of the last piece either way.
    let active = AtomicU64::new(0);
    let touch = || {
        let now = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
        active.store(now, Ordering::Relaxed);
    };
    let both = async {
        let _ = tokio::try_join!(
            pass(client_read, backend_write, &counters.from_clients, &touch),
            pass(backend_read, client_write, &counters.to_clients, &touch),
        );
    };
    let idle = stream.config.idle_timeout();
    let watchdog = async {
        let mut ban_check = Instant::now() + BAN_CHECK;
        loop {
            let deadline = began + Duration::from_millis(active.load(Ordering::Relaxed)) + idle;
            if deadline <= Instant::now() {
                return;
            }
            tokio::time::sleep_until(deadline.min(ban_check)).await;
            if Instant::now() >= ban_check {
                if stream.is_banned(peer.ip().to_canonical()) {
                    return;
                }
                ban_check = Instant::now() + BAN_CHECK;
            }
        }
    };
    tokio::select! {
        () = both => {}
        () = watchdog => {}
    }
}

/// Passes the end of one direction on and leaves the other open, as SMTP and `ssh -N` need. An
/// idle connection holds no buffer.
async fn pass(
    from: OwnedReadHalf,
    mut to: OwnedWriteHalf,
    bytes: &AtomicU64,
    touch: impl Fn(),
) -> io::Result<()> {
    let mut size = PIECE;
    let mut piece = Vec::new();
    loop {
        piece.clear();
        if piece.capacity() < size {
            piece = Vec::with_capacity(size);
        }
        let read = match from.try_read_buf(&mut piece) {
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                piece = Vec::new();
                from.readable().await?;
                continue;
            }
            Err(err) => return Err(err),
        };
        if read == 0 {
            return to.shutdown().await;
        }
        touch();
        to.write_all(&piece).await?;
        touch();
        bytes.fetch_add(read as u64, Ordering::Relaxed);
        if read >= size {
            size = (size * 2).min(MAX_PIECE);
        } else if read < size / 4 {
            size = (size / 2).max(PIECE);
        }
    }
}
