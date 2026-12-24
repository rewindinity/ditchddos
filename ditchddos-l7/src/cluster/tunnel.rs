//! Nodes that fetch from their source instead of being reached by it: the node keeps a few TLS
//! connections open to the source, and the source sends its usual cluster API requests over them.
//! Every call the source makes to a pushed-to node therefore works unchanged for a fetching one.
//!
//! On a connection, after the mutual TLS handshake with the cluster CA, the node sends
//! `DDTUNNEL1 <name> <key>\n`, the source answers `OK\n` or `NO <reason>\n`, and the connection
//! waits. The source writes one [`GO`] byte when it takes the connection; from there on it is an
//! HTTP/1.1 connection with the source as the client.

use super::ClusterError;
use crate::config::ConfigEngine;
use crate::server::admin::{AdminLimits, ApiResponse, serve_http};
use http::Request;
use hyper::body::Incoming;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

const HELLO: &str = "DDTUNNEL1";
const GO: u8 = 1;
const MAX_LINE: usize = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// A waiting connection older than this is dropped by the source, which makes the node open a
/// fresh one: NAT tables and firewalls forget idle flows after a few minutes.
const PARK_FOR: Duration = Duration::from_secs(90);
/// The node's side of the same: a source that went away without closing is noticed by then.
const WAIT_FOR_GO: Duration = Duration::from_secs(150);
/// Connections a node keeps waiting at its source; the source's client pools two per node.
const SLOTS: usize = 3;
const MAX_PARKED: usize = 2 * SLOTS;
/// Connections a node serves at once, waiting ones included.
const MAX_ACTIVE: usize = 16;
const MAX_HANDSHAKES: usize = 64;
/// Handshakes at once from addresses no node connected from lately, in all and from one of them.
/// The rest stays free for the nodes, however many connections strangers leave half open.
const MAX_STRANGERS: usize = 48;
const MAX_PER_STRANGER: usize = 16;
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// A node heard from within this is still connected; past it, its return starts a sync round.
const GONE_AFTER: Duration = Duration::from_secs(2 * 60);

type Waiting = tokio_rustls::server::TlsStream<TcpStream>;

struct Parked {
    since: Instant,
    stream: Waiting,
}

/// The connections nodes keep waiting at this source, by node name.
#[derive(Default)]
pub(crate) struct Tunnels {
    parked: Mutex<HashMap<String, Vec<Parked>>>,
    seen: Mutex<HashMap<String, (Instant, u64, IpAddr)>>,
    arrived: Notify,
}

impl Tunnels {
    fn park(&self, name: &str, stream: Waiting, peer: IpAddr) -> bool {
        let returned = {
            let mut seen = self
                .seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let returned = seen
                .get(name)
                .is_none_or(|(at, _, _)| at.elapsed() > GONE_AFTER);
            seen.insert(
                name.to_owned(),
                (Instant::now(), crate::challenge::unix_now(), peer),
            );
            returned
        };
        {
            let mut parked = self
                .parked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let list = parked.entry(name.to_owned()).or_default();
            list.retain(|waiting| waiting.since.elapsed() < PARK_FOR);
            if list.len() >= MAX_PARKED {
                list.remove(0);
            }
            list.push(Parked {
                since: Instant::now(),
                stream,
            });
        }
        self.arrived.notify_waiters();
        returned
    }

    fn pop(&self, name: &str) -> Option<Waiting> {
        let mut parked = self
            .parked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let list = parked.get_mut(name)?;
        list.retain(|waiting| waiting.since.elapsed() < PARK_FOR);
        list.pop().map(|waiting| waiting.stream)
    }

    /// When the node last opened a connection here, and from where.
    pub(crate) fn last_seen(&self, name: &str) -> Option<(u64, IpAddr)> {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            .map(|(_, unix, peer)| (*unix, *peer))
    }

    /// Whether a node connected from this address within [`GONE_AFTER`].
    fn knows(&self, peer: IpAddr) -> bool {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .any(|(at, _, from)| *from == peer && at.elapsed() < GONE_AFTER)
    }

    pub(crate) fn connected(&self, name: &str) -> bool {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            .is_some_and(|(at, _, _)| at.elapsed() < GONE_AFTER)
    }

    /// A connection to the node, ready for HTTP, waiting up to `wait` for one to arrive.
    pub(crate) async fn take(&self, name: &str, wait: Duration) -> Result<Waiting, ClusterError> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let arrived = self.arrived.notified();
            tokio::pin!(arrived);
            arrived.as_mut().enable();
            while let Some(mut stream) = self.pop(name) {
                let sent = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                    stream.write_all(&[GO]).await?;
                    stream.flush().await
                })
                .await;
                if matches!(sent, Ok(Ok(()))) {
                    return Ok(stream);
                }
            }
            if tokio::time::timeout_at(deadline, arrived).await.is_err() {
                return Err(ClusterError::NotConnected(name.to_owned()));
            }
        }
    }
}

/// Probes notice a peer that vanished, and keep NAT entries of waiting connections alive.
fn keep_alive(stream: &TcpStream) {
    let probes = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&probes);
}

async fn read_line<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<String> {
    let mut line = Vec::with_capacity(64);
    loop {
        let byte = stream.read_u8().await?;
        if byte == b'\n' {
            break;
        }
        if line.len() >= MAX_LINE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "line too long",
            ));
        }
        line.push(byte);
    }
    String::from_utf8(line)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8"))
}

#[derive(Default)]
struct Strangers(Mutex<HashMap<IpAddr, usize>>);

/// Held for the length of a stranger's handshake.
struct StrangerSlot(Arc<Strangers>, IpAddr);

impl Strangers {
    fn admit(self: &Arc<Self>, peer: IpAddr) -> Option<StrangerSlot> {
        let peer = crate::net::client_bucket(peer);
        let mut open = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if open.values().sum::<usize>() >= MAX_STRANGERS
            || open
                .get(&peer)
                .is_some_and(|held| *held >= MAX_PER_STRANGER)
        {
            return None;
        }
        *open.entry(peer).or_default() += 1;
        drop(open);
        Some(StrangerSlot(Arc::clone(self), peer))
    }
}

impl Drop for StrangerSlot {
    fn drop(&mut self) {
        let mut open = self
            .0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(held) = open.get_mut(&self.1) {
            *held -= 1;
            if *held == 0 {
                open.remove(&self.1);
            }
        }
    }
}

/// The port nodes that fetch connect to.
pub(crate) struct PullServer {
    bind: String,
    #[cfg(test)]
    addr: Option<SocketAddr>,
    acceptor: Arc<RwLock<TlsAcceptor>>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl PullServer {
    pub(crate) async fn start(
        bind: &str,
        tls: rustls::ServerConfig,
        engine: ConfigEngine,
        tunnels: Arc<Tunnels>,
        joins: Arc<super::pending::PendingJoins>,
        returned: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<Self, ClusterError> {
        let requested: SocketAddr =
            bind.parse()
                .map_err(|source| ClusterError::InvalidBindAddress {
                    address: bind.to_owned(),
                    source,
                })?;
        let listener = crate::net::listen(requested, engine.load().ipv6.prefer)
            .await
            .map_err(|source| ClusterError::Bind {
                addr: requested,
                source,
            })?;
        let local = listener.local_addr().ok();
        if let Some(addr) = local {
            crate::net::register_admin_listener(addr);
            info!(%addr, "Listening for cluster nodes that fetch");
        }
        let acceptor = Arc::new(RwLock::new(TlsAcceptor::from(Arc::new(tls))));
        let (stop, mut stopped) = watch::channel(false);
        let shared = Arc::clone(&acceptor);
        let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        let strangers = Arc::<Strangers>::default();
        let task = tokio::spawn(async move {
            let mut errors = crate::net::AcceptErrors::default();
            loop {
                let (stream, peer) = tokio::select! {
                    biased;
                    _ = stopped.changed() => break,
                    accepted = listener.accept() => match accepted {
                        Ok(accepted) => accepted,
                        Err(err) => {
                            errors.handle(&err, "cluster pull").await;
                            continue;
                        }
                    },
                };
                if !crate::panel::network_allows(
                    &engine.load().cluster.allowed_networks,
                    peer.ip().to_canonical(),
                ) {
                    debug!(%peer, "A connection from outside cluster.allowed_networks");
                    continue;
                }
                let from = peer.ip().to_canonical();
                let slot = if tunnels.knows(from) {
                    None
                } else {
                    let Some(slot) = strangers.admit(from) else {
                        continue;
                    };
                    Some(slot)
                };
                let Ok(permit) = Arc::clone(&handshakes).try_acquire_owned() else {
                    continue;
                };
                let acceptor = shared
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let (engine, tunnels, joins, returned) = (
                    engine.clone(),
                    Arc::clone(&tunnels),
                    Arc::clone(&joins),
                    Arc::clone(&returned),
                );
                tokio::spawn(async move {
                    let _held = (permit, slot);
                    let _ = stream.set_nodelay(true);
                    keep_alive(&stream);
                    let admitted = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                        let mut tls = acceptor.accept(stream).await?;
                        let hello = read_line(&mut tls).await?;
                        Ok::<_, std::io::Error>((tls, hello))
                    })
                    .await;
                    let Ok(Ok((mut tls, hello))) = admitted else {
                        debug!(%peer, "A cluster node connection failed before its hello");
                        return;
                    };
                    match admit(&engine.load(), &joins, &hello) {
                        Ok(name) => {
                            if tls.write_all(b"OK\n").await.is_err() || tls.flush().await.is_err() {
                                return;
                            }
                            if tunnels.park(&name, tls, peer.ip().to_canonical()) {
                                info!(node = name, %peer, "A cluster node that fetches connected");
                                returned();
                            }
                        }
                        Err(reason) => {
                            debug!(%peer, reason, "Refused a cluster node connection");
                            let _ = tls.write_all(format!("NO {reason}\n").as_bytes()).await;
                            let _ = tls.shutdown().await;
                        }
                    }
                });
            }
        });
        #[cfg(not(test))]
        let _ = local;
        Ok(Self {
            bind: bind.to_owned(),
            #[cfg(test)]
            addr: local,
            acceptor,
            stop,
            task,
        })
    }

    pub(crate) fn bind(&self) -> &str {
        &self.bind
    }

    /// For a renewed certificate or a CA rotation; connections already waiting stay.
    pub(crate) fn replace(&self, tls: rustls::ServerConfig) {
        *self
            .acceptor
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = TlsAcceptor::from(Arc::new(tls));
    }

    pub(crate) async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

/// The name of the node the hello belongs to, when its key is the one this node gives it.
fn admit(
    config: &crate::config::DitchConfig,
    joins: &super::pending::PendingJoins,
    hello: &str,
) -> Result<String, &'static str> {
    let mut parts = hello.split(' ');
    let (Some(HELLO), Some(name), Some(key), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("not a cluster node");
    };
    let url = format!("{}{name}", crate::config::PULL_SCHEME);
    if !crate::config::is_pull_name(name) || !config.cluster.worker_nodes.contains(&url) {
        return Err("this node is not in the cluster here; add it again in the panel");
    }
    let expected = config.cluster.key_for(&url).ok_or("no key for this node")?;
    if !super::key_matches(expected, key.as_bytes()) {
        return Err("wrong key; run a new join command from the panel");
    }
    if joins.is_expired(&url, expected, crate::challenge::unix_now()) {
        return Err("the join command ended before it was used; run a new one from the panel");
    }
    Ok(name.to_owned())
}

/// Why a connection to the source ended before it carried requests.
enum Ended {
    /// It waited its time out: open the next at once.
    Idle,
    Failed(String),
}

/// What the node's connections to its source last did, so that a lasting failure is logged once.
#[derive(Default)]
struct Health {
    last: Mutex<Option<String>>,
}

impl Health {
    fn report(&self, outcome: Option<&str>, source: &str) {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.as_deref() == outcome {
            return;
        }
        match outcome {
            None => info!(source, "Connected to the cluster source"),
            Some(reason) => warn!(source, reason, "Cannot connect to the cluster source"),
        }
        *last = outcome.map(str::to_owned);
    }
}

/// Keeps [`SLOTS`] connections waiting at the source named in `cluster.source` and serves each
/// once the source takes it. Ends when `cluster.source` goes away, as `cluster leave` does.
pub(crate) fn spawn_dialer<H, F>(
    engine: ConfigEngine,
    base_dir: PathBuf,
    handler: H,
    shutdown: watch::Receiver<bool>,
) -> Vec<JoinHandle<()>>
where
    H: Fn(Request<Incoming>, SocketAddr) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = ApiResponse> + Send + 'static,
{
    let active = Arc::new(Semaphore::new(MAX_ACTIVE));
    let health = Arc::new(Health::default());
    (0..SLOTS)
        .map(|_| {
            let (engine, base_dir, handler, mut shutdown, active, health) = (
                engine.clone(),
                base_dir.clone(),
                handler.clone(),
                shutdown.clone(),
                Arc::clone(&active),
                Arc::clone(&health),
            );
            tokio::spawn(async move {
                let mut retry = RETRY_MIN;
                loop {
                    let Ok(permit) = Arc::clone(&active).acquire_owned().await else {
                        return;
                    };
                    let config = engine.snapshot();
                    let Some(source) = config.cluster.source.clone() else {
                        return;
                    };
                    let dialed = tokio::select! {
                        _ = shutdown.changed() => return,
                        dialed = dial(&config, &base_dir) => dialed,
                    };
                    match dialed {
                        Ok((stream, peer)) => {
                            health.report(None, &source.url);
                            retry = RETRY_MIN;
                            let limits = AdminLimits {
                                max_connections: MAX_ACTIVE,
                                keep_alive: true,
                                per_address: 0,
                                reserved: 0,
                            };
                            let (handler, shutdown) = (handler.clone(), shutdown.clone());
                            tokio::spawn(async move {
                                let _permit = permit;
                                serve_http(stream, peer, limits, false, shutdown, handler).await;
                            });
                        }
                        Err(Ended::Idle) => drop(permit),
                        Err(Ended::Failed(reason)) => {
                            drop(permit);
                            health.report(Some(&reason), &source.url);
                            tokio::select! {
                                _ = shutdown.changed() => return,
                                () = tokio::time::sleep(retry) => {}
                            }
                            retry = (retry * 2).min(RETRY_MAX);
                        }
                    }
                }
            })
        })
        .collect()
}

/// One connection to the source, returned once the source takes it.
async fn dial(
    config: &crate::config::DitchConfig,
    base_dir: &std::path::Path,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, SocketAddr), Ended> {
    let failed = |reason: String| Ended::Failed(reason);
    let cluster = &config.cluster;
    let source = cluster.source.as_ref().ok_or(Ended::Idle)?;
    let key = cluster
        .api_key
        .as_deref()
        .ok_or_else(|| failed("`cluster.api_key` is not set".to_string()))?;
    let address =
        super::client::NodeAddress::parse(&source.url).map_err(|err| failed(err.to_string()))?;
    // Read again for every connection: the source renews the certificate through this very API.
    let tls = super::tls::client_config(cluster.tls.as_ref(), base_dir)
        .map_err(|err| failed(err.to_string()))?;
    let server_name = rustls::pki_types::ServerName::try_from(address.host().to_owned())
        .map_err(|err| failed(err.to_string()))?;
    let opened = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let stream = crate::net::connect_tcp(address.host(), address.port()).await?;
        let _ = stream.set_nodelay(true);
        keep_alive(&stream);
        let peer = stream.peer_addr()?;
        let mut tls = TlsConnector::from(Arc::new(tls))
            .connect(server_name, stream)
            .await?;
        tls.write_all(format!("{HELLO} {} {key}\n", source.name).as_bytes())
            .await?;
        tls.flush().await?;
        let answer = read_line(&mut tls).await?;
        Ok::<_, std::io::Error>((tls, peer, answer))
    })
    .await;
    let (mut tls, peer, answer) = match opened {
        Ok(Ok(opened)) => opened,
        Ok(Err(err)) => {
            let error = ClusterError::Connect(err);
            return Err(failed(
                super::client::explain(&error, address.host(), address.port())
                    .unwrap_or_else(|| error.to_string()),
            ));
        }
        Err(_) => {
            return Err(failed(format!(
                "no answer from {}:{} in time: a firewall drops the connection, or the address \
                 is wrong",
                address.host(),
                address.port()
            )));
        }
    };
    if let Some(reason) = answer.strip_prefix("NO ") {
        return Err(failed(format!("the source refused this node: {reason}")));
    }
    if answer != "OK" {
        return Err(failed(
            "the source answered something else than a DitchDDoS node".to_string(),
        ));
    }
    match tokio::time::timeout(WAIT_FOR_GO, tls.read_u8()).await {
        Ok(Ok(GO)) => Ok((tls, peer)),
        Ok(Ok(_)) => Err(failed("the source sent something unexpected".to_string())),
        Ok(Err(_)) | Err(_) => Err(Ended::Idle),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClusterTlsConfig, DitchConfig, PeerOptions, PullListener, PullSource};
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use tempfile::TempDir;

    const NAME: &str = "backup-de";

    fn engine(dir: &TempDir, config: DitchConfig) -> ConfigEngine {
        let engine =
            ConfigEngine::load_or_init_local(dir.path().join("config.json")).expect("engine");
        engine.save_local(config).expect("save");
        engine
    }

    /// The source with its port up, and the node's config that reaches it with `key`.
    async fn source_and_node(
        key: &str,
    ) -> (TempDir, TempDir, PullServer, Arc<Tunnels>, DitchConfig) {
        let (source_dir, node_dir) = (
            TempDir::new().expect("source"),
            TempDir::new().expect("node"),
        );
        let base = source_dir.path();
        crate::setup::cluster_ca::ensure_managed(base).expect("ca");
        let (cert, key_path, ca) =
            crate::setup::cluster_ca::ensure_source_pair(base, "127.0.0.1", 0).expect("pair");
        let tls = super::super::tls::pull_server_config(&cert, &key_path, &ca).expect("tls");

        let url = format!("{}{NAME}", crate::config::PULL_SCHEME);
        let mut source = DitchConfig::default();
        source.cluster.worker_nodes = vec![url.clone()];
        source.cluster.pull_listener = Some(PullListener {
            bind: "127.0.0.1:0".into(),
            address: "127.0.0.1".into(),
        });
        source.cluster.peers.insert(
            url,
            PeerOptions {
                api_key: Some("s".repeat(40)),
                ..Default::default()
            },
        );
        let tunnels = Arc::new(Tunnels::default());
        let server = PullServer::start(
            "127.0.0.1:0",
            tls,
            engine(&source_dir, source),
            Arc::clone(&tunnels),
            Arc::default(),
            Arc::new(|| {}),
        )
        .await
        .expect("listen");
        let port = server.addr.expect("addr").port();

        let pair = crate::setup::cluster_ca::issue_node(base, NAME).expect("node pair");
        let dir = node_dir.path().join(crate::setup::cluster_ca::CLUSTER_DIR);
        std::fs::create_dir_all(&dir).expect("dir");
        for (name, pem) in [
            ("join-ca.pem", &pair.ca_pem),
            ("join-node.pem", &pair.cert_pem),
            ("join-node.key", &pair.key_pem),
        ] {
            std::fs::write(dir.join(name), pem).expect("write");
        }
        let cluster_dir = PathBuf::from(crate::setup::cluster_ca::CLUSTER_DIR);
        let mut node = DitchConfig::default();
        node.cluster.api_key = Some(key.to_owned());
        node.cluster.api_bind = String::new();
        node.cluster.tls = Some(ClusterTlsConfig {
            cert_path: Some(cluster_dir.join("join-node.pem")),
            key_path: Some(cluster_dir.join("join-node.key")),
            ca_path: Some(cluster_dir.join("join-ca.pem")),
        });
        node.cluster.source = Some(PullSource {
            url: format!("https://127.0.0.1:{port}"),
            name: NAME.into(),
        });
        (source_dir, node_dir, server, tunnels, node)
    }

    #[tokio::test]
    async fn the_source_sends_requests_over_the_connections_the_node_opened() {
        let (_source_dir, node_dir, server, tunnels, node) = source_and_node(&"s".repeat(40)).await;
        let (stop, stopped) = watch::channel(false);
        let dialers = spawn_dialer(
            engine(&node_dir, node),
            node_dir.path().to_path_buf(),
            |req: Request<Incoming>, _peer| async move {
                http::Response::new(Full::new(Bytes::from(format!("pong {}", req.uri().path()))))
            },
            stopped,
        );

        for round in 0..3 {
            let stream = tunnels
                .take(NAME, Duration::from_secs(10))
                .await
                .expect("the node connected");
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                    .await
                    .expect("http");
            tokio::spawn(connection);
            let reply = sender
                .send_request(
                    Request::get(format!("/cluster/v1/state{round}"))
                        .body(Full::new(Bytes::new()))
                        .expect("request"),
                )
                .await
                .expect("reply");
            let body = reply.into_body().collect().await.expect("body").to_bytes();
            assert_eq!(body, format!("pong /cluster/v1/state{round}").as_bytes());
        }
        assert!(tunnels.connected(NAME));
        assert!(
            tunnels
                .last_seen(NAME)
                .is_some_and(|(_, peer)| peer.is_loopback())
        );

        let _ = stop.send(true);
        for dialer in dialers {
            dialer.await.expect("dialer");
        }
        server.stop().await;
    }

    #[tokio::test]
    async fn a_node_with_a_wrong_key_is_turned_away() {
        let (_source_dir, node_dir, server, tunnels, node) = source_and_node(&"x".repeat(40)).await;
        match dial(&node, node_dir.path()).await {
            Err(Ended::Failed(reason)) => assert!(reason.contains("wrong key"), "{reason}"),
            Err(Ended::Idle) => panic!("waited instead of being refused"),
            Ok(_) => panic!("admitted with a wrong key"),
        }
        assert!(matches!(
            tunnels.take(NAME, Duration::from_millis(50)).await,
            Err(ClusterError::NotConnected(_))
        ));
        server.stop().await;
    }

    #[tokio::test]
    async fn a_client_without_a_cluster_certificate_gets_no_hello() {
        let (_source_dir, _node_dir, server, _tunnels, node) =
            source_and_node(&"s".repeat(40)).await;
        let mut stranger = node.clone();
        stranger.cluster.tls.as_mut().expect("tls").cert_path = None;
        stranger.cluster.tls.as_mut().expect("tls").key_path = None;
        assert!(matches!(
            dial(&stranger, _node_dir.path()).await,
            Err(Ended::Failed(_))
        ));
        server.stop().await;
    }

    #[test]
    fn a_hello_needs_the_name_and_key_of_a_fetching_node() {
        let mut config = crate::config::DitchConfig::default();
        config.cluster.worker_nodes = vec!["pull://backup-de".to_string()];
        config.cluster.peers.insert(
            "pull://backup-de".to_string(),
            crate::config::PeerOptions {
                api_key: Some("k".repeat(40)),
                ..Default::default()
            },
        );
        let key = "k".repeat(40);
        let dir = tempfile::TempDir::new().expect("dir");
        let joins =
            crate::cluster::pending::PendingJoins::load(dir.path().join("cluster-joins.json"));
        assert_eq!(
            admit(&config, &joins, &format!("DDTUNNEL1 backup-de {key}")).as_deref(),
            Ok("backup-de")
        );
        assert!(admit(&config, &joins, "DDTUNNEL1 backup-de wrong").is_err());
        assert!(admit(&config, &joins, &format!("DDTUNNEL1 other {key}")).is_err());
        assert!(admit(&config, &joins, &format!("DDTUNNEL1 backup-de {key} extra")).is_err());
        assert!(admit(&config, &joins, &format!("GET / {key}")).is_err());

        let hello = format!("DDTUNNEL1 backup-de {key}");
        let url = "pull://backup-de";
        let far = crate::challenge::unix_now() + 1_000;
        joins
            .issued(&config.cluster, url, None, far, true)
            .expect("saved");
        assert!(admit(&config, &joins, &hello).is_ok());
        joins
            .issued(&config.cluster, url, None, 1, true)
            .expect("saved");
        assert!(
            admit(&config, &joins, &hello).is_err_and(|reason| reason.contains("ended")),
            "a key nobody used while its command was valid"
        );
    }

    #[test]
    fn strangers_cannot_take_every_handshake() {
        let strangers = Arc::<Strangers>::default();
        let ip = |last: u8| IpAddr::from([192, 0, 2, last]);
        let one: Vec<_> = (0..MAX_HANDSHAKES)
            .filter_map(|_| strangers.admit(ip(1)))
            .collect();
        assert_eq!(one.len(), MAX_PER_STRANGER);
        let others: Vec<_> = (2..=200)
            .filter_map(|last| strangers.admit(ip(last)))
            .collect();
        assert_eq!(one.len() + others.len(), MAX_STRANGERS);
        drop(one);
        assert!(strangers.admit(ip(1)).is_some());
        drop(others);
        assert!(strangers.0.lock().expect("lock").is_empty());
    }
}
