//! TCP and UDP streams over real sockets.

use ditchddos_l7::config::{ConfigEngine, DitchConfig, StreamConfig};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::waf::{BanLookup, BanPreset, WafEngine};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

mod common;
use common::{connect_from, eventually};

const SHORT: Duration = Duration::from_secs(5);

/// Greets, then echoes until the client closes its side, and says goodbye.
async fn tcp_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(b"hello ").await;
                let mut buffer = [0u8; 1024];
                while let Ok(read) = stream.read(&mut buffer).await {
                    if read == 0 {
                        let _ = stream.write_all(b" bye").await;
                        return;
                    }
                    let _ = stream.write_all(&buffer[..read]).await;
                }
            });
        }
    });
    addr
}

async fn udp_backend() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = socket.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..length], from).await;
        }
    });
    addr
}

/// Streams name their port, so a test takes one that was free a moment ago.
async fn free_address() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    listener.local_addr().expect("addr")
}

struct Edge {
    _tmp: TempDir,
    engine: ConfigEngine,
    _server: L7Server,
}

struct BannedAddress(IpAddr);

impl BanLookup for BannedAddress {
    fn live_ban(&self, ip: IpAddr) -> Option<BanPreset> {
        (ip == self.0).then_some(BanPreset::Manual)
    }

    fn enforced_at_l3(&self) -> bool {
        false
    }
}

fn streams(entries: Vec<Value>) -> Vec<StreamConfig> {
    entries
        .into_iter()
        .map(|entry| serde_json::from_value(entry).expect("stream"))
        .collect()
}

impl Edge {
    async fn start(entries: Vec<Value>) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        engine
            .save_local(DitchConfig {
                streams: streams(entries),
                ..DitchConfig::default()
            })
            .expect("save config");
        let banned = Arc::new(BannedAddress("127.0.0.66".parse().expect("ip")));
        let server = L7Server::builder(engine.clone())
            .waf_engine(WafEngine::default().with_ban_lookup(banned))
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");
        Self {
            _tmp: tmp,
            engine,
            _server: server,
        }
    }

    fn change(&self, entries: Vec<Value>) {
        let mut config = DitchConfig::clone(&self.engine.snapshot());
        config.streams = streams(entries);
        self.engine.save_local(config).expect("save");
    }
}

async fn opens(addr: SocketAddr) {
    eventually("the stream", async || {
        TcpStream::connect(addr).await.is_ok()
    })
    .await;
}

/// Everything until the end of the connection; empty when it was refused.
async fn talk(source: &str, addr: SocketAddr, say: &[u8]) -> String {
    let mut stream = connect_from(source, addr).await;
    let _ = stream.write_all(say).await;
    let _ = stream.shutdown().await;
    let mut heard = Vec::new();
    let _ = timeout(SHORT, stream.read_to_end(&mut heard))
        .await
        .expect("the stream ends");
    String::from_utf8_lossy(&heard).into_owned()
}

#[tokio::test]
async fn a_tcp_stream_passes_both_directions_and_names_the_client() {
    let (addr, backend, dead) = (
        free_address().await,
        tcp_backend().await,
        free_address().await,
    );
    let edge = Edge::start(vec![json!({
        "name": "ssh", "bind": addr, "backends": [dead, backend], "new_per_minute": 0,
    })])
    .await;
    opens(addr).await;
    for _ in 0..3 {
        assert_eq!(talk("127.0.0.5", addr, b"ping").await, "hello ping bye");
    }

    edge.change(vec![json!({
        "name": "ssh", "bind": addr, "backends": [backend], "proxy_protocol": "v1",
        "new_per_minute": 0,
    })]);
    let expected = "hello PROXY TCP4 127.0.0.5 127.0.0.1 ";
    eventually("the header", async || {
        let heard = match timeout(SHORT, TcpStream::connect(addr)).await {
            Ok(Ok(_)) => talk("127.0.0.5", addr, b"ping").await,
            _ => String::new(),
        };
        heard.starts_with(expected) && heard.ends_with("\r\nping bye")
    })
    .await;

    edge.change(Vec::new());
    eventually("the port to close", async || {
        TcpStream::connect(addr).await.is_err()
    })
    .await;
}

#[tokio::test]
async fn a_tcp_stream_refuses_banned_unlisted_and_too_many_clients() {
    let (addr, backend) = (free_address().await, tcp_backend().await);
    let base = json!({"name": "limits", "bind": addr, "backends": [backend]});
    let with = |change: Value| {
        let mut entry = base.clone();
        for (name, value) in change.as_object().expect("object") {
            entry[name] = value.clone();
        }
        vec![entry]
    };
    let edge = Edge::start(with(json!({
        "deny": {"networks": ["127.0.0.70/32"]}, "per_client": 2, "new_per_minute": 0,
    })))
    .await;
    opens(addr).await;
    assert_eq!(talk("127.0.0.66", addr, b"x").await, "", "banned");
    assert_eq!(talk("127.0.0.70", addr, b"x").await, "", "denied");

    let mut held = Vec::new();
    for _ in 0..2 {
        let mut stream = connect_from("127.0.0.8", addr).await;
        let mut greeting = [0u8; 6];
        stream.read_exact(&mut greeting).await.expect("greeting");
        held.push(stream);
    }
    assert_eq!(talk("127.0.0.8", addr, b"x").await, "", "a third at once");
    assert_eq!(talk("127.0.0.9", addr, b"x").await, "hello x bye");
    held.clear();
    eventually("the place to free up", async || {
        talk("127.0.0.8", addr, b"x").await == "hello x bye"
    })
    .await;

    edge.change(with(json!({
        "allow": {"networks": ["127.0.0.10/31"]}, "new_per_minute": 3,
    })));
    eventually("the allow list", async || {
        match TcpStream::connect(addr).await {
            Ok(_) => talk("127.0.0.9", addr, b"x").await.is_empty(),
            Err(_) => false,
        }
    })
    .await;
    for _ in 0..3 {
        assert_eq!(talk("127.0.0.10", addr, b"x").await, "hello x bye");
    }
    assert_eq!(
        talk("127.0.0.10", addr, b"x").await,
        "",
        "a fourth in a minute"
    );
    assert_eq!(talk("127.0.0.11", addr, b"x").await, "hello x bye");
}

#[tokio::test]
async fn an_idle_connection_ends() {
    let (addr, backend) = (free_address().await, tcp_backend().await);
    let _edge = Edge::start(vec![json!({
        "name": "idle", "bind": addr, "backends": [backend], "idle_timeout_secs": 1,
    })])
    .await;
    opens(addr).await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut heard = Vec::new();
    let _ = timeout(SHORT, stream.read_to_end(&mut heard))
        .await
        .expect("closed while idle");
    assert_eq!(heard, b"hello ");
}

#[tokio::test]
async fn a_udp_stream_keeps_clients_apart_and_marks_every_datagram() {
    let (addr, backend) = (free_address().await, udp_backend().await);
    let edge = Edge::start(vec![json!({
        "name": "game", "protocol": "udp", "bind": addr, "backends": [backend], "per_client": 1,
    })])
    .await;
    let ask = async |socket: &UdpSocket, say: &[u8]| {
        socket.send_to(say, addr).await.expect("send");
        let mut buffer = [0u8; 2048];
        match timeout(Duration::from_millis(500), socket.recv_from(&mut buffer)).await {
            Ok(Ok((length, from))) => {
                assert_eq!(from, addr);
                buffer[..length].to_vec()
            }
            _ => Vec::new(),
        }
    };
    let first = UdpSocket::bind("127.0.0.21:0").await.expect("bind");
    let second = UdpSocket::bind("127.0.0.22:0").await.expect("bind");
    eventually("the stream", async || ask(&first, b"one").await == b"one").await;
    assert_eq!(ask(&second, b"two").await, b"two");
    assert_eq!(ask(&first, b"three").await, b"three");
    let same_client = UdpSocket::bind("127.0.0.21:0").await.expect("bind");
    assert_eq!(
        ask(&same_client, b"four").await,
        b"",
        "a second conversation"
    );
    let banned = UdpSocket::bind("127.0.0.66:0").await.expect("bind");
    assert_eq!(ask(&banned, b"five").await, b"");

    edge.change(vec![json!({
        "name": "game", "protocol": "udp", "bind": addr, "backends": [backend],
        "proxy_protocol": "v2",
    })]);
    let port = first.local_addr().expect("addr").port();
    let mut header = b"\r\n\r\n\0\r\nQUIT\n\x21\x12\0\x0c\x7f\0\0\x15\x7f\0\0\x01".to_vec();
    header.extend(port.to_be_bytes());
    header.extend(addr.port().to_be_bytes());
    for say in [&b"six"[..], b"seven"] {
        let expected = [header.as_slice(), say].concat();
        eventually("the header", async || ask(&first, say).await == expected).await;
    }
}

/// Forged sources never send again after an answer, so they must not keep a full stream closed,
/// nor cost a real conversation its place.
#[tokio::test]
async fn a_flood_of_silent_udp_sources_does_not_close_the_stream() {
    let (addr, backend) = (free_address().await, udp_backend().await);
    let _edge = Edge::start(vec![json!({
        "name": "flooded", "protocol": "udp", "bind": addr, "backends": [backend],
        "max_connections": 20, "per_client": 0, "new_per_minute": 0,
    })])
    .await;
    let ask = async |socket: &UdpSocket, say: &[u8]| {
        let _ = socket.send_to(say, addr).await;
        let mut buffer = [0u8; 2048];
        match timeout(Duration::from_millis(500), socket.recv_from(&mut buffer)).await {
            Ok(Ok((length, _))) => buffer[..length].to_vec(),
            _ => Vec::new(),
        }
    };
    let player = UdpSocket::bind("127.0.0.31:0").await.expect("bind");
    eventually("the stream", async || ask(&player, b"hi").await == b"hi").await;
    assert_eq!(ask(&player, b"again").await, b"again");

    let mut silent = Vec::new();
    for _ in 0..60 {
        let socket = UdpSocket::bind("127.0.0.32:0").await.expect("bind");
        socket.send_to(b"flood", addr).await.expect("send");
        silent.push(socket);
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    for turn in 0..3 {
        let newcomer = UdpSocket::bind("127.0.0.33:0").await.expect("bind");
        assert_eq!(ask(&newcomer, b"new").await, b"new", "newcomer {turn}");
        assert_eq!(ask(&newcomer, b"more").await, b"more", "newcomer {turn}");
    }
    assert_eq!(ask(&player, b"still here").await, b"still here");
}

/// Datagrams sent while the backend is still being connected to arrive too, in their order.
#[tokio::test]
async fn a_udp_burst_from_a_new_client_arrives_in_order() {
    let (addr, backend) = (free_address().await, udp_backend().await);
    let _edge = Edge::start(vec![json!({
        "name": "burst", "protocol": "udp", "bind": addr, "backends": [backend],
    })])
    .await;
    let probe = UdpSocket::bind("127.0.0.41:0").await.expect("bind");
    let mut buffer = [0u8; 64];
    eventually("the stream", async || {
        let _ = probe.send_to(b"up", addr).await;
        timeout(Duration::from_millis(300), probe.recv_from(&mut [0u8; 64]))
            .await
            .is_ok_and(|received| received.is_ok())
    })
    .await;
    let client = UdpSocket::bind("127.0.0.42:0").await.expect("bind");
    for number in 0..40u8 {
        client.send_to(&[number], addr).await.expect("send");
    }
    for number in 0..40u8 {
        let (length, _) = timeout(SHORT, client.recv_from(&mut buffer))
            .await
            .expect("an answer")
            .expect("receive");
        assert_eq!(buffer[..length], [number]);
    }
}

/// More than any one buffer holds, both ways at once.
#[tokio::test]
async fn a_tcp_stream_carries_a_large_transfer_unchanged() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    let addr = free_address().await;
    let _edge = Edge::start(vec![json!({
        "name": "large", "bind": addr, "backends": [backend],
    })])
    .await;
    opens(addr).await;
    let sent: Vec<u8> = (0..8_000_003u32).map(|n| (n % 251) as u8).collect();
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut read, mut write) = stream.into_split();
    let outgoing = sent.clone();
    let writer = tokio::spawn(async move {
        write.write_all(&outgoing).await.expect("write");
        write.shutdown().await.expect("shutdown");
    });
    let mut heard = Vec::new();
    timeout(SHORT * 4, read.read_to_end(&mut heard))
        .await
        .expect("the stream ends")
        .expect("read");
    writer.await.expect("writer");
    assert!(heard == sent, "{} of {} bytes", heard.len(), sent.len());
}
