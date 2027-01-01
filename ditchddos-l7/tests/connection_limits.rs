use bytes::Bytes;
use ditchddos_l7::config::{
    ConfigEngine, ConnectionFloodBan, DitchConfig, DomainConfig, ListenerConfig,
};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::{L7Server, L7ServerBuilder};
use ditchddos_l7::tls::{CertRegistry, crypto_provider, load_certified_key_from_pem_bytes};
use ditchddos_l7::waf::{BanPreset, BanRequest, BanSink};
use http::Request;
use http::header::{CONNECTION, HOST};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::RootCertStore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

mod common;
use common::{connect_from, eventually};

const LIMITED: &str = "limited.example.com";
const OPEN: &str = "open.example.com";
const PACED: &str = "paced.example.com";
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x3;
const SETTINGS_MAX_HEADER_LIST_SIZE: u16 = 0x6;

#[derive(Default)]
struct RecordingSink(Mutex<Vec<BanRequest>>);

impl BanSink for RecordingSink {
    fn ban(&self, request: BanRequest) {
        self.0.lock().expect("lock").push(request);
    }
}

struct Edge {
    _tmp: TempDir,
    server: L7Server,
    root: CertificateDer<'static>,
    sink: Arc<RecordingSink>,
}

fn site(tmp: &TempDir, name: &str) -> DomainConfig {
    let root = tmp.path().join(name);
    fs::create_dir_all(&root).expect("site dir");
    fs::write(root.join("index.html"), "hello").expect("index");
    let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": name,
        "mode": { "type": "static", "root_dir": root },
        "optimization": { "cache_enabled": false }
    }))
    .expect("domain");
    if name == LIMITED {
        domain.limits.max_concurrent_streams = Some(2);
    }
    if name == PACED {
        // Sparse, since every test here makes this site and one reads the file.
        fs::File::create(root.join("big.bin"))
            .and_then(|file| file.set_len(32 * 1024 * 1024))
            .expect("big file");
        domain.limits.write_timeout_ms = 0;
        domain.limits.send_min_rate_bytes = 256 * 1024;
        domain.limits.body_grace_secs = 1;
    }
    domain
}

async fn start(listeners: impl FnOnce(&mut ListenerConfig)) -> Edge {
    start_with(listeners, |server| server).await
}

async fn start_with(
    listeners: impl FnOnce(&mut ListenerConfig),
    adjust: impl FnOnce(L7ServerBuilder) -> L7ServerBuilder,
) -> Edge {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let mut config = DitchConfig {
        domains: vec![site(&tmp, LIMITED), site(&tmp, OPEN), site(&tmp, PACED)],
        ..DitchConfig::default()
    };
    listeners(&mut config.listeners);
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    engine.save_local(config).expect("save");

    let certified = rcgen::generate_simple_self_signed(vec![LIMITED.into(), OPEN.into()])
        .expect("self-signed cert");
    let registry = Arc::new(CertRegistry::new());
    for name in [LIMITED, OPEN] {
        let key = load_certified_key_from_pem_bytes(
            certified.cert.pem().as_bytes(),
            certified.signing_key.serialize_pem().as_bytes(),
            name,
        )
        .expect("load key");
        registry.upsert(name, key);
    }

    let sink = Arc::new(RecordingSink::default());
    let server = L7Server::builder(engine)
        .cert_registry(registry)
        .ban_sink(sink.clone())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"));
    let server = adjust(server).bind_and_spawn().await.expect("bind edge");

    Edge {
        _tmp: tmp,
        server,
        root: certified.cert.der().clone(),
        sink,
    }
}

fn request(host: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}

/// Reads one response head and body of `hello`.
async fn read_response(io: &mut (impl AsyncRead + Unpin)) -> String {
    let mut seen = Vec::new();
    let mut byte = [0; 1];
    while !seen.ends_with(b"hello") {
        let read = io.read(&mut byte).await.expect("read");
        assert_ne!(read, 0, "closed early: {}", String::from_utf8_lossy(&seen));
        seen.push(byte[0]);
    }
    String::from_utf8_lossy(&seen).into_owned()
}

/// A served plaintext connection, kept open.
async fn hold_http(edge: &Edge, source: &str) -> TcpStream {
    let mut stream = connect_from(source, edge.server.http_addr()).await;
    stream.write_all(&request(OPEN)).await.expect("write");
    read_response(&mut stream).await;
    stream
}

/// The server closes or resets a refused connection before answering anything.
async fn is_refused(mut stream: TcpStream) -> bool {
    let _ = stream.write_all(&request(OPEN)).await;
    let mut buf = [0; 64];
    matches!(
        tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await,
        Ok(Ok(0) | Err(_))
    )
}

async fn eventually_admitted(edge: &Edge, source: &str) {
    for _ in 0..50 {
        let stream = connect_from(source, edge.server.http_addr()).await;
        if !is_refused(stream).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("never admitted again");
}

fn tls_client(root: &CertificateDer<'static>, alpn: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).expect("root");
    let mut config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

async fn tls_connect(
    edge: &Edge,
    source: &str,
    host: &str,
    alpn: &[u8],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tcp = connect_from(source, edge.server.https_tcp_addr()).await;
    TlsConnector::from(tls_client(&edge.root, alpn))
        .connect(ServerName::try_from(host.to_string()).expect("sni"), tcp)
        .await
        .expect("tls")
}

fn quic_endpoint(crypto: rustls::ClientConfig) -> quinn::Endpoint {
    let crypto = QuicClientConfig::try_from(crypto).expect("quic config");
    let mut endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("endpoint");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    endpoint
}

async fn quic_connect(
    edge: &Edge,
    host: &str,
) -> Result<(quinn::Endpoint, quinn::Connection), quinn::ConnectionError> {
    let mut crypto = (*tls_client(&edge.root, b"h3")).clone();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let endpoint = quic_endpoint(crypto);
    let connection = endpoint
        .connect(edge.server.https_udp_addr(), host)
        .expect("connect")
        .await?;
    Ok((endpoint, connection))
}

#[tokio::test]
async fn the_per_ip_cap_spans_plaintext_tls_and_quic() {
    let edge = start(|listeners| listeners.max_connections_per_ip = 2).await;

    let plain = hold_http(&edge, "127.0.0.1").await;
    let mut tls = tls_connect(&edge, "127.0.0.1", OPEN, b"http/1.1").await;
    tls.write_all(&request(OPEN)).await.expect("write");
    read_response(&mut tls).await;

    assert!(is_refused(connect_from("127.0.0.1", edge.server.http_addr()).await).await);
    assert!(quic_connect(&edge, OPEN).await.is_err(), "QUIC counts too");
    assert!(!is_refused(connect_from("127.0.0.2", edge.server.http_addr()).await).await);

    drop(plain);
    eventually_admitted(&edge, "127.0.0.1").await;
    drop(tls);
}

#[tokio::test]
async fn a_quic_connection_takes_a_slot_once_its_handshake_is_done() {
    let edge = start(|listeners| listeners.max_connections_per_ip = 1).await;

    let (_endpoint, quic) = quic_connect(&edge, OPEN).await.expect("first is admitted");

    eventually("the QUIC connection to take the slot", async || {
        is_refused(connect_from("127.0.0.1", edge.server.http_addr()).await).await
    })
    .await;
    drop(quic);
}

#[tokio::test]
async fn the_total_cap_spans_both_tcp_listeners() {
    let edge = start(|listeners| {
        listeners.max_connections = Some(2);
        listeners.max_connections_per_ip = 0;
    })
    .await;

    let _plain = hold_http(&edge, "127.0.0.1").await;
    let _tls = tls_connect(&edge, "127.0.0.2", OPEN, b"http/1.1").await;

    assert!(is_refused(connect_from("127.0.0.3", edge.server.http_addr()).await).await);
}

#[tokio::test]
async fn refusals_reaching_the_flood_factor_ban_the_address() {
    let edge = start(|listeners| {
        listeners.max_connections_per_ip = 1;
        listeners.connection_flood_ban = ConnectionFloodBan {
            factor: 2,
            ban_secs: 60,
        };
    })
    .await;
    let _held = hold_http(&edge, "127.0.0.5").await;

    assert!(is_refused(connect_from("127.0.0.5", edge.server.http_addr()).await).await);
    assert!(edge.sink.0.lock().expect("lock").is_empty());
    assert!(is_refused(connect_from("127.0.0.5", edge.server.http_addr()).await).await);

    assert_eq!(
        *edge.sink.0.lock().expect("lock"),
        [BanRequest {
            ip: "127.0.0.5".parse().expect("ip"),
            duration: Duration::from_secs(60),
            preset: BanPreset::RateLimit,
        }]
    );
}

#[tokio::test]
async fn http1_closes_after_the_request_limit() {
    let edge = start(|listeners| listeners.http1.max_requests_per_connection = 2).await;
    let stream = connect_from("127.0.0.1", edge.server.http_addr()).await;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    let connection = tokio::spawn(connection);
    let get = || {
        Request::builder()
            .uri("/")
            .header(HOST, OPEN)
            .body(Empty::<Bytes>::new())
            .expect("request")
    };

    let first = sender.send_request(get()).await.expect("first");
    assert!(first.headers().get(CONNECTION).is_none());
    first.into_body().collect().await.expect("body");
    let second = sender.send_request(get()).await.expect("second");
    assert_eq!(second.headers()[CONNECTION], "close");
    second.into_body().collect().await.expect("body");

    tokio::time::timeout(Duration::from_secs(2), connection)
        .await
        .expect("the connection ends")
        .expect("join")
        .expect("clean close");
}

/// Returns how long the server kept the connection before closing it.
async fn time_until_closed(stream: &mut TcpStream) -> Duration {
    let started = Instant::now();
    let mut buf = [0; 256];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) => return started.elapsed(),
            Ok(Ok(_)) => {}
            Err(_) => panic!("still open after 5 s"),
        }
    }
}

#[tokio::test]
async fn a_client_reading_below_the_rate_is_reset_and_a_fast_one_is_not() {
    // The unit tests of the pace run against the default window of 30 seconds.
    const WINDOW: Duration = Duration::from_secs(3);
    let edge = start_with(|_| {}, |server| server.send_rate_window(WINDOW)).await;
    let get = format!("GET /big.bin HTTP/1.1\r\nHost: {PACED}\r\n\r\n");

    let socket = TcpSocket::new_v4().expect("socket");
    socket.set_recv_buffer_size(4096).expect("rcvbuf");
    socket
        .bind("127.0.0.31:0".parse().expect("addr"))
        .expect("bind");
    let mut slow = socket
        .connect(edge.server.http_addr())
        .await
        .expect("connect");
    slow.write_all(get.as_bytes()).await.expect("write");
    let started = Instant::now();
    let mut chunk = [0; 1024];
    let ended = loop {
        match slow.read(&mut chunk).await {
            Ok(0) => break Ok(()),
            Ok(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            Err(err) => break Err(err.kind()),
        }
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "a slow reader was kept"
        );
    };
    // A reset, so that the kernel does not go on feeding it what was buffered.
    assert_eq!(ended, Err(std::io::ErrorKind::ConnectionReset));
    assert!(started.elapsed() >= WINDOW);

    let mut fast = connect_from("127.0.0.32", edge.server.http_addr()).await;
    fast.write_all(get.as_bytes()).await.expect("write");
    let mut total = 0usize;
    let mut buf = vec![0; 1 << 16];
    while total < 32 * 1024 * 1024 {
        let read = fast.read(&mut buf).await.expect("read");
        assert_ne!(read, 0);
        total += read;
    }
}

#[tokio::test]
async fn an_idle_keep_alive_connection_closes_after_its_own_timeout() {
    let edge = start(|listeners| {
        listeners.http1.keep_alive_timeout_secs = 1;
        listeners.http1.header_read_timeout_secs = 3;
    })
    .await;
    let mut stream = hold_http(&edge, "127.0.0.1").await;

    let idle = time_until_closed(&mut stream).await;

    assert!(idle >= Duration::from_millis(900), "{idle:?}");
    assert!(idle < Duration::from_millis(2500), "{idle:?}");
}

#[tokio::test]
async fn a_trickled_head_is_cut_at_the_header_timeout_from_its_first_byte() {
    let edge = start(|listeners| {
        listeners.http1.header_read_timeout_secs = 1;
        listeners.http1.keep_alive_timeout_secs = 30;
    })
    .await;
    let mut stream = hold_http(&edge, "127.0.0.1").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    stream
        .write_all(b"GET / HTTP/1.1\r\n")
        .await
        .expect("write");
    let started = Instant::now();
    let mut closed = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if stream.write_all(b"X-Slow: 1\r\n").await.is_err() {
            closed = true;
            break;
        }
        let mut buf = [0; 16];
        if let Ok(Ok(0) | Err(_)) =
            tokio::time::timeout(Duration::from_millis(1), stream.read(&mut buf)).await
        {
            closed = true;
            break;
        }
    }

    assert!(closed, "the trickle was never cut");
    let cut = started.elapsed();
    assert!(cut >= Duration::from_millis(900), "{cut:?}");
    assert!(cut < Duration::from_millis(2500), "{cut:?}");
}

#[tokio::test]
async fn a_connection_that_never_sends_a_head_is_closed() {
    let edge = start(|listeners| listeners.http1.header_read_timeout_secs = 1).await;
    let mut stream = connect_from("127.0.0.1", edge.server.http_addr()).await;

    let waited = time_until_closed(&mut stream).await;

    assert!(waited < Duration::from_millis(2500), "{waited:?}");
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut bytes = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
    bytes.extend_from_slice(&stream.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

/// Reads frames until one of `kind` arrives, and returns its payload.
async fn next_frame(io: &mut (impl AsyncRead + Unpin), kind: u8) -> Option<Vec<u8>> {
    loop {
        let mut header = [0; 9];
        io.read_exact(&mut header).await.ok()?;
        let len =
            usize::from(header[0]) << 16 | usize::from(header[1]) << 8 | usize::from(header[2]);
        let mut payload = vec![0; len];
        io.read_exact(&mut payload).await.ok()?;
        if header[3] == kind && header[4] & 0x1 == 0 {
            return Some(payload);
        }
    }
}

fn setting(payload: &[u8], id: u16) -> Option<u32> {
    payload.as_chunks::<6>().0.iter().find_map(|entry| {
        (u16::from_be_bytes([entry[0], entry[1]]) == id)
            .then(|| u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]))
    })
}

#[tokio::test]
async fn http2_advertises_its_limits_with_a_per_domain_stream_count() {
    let edge = start(|listeners| {
        listeners.http2.max_concurrent_streams = 64;
        listeners.http2.max_header_list_size = 8192;
    })
    .await;

    for (host, streams) in [(LIMITED, 2), (OPEN, 64)] {
        let mut tls = tls_connect(&edge, "127.0.0.1", host, b"h2").await;
        tls.write_all(H2_PREFACE).await.expect("preface");
        tls.write_all(&frame(0x4, 0, 0, &[]))
            .await
            .expect("settings");

        let settings = next_frame(&mut tls, 0x4).await.expect("server settings");

        assert_eq!(
            setting(&settings, SETTINGS_MAX_CONCURRENT_STREAMS),
            Some(streams),
            "{host}"
        );
        assert_eq!(
            setting(&settings, SETTINGS_MAX_HEADER_LIST_SIZE),
            Some(8192)
        );
    }
}

async fn h2c(edge: &Edge) -> TcpStream {
    let mut stream = connect_from("127.0.0.1", edge.server.http_addr()).await;
    stream.write_all(H2_PREFACE).await.expect("preface");
    stream
        .write_all(&frame(0x4, 0, 0, &[]))
        .await
        .expect("settings");
    stream
}

#[tokio::test]
async fn a_ping_flood_closes_an_http2_connection() {
    let edge = start(|listeners| listeners.http2.max_pings_per_sec = 5).await;
    let ping = frame(0x6, 0, 0, &[0; 8]);

    let mut calm = h2c(&edge).await;
    calm.write_all(&ping.repeat(5)).await.expect("pings");
    let still_open = tokio::time::timeout(Duration::from_millis(300), next_frame(&mut calm, 0x7));
    assert!(
        still_open.await.is_err(),
        "no GOAWAY or close within budget"
    );

    let mut flood = h2c(&edge).await;
    let _ = flood.write_all(&ping.repeat(50)).await;
    let closed = tokio::time::timeout(Duration::from_secs(2), time_until_closed(&mut flood)).await;
    assert!(closed.is_ok());
}

#[tokio::test]
async fn an_idle_http2_connection_gets_a_goaway() {
    let edge = start(|listeners| listeners.http2.idle_timeout_secs = 1).await;
    let mut stream = h2c(&edge).await;
    let started = Instant::now();

    let goaway = tokio::time::timeout(Duration::from_secs(3), next_frame(&mut stream, 0x7)).await;

    assert!(goaway.expect("in time").is_some(), "GOAWAY");
    assert!(started.elapsed() >= Duration::from_millis(900));
}

async fn open_bidi_streams(edge: &Edge, host: &str, count: usize) -> usize {
    let (_endpoint, quic) = quic_connect(edge, host).await.expect("quic");
    let mut opened = Vec::new();
    for _ in 0..count {
        match tokio::time::timeout(Duration::from_millis(500), quic.open_bi()).await {
            Ok(Ok(stream)) => opened.push(stream),
            _ => break,
        }
    }
    opened.len()
}

#[tokio::test]
async fn quic_offers_the_lowest_stream_count_and_raises_it_per_domain() {
    let edge = start(|listeners| listeners.quic.max_concurrent_bidi_streams = 8).await;

    assert_eq!(open_bidi_streams(&edge, LIMITED, 4).await, 2);
    assert_eq!(open_bidi_streams(&edge, OPEN, 8).await, 8);
}

/// A client that keeps the QUIC connection alive by itself.
async fn pinging_quic(edge: &Edge, window: Option<u32>) -> (quinn::Endpoint, quinn::Connection) {
    let crypto =
        QuicClientConfig::try_from((*tls_client(&edge.root, b"h3")).clone()).expect("quic config");
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_millis(200)));
    if let Some(window) = window {
        transport.stream_receive_window(window.into());
    }
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    client.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("endpoint");
    let connection = endpoint
        .connect_with(client, edge.server.https_udp_addr(), OPEN)
        .expect("connect")
        .await
        .expect("quic");
    (endpoint, connection)
}

#[tokio::test]
async fn unread_streams_share_one_receive_window() {
    let edge = start(|_| {}).await;
    let (_endpoint, quic) = quic_connect(&edge, OPEN).await.expect("quic");

    let mut accepted = 0;
    let mut held = Vec::new();
    // The QPACK encoder and decoder streams, which the server never reads.
    for kind in [0x02u8, 0x03] {
        let mut stream = quic.open_uni().await.expect("uni stream");
        stream.write_all(&[kind]).await.expect("type");
        let chunk = [0u8; 16 * 1024];
        while let Ok(written) =
            tokio::time::timeout(Duration::from_millis(500), stream.write(&chunk)).await
        {
            accepted += written.expect("still open");
        }
        held.push(stream);
    }

    assert!(accepted > 1024 * 1024, "{accepted} bytes");
    assert!(accepted <= 2 * 1024 * 1024, "{accepted} bytes");
    assert_eq!(quic.max_datagram_size(), None, "datagrams are never read");
}

#[tokio::test]
async fn quic_has_a_total_cap_that_leaves_tcp_alone() {
    let edge = start(|listeners| {
        listeners.max_connections = Some(2);
        listeners.max_connections_per_ip = 0;
    })
    .await;
    let _first = quic_connect(&edge, OPEN).await.expect("first");
    let _second = quic_connect(&edge, OPEN).await.expect("second");

    eventually(
        "a third QUIC connection to be refused",
        async || match quic_connect(&edge, OPEN).await {
            Err(_) => true,
            Ok((_endpoint, quic)) => {
                tokio::time::timeout(Duration::from_millis(300), quic.closed())
                    .await
                    .is_ok()
            }
        },
    )
    .await;
    let _plain = hold_http(&edge, "127.0.0.1").await;
}

#[tokio::test]
async fn an_http3_connection_without_a_request_closes_despite_its_pings() {
    let edge = start(|listeners| listeners.http2.idle_timeout_secs = 1).await;

    let started = Instant::now();
    let (_endpoint, idle) = pinging_quic(&edge, None).await;
    tokio::time::timeout(Duration::from_secs(4), idle.closed())
        .await
        .expect("closed for idling");
    assert!(started.elapsed() >= Duration::from_millis(900));

    let (_endpoint, busy) = pinging_quic(&edge, None).await;
    let (mut send, _recv) = busy.open_bi().await.expect("stream");
    // The first byte of a HEADERS frame: a request that is still arriving.
    send.write_all(&[0x01]).await.expect("write");
    assert!(
        tokio::time::timeout(Duration::from_secs(3), busy.closed())
            .await
            .is_err(),
        "a request in flight keeps the connection"
    );
    send.reset(0u32.into()).expect("reset");
    tokio::time::timeout(Duration::from_secs(4), busy.closed())
        .await
        .expect("closed once the request is gone");
}

#[tokio::test]
async fn the_http3_idle_limit_does_not_cut_a_response_still_on_its_way() {
    const SIZE: usize = 3 * 1024 * 1024;
    let edge = start(|listeners| listeners.http2.idle_timeout_secs = 1).await;
    fs::write(
        edge._tmp.path().join(OPEN).join("big.bin"),
        vec![b'x'; SIZE],
    )
    .expect("file");
    let (_endpoint, quic) = pinging_quic(&edge, Some(256 * 1024)).await;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(quic))
        .await
        .expect("h3");
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let head = http::Request::get(format!("https://{OPEN}/big.bin"))
        .header("user-agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0")
        .body(())
        .expect("request");
    let mut stream = sender.send_request(head).await.expect("send");
    stream.finish().await.expect("finish");
    assert_eq!(
        stream.recv_response().await.expect("response").status(),
        http::StatusCode::OK
    );

    let started = Instant::now();
    let (mut received, mut paused_at) = (0, 0);
    while let Some(chunk) = stream.recv_data().await.expect("the whole response") {
        received += bytes::Buf::remaining(&chunk);
        if received - paused_at >= 64 * 1024 {
            paused_at = received;
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    }

    assert_eq!(received, SIZE);
    assert!(
        started.elapsed() > Duration::from_millis(2000),
        "slow enough"
    );
    driver.abort();
}

/// Stalls the client's half of the handshake, which keeps it in progress on the server.
#[derive(Debug)]
struct SlowVerifier(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for SlowVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        std::thread::sleep(Duration::from_millis(1500));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The fewest of three handshakes, as a busy machine makes QUIC repeat some datagrams.
async fn received_datagrams(edge: &Edge) -> u64 {
    let mut fewest = u64::MAX;
    for _ in 0..3 {
        let (_endpoint, quic) = quic_connect(edge, OPEN).await.expect("quic");
        fewest = fewest.min(quic.stats().udp_rx.datagrams);
    }
    fewest
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn busy_handshakes_make_new_clients_prove_their_address_with_a_retry() {
    let edge = start(|listeners| listeners.quic.retry_above_handshakes = 1).await;
    let quiet = received_datagrams(&edge).await;

    let provider = crypto_provider();
    let mut slow = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SlowVerifier(provider)))
        .with_no_client_auth();
    slow.alpn_protocols = vec![b"h3".to_vec()];
    let addr = edge.server.https_udp_addr();
    let stalled = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async move {
                let endpoint = quic_endpoint(slow);
                endpoint.connect(addr, OPEN).expect("connect").await.is_ok()
            })
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let busy = received_datagrams(&edge).await;

    assert!(busy > quiet, "a Retry adds a datagram: {quiet} then {busy}");
    assert!(
        stalled.join().expect("join"),
        "the stalled client still connects"
    );
}
