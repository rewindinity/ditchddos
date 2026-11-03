use bytes::Bytes;
use ditchddos_l7::config::{
    ClientIpHeader, ConfigEngine, DitchConfig, DomainConfig, ListenerConfig, ProxyProtocolMode,
};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes, ring_crypto_provider};
use ditchddos_l7::waf::{BanLookup, BanPreset, BanRequest, BanSink, WafEngine, WafRequest};
use http::header::{HOST, USER_AGENT};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

const HOST_NAME: &str = "app.example.com";
const PROXY_IP: &str = "127.0.0.2";
const OTHER_PROXY_IP: &str = "127.0.0.3";
const STRANGER_IP: &str = "127.0.0.4";
const CLIENT: &str = "203.0.113.9";
const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

/// Answers with the forwarding headers it received, as `x-real-ip|x-forwarded-for|forwarded`.
async fn spawn_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|req: Request<Incoming>| async move {
                    let header = |name: &str| {
                        req.headers()
                            .get(name)
                            .map_or(String::new(), |v| v.to_str().unwrap_or("").to_string())
                    };
                    let body = format!(
                        "{}|{}|{}",
                        header("x-real-ip"),
                        header("x-forwarded-for"),
                        header("forwarded")
                    );
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

#[derive(Default)]
struct RecordingSink(Mutex<Vec<BanRequest>>);

impl BanSink for RecordingSink {
    fn ban(&self, request: BanRequest) {
        self.0.lock().expect("lock").push(request);
    }
}

/// Reports a ban on [`CLIENT`] and claims that XDP drops banned addresses that connect directly.
struct BannedClient;

impl BanLookup for BannedClient {
    fn live_ban(&self, ip: IpAddr) -> Option<BanPreset> {
        (ip == CLIENT.parse::<IpAddr>().expect("ip")
            || ip == STRANGER_IP.parse::<IpAddr>().expect("ip"))
        .then_some(BanPreset::DitchDdos)
    }

    fn enforced_at_l3(&self) -> bool {
        true
    }
}

struct Edge {
    _tmp: TempDir,
    server: L7Server,
    root: CertificateDer<'static>,
    sink: Arc<RecordingSink>,
    ja4: Arc<Mutex<Option<String>>>,
}

struct Options {
    listeners: Box<dyn FnOnce(&mut ListenerConfig)>,
    domain: Box<dyn FnOnce(&mut DomainConfig)>,
    lookup: Option<Arc<dyn BanLookup>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            listeners: Box::new(|_| {}),
            domain: Box::new(|_| {}),
            lookup: None,
        }
    }
}

fn trusting(entries: &'static [&'static str]) -> Box<dyn FnOnce(&mut ListenerConfig)> {
    Box::new(move |listeners| {
        listeners.trusted_proxies = entries.iter().map(ToString::to_string).collect();
    })
}

async fn start(options: Options) -> Edge {
    let backend = spawn_backend().await;
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    fs::write(
        layout.ipsets_proxies_dir().join("lb.cidr"),
        format!("{OTHER_PROXY_IP}\n"),
    )
    .expect("proxies set");

    let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": HOST_NAME,
        "mode": { "type": "proxy", "backend_url": format!("http://{backend}") },
        "optimization": { "cache_enabled": false },
        "waf": { "anti_bot": { "cli_tools_action": "pass" } }
    }))
    .expect("domain");
    (options.domain)(&mut domain);
    let mut config = DitchConfig {
        domains: vec![domain],
        ..DitchConfig::default()
    };
    (options.listeners)(&mut config.listeners);
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    engine.save_local(config).expect("save");

    let certified = rcgen::generate_simple_self_signed(vec![HOST_NAME.to_string()]).expect("cert");
    let registry = Arc::new(CertRegistry::new());
    let key = load_certified_key_from_pem_bytes(
        certified.cert.pem().as_bytes(),
        certified.signing_key.serialize_pem().as_bytes(),
        HOST_NAME,
    )
    .expect("key");
    registry.upsert(HOST_NAME, key);

    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
    let sink = Arc::new(RecordingSink::default());
    let ja4 = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&ja4);
    let mut waf = WafEngine::standard(ip_sets.clone())
        .with_ban_sink(sink.clone())
        .with_rule(move |request: &WafRequest<'_>| {
            *seen.lock().expect("lock") = request.ctx.connection().ja4().map(ToString::to_string);
            None
        });
    if let Some(lookup) = options.lookup {
        waf = waf.with_ban_lookup(lookup);
    }
    let server = L7Server::builder(engine)
        .cert_registry(registry)
        .ip_sets(ip_sets)
        .waf_engine(waf)
        .ban_sink(sink.clone())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind");

    Edge {
        _tmp: tmp,
        server,
        root: certified.cert.der().clone(),
        sink,
        ja4,
    }
}

async fn connect_from(source: &str, addr: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().expect("socket");
    socket
        .bind(SocketAddr::new(source.parse().expect("source"), 0))
        .expect("bind");
    socket.connect(addr).await.expect("connect")
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    real_ip: String,
    forwarded_for: String,
    forwarded: String,
}

async fn send_on<IO>(io: IO, path: &str, headers: &[(&'static str, &str)]) -> Reply
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .expect("handshake");
    tokio::spawn(connection);
    let mut builder = Request::builder()
        .uri(path)
        .header(HOST, HOST_NAME)
        .header(USER_AGENT, CHROME);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let resp = sender
        .send_request(builder.body(Empty::<Bytes>::new()).expect("request"))
        .await
        .expect("send");
    let status = resp.status();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    let text = String::from_utf8_lossy(&body).into_owned();
    let mut fields = text.splitn(3, '|').map(ToString::to_string);
    Reply {
        status,
        real_ip: fields.next().unwrap_or_default(),
        forwarded_for: fields.next().unwrap_or_default(),
        forwarded: fields.next().unwrap_or_default(),
    }
}

async fn get(edge: &Edge, source: &str, path: &str, headers: &[(&'static str, &str)]) -> Reply {
    send_on(
        connect_from(source, edge.server.http_addr()).await,
        path,
        headers,
    )
    .await
}

#[tokio::test]
async fn only_a_trusted_peer_names_the_client_and_only_its_chain_is_forwarded() {
    let edge = start(Options {
        listeners: trusting(&[PROXY_IP]),
        ..Options::default()
    })
    .await;
    let xff = [("x-forwarded-for", "1.1.1.1, 203.0.113.9")];

    let via_proxy = get(&edge, PROXY_IP, "/", &xff).await;
    let direct = get(&edge, STRANGER_IP, "/", &xff).await;

    assert_eq!(via_proxy.real_ip, CLIENT);
    assert_eq!(via_proxy.forwarded_for, format!("{CLIENT}, {PROXY_IP}"));
    assert_eq!(direct.real_ip, STRANGER_IP);
    assert_eq!(
        direct.forwarded_for, STRANGER_IP,
        "spoofed hops never reach the backend"
    );
}

#[tokio::test]
async fn a_set_in_ipsets_proxies_can_be_trusted_by_name() {
    let edge = start(Options {
        listeners: trusting(&["lb.cidr"]),
        ..Options::default()
    })
    .await;

    let reply = get(&edge, OTHER_PROXY_IP, "/", &[("x-forwarded-for", CLIENT)]).await;

    assert_eq!(reply.real_ip, CLIENT);
}

#[tokio::test]
async fn the_forwarded_header_is_read_only_when_configured_and_never_passed_on() {
    let edge = start(Options {
        listeners: Box::new(|listeners| {
            listeners.trusted_proxies = vec![PROXY_IP.to_string()];
            listeners.client_ip_header = ClientIpHeader::Forwarded;
        }),
        ..Options::default()
    })
    .await;

    let reply = get(
        &edge,
        PROXY_IP,
        "/",
        &[
            ("forwarded", "for=\"[2001:db8::7]:4711\";proto=https"),
            ("x-forwarded-for", "198.51.100.1"),
        ],
    )
    .await;

    assert_eq!(reply.real_ip, "2001:db8::7");
    assert_eq!(reply.forwarded, "");
}

#[tokio::test]
async fn the_waf_judges_the_resolved_client_and_spoofing_gains_nothing() {
    let edge = start(Options {
        listeners: trusting(&[PROXY_IP]),
        domain: Box::new(|domain| {
            domain.waf.ip_blacklist = vec![CLIENT.to_string(), STRANGER_IP.to_string()];
            domain.waf.ip_whitelist = vec!["198.51.100.1".to_string()];
        }),
        ..Options::default()
    })
    .await;

    assert_eq!(
        get(&edge, PROXY_IP, "/", &[("x-forwarded-for", CLIENT)])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(&edge, PROXY_IP, "/", &[("x-forwarded-for", "198.51.100.2")])
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        get(
            &edge,
            STRANGER_IP,
            "/",
            &[("x-forwarded-for", "198.51.100.1")]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn bans_name_the_client_and_never_a_trusted_proxy() {
    let edge = start(Options {
        listeners: trusting(&[PROXY_IP, OTHER_PROXY_IP]),
        domain: Box::new(|domain| domain.waf.full_drop_ban_secs = 60),
        ..Options::default()
    })
    .await;

    get(&edge, PROXY_IP, "/.env", &[("x-forwarded-for", CLIENT)]).await;
    let chain_of_proxies = get(
        &edge,
        PROXY_IP,
        "/.env",
        &[("x-forwarded-for", OTHER_PROXY_IP)],
    )
    .await;

    assert_eq!(
        chain_of_proxies.status,
        StatusCode::FORBIDDEN,
        "still rejected"
    );
    let bans = edge.sink.0.lock().expect("lock").clone();
    assert_eq!(bans.len(), 1, "{bans:?}");
    assert_eq!(bans[0].ip, CLIENT.parse::<IpAddr>().expect("ip"));
}

#[tokio::test]
async fn a_banned_client_behind_a_proxy_is_rejected_at_l7_even_while_xdp_enforces() {
    let edge = start(Options {
        listeners: trusting(&[PROXY_IP]),
        lookup: Some(Arc::new(BannedClient)),
        ..Options::default()
    })
    .await;

    let behind_proxy = get(&edge, PROXY_IP, "/", &[("x-forwarded-for", CLIENT)]).await;
    let direct = get(&edge, STRANGER_IP, "/", &[]).await;

    assert_eq!(behind_proxy.status, StatusCode::FORBIDDEN);
    assert_eq!(direct.status, StatusCode::OK, "left to XDP");
}

fn v1(client: &str) -> Vec<u8> {
    format!("PROXY TCP4 {client} 127.0.0.1 40000 443\r\n").into_bytes()
}

fn v2(client: [u8; 4]) -> Vec<u8> {
    let mut header = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c".to_vec();
    header.extend_from_slice(&client);
    header.extend_from_slice(&[127, 0, 0, 1, 0x9c, 0x40, 0x01, 0xbb]);
    header
}

fn proxy_protocol(mode: ProxyProtocolMode) -> Box<dyn FnOnce(&mut ListenerConfig)> {
    Box::new(move |listeners| {
        listeners.trusted_proxies = vec![PROXY_IP.to_string()];
        listeners.proxy_protocol.http = mode;
        listeners.proxy_protocol.https = mode;
    })
}

async fn with_header(edge: &Edge, source: &str, header: &[u8]) -> TcpStream {
    let mut stream = connect_from(source, edge.server.http_addr()).await;
    stream.write_all(header).await.expect("header");
    stream
}

#[tokio::test]
async fn proxy_protocol_names_the_client_on_the_plaintext_listener() {
    let edge = start(Options {
        listeners: proxy_protocol(ProxyProtocolMode::Any),
        ..Options::default()
    })
    .await;

    let by_v1 = send_on(with_header(&edge, PROXY_IP, &v1(CLIENT)).await, "/", &[]).await;
    let by_v2 = send_on(
        with_header(&edge, PROXY_IP, &v2([198, 51, 100, 8])).await,
        "/",
        &[],
    )
    .await;

    assert_eq!(by_v1.real_ip, CLIENT);
    assert_eq!(by_v1.forwarded_for, format!("{CLIENT}, {PROXY_IP}"));
    assert_eq!(by_v2.real_ip, "198.51.100.8");
}

async fn is_closed(mut stream: TcpStream) -> bool {
    let _ = stream
        .write_all(format!("GET / HTTP/1.1\r\nHost: {HOST_NAME}\r\n\r\n").as_bytes())
        .await;
    let mut buf = [0; 256];
    let mut seen = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) => return !String::from_utf8_lossy(&seen).contains(" 200 "),
            Ok(Ok(read)) => seen.extend_from_slice(&buf[..read]),
            Err(_) => return false,
        }
    }
}

#[tokio::test]
async fn a_header_is_required_from_trusted_peers_and_ignored_from_others() {
    let edge = start(Options {
        listeners: proxy_protocol(ProxyProtocolMode::V1),
        ..Options::default()
    })
    .await;

    assert!(
        is_closed(connect_from(PROXY_IP, edge.server.http_addr()).await).await,
        "missing"
    );
    assert!(
        is_closed(with_header(&edge, PROXY_IP, &v2([1, 2, 3, 4])).await).await,
        "wrong version"
    );
    assert!(
        is_closed(with_header(&edge, STRANGER_IP, &v1(CLIENT)).await).await,
        "an untrusted peer's header is just a bad request"
    );
    assert_eq!(get(&edge, STRANGER_IP, "/", &[]).await.real_ip, STRANGER_IP);
}

#[tokio::test]
async fn proxy_protocol_comes_before_tls_and_keeps_the_client_fingerprint() {
    let edge = start(Options {
        listeners: proxy_protocol(ProxyProtocolMode::V2),
        ..Options::default()
    })
    .await;
    let mut tcp = connect_from(PROXY_IP, edge.server.https_tcp_addr()).await;
    tcp.write_all(&v2([203, 0, 113, 9])).await.expect("header");

    let mut roots = RootCertStore::empty();
    roots.add(edge.root.clone()).expect("root");
    let mut tls = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let stream = TlsConnector::from(Arc::new(tls))
        .connect(ServerName::try_from(HOST_NAME).expect("sni"), tcp)
        .await
        .expect("tls");

    let reply = send_on(stream, "/", &[]).await;

    assert_eq!(reply.real_ip, CLIENT);
    let ja4 = edge
        .ja4
        .lock()
        .expect("lock")
        .clone()
        .expect("JA4 computed");
    assert!(ja4.starts_with("t13"), "{ja4}");
}

#[tokio::test]
async fn proxied_clients_count_toward_the_per_ip_limit_and_the_proxy_does_not() {
    let edge = start(Options {
        listeners: Box::new(|listeners| {
            listeners.trusted_proxies = vec![PROXY_IP.to_string()];
            listeners.proxy_protocol.http = ProxyProtocolMode::V1;
            listeners.max_connections_per_ip = 1;
        }),
        ..Options::default()
    })
    .await;

    let held = with_header(&edge, PROXY_IP, &v1(CLIENT)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let other_client = send_on(
        with_header(&edge, PROXY_IP, &v1("198.51.100.8")).await,
        "/",
        &[],
    )
    .await;
    let same_client = with_header(&edge, PROXY_IP, &v1(CLIENT)).await;

    assert_eq!(other_client.status, StatusCode::OK);
    assert!(is_closed(same_client).await);
    drop(held);
}

#[tokio::test]
async fn untrusted_peers_keep_the_old_per_ip_and_header_behaviour() {
    let edge = start(Options::default()).await;

    let reply = get(
        &edge,
        STRANGER_IP,
        "/",
        &[("x-forwarded-for", CLIENT), ("x-real-ip", CLIENT)],
    )
    .await;

    assert_eq!(reply.real_ip, STRANGER_IP);
    assert_eq!(reply.forwarded_for, STRANGER_IP);
}
