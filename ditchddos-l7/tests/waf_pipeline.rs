use bytes::{Buf, Bytes};
use ditchddos_l7::config::{
    ChallengeConfig, ConfigEngine, CorsConfig, DitchConfig, DomainConfig, DomainLimits, DomainMode,
    DomainWafConfig, ErrorPageConfig, HeadersConfig, MonitorVerifyMode, OptimizationConfig,
    ProtocolConfig, TlsCertConfig, UptimeMonitorConfig, WafAction,
};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes, ring_crypto_provider};
use ditchddos_l7::waf::{
    BanPreset, BanRequest, BanSink, WafDecision, WafEngine, WafRequest, WafRule, WafVerdict,
};
use http::header::{CACHE_CONTROL, CONNECTION, CONTENT_TYPE, HOST, UPGRADE};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

const CLEAN_IP: &str = "127.0.0.2";
const ATTACKER_IP: &str = "127.0.0.3";
const PAGE: &str = "<html>backend page</html>";
const HOST_NAME: &str = "protected.example.com";

const DROP: WafVerdict = WafVerdict::Drop {
    status: StatusCode::FORBIDDEN,
};

struct Backend {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

impl Backend {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind backend");
        let addr = listener.local_addr().expect("backend addr");
        let hits = Arc::new(AtomicUsize::new(0));

        let hits_bg = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let hits = Arc::clone(&hits_bg);
                tokio::spawn(async move {
                    let service = service_fn(move |_: Request<Incoming>| {
                        hits.fetch_add(1, Ordering::SeqCst);
                        async {
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                PAGE.as_bytes(),
                            ))))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        Self { addr, hits }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

fn domain_config(name: &str, mode: DomainMode) -> DomainConfig {
    DomainConfig {
        domain: name.to_string(),
        mode,
        protocols: ProtocolConfig::default(),
        tls: TlsCertConfig::default(),
        limits: DomainLimits::default(),
        optimization: OptimizationConfig::default(),
        uptime_monitor: UptimeMonitorConfig::default(),
        waf: DomainWafConfig::default(),
        error_pages: ErrorPageConfig::default(),
        challenge: ChallengeConfig::default(),
        cors: CorsConfig::default(),
        headers: HeadersConfig::default(),
    }
}

fn proxied(backend: &Backend) -> DomainConfig {
    domain_config(
        HOST_NAME,
        DomainMode::proxy(format!("http://{}", backend.addr)),
    )
}

fn when_attacker(verdict: WafVerdict) -> impl WafRule {
    move |request: &WafRequest<'_>| {
        let attacker: IpAddr = ATTACKER_IP.parse().expect("ip");
        (request.client_ip == attacker).then(|| WafDecision::new("test-rule", verdict))
    }
}

#[derive(Default)]
struct RecordingSink(Mutex<Vec<BanRequest>>);

impl RecordingSink {
    fn bans(&self) -> Vec<BanRequest> {
        self.0.lock().expect("sink lock").clone()
    }
}

impl BanSink for RecordingSink {
    fn ban(&self, request: BanRequest) {
        self.0.lock().expect("sink lock").push(request);
    }
}

struct Edge {
    _tmp: TempDir,
    server: L7Server,
}

fn save_config(layout: &DirectoryLayout, domains: Vec<DomainConfig>) -> ConfigEngine {
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let config = DitchConfig {
        domains,
        ..DitchConfig::default()
    };
    engine.save_local(config).expect("save config");
    engine
}

fn prepare_layout() -> (TempDir, DirectoryLayout) {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    (tmp, layout)
}

async fn start_edge(domains: Vec<DomainConfig>, waf: WafEngine) -> Edge {
    let (tmp, layout) = prepare_layout();
    let server = L7Server::builder(save_config(&layout, domains))
        .waf_engine(waf)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");

    Edge { _tmp: tmp, server }
}

fn request(method: Method, path: &str) -> Request<Empty<Bytes>> {
    Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, HOST_NAME)
        .body(Empty::new())
        .expect("request")
}

fn get(path: &str) -> Request<Empty<Bytes>> {
    request(Method::GET, path)
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Reply {
    fn assert_from_backend(&self) {
        assert_eq!(self.status, StatusCode::OK);
        assert_eq!(self.body, PAGE);
    }
}

async fn connect_from(source_ip: &str, addr: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().expect("socket");
    let source: IpAddr = source_ip.parse().expect("source ip");
    socket
        .bind(SocketAddr::new(source, 0))
        .expect("bind source");
    socket.connect(addr).await.expect("connect")
}

async fn send<B>(edge: &Edge, source_ip: &str, req: Request<B>) -> Reply
where
    B: http_body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let stream = connect_from(source_ip, edge.server.http_addr()).await;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection);

    let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.expect("body").to_bytes(),
    }
}

#[tokio::test]
async fn unmatched_request_reaches_the_backend() {
    let backend = Backend::spawn().await;
    let waf = WafEngine::new().with_rule(when_attacker(DROP));
    let edge = start_edge(vec![proxied(&backend)], waf).await;

    send(&edge, CLEAN_IP, get("/")).await.assert_from_backend();

    assert_eq!(backend.hits(), 1);
}

#[tokio::test]
async fn default_engine_changes_nothing() {
    let backend = Backend::spawn().await;
    let edge = start_edge(vec![proxied(&backend)], WafEngine::default()).await;

    send(&edge, ATTACKER_IP, get("/"))
        .await
        .assert_from_backend();
}

#[tokio::test]
async fn drop_rejects_with_the_rule_status_and_never_reaches_the_backend() {
    let backend = Backend::spawn().await;
    let waf = WafEngine::new().with_rule(when_attacker(DROP));
    let edge = start_edge(vec![proxied(&backend)], waf).await;

    let reply = send(&edge, ATTACKER_IP, get("/")).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.headers[CONNECTION], "close");
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn drop_can_use_a_rate_limit_status() {
    let backend = Backend::spawn().await;
    let waf = WafEngine::new().with_rule(when_attacker(WafVerdict::Drop {
        status: StatusCode::TOO_MANY_REQUESTS,
    }));
    let edge = start_edge(vec![proxied(&backend)], waf).await;

    let reply = send(&edge, ATTACKER_IP, get("/")).await;

    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn full_drop_rejects_and_hands_the_client_ip_to_the_ban_sink() {
    let backend = Backend::spawn().await;
    let sink = Arc::new(RecordingSink::default());
    let waf = WafEngine::new()
        .with_ban_sink(sink.clone())
        .with_rule(when_attacker(WafVerdict::from_action(
            WafAction::FullDrop,
            3600,
        )));
    let edge = start_edge(vec![proxied(&backend)], waf).await;

    let reply = send(&edge, ATTACKER_IP, get("/")).await;
    send(&edge, CLEAN_IP, get("/")).await.assert_from_backend();

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(backend.hits(), 1);
    assert_eq!(
        sink.bans(),
        [BanRequest {
            ip: ATTACKER_IP.parse().expect("ip"),
            duration: Duration::from_secs(3600),
            preset: BanPreset::DitchDdos,
        }]
    );
}

#[tokio::test]
async fn full_drop_refuses_an_administrator_address_without_banning_it() {
    let backend = Backend::spawn().await;
    let sink = Arc::new(RecordingSink::default());
    let waf = WafEngine::new()
        .with_ban_sink(sink.clone())
        .with_rule(when_attacker(WafVerdict::from_action(
            WafAction::FullDrop,
            3600,
        )));
    let (tmp, layout) = prepare_layout();
    let engine = save_config(&layout, vec![proxied(&backend)]);
    let mut config = (**engine.load()).clone();
    config.xdp.trusted_networks = vec![format!("{ATTACKER_IP}/32")];
    engine.save_local(config).expect("save config");
    let server = L7Server::builder(engine)
        .waf_engine(waf)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");
    let edge = Edge { _tmp: tmp, server };

    let reply = send(&edge, ATTACKER_IP, get("/")).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(sink.bans().is_empty(), "{:?}", sink.bans());
}

#[tokio::test]
async fn challenge_halts_forwarding_without_banning() {
    let backend = Backend::spawn().await;
    let sink = Arc::new(RecordingSink::default());
    let waf = WafEngine::new()
        .with_ban_sink(sink.clone())
        .with_rule(when_attacker(WafVerdict::Challenge(None)));
    let edge = start_edge(vec![proxied(&backend)], waf).await;

    let reply = send(&edge, ATTACKER_IP, get("/")).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.headers[CACHE_CONTROL], "no-store");
    assert_eq!(backend.hits(), 0);
    assert!(sink.bans().is_empty());
}

#[tokio::test]
async fn whitelist_bypass_skips_a_later_drop_but_plain_pass_does_not() {
    let backend = Backend::spawn().await;
    let bypassed = WafEngine::new()
        .with_rule(when_attacker(WafVerdict::Bypass))
        .with_rule(when_attacker(DROP));
    let passed = WafEngine::new()
        .with_rule(when_attacker(WafVerdict::Pass))
        .with_rule(when_attacker(DROP));

    let edge = start_edge(vec![proxied(&backend)], bypassed).await;
    send(&edge, ATTACKER_IP, get("/"))
        .await
        .assert_from_backend();

    let edge = start_edge(vec![proxied(&backend)], passed).await;
    let reply = send(&edge, ATTACKER_IP, get("/")).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cached_response_is_not_served_to_a_rejected_client() {
    let backend = Backend::spawn().await;
    let waf = WafEngine::new().with_rule(when_attacker(DROP));
    let edge = start_edge(vec![proxied(&backend)], waf).await;

    send(&edge, CLEAN_IP, get("/app.css"))
        .await
        .assert_from_backend();
    let cached = send(&edge, CLEAN_IP, get("/app.css")).await;
    assert_eq!(cached.headers["x-cache"], "HIT");

    let reply = send(&edge, ATTACKER_IP, get("/app.css")).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_ne!(reply.body, PAGE);
}

#[tokio::test]
async fn rejected_request_body_is_not_forwarded() {
    let backend = Backend::spawn().await;
    let waf = WafEngine::new().with_rule(when_attacker(DROP));
    let edge = start_edge(vec![proxied(&backend)], waf).await;

    let req = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(HOST, HOST_NAME)
        .body(Full::new(Bytes::from_static(b"payload")))
        .expect("request");
    let reply = send(&edge, ATTACKER_IP, req).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn websocket_upgrade_is_filtered_before_the_tunnel_opens() {
    let backend = Backend::spawn().await;
    let waf = WafEngine::new().with_rule(when_attacker(DROP));
    let edge = start_edge(vec![proxied(&backend)], waf).await;

    let mut req = get("/socket");
    let headers = req.headers_mut();
    headers.insert(CONNECTION, "Upgrade".parse().expect("value"));
    headers.insert(UPGRADE, "websocket".parse().expect("value"));
    headers.insert("sec-websocket-version", "13".parse().expect("value"));
    headers.insert(
        "sec-websocket-key",
        "dGhlIHNhbXBsZSBub25jZQ==".parse().expect("value"),
    );
    let reply = send(&edge, ATTACKER_IP, req).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn static_domains_are_filtered_too() {
    let root = TempDir::new().expect("root");
    fs::write(root.path().join("index.html"), PAGE).expect("write index");
    let domain = domain_config(
        HOST_NAME,
        DomainMode::Static {
            root_dir: root.path().to_path_buf(),
        },
    );
    let waf = WafEngine::new().with_rule(when_attacker(DROP));
    let edge = start_edge(vec![domain], waf).await;

    send(&edge, CLEAN_IP, get("/index.html"))
        .await
        .assert_from_backend();
    let reply = send(&edge, ATTACKER_IP, get("/index.html")).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn rules_are_not_evaluated_for_unknown_domains() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_in_rule = Arc::clone(&calls);
    let waf = WafEngine::new().with_rule(move |_: &WafRequest<'_>| {
        calls_in_rule.fetch_add(1, Ordering::SeqCst);
        None
    });
    let edge = start_edge(Vec::new(), waf).await;

    let reply = send(&edge, CLEAN_IP, get("/")).await;

    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn rules_can_read_the_domain_config_and_request() {
    let backend = Backend::spawn().await;
    let mut domain = proxied(&backend);
    domain.waf.full_drop_ban_secs = 42;
    let sink = Arc::new(RecordingSink::default());
    let waf = WafEngine::new()
        .with_ban_sink(sink.clone())
        .with_rule(|request: &WafRequest<'_>| {
            let ban_secs = request.ctx.domain()?.waf.full_drop_ban_secs;
            (request.req.uri().path() == "/.env").then(|| {
                WafDecision::new(
                    "sensitive-file",
                    WafVerdict::from_action(WafAction::FullDrop, ban_secs),
                )
            })
        });
    let edge = start_edge(vec![domain], waf).await;

    send(&edge, CLEAN_IP, get("/")).await.assert_from_backend();
    let reply = send(&edge, CLEAN_IP, get("/.env")).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(sink.bans()[0].duration, Duration::from_secs(42));
}

#[tokio::test]
async fn verified_monitors_are_answered_before_the_waf() {
    let backend = Backend::spawn().await;
    let (tmp, layout) = prepare_layout();
    fs::write(
        layout.ipsets_uptime_dir().join("monitors.cidr"),
        format!("{ATTACKER_IP}\n"),
    )
    .expect("write monitors");
    let mut domain = proxied(&backend);
    domain.uptime_monitor.enabled = true;
    domain.uptime_monitor.verify_mode = MonitorVerifyMode::IpOnly;
    let ip_sets = IpSetManager::load_from_layout(&layout)
        .await
        .expect("load IP sets");
    let server = L7Server::builder(save_config(&layout, vec![domain]))
        .ip_sets(ip_sets)
        .waf_engine(WafEngine::new().with_rule(when_attacker(DROP)))
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");
    let edge = Edge { _tmp: tmp, server };

    let poll = send(&edge, ATTACKER_IP, get("/")).await;
    let post = send(&edge, ATTACKER_IP, request(Method::POST, "/")).await;

    assert_eq!(poll.status, StatusCode::OK);
    assert_eq!(poll.body, "OK");
    assert_eq!(post.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn acme_challenges_are_answered_before_the_waf() {
    let backend = Backend::spawn().await;
    let waf = WafEngine::new().with_rule(when_attacker(DROP));
    let edge = start_edge(vec![proxied(&backend)], waf).await;
    edge.server
        .acme_challenges()
        .insert("token-1", "key-auth-1");

    let reply = send(
        &edge,
        ATTACKER_IP,
        get("/.well-known/acme-challenge/token-1"),
    )
    .await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, "key-auth-1");
}

fn client_tls_config(root: &CertificateDer<'static>, alpn: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).expect("add root");
    static VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let mut config = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(VERSIONS)
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

struct TlsEdge {
    _tmp: TempDir,
    server: L7Server,
    root: CertificateDer<'static>,
}

async fn start_tls_edge(backend: &Backend, verdict: WafVerdict) -> TlsEdge {
    let (tmp, layout) = prepare_layout();
    let certified =
        rcgen::generate_simple_self_signed(vec![HOST_NAME.to_string()]).expect("self-signed cert");
    let key = load_certified_key_from_pem_bytes(
        certified.cert.pem().as_bytes(),
        certified.signing_key.serialize_pem().as_bytes(),
        HOST_NAME,
    )
    .expect("load key");
    let registry = Arc::new(CertRegistry::new());
    registry.upsert(HOST_NAME, key);

    let waf = WafEngine::new()
        .with_rule(move |_: &WafRequest<'_>| Some(WafDecision::new("all-traffic", verdict)));
    let server = L7Server::builder(save_config(&layout, vec![proxied(backend)]))
        .cert_registry(registry)
        .waf_engine(waf)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");

    TlsEdge {
        _tmp: tmp,
        server,
        root: certified.cert.der().clone(),
    }
}

#[tokio::test]
async fn http2_clients_are_rejected_on_their_stream_without_a_connection_header() {
    let backend = Backend::spawn().await;
    let edge = start_tls_edge(&backend, DROP).await;

    let connector = TlsConnector::from(client_tls_config(&edge.root, b"h2"));
    let tcp = TcpStream::connect(edge.server.https_tcp_addr())
        .await
        .expect("connect");
    let tls = connector
        .connect(ServerName::try_from(HOST_NAME).expect("sni"), tcp)
        .await
        .expect("tls");
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2 handshake");
    tokio::spawn(connection);

    for (method, has_body) in [(Method::GET, true), (Method::HEAD, false)] {
        let req = Request::builder()
            .method(method)
            .uri(format!("https://{HOST_NAME}/"))
            .version(Version::HTTP_2)
            .body(Empty::<Bytes>::new())
            .expect("request");

        let resp = sender.send_request(req).await.expect("send");

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(!resp.headers().contains_key(CONNECTION));
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(!body.is_empty(), has_body);
    }
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn http3_clients_are_rejected_and_head_receives_no_body() {
    let backend = Backend::spawn().await;
    let edge = start_tls_edge(&backend, DROP).await;

    let tls = client_tls_config(&edge.root, b"h3");
    let crypto = QuicClientConfig::try_from((*tls).clone()).expect("quic config");
    let mut endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("endpoint");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let quic = endpoint
        .connect(edge.server.https_udp_addr(), HOST_NAME)
        .expect("connect")
        .await
        .expect("quic handshake");
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(quic))
        .await
        .expect("h3 client");
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    for (method, has_body) in [(Method::GET, true), (Method::HEAD, false)] {
        let req = Request::builder()
            .method(method)
            .uri(format!("https://{HOST_NAME}/"))
            .body(())
            .expect("request");
        let mut stream = sender.send_request(req).await.expect("send");
        stream.finish().await.expect("finish");

        let resp = stream.recv_response().await.expect("response");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(!resp.headers().contains_key(CONNECTION));
        assert!(resp.headers().contains_key(CONTENT_TYPE));

        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.expect("data") {
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        assert_eq!(!body.is_empty(), has_body);
    }

    assert_eq!(backend.hits(), 0);
    drop(sender);
    driver.abort();
}

async fn spawn_missing_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|_: Request<Incoming>| async {
                    let mut response = Response::new(Full::new(Bytes::from_static(b"missing")));
                    *response.status_mut() = StatusCode::NOT_FOUND;
                    Ok::<_, Infallible>(response)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

fn scanned(mut domain: DomainConfig) -> DomainConfig {
    domain.waf.scan_protection.threshold = Some(3);
    domain.waf.scan_protection.ban_secs = Some(120);
    domain
}

async fn probe(edge: &Edge, count: usize, cross_site_image: bool) {
    for n in 0..count {
        let mut req = get(&format!("/missing-{n}"));
        if cross_site_image {
            let headers = req.headers_mut();
            headers.insert("sec-fetch-site", "cross-site".parse().expect("value"));
            headers.insert("sec-fetch-mode", "no-cors".parse().expect("value"));
            headers.insert("sec-fetch-dest", "image".parse().expect("value"));
        }
        let reply = send(edge, ATTACKER_IP, req).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
    }
}

fn scan_ban() -> BanRequest {
    BanRequest {
        ip: ATTACKER_IP.parse().expect("ip"),
        duration: Duration::from_secs(120),
        preset: BanPreset::DitchDdos,
    }
}

#[tokio::test]
async fn static_not_found_answers_count_towards_a_scan_ban() {
    let root = TempDir::new().expect("root");
    let domain = scanned(domain_config(
        HOST_NAME,
        DomainMode::Static {
            root_dir: root.path().to_path_buf(),
        },
    ));
    let sink = Arc::new(RecordingSink::default());
    let edge = start_edge(vec![domain], WafEngine::new().with_ban_sink(sink.clone())).await;

    probe(&edge, 2, false).await;
    assert!(sink.bans().is_empty());
    probe(&edge, 1, false).await;
    assert_eq!(sink.bans(), [scan_ban()]);
}

#[tokio::test]
async fn proxied_not_found_answers_count_towards_a_scan_ban() {
    let backend = spawn_missing_backend().await;
    let domain = scanned(domain_config(
        HOST_NAME,
        DomainMode::proxy(format!("http://{backend}")),
    ));
    let sink = Arc::new(RecordingSink::default());
    let edge = start_edge(vec![domain], WafEngine::new().with_ban_sink(sink.clone())).await;

    probe(&edge, 2, false).await;
    assert!(sink.bans().is_empty());
    probe(&edge, 1, false).await;
    assert_eq!(sink.bans(), [scan_ban()]);
}

#[tokio::test]
async fn not_found_answers_another_page_asked_for_are_spared() {
    let backend = spawn_missing_backend().await;
    let domain = scanned(domain_config(
        HOST_NAME,
        DomainMode::proxy(format!("http://{backend}")),
    ));
    let sink = Arc::new(RecordingSink::default());
    let edge = start_edge(vec![domain], WafEngine::new().with_ban_sink(sink.clone())).await;

    probe(&edge, 5, true).await;
    assert!(sink.bans().is_empty());
}
