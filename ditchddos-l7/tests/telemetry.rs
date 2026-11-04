use bytes::{Buf, Bytes};
use ditchddos_l7::config::{
    ChallengeConfig, ConfigEngine, CorsConfig, DitchConfig, DomainConfig, DomainLimits, DomainMode,
    DomainWafConfig, ErrorPageConfig, HeadersConfig, MonitorVerifyMode, OptimizationConfig,
    ProtocolConfig, TelemetryConfig, TelemetryMode, TlsCertConfig, UptimeMonitorConfig, WafAction,
};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::telemetry::{
    Counters, LogRecord, OverallRow, RetentionCutoffs, Telemetry, TelemetryStore,
    TelemetryStoreError,
};
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes, ring_crypto_provider};
use ditchddos_l7::waf::WafEngine;
use futures_util::future::{BoxFuture, pending};
use http::header::{CONTENT_LENGTH, HOST, USER_AGENT};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

const PAGE: &str = "<html>backend page</html>";
const HOST_NAME: &str = "protected.example.com";
const CLEAN_IP: &str = "127.0.0.2";
const BLOCKED_IP: &str = "127.0.0.3";
const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0";

#[derive(Default)]
struct StoreState {
    overall: Vec<OverallRow>,
    logs: Vec<LogRecord>,
}

#[derive(Clone, Default)]
struct RecordingStore(Arc<Mutex<StoreState>>);

impl RecordingStore {
    /// Windows are an implementation detail here, so this adds them up per domain.
    fn totals(&self) -> HashMap<String, Counters> {
        let state = self.0.lock().expect("store lock");
        let mut totals: HashMap<String, Counters> = HashMap::new();
        for row in &state.overall {
            let total = totals.entry(row.domain.clone()).or_default();
            total.total_requests += row.counters.total_requests;
            total.pass_count += row.counters.pass_count;
            total.drop_count += row.counters.drop_count;
            total.fulldrop_count += row.counters.fulldrop_count;
            total.challenge_count += row.counters.challenge_count;
            total.bytes_transferred += row.counters.bytes_transferred;
        }
        totals
    }

    fn logs(&self) -> Vec<LogRecord> {
        self.0.lock().expect("store lock").logs.clone()
    }

    fn log_for(&self, path: &str) -> LogRecord {
        self.logs()
            .into_iter()
            .find(|log| log.url_path == path)
            .unwrap_or_else(|| panic!("no log for {path}"))
    }
}

impl TelemetryStore for RecordingStore {
    fn save_overall<'a>(
        &'a mut self,
        rows: &'a [OverallRow],
    ) -> BoxFuture<'a, Result<(), TelemetryStoreError>> {
        self.0
            .lock()
            .expect("store lock")
            .overall
            .extend_from_slice(rows);
        Box::pin(async { Ok(()) })
    }

    fn save_logs<'a>(
        &'a mut self,
        rows: &'a [LogRecord],
    ) -> BoxFuture<'a, Result<(), TelemetryStoreError>> {
        self.0
            .lock()
            .expect("store lock")
            .logs
            .extend_from_slice(rows);
        Box::pin(async { Ok(()) })
    }

    fn delete_expired(
        &mut self,
        _cutoffs: RetentionCutoffs,
    ) -> BoxFuture<'_, Result<bool, TelemetryStoreError>> {
        Box::pin(async { Ok(false) })
    }
}

struct HungStore;

impl TelemetryStore for HungStore {
    fn save_overall<'a>(
        &'a mut self,
        _rows: &'a [OverallRow],
    ) -> BoxFuture<'a, Result<(), TelemetryStoreError>> {
        Box::pin(pending())
    }

    fn save_logs<'a>(
        &'a mut self,
        _rows: &'a [LogRecord],
    ) -> BoxFuture<'a, Result<(), TelemetryStoreError>> {
        Box::pin(pending())
    }

    fn delete_expired(
        &mut self,
        _cutoffs: RetentionCutoffs,
    ) -> BoxFuture<'_, Result<bool, TelemetryStoreError>> {
        Box::pin(pending())
    }
}

async fn spawn_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|req: Request<Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                        PAGE.as_bytes(),
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    addr
}

/// Accepts connections and never answers them.
async fn spawn_silent_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");

    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });

    addr
}

/// Answers the upgrade, then echoes everything it receives.
async fn spawn_echo_ws_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let accepted = "HTTP/1.1 101 Switching Protocols\r\n\
                                Connection: Upgrade\r\n\
                                Upgrade: websocket\r\n\
                                Sec-WebSocket-Accept: test\r\n\r\n";
                if stream.write_all(accepted.as_bytes()).await.is_err() {
                    return;
                }
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });

    addr
}

fn domain(name: &str, backend: SocketAddr) -> DomainConfig {
    DomainConfig {
        domain: name.to_string(),
        mode: DomainMode::proxy(format!("http://{backend}")),
        protocols: ProtocolConfig::default(),
        tls: TlsCertConfig::default(),
        limits: DomainLimits::default(),
        optimization: OptimizationConfig::default(),
        uptime_monitor: UptimeMonitorConfig::default(),
        waf: DomainWafConfig {
            ip_blacklist: vec![BLOCKED_IP.to_string()],
            ..DomainWafConfig::default()
        },
        error_pages: ErrorPageConfig::EmptyBody,
        challenge: ChallengeConfig::default(),
        cors: CorsConfig::default(),
        headers: HeadersConfig::default(),
    }
}

struct Edge {
    _tmp: TempDir,
    server: L7Server,
    engine: ConfigEngine,
    telemetry: Telemetry,
    store: RecordingStore,
    root: Option<CertificateDer<'static>>,
}

struct EdgeOptions {
    domains: Vec<DomainConfig>,
    mode: TelemetryMode,
    tls: bool,
    geoip: Option<(&'static str, &'static str)>,
    store: Option<Arc<dyn Fn() -> Box<dyn TelemetryStore> + Send + Sync>>,
}

impl EdgeOptions {
    fn new(domains: Vec<DomainConfig>, mode: TelemetryMode) -> Self {
        Self {
            domains,
            mode,
            tls: false,
            geoip: None,
            store: None,
        }
    }
}

async fn start_edge(options: EdgeOptions) -> Edge {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    if let Some((country, cidr)) = options.geoip {
        fs::write(
            layout.ipsets_geoip_dir().join(format!("{country}.cidr")),
            format!("{cidr}\n"),
        )
        .expect("write set");
    }

    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    engine
        .save_local(DitchConfig {
            telemetry: TelemetryConfig {
                mode: options.mode,
                postgres_url: Some("postgres://recorded-by-a-test-store".to_string()),
                ..TelemetryConfig::default()
            },
            domains: options.domains,
            ..DitchConfig::default()
        })
        .expect("save config");

    let store = RecordingStore::default();
    let handle = store.clone();
    let make_store = options.store;
    let telemetry = Telemetry::with_store_opener(Arc::new(move |_, _| {
        Ok(match &make_store {
            Some(make_store) => make_store(),
            None => Box::new(handle.clone()),
        })
    }));

    let ip_sets = IpSetManager::load_from_layout(&layout)
        .await
        .expect("ip sets");
    let mut builder = L7Server::builder(engine.clone())
        .ip_sets(ip_sets.clone())
        .waf_engine(WafEngine::standard(ip_sets))
        .telemetry(telemetry.clone())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"));

    let mut root = None;
    if options.tls {
        let certified = rcgen::generate_simple_self_signed(vec![HOST_NAME.to_string()])
            .expect("self-signed cert");
        let key = load_certified_key_from_pem_bytes(
            certified.cert.pem().as_bytes(),
            certified.signing_key.serialize_pem().as_bytes(),
            HOST_NAME,
        )
        .expect("load key");
        let registry = Arc::new(CertRegistry::new());
        registry.upsert(HOST_NAME, key);
        builder = builder.cert_registry(registry);
        root = Some(certified.cert.der().clone());
    }

    let server = builder.bind_and_spawn().await.expect("bind edge");
    wait_until_running(&telemetry, options.mode != TelemetryMode::Off).await;

    Edge {
        _tmp: tmp,
        server,
        engine,
        telemetry,
        store,
        root,
    }
}

async fn wait_until_running(telemetry: &Telemetry, running: bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while telemetry.is_running() != running {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("pipeline state settled");
}

impl Edge {
    /// Flushes the pipeline, which saves waiting for its 10 second window.
    async fn finish(self) -> RecordingStore {
        self.server.shutdown().await;
        self.store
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

fn browser_get(host: &str, path: &str) -> Request<Empty<Bytes>> {
    Request::builder()
        .uri(path)
        .header(HOST, host)
        .header(USER_AGENT, BROWSER)
        .body(Empty::new())
        .expect("request")
}

async fn send<B>(edge: &Edge, source_ip: &str, req: Request<B>) -> (StatusCode, Bytes)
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
    let body = body.collect().await.expect("body").to_bytes();
    (parts.status, body)
}

#[tokio::test]
async fn every_verdict_reaches_its_counter_through_the_real_waf() {
    let backend = spawn_backend().await;
    let edge = start_edge(EdgeOptions::new(
        vec![domain(HOST_NAME, backend)],
        TelemetryMode::Overall,
    ))
    .await;

    let (status, _) = send(&edge, CLEAN_IP, browser_get(HOST_NAME, "/")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&edge, BLOCKED_IP, browser_get(HOST_NAME, "/")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(&edge, CLEAN_IP, browser_get(HOST_NAME, "/.env")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let cli = Request::builder()
        .uri("/")
        .header(HOST, HOST_NAME)
        .header(USER_AGENT, "curl/8.5.0")
        .body(Empty::<Bytes>::new())
        .expect("request");
    let (status, _) = send(&edge, CLEAN_IP, cli).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let store = edge.finish().await;

    let totals = store.totals();
    let counters = totals.get(HOST_NAME).expect("domain row");
    assert_eq!(counters.total_requests, 4);
    assert_eq!(counters.pass_count, 1);
    assert_eq!(counters.drop_count, 1);
    assert_eq!(counters.fulldrop_count, 1);
    assert_eq!(counters.challenge_count, 1);
    assert!(
        store.logs().is_empty(),
        "overall mode keeps no request logs"
    );
}

#[tokio::test]
async fn full_mode_logs_each_request_with_its_rule_and_country() {
    let backend = spawn_backend().await;
    let mut options = EdgeOptions::new(vec![domain(HOST_NAME, backend)], TelemetryMode::Full);
    options.geoip = Some(("PL", "127.0.0.0/8"));
    let edge = start_edge(options).await;
    let before = SystemTime::now();

    send(&edge, CLEAN_IP, browser_get(HOST_NAME, "/page?secret=1")).await;
    send(&edge, BLOCKED_IP, browser_get(HOST_NAME, "/blocked")).await;
    let scanner = Request::builder()
        .method(Method::DELETE)
        .uri("/.env")
        .header(HOST, HOST_NAME)
        .header(USER_AGENT, BROWSER)
        .body(Empty::<Bytes>::new())
        .expect("request");
    send(&edge, CLEAN_IP, scanner).await;

    let store = edge.finish().await;
    assert_eq!(store.logs().len(), 3);

    let passed = store.log_for("/page");
    assert_eq!(passed.domain, HOST_NAME);
    assert_eq!(passed.client_ip, CLEAN_IP.parse::<IpAddr>().expect("ip"));
    assert_eq!(passed.country_code.as_deref(), Some("PL"));
    assert_eq!(passed.method, "GET");
    assert_eq!(passed.user_agent.as_deref(), Some(BROWSER));
    assert_eq!(passed.ja4_hash, None, "plaintext has no TLS fingerprint");
    assert_eq!(passed.action_taken, WafAction::Pass);
    assert_eq!(passed.matched_rule_id, None);
    assert_eq!(passed.status_code, 200);
    assert!(passed.timestamp >= before);

    let blocked = store.log_for("/blocked");
    assert_eq!(blocked.action_taken, WafAction::Drop);
    assert_eq!(blocked.matched_rule_id.as_deref(), Some("ip-blacklist"));
    assert_eq!(blocked.status_code, 403);

    let scanned = store.log_for("/.env");
    assert_eq!(scanned.method, "DELETE");
    assert_eq!(scanned.action_taken, WafAction::FullDrop);
    assert!(scanned.matched_rule_id.is_some());
}

#[tokio::test]
async fn bytes_cover_both_directions_exactly() {
    let backend = spawn_backend().await;
    let edge = start_edge(EdgeOptions::new(
        vec![domain(HOST_NAME, backend)],
        TelemetryMode::Overall,
    ))
    .await;

    let upload = "x".repeat(4096);
    for _ in 0..3 {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/upload")
            .header(HOST, HOST_NAME)
            .header(USER_AGENT, BROWSER)
            .header(CONTENT_LENGTH, upload.len())
            .body(Full::new(Bytes::from(upload.clone())))
            .expect("request");
        let (status, body) = send(&edge, CLEAN_IP, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, PAGE);
    }

    let store = edge.finish().await;

    let expected = 3 * (upload.len() + PAGE.len()) as u64;
    assert_eq!(store.totals()[HOST_NAME].bytes_transferred, expected);
}

#[tokio::test]
async fn cached_responses_count_like_any_other() {
    let backend = spawn_backend().await;
    let edge = start_edge(EdgeOptions::new(
        vec![domain(HOST_NAME, backend)],
        TelemetryMode::Overall,
    ))
    .await;

    for _ in 0..3 {
        let (status, body) = send(&edge, CLEAN_IP, browser_get(HOST_NAME, "/app.css")).await;
        assert_eq!((status, body.len()), (StatusCode::OK, PAGE.len()));
    }

    let store = edge.finish().await;

    let totals = store.totals();
    assert_eq!(totals[HOST_NAME].pass_count, 3);
    assert_eq!(totals[HOST_NAME].bytes_transferred, 3 * PAGE.len() as u64);
}

#[tokio::test]
async fn a_body_too_large_for_the_domain_counts_as_a_drop() {
    let backend = spawn_backend().await;
    let mut protected = domain(HOST_NAME, backend);
    protected.limits.max_request_body_size = 16;
    let edge = start_edge(EdgeOptions::new(vec![protected], TelemetryMode::Full)).await;

    let req = Request::builder()
        .method(Method::POST)
        .uri("/too-big")
        .header(HOST, HOST_NAME)
        .header(USER_AGENT, BROWSER)
        .header(CONTENT_LENGTH, 64)
        .body(Full::new(Bytes::from(vec![0u8; 64])))
        .expect("request");
    let (status, _) = send(&edge, CLEAN_IP, req).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let store = edge.finish().await;

    assert_eq!(store.totals()[HOST_NAME].drop_count, 1);
    let log = store.log_for("/too-big");
    assert_eq!(log.status_code, 413);
    assert_eq!(log.action_taken, WafAction::Drop);
    assert_eq!(log.matched_rule_id.as_deref(), Some("body-size-limit"));
}

#[tokio::test]
async fn a_protocol_policy_refusal_counts_as_a_drop() {
    let backend = spawn_backend().await;
    let mut protected = domain(HOST_NAME, backend);
    protected.protocols.http1 = false;
    let edge = start_edge(EdgeOptions::new(vec![protected], TelemetryMode::Full)).await;

    let (status, _) = send(&edge, CLEAN_IP, browser_get(HOST_NAME, "/old")).await;
    assert_eq!(status, StatusCode::HTTP_VERSION_NOT_SUPPORTED);

    let store = edge.finish().await;

    let log = store.log_for("/old");
    assert_eq!(log.action_taken, WafAction::Drop);
    assert_eq!(log.matched_rule_id.as_deref(), Some("protocol-policy"));
}

#[tokio::test]
async fn wildcard_domains_get_one_row_whatever_the_host_header_says() {
    let backend = spawn_backend().await;
    let edge = start_edge(EdgeOptions::new(
        vec![domain("*.example.com", backend)],
        TelemetryMode::Overall,
    ))
    .await;

    for label in ["a", "b", "c"] {
        let host = format!("{label}.example.com");
        let (status, _) = send(&edge, CLEAN_IP, browser_get(&host, "/")).await;
        assert_eq!(status, StatusCode::OK);
    }

    let store = edge.finish().await;

    let totals = store.totals();
    assert_eq!(totals.len(), 1);
    assert_eq!(totals["*.example.com"].total_requests, 3);
}

#[tokio::test]
async fn unknown_domains_cannot_create_rows() {
    let backend = spawn_backend().await;
    let edge = start_edge(EdgeOptions::new(
        vec![domain(HOST_NAME, backend)],
        TelemetryMode::Full,
    ))
    .await;

    let (status, _) = send(&edge, CLEAN_IP, browser_get("random.example.net", "/")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let store = edge.finish().await;

    assert!(store.totals().is_empty());
    assert!(store.logs().is_empty());
}

#[tokio::test]
async fn whitelisted_clients_are_logged_with_the_rule_that_let_them_through() {
    let backend = spawn_backend().await;
    let mut protected = domain(HOST_NAME, backend);
    protected.waf.ip_whitelist = vec![CLEAN_IP.to_string()];
    let edge = start_edge(EdgeOptions::new(vec![protected], TelemetryMode::Full)).await;

    send(&edge, CLEAN_IP, browser_get(HOST_NAME, "/trusted")).await;

    let store = edge.finish().await;

    let log = store.log_for("/trusted");
    assert_eq!(log.action_taken, WafAction::Pass);
    assert_eq!(log.matched_rule_id.as_deref(), Some("ip-whitelist"));
}

#[tokio::test]
async fn verified_monitors_are_logged_as_such() {
    let backend = spawn_backend().await;
    let mut protected = domain(HOST_NAME, backend);
    protected.uptime_monitor = UptimeMonitorConfig {
        enabled: true,
        verify_mode: MonitorVerifyMode::UaOnly,
        ..UptimeMonitorConfig::default()
    };
    let edge = start_edge(EdgeOptions::new(vec![protected], TelemetryMode::Full)).await;

    let monitor = Request::builder()
        .uri("/health")
        .header(HOST, HOST_NAME)
        .header(USER_AGENT, "UptimeRobot/2.0")
        .body(Empty::<Bytes>::new())
        .expect("request");
    let (status, body) = send(&edge, CLEAN_IP, monitor).await;
    assert_eq!((status, &body[..]), (StatusCode::OK, &b"OK"[..]));

    let store = edge.finish().await;

    let log = store.log_for("/health");
    assert_eq!(log.action_taken, WafAction::Pass);
    assert_eq!(log.matched_rule_id.as_deref(), Some("uptime-monitor"));
}

#[tokio::test]
async fn answers_to_challenges_do_not_count_as_allowed_traffic() {
    let backend = spawn_backend().await;
    let edge = start_edge(EdgeOptions::new(
        vec![domain(HOST_NAME, backend)],
        TelemetryMode::Full,
    ))
    .await;

    let answer = Request::builder()
        .method(Method::POST)
        .uri(ditchddos_l7::VERIFY_POW_PATH)
        .header(HOST, HOST_NAME)
        .header(USER_AGENT, BROWSER)
        .header(CONTENT_LENGTH, 5)
        .body(Full::new(Bytes::from_static(b"a=b&c")))
        .expect("request");
    send(&edge, CLEAN_IP, answer).await;

    let store = edge.finish().await;

    assert_eq!(store.totals()[HOST_NAME].pass_count, 0);
    assert_eq!(store.totals()[HOST_NAME].challenge_count, 1);
    let log = store.log_for(ditchddos_l7::VERIFY_POW_PATH);
    assert_eq!(log.matched_rule_id.as_deref(), Some("challenge-verify"));
}

#[tokio::test]
async fn clients_that_hang_up_on_a_slow_backend_are_still_counted() {
    let backend = spawn_silent_backend().await;
    let edge = start_edge(EdgeOptions::new(
        vec![domain(HOST_NAME, backend)],
        TelemetryMode::Full,
    ))
    .await;

    let mut stream = connect_from(CLEAN_IP, edge.server.http_addr()).await;
    let head =
        format!("GET /abandoned HTTP/1.1\r\nHost: {HOST_NAME}\r\nUser-Agent: {BROWSER}\r\n\r\n");
    stream.write_all(head.as_bytes()).await.expect("write");
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(stream);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let store = edge.finish().await;

    let log = store.log_for("/abandoned");
    assert_eq!(log.status_code, 499);
    assert_eq!(store.totals()[HOST_NAME].total_requests, 1);
}

#[tokio::test]
async fn websocket_tunnels_count_their_traffic_in_both_directions() {
    let backend = spawn_echo_ws_backend().await;
    let edge = start_edge(EdgeOptions::new(
        vec![domain(HOST_NAME, backend)],
        TelemetryMode::Overall,
    ))
    .await;

    let mut stream = connect_from(CLEAN_IP, edge.server.http_addr()).await;
    let head = format!(
        "GET /ws HTTP/1.1\r\nHost: {HOST_NAME}\r\nUser-Agent: {BROWSER}\r\n\
         Connection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.expect("write");
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.expect("read head");
        response.push(byte[0]);
    }
    assert!(response.starts_with(b"HTTP/1.1 101"));

    let frame = [0x82, 0x83, 0, 0, 0, 0, b'a', b'b', b'c'];
    stream.write_all(&frame).await.expect("write frame");
    let mut echoed = [0u8; 9];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(echoed, frame);

    drop(stream);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let store = edge.finish().await;

    let totals = store.totals();
    assert_eq!(totals[HOST_NAME].total_requests, 1);
    assert_eq!(totals[HOST_NAME].bytes_transferred, 2 * frame.len() as u64);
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

#[tokio::test]
async fn http2_requests_are_counted_with_their_tls_fingerprint() {
    let backend = spawn_backend().await;
    let mut options = EdgeOptions::new(vec![domain(HOST_NAME, backend)], TelemetryMode::Full);
    options.tls = true;
    let edge = start_edge(options).await;
    let root = edge.root.as_ref().expect("root");

    let connector = TlsConnector::from(client_tls_config(root, b"h2"));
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

    let req = Request::builder()
        .uri(format!("https://{HOST_NAME}/over-h2"))
        .version(Version::HTTP_2)
        .header(USER_AGENT, "custom-client/1.0")
        .body(Empty::<Bytes>::new())
        .expect("request");
    let resp = sender.send_request(req).await.expect("send");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(body, PAGE);

    drop(sender);
    let store = edge.finish().await;

    let log = store.log_for("/over-h2");
    assert!(
        log.ja4_hash
            .as_deref()
            .is_some_and(|ja4| ja4.starts_with('t'))
    );
    assert_eq!(
        store.totals()[HOST_NAME].bytes_transferred,
        PAGE.len() as u64
    );
}

#[tokio::test]
async fn http3_requests_are_counted_with_their_quic_fingerprint() {
    let backend = spawn_backend().await;
    let mut options = EdgeOptions::new(vec![domain(HOST_NAME, backend)], TelemetryMode::Full);
    options.tls = true;
    let edge = start_edge(options).await;
    let root = edge.root.as_ref().expect("root");

    let tls = client_tls_config(root, b"h3");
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

    let req = Request::builder()
        .uri(format!("https://{HOST_NAME}/over-h3"))
        .header(USER_AGENT, "custom-client/1.0")
        .body(())
        .expect("request");
    let mut stream = sender.send_request(req).await.expect("send");
    stream.finish().await.expect("finish");
    let resp = stream.recv_response().await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("data") {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(body, PAGE.as_bytes());

    drop(stream);
    drop(sender);
    driver.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let store = edge.finish().await;

    let log = store.log_for("/over-h3");
    assert!(
        log.ja4_hash
            .as_deref()
            .is_some_and(|ja4| ja4.starts_with('q'))
    );
    assert_eq!(
        store.totals()[HOST_NAME].bytes_transferred,
        PAGE.len() as u64
    );
}

#[tokio::test]
async fn off_records_nothing_and_opens_nothing() {
    let backend = spawn_backend().await;
    let opened = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&opened);
    let mut options = EdgeOptions::new(vec![domain(HOST_NAME, backend)], TelemetryMode::Off);
    options.store = Some(Arc::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        Box::new(RecordingStore::default())
    }));
    let edge = start_edge(options).await;

    let (status, _) = send(&edge, CLEAN_IP, browser_get(HOST_NAME, "/")).await;
    assert_eq!(status, StatusCode::OK);

    assert!(!edge.telemetry.is_running());
    edge.finish().await;
    assert_eq!(opened.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_mode_follows_a_live_configuration_change() {
    let backend = spawn_backend().await;
    let edge = start_edge(EdgeOptions::new(
        vec![domain(HOST_NAME, backend)],
        TelemetryMode::Overall,
    ))
    .await;

    send(&edge, CLEAN_IP, browser_get(HOST_NAME, "/while-overall")).await;

    let mut config = (**edge.engine.load()).clone();
    config.telemetry.mode = TelemetryMode::Full;
    edge.engine.save_local(config).expect("save");

    send(&edge, CLEAN_IP, browser_get(HOST_NAME, "/while-full")).await;

    let store = edge.finish().await;

    assert_eq!(store.logs().len(), 1);
    assert_eq!(store.logs()[0].url_path, "/while-full");
    assert_eq!(store.totals()[HOST_NAME].total_requests, 2);
}

#[tokio::test]
async fn a_hung_database_does_not_touch_request_handling() {
    let backend = spawn_backend().await;
    let mut protected = domain(HOST_NAME, backend);
    protected.waf.rate_limit.enabled = false;
    let mut options = EdgeOptions::new(vec![protected], TelemetryMode::Full);
    options.store = Some(Arc::new(|| Box::new(HungStore)));
    let edge = start_edge(options).await;

    let started = Instant::now();
    for _ in 0..200 {
        let (status, body) = send(&edge, CLEAN_IP, browser_get(HOST_NAME, "/")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, PAGE);
    }
    assert!(started.elapsed() < Duration::from_secs(5));

    let stopping = Instant::now();
    edge.finish().await;
    assert!(
        stopping.elapsed() < Duration::from_secs(7),
        "shutdown is bounded"
    );
}
