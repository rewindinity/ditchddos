use bytes::{Buf, Bytes};
use clap::Parser;
use ditchddos_l7::config::{
    ChallengeConfig, ConfigEngine, CorsConfig, DitchConfig, DomainConfig, DomainLimits, DomainMode,
    DomainWafConfig, ErrorPageConfig, HeadersConfig, MonitorVerifyMode, OptimizationConfig,
    ProtocolConfig, TlsCertConfig, UptimeMonitorConfig,
};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::proxy::{X_FORWARDED_FOR, X_FORWARDED_HOST, X_FORWARDED_PROTO, X_REAL_IP};
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes, ring_crypto_provider};
use ditchddos_l7::{CliArgs, RuntimeContext};
use http::header::{
    CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, UPGRADE, USER_AGENT,
};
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
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

const MONITOR_IP: &str = "127.0.0.2";
const VISITOR_IP: &str = "127.0.0.3";
const MONITOR_AGENT: &str =
    "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)";
const BROWSER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0 Safari/537.36";
const PAGE: &str = "<html>full backend page</html>";
const HOST_NAME: &str = "monitored.example.com";

#[derive(Debug, Clone)]
struct SeenRequest {
    method: Method,
    uri: String,
    host: Option<String>,
    user_agent: Option<String>,
    x_real_ip: Option<String>,
    x_forwarded_for: Option<String>,
    x_forwarded_proto: Option<String>,
    x_forwarded_host: Option<String>,
}

struct Backend {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
    status: Arc<AtomicU16>,
}

impl Backend {
    async fn spawn(status: StatusCode, delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind backend");
        let addr = listener.local_addr().expect("backend addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let status = Arc::new(AtomicU16::new(status.as_u16()));

        let (seen_bg, status_bg) = (Arc::clone(&seen), Arc::clone(&status));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (seen, status) = (Arc::clone(&seen_bg), Arc::clone(&status_bg));
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let (seen, status) = (Arc::clone(&seen), Arc::clone(&status));
                        async move {
                            seen.lock().expect("seen lock").push(observe(&req));
                            tokio::time::sleep(delay).await;

                            let code = StatusCode::from_u16(status.load(Ordering::SeqCst))
                                .expect("valid status");
                            let mut resp = Response::builder().status(code);
                            if code.is_redirection() {
                                resp = resp.header(LOCATION, "/elsewhere");
                            }
                            Ok::<_, Infallible>(
                                resp.body(Full::new(Bytes::from_static(PAGE.as_bytes())))
                                    .expect("backend response"),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        Self { addr, seen, status }
    }

    async fn healthy() -> Self {
        Self::spawn(StatusCode::OK, Duration::ZERO).await
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn seen(&self) -> Vec<SeenRequest> {
        self.seen.lock().expect("seen lock").clone()
    }

    fn hits(&self) -> usize {
        self.seen().len()
    }

    fn set_status(&self, status: StatusCode) {
        self.status.store(status.as_u16(), Ordering::SeqCst);
    }
}

fn observe(req: &Request<Incoming>) -> SeenRequest {
    let header = |name: &http::HeaderName| {
        req.headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    SeenRequest {
        method: req.method().clone(),
        uri: req.uri().to_string(),
        host: header(&HOST),
        user_agent: header(&USER_AGENT),
        x_real_ip: header(&X_REAL_IP),
        x_forwarded_for: header(&X_FORWARDED_FOR),
        x_forwarded_proto: header(&X_FORWARDED_PROTO),
        x_forwarded_host: header(&X_FORWARDED_HOST),
    }
}

fn domain_config(name: &str, mode: DomainMode, verify_mode: MonitorVerifyMode) -> DomainConfig {
    DomainConfig {
        domain: name.to_string(),
        mode,
        protocols: ProtocolConfig::default(),
        tls: TlsCertConfig::default(),
        limits: DomainLimits::default(),
        optimization: OptimizationConfig::default(),
        uptime_monitor: UptimeMonitorConfig {
            enabled: true,
            verify_mode,
            healthcheck_path: "/".to_string(),
            cache_ttl_secs: 5,
        },
        waf: DomainWafConfig::default(),
        error_pages: ErrorPageConfig::default(),
        challenge: ChallengeConfig::default(),
        cors: CorsConfig::default(),
        headers: HeadersConfig::default(),
    }
}

fn proxied_url(url: String, verify_mode: MonitorVerifyMode) -> DomainConfig {
    domain_config(HOST_NAME, DomainMode::proxy(url), verify_mode)
}

fn proxied(backend: &Backend, verify_mode: MonitorVerifyMode) -> DomainConfig {
    proxied_url(backend.url(), verify_mode)
}

struct Edge {
    _tmp: TempDir,
    layout: DirectoryLayout,
    ip_sets: IpSetManager,
    server: L7Server,
}

async fn prepare_layout() -> (TempDir, DirectoryLayout) {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    fs::write(
        layout.ipsets_uptime_dir().join("monitors.cidr"),
        format!("{MONITOR_IP}\n"),
    )
    .expect("write monitors");
    (tmp, layout)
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

async fn start_edge(domains: Vec<DomainConfig>) -> Edge {
    let (tmp, layout) = prepare_layout().await;
    let engine = save_config(&layout, domains);
    let ip_sets = IpSetManager::load_from_layout(&layout)
        .await
        .expect("load IP sets");
    let server = L7Server::builder(engine)
        .ip_sets(ip_sets.clone())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");

    Edge {
        _tmp: tmp,
        layout,
        ip_sets,
        server,
    }
}

fn request(method: Method, host: &str, path: &str, agent: Option<&str>) -> Request<Empty<Bytes>> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, host);
    if let Some(agent) = agent {
        builder = builder.header(USER_AGENT, agent);
    }
    builder.body(Empty::new()).expect("request")
}

fn get(path: &str, agent: Option<&str>) -> Request<Empty<Bytes>> {
    request(Method::GET, HOST_NAME, path, agent)
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Reply {
    fn assert_minimal(&self, status: StatusCode, body: &str) {
        assert_eq!(self.status, status);
        assert_eq!(self.body, body);
        assert_eq!(self.headers[CONTENT_TYPE], "text/plain");
    }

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

async fn send_to(addr: SocketAddr, source_ip: &str, req: Request<Empty<Bytes>>) -> Reply {
    let stream = connect_from(source_ip, addr).await;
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

async fn send(edge: &Edge, source_ip: &str, req: Request<Empty<Bytes>>) -> Reply {
    send_to(edge.server.http_addr(), source_ip, req).await
}

#[tokio::test]
async fn verified_monitor_gets_two_bytes_and_backend_sees_only_the_healthcheck() {
    let backend = Backend::healthy().await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::IpOnly)]).await;

    let reply = send(
        &edge,
        MONITOR_IP,
        get("/some/page?x=1", Some(MONITOR_AGENT)),
    )
    .await;

    reply.assert_minimal(StatusCode::OK, "OK");
    assert_eq!(reply.headers[CONTENT_LENGTH], "2");
    assert_eq!(reply.headers[CACHE_CONTROL], "no-store");
    assert!(!reply.headers.contains_key("x-cache"));

    let seen = backend.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, Method::GET);
    assert_eq!(seen[0].uri, "/");
}

#[tokio::test]
async fn visitor_on_a_monitored_domain_is_proxied_normally() {
    let backend = Backend::healthy().await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::IpOnly)]).await;

    let reply = send(&edge, VISITOR_IP, get("/some/page", Some(BROWSER_AGENT))).await;

    reply.assert_from_backend();
    assert_eq!(backend.seen()[0].uri, "/some/page");
}

#[tokio::test]
async fn fast_path_is_off_unless_enabled_for_the_domain() {
    let backend = Backend::healthy().await;
    let mut domain = proxied(&backend, MonitorVerifyMode::IpOnly);
    domain.uptime_monitor.enabled = false;
    let edge = start_edge(vec![domain]).await;

    let reply = send(&edge, MONITOR_IP, get("/page", Some(MONITOR_AGENT))).await;

    reply.assert_from_backend();
}

#[tokio::test]
async fn forwarding_headers_cannot_impersonate_a_monitor_ip() {
    let backend = Backend::healthy().await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::IpOnly)]).await;

    let mut req = get("/page", Some(MONITOR_AGENT));
    req.headers_mut()
        .insert(&X_FORWARDED_FOR, MONITOR_IP.parse().expect("value"));
    req.headers_mut()
        .insert(&X_REAL_IP, MONITOR_IP.parse().expect("value"));
    let reply = send(&edge, VISITOR_IP, req).await;

    reply.assert_from_backend();
}

#[tokio::test]
async fn ip_only_ignores_the_user_agent() {
    let backend = Backend::healthy().await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::IpOnly)]).await;

    let from_monitor_ip = send(&edge, MONITOR_IP, get("/", Some(BROWSER_AGENT))).await;
    let from_visitor_ip = send(&edge, VISITOR_IP, get("/", Some(MONITOR_AGENT))).await;

    from_monitor_ip.assert_minimal(StatusCode::OK, "OK");
    from_visitor_ip.assert_from_backend();
}

#[tokio::test]
async fn ua_only_ignores_the_ip() {
    let backend = Backend::healthy().await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::UaOnly)]).await;

    let known_agent = send(&edge, VISITOR_IP, get("/", Some(MONITOR_AGENT))).await;
    let unknown_agent = send(&edge, MONITOR_IP, get("/", Some(BROWSER_AGENT))).await;
    let no_agent = send(&edge, MONITOR_IP, get("/", None)).await;

    known_agent.assert_minimal(StatusCode::OK, "OK");
    unknown_agent.assert_from_backend();
    no_agent.assert_from_backend();
}

#[tokio::test]
async fn ip_and_ua_requires_both_to_match() {
    let backend = Backend::healthy().await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::IpAndUa)]).await;

    let both = send(&edge, MONITOR_IP, get("/", Some(MONITOR_AGENT))).await;
    let ip_only = send(&edge, MONITOR_IP, get("/", Some(BROWSER_AGENT))).await;
    let agent_only = send(&edge, VISITOR_IP, get("/", Some(MONITOR_AGENT))).await;
    let neither = send(&edge, VISITOR_IP, get("/", Some(BROWSER_AGENT))).await;

    both.assert_minimal(StatusCode::OK, "OK");
    ip_only.assert_from_backend();
    agent_only.assert_from_backend();
    neither.assert_from_backend();
}

#[tokio::test]
async fn without_ip_sets_ip_verification_fails_closed() {
    let backend = Backend::healthy().await;
    let (_tmp, layout) = prepare_layout().await;
    let engine = save_config(&layout, vec![proxied(&backend, MonitorVerifyMode::IpOnly)]);
    let server = L7Server::builder(engine)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");

    let reply = send_to(server.http_addr(), MONITOR_IP, get("/page", None)).await;

    reply.assert_from_backend();
}

#[tokio::test]
async fn runtime_bootstrap_wires_loaded_ip_sets_into_the_fast_path() {
    let backend = Backend::healthy().await;
    let (tmp, layout) = prepare_layout().await;
    save_config(&layout, vec![proxied(&backend, MonitorVerifyMode::IpOnly)]);
    let args = CliArgs::try_parse_from([
        "ditchddos",
        "--waf-only",
        "--no-xdp",
        "--base-dir",
        tmp.path().to_str().expect("utf8 path"),
    ])
    .expect("parse args");
    let runtime = RuntimeContext::bootstrap(&args).await.expect("bootstrap");

    let server = L7Server::from_runtime(&runtime)
        .expect("server builder")
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");

    let reply = send_to(server.http_addr(), MONITOR_IP, get("/page", None)).await;

    reply.assert_minimal(StatusCode::OK, "OK");
}

#[tokio::test]
async fn hot_reloaded_monitor_set_takes_effect_without_a_restart() {
    let backend = Backend::healthy().await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::IpOnly)]).await;
    send(&edge, VISITOR_IP, get("/", None))
        .await
        .assert_from_backend();

    fs::write(
        edge.layout.ipsets_uptime_dir().join("monitors.cidr"),
        format!("{VISITOR_IP}\n"),
    )
    .expect("rewrite monitors");
    edge.ip_sets.reload().await.expect("reload");

    send(&edge, VISITOR_IP, get("/", None))
        .await
        .assert_minimal(StatusCode::OK, "OK");
    send(&edge, MONITOR_IP, get("/", None))
        .await
        .assert_from_backend();
}

#[tokio::test]
async fn only_2xx_and_3xx_backend_statuses_count_as_healthy() {
    for (code, healthy) in [
        (200, true),
        (204, true),
        (301, true),
        (302, true),
        (304, true),
        (401, false),
        (403, false),
        (404, false),
        (500, false),
        (502, false),
        (503, false),
    ] {
        let status = StatusCode::from_u16(code).expect("status");
        let backend = Backend::spawn(status, Duration::ZERO).await;
        let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::IpOnly)]).await;

        let reply = send(&edge, MONITOR_IP, get("/", None)).await;

        if healthy {
            reply.assert_minimal(StatusCode::OK, "OK");
        } else {
            reply.assert_minimal(StatusCode::BAD_GATEWAY, "FAIL");
        }
    }
}

#[tokio::test]
async fn refused_connection_reports_fail() {
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = closed.local_addr().expect("addr");
    drop(closed);
    let edge = start_edge(vec![proxied_url(
        format!("http://{addr}"),
        MonitorVerifyMode::IpOnly,
    )])
    .await;

    let reply = send(&edge, MONITOR_IP, get("/", None)).await;

    reply.assert_minimal(StatusCode::BAD_GATEWAY, "FAIL");
}

#[tokio::test]
async fn unusable_backend_url_reports_fail() {
    let edge = start_edge(vec![proxied_url(
        "ftp://backend.invalid".to_string(),
        MonitorVerifyMode::IpOnly,
    )])
    .await;

    let reply = send(&edge, MONITOR_IP, get("/", None)).await;

    reply.assert_minimal(StatusCode::BAD_GATEWAY, "FAIL");
}

#[tokio::test]
async fn hanging_backend_reports_fail_within_the_domain_read_timeout() {
    let backend = Backend::spawn(StatusCode::OK, Duration::from_secs(60)).await;
    let mut domain = proxied(&backend, MonitorVerifyMode::IpOnly);
    domain.limits.read_timeout_ms = 150;
    let edge = start_edge(vec![domain]).await;

    let started = Instant::now();
    let reply = send(&edge, MONITOR_IP, get("/", None)).await;

    reply.assert_minimal(StatusCode::BAD_GATEWAY, "FAIL");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn state_is_cached_for_the_ttl_and_then_refreshed() {
    let backend = Backend::healthy().await;
    let mut domain = proxied(&backend, MonitorVerifyMode::IpOnly);
    domain.uptime_monitor.cache_ttl_secs = 1;
    let edge = start_edge(vec![domain]).await;

    send(&edge, MONITOR_IP, get("/", None))
        .await
        .assert_minimal(StatusCode::OK, "OK");
    backend.set_status(StatusCode::INTERNAL_SERVER_ERROR);
    send(&edge, MONITOR_IP, get("/", None))
        .await
        .assert_minimal(StatusCode::OK, "OK");
    assert_eq!(backend.hits(), 1);

    tokio::time::sleep(Duration::from_millis(1_100)).await;

    send(&edge, MONITOR_IP, get("/", None))
        .await
        .assert_minimal(StatusCode::BAD_GATEWAY, "FAIL");
    send(&edge, MONITOR_IP, get("/", None))
        .await
        .assert_minimal(StatusCode::BAD_GATEWAY, "FAIL");
    assert_eq!(backend.hits(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_monitors_produce_a_single_backend_request() {
    let backend = Backend::spawn(StatusCode::OK, Duration::from_millis(200)).await;
    let edge = Arc::new(start_edge(vec![proxied(&backend, MonitorVerifyMode::IpOnly)]).await);

    let monitors: Vec<_> = (0..64)
        .map(|_| {
            let edge = Arc::clone(&edge);
            tokio::spawn(async move { send(&edge, MONITOR_IP, get("/", None)).await })
        })
        .collect();

    for monitor in monitors {
        monitor
            .await
            .expect("join")
            .assert_minimal(StatusCode::OK, "OK");
    }
    assert_eq!(backend.hits(), 1);
}

#[tokio::test]
async fn clients_disconnecting_mid_probe_cannot_multiply_backend_requests() {
    let backend = Backend::spawn(StatusCode::OK, Duration::from_millis(400)).await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::UaOnly)]).await;
    let raw_request =
        format!("GET / HTTP/1.1\r\nHost: {HOST_NAME}\r\nUser-Agent: {MONITOR_AGENT}\r\n\r\n");

    for _ in 0..10 {
        let mut stream = connect_from(VISITOR_IP, edge.server.http_addr()).await;
        stream
            .write_all(raw_request.as_bytes())
            .await
            .expect("write request");
        tokio::time::sleep(Duration::from_millis(25)).await;
        drop(stream);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    send(&edge, VISITOR_IP, get("/", Some(MONITOR_AGENT)))
        .await
        .assert_minimal(StatusCode::OK, "OK");
    assert_eq!(backend.hits(), 1);
}

#[tokio::test]
async fn subdomains_of_a_wildcard_share_one_health_state() {
    let backend = Backend::healthy().await;
    let domain = domain_config(
        "*.example.com",
        DomainMode::proxy(backend.url()),
        MonitorVerifyMode::UaOnly,
    );
    let edge = start_edge(vec![domain]).await;

    for index in 0..20 {
        let host = format!("random-{index}.example.com");
        send(
            &edge,
            VISITOR_IP,
            request(Method::GET, &host, "/", Some(MONITOR_AGENT)),
        )
        .await
        .assert_minimal(StatusCode::OK, "OK");
    }

    assert_eq!(backend.hits(), 1);
}

#[tokio::test]
async fn probe_targets_the_configured_path_under_the_backend_base_path() {
    let backend = Backend::healthy().await;
    let mut domain = proxied_url(format!("{}/app", backend.url()), MonitorVerifyMode::IpOnly);
    domain.uptime_monitor.healthcheck_path = "/internal/health?deep=1".to_string();
    let edge = start_edge(vec![domain]).await;

    let host = format!("{HOST_NAME}:8080");
    send(
        &edge,
        MONITOR_IP,
        request(Method::GET, &host, "/ignored", Some(MONITOR_AGENT)),
    )
    .await
    .assert_minimal(StatusCode::OK, "OK");

    let seen = backend.seen();
    assert_eq!(seen[0].uri, "/app/internal/health?deep=1");
    assert_eq!(seen[0].host.as_deref(), Some(host.as_str()));
    assert_eq!(seen[0].user_agent.as_deref(), Some("DitchDDoS-Healthcheck"));
    assert_eq!(seen[0].x_real_ip.as_deref(), Some(MONITOR_IP));
    assert_eq!(seen[0].x_forwarded_for.as_deref(), Some(MONITOR_IP));
    assert_eq!(seen[0].x_forwarded_proto.as_deref(), Some("http"));
    assert_eq!(seen[0].x_forwarded_host.as_deref(), Some(host.as_str()));
}

#[tokio::test]
async fn healthcheck_path_without_a_leading_slash_is_still_used() {
    let backend = Backend::healthy().await;
    let mut domain = proxied(&backend, MonitorVerifyMode::IpOnly);
    domain.uptime_monitor.healthcheck_path = "healthz".to_string();
    let edge = start_edge(vec![domain]).await;

    send(&edge, MONITOR_IP, get("/", None))
        .await
        .assert_minimal(StatusCode::OK, "OK");

    assert_eq!(backend.seen()[0].uri, "/healthz");
}

#[tokio::test]
async fn invalid_healthcheck_path_reports_fail_without_reaching_the_backend() {
    let backend = Backend::healthy().await;
    let mut domain = proxied(&backend, MonitorVerifyMode::IpOnly);
    domain.uptime_monitor.healthcheck_path = "/bad path".to_string();
    let edge = start_edge(vec![domain]).await;

    let reply = send(&edge, MONITOR_IP, get("/", None)).await;

    reply.assert_minimal(StatusCode::BAD_GATEWAY, "FAIL");
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn head_poll_returns_the_status_without_a_body() {
    let backend = Backend::spawn(StatusCode::INTERNAL_SERVER_ERROR, Duration::ZERO).await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::IpOnly)]).await;

    let reply = send(
        &edge,
        MONITOR_IP,
        request(Method::HEAD, HOST_NAME, "/", None),
    )
    .await;

    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    assert!(reply.body.is_empty());
    assert_eq!(reply.headers[CONTENT_LENGTH], "4");
    assert_eq!(backend.seen()[0].method, Method::GET);
}

#[tokio::test]
async fn non_poll_methods_from_a_monitor_reach_the_backend() {
    let backend = Backend::healthy().await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::IpOnly)]).await;

    for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
        let req = request(method.clone(), HOST_NAME, "/form", None);

        send(&edge, MONITOR_IP, req).await.assert_from_backend();

        let last = backend.seen().pop().expect("request reached the backend");
        assert_eq!(last.method, method);
    }
}

#[tokio::test]
async fn websocket_upgrade_from_a_monitor_is_not_answered_by_the_fast_path() {
    let backend = Backend::healthy().await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::IpOnly)]).await;

    let mut req = get("/socket", None);
    let headers = req.headers_mut();
    headers.insert(CONNECTION, "Upgrade".parse().expect("value"));
    headers.insert(UPGRADE, "websocket".parse().expect("value"));
    headers.insert("sec-websocket-version", "13".parse().expect("value"));
    headers.insert(
        "sec-websocket-key",
        "dGhlIHNhbXBsZSBub25jZQ==".parse().expect("value"),
    );
    let reply = send(&edge, MONITOR_IP, req).await;

    assert_ne!(reply.body, "OK");
    assert_eq!(backend.seen()[0].uri, "/socket");
}

#[tokio::test]
async fn monitor_replies_never_enter_the_response_cache() {
    let backend = Backend::healthy().await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::UaOnly)]).await;

    send(&edge, VISITOR_IP, get("/style.css", Some(MONITOR_AGENT)))
        .await
        .assert_minimal(StatusCode::OK, "OK");
    let visitor = send(&edge, VISITOR_IP, get("/style.css", Some(BROWSER_AGENT))).await;

    visitor.assert_from_backend();
    assert_eq!(visitor.headers["x-cache"], "MISS");
}

#[tokio::test]
async fn transport_policy_still_applies_to_monitors() {
    let backend = Backend::healthy().await;
    let mut domain = proxied(&backend, MonitorVerifyMode::IpOnly);
    domain.protocols.http1 = false;
    let edge = start_edge(vec![domain]).await;

    let reply = send(&edge, MONITOR_IP, get("/", None)).await;

    assert_eq!(reply.status, StatusCode::HTTP_VERSION_NOT_SUPPORTED);
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn acme_challenge_takes_priority_over_the_fast_path() {
    let backend = Backend::healthy().await;
    let edge = start_edge(vec![proxied(&backend, MonitorVerifyMode::IpOnly)]).await;
    edge.server
        .acme_challenges()
        .insert("token-1".to_string(), "key-auth-1".to_string());

    let reply = send(
        &edge,
        MONITOR_IP,
        get("/.well-known/acme-challenge/token-1", None),
    )
    .await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, "key-auth-1");
}

#[tokio::test]
async fn static_domain_health_follows_its_root_directory() {
    let root = TempDir::new().expect("root");
    fs::write(root.path().join("index.html"), PAGE).expect("write index");
    let missing_root: PathBuf = root.path().join("not-deployed");

    let mut healthy = domain_config(
        HOST_NAME,
        DomainMode::Static {
            root_dir: root.path().to_path_buf(),
        },
        MonitorVerifyMode::IpOnly,
    );
    healthy.uptime_monitor.healthcheck_path = "/ignored-for-static".to_string();
    let broken = domain_config(
        "broken.example.com",
        DomainMode::Static {
            root_dir: missing_root,
        },
        MonitorVerifyMode::IpOnly,
    );
    let edge = start_edge(vec![healthy, broken]).await;

    send(&edge, MONITOR_IP, get("/", None))
        .await
        .assert_minimal(StatusCode::OK, "OK");
    send(
        &edge,
        MONITOR_IP,
        request(Method::GET, "broken.example.com", "/", None),
    )
    .await
    .assert_minimal(StatusCode::BAD_GATEWAY, "FAIL");
    send(&edge, VISITOR_IP, get("/index.html", None))
        .await
        .assert_from_backend();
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

async fn start_tls_edge(backend: &Backend) -> TlsEdge {
    let (tmp, layout) = prepare_layout().await;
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

    let engine = save_config(&layout, vec![proxied(backend, MonitorVerifyMode::UaOnly)]);
    let ip_sets = IpSetManager::load_from_layout(&layout)
        .await
        .expect("load IP sets");
    let server = L7Server::builder(engine)
        .cert_registry(registry)
        .ip_sets(ip_sets)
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
async fn http2_monitor_receives_the_minimal_response_over_tls() {
    let backend = Backend::healthy().await;
    let edge = start_tls_edge(&backend).await;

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

    for (method, expected_body) in [(Method::GET, "OK"), (Method::HEAD, "")] {
        let req = Request::builder()
            .method(method)
            .uri(format!("https://{HOST_NAME}/"))
            .version(Version::HTTP_2)
            .header(USER_AGENT, MONITOR_AGENT)
            .body(Empty::<Bytes>::new())
            .expect("request");

        let resp = sender.send_request(req).await.expect("send");

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[CONTENT_LENGTH], "2");
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(body, expected_body);
    }

    let seen = backend.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].x_forwarded_proto.as_deref(), Some("https"));
    assert_eq!(seen[0].host.as_deref(), Some(HOST_NAME));
}

#[tokio::test]
async fn http3_monitor_receives_the_minimal_response() {
    let backend = Backend::healthy().await;
    let edge = start_tls_edge(&backend).await;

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

    for (method, expected_body) in [(Method::GET, "OK"), (Method::HEAD, "")] {
        let req = Request::builder()
            .method(method)
            .uri(format!("https://{HOST_NAME}/"))
            .header(USER_AGENT, MONITOR_AGENT)
            .body(())
            .expect("request");
        let mut stream = sender.send_request(req).await.expect("send");
        stream.finish().await.expect("finish");

        let resp = stream.recv_response().await.expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[CONTENT_LENGTH], "2");

        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.expect("data") {
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        assert_eq!(body, expected_body.as_bytes());
    }

    assert_eq!(backend.hits(), 1);
    drop(sender);
    driver.abort();
}
