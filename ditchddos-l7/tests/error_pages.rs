use bytes::{Buf, Bytes};
use ditchddos_l7::config::{
    ConfigEngine, DitchConfig, DomainConfig, DomainMode, ErrorPageConfig, MonitorVerifyMode,
    WafAction,
};
use ditchddos_l7::error_pages::ErrorPages;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes, ring_crypto_provider};
use ditchddos_l7::waf::{
    BanPreset, BanRequest, BanSink, RateLimitFilter, WafDecision, WafEngine, WafRequest, WafRule,
    WafVerdict,
};
use http::header::{
    ACCEPT_ENCODING, ALT_SVC, CACHE_CONTROL, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, HOST, UPGRADE, USER_AGENT,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

const CLIENT_IP: &str = "127.0.0.2";
const PAGE: &str = "<html>backend page</html>";
const HOST_NAME: &str = "protected.example.com";
const FROM_BACKEND: &str = "x-from-backend";

const DROP: WafVerdict = WafVerdict::Drop {
    status: StatusCode::FORBIDDEN,
};

struct Backend {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

impl Backend {
    async fn spawn() -> Self {
        Self::replying(StatusCode::OK, PAGE).await
    }

    async fn replying(status: StatusCode, body: &'static str) -> Self {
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
                        async move {
                            let resp = Response::builder()
                                .status(status)
                                .header(FROM_BACKEND, "1")
                                .body(Full::new(Bytes::from_static(body.as_bytes())))
                                .expect("backend response");
                            Ok::<_, Infallible>(resp)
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

/// Bound without `SO_REUSEADDR` and never listening, so connections are refused and no parallel
/// test can take the port. The socket is leaked to hold the port for the rest of the run.
async fn dead_backend_url() -> String {
    let socket = TcpSocket::new_v4().expect("socket");
    socket
        .bind("127.0.0.1:0".parse().expect("addr"))
        .expect("bind");
    let addr = socket.local_addr().expect("addr");
    std::mem::forget(socket);
    format!("http://{addr}")
}

/// Accepts connections and never answers, so the read timeout fires.
async fn hung_backend_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    format!("http://{addr}")
}

fn domain(name: &str, backend_url: String, error_pages: ErrorPageConfig) -> DomainConfig {
    let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": name,
        "mode": { "type": "proxy", "backend_url": backend_url },
    }))
    .expect("domain config");
    domain.error_pages = error_pages;
    domain
}

fn custom(entries: &[(u16, &str)]) -> ErrorPageConfig {
    ErrorPageConfig::CustomHtml {
        templates: entries
            .iter()
            .map(|(status, path)| (*status, PathBuf::from(path)))
            .collect::<HashMap<_, _>>(),
    }
}

fn reject_all(verdict: WafVerdict) -> WafEngine {
    WafEngine::new().with_rule(always(verdict))
}

fn always(verdict: WafVerdict) -> impl WafRule {
    move |_: &WafRequest<'_>| Some(WafDecision::new("test-rule", verdict))
}

struct Edge {
    _tmp: TempDir,
    layout: DirectoryLayout,
    engine: ConfigEngine,
    pages: ErrorPages,
    server: L7Server,
}

impl Edge {
    fn write_template(&self, name: &str, html: &str) {
        fs::write(self.layout.templates_errors_dir().join(name), html).expect("write template");
    }

    fn swap_error_pages(&self, error_pages: ErrorPageConfig) {
        let mut config = (**self.engine.load()).clone();
        config.domains[0].error_pages = error_pages;
        self.engine.save_local(config).expect("save config");
    }
}

async fn start_edge(domains: Vec<DomainConfig>, waf: WafEngine) -> Edge {
    start_edge_with_templates(domains, waf, &[]).await
}

async fn start_edge_with_templates(
    domains: Vec<DomainConfig>,
    waf: WafEngine,
    templates: &[(&str, &str)],
) -> Edge {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    for (name, html) in templates {
        fs::write(layout.templates_errors_dir().join(name), html).expect("write template");
    }

    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    engine
        .save_local(DitchConfig {
            domains,
            ..DitchConfig::default()
        })
        .expect("save config");

    let pages = ErrorPages::new(layout.templates_errors_dir());
    let server = L7Server::builder(engine.clone())
        .waf_engine(waf)
        .error_pages(pages.clone())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");

    Edge {
        _tmp: tmp,
        layout,
        engine,
        pages,
        server,
    }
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

fn websocket_upgrade() -> Request<Empty<Bytes>> {
    let mut req = get("/socket");
    let headers = req.headers_mut();
    headers.insert(CONNECTION, "Upgrade".parse().expect("value"));
    headers.insert(UPGRADE, "websocket".parse().expect("value"));
    headers.insert("sec-websocket-version", "13".parse().expect("value"));
    headers.insert(
        "sec-websocket-key",
        "dGhlIHNhbXBsZSBub25jZQ==".parse().expect("value"),
    );
    req
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Reply {
    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).expect("utf-8 body")
    }

    fn ray_id(&self) -> &str {
        let (_, rest) = self.text().split_once("Ray ID: ").expect("ray id on page");
        let id = rest.get(..16).expect("full ray id");
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{id}"
        );
        id
    }

    fn assert_from_backend(&self) {
        assert_eq!(self.status, StatusCode::OK);
        assert_eq!(self.body, PAGE);
        assert_eq!(self.headers[FROM_BACKEND], "1");
    }

    fn assert_empty_rejection(&self, status: StatusCode) {
        assert_eq!(self.status, status);
        assert!(self.body.is_empty(), "{:?}", self.body);
        assert_eq!(self.headers[CONTENT_LENGTH], "0");
        assert_eq!(self.headers[CONNECTION], "close");
        assert!(!self.headers.contains_key(CONTENT_TYPE));
        assert!(!self.headers.contains_key(CACHE_CONTROL));
        assert!(!self.headers.contains_key(ALT_SVC));
    }

    fn assert_html_page(&self, status: StatusCode) {
        assert_eq!(self.status, status);
        assert_eq!(self.headers[CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(self.headers[CACHE_CONTROL], "no-store");
        assert_eq!(
            self.headers[CONTENT_LENGTH],
            self.body.len().to_string().as_str()
        );
    }

    fn assert_default_page(&self, status: StatusCode) {
        self.assert_html_page(status);
        let code = status.as_str();
        assert!(
            self.text().contains(&format!(">{code}<")),
            "{}",
            self.text()
        );
        assert!(!self.text().contains("{{"), "{}", self.text());
        self.ray_id();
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

async fn send<B>(edge: &Edge, req: Request<B>) -> Reply
where
    B: http_body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let stream = connect_from(CLIENT_IP, edge.server.http_addr()).await;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trigger {
    WafDrop,
    WafFullDrop,
    SoftRateLimit,
    HardRateLimit,
    WebSocketLimit,
    DeadBackend,
    HungBackend,
}

impl Trigger {
    const ALL: [Self; 7] = [
        Self::WafDrop,
        Self::WafFullDrop,
        Self::SoftRateLimit,
        Self::HardRateLimit,
        Self::WebSocketLimit,
        Self::DeadBackend,
        Self::HungBackend,
    ];

    const fn status(self) -> StatusCode {
        match self {
            Self::WafDrop | Self::WafFullDrop => StatusCode::FORBIDDEN,
            Self::SoftRateLimit | Self::HardRateLimit | Self::WebSocketLimit => {
                StatusCode::TOO_MANY_REQUESTS
            }
            Self::DeadBackend => StatusCode::BAD_GATEWAY,
            Self::HungBackend => StatusCode::GATEWAY_TIMEOUT,
        }
    }

    async fn provoke(self, error_pages: ErrorPageConfig, templates: &[(&str, &str)]) -> Reply {
        let backend_url = match self {
            Self::DeadBackend => dead_backend_url().await,
            Self::HungBackend => hung_backend_url().await,
            _ => format!("http://{}", Backend::spawn().await.addr),
        };
        let mut domain = domain(HOST_NAME, backend_url, error_pages);
        domain.limits.read_timeout_ms = 100;
        domain.limits.max_ws_connections_per_ip = 0;

        let rate_limit = &mut domain.waf.rate_limit;
        rate_limit.window_secs = 60;
        rate_limit.soft_limit_action = WafAction::Drop.into();
        rate_limit.soft_limit_requests = 1;
        rate_limit.hard_limit_requests = 2;

        let waf = match self {
            Self::WafDrop => reject_all(DROP),
            Self::WafFullDrop => reject_all(WafVerdict::from_action(WafAction::FullDrop, 60)),
            Self::SoftRateLimit | Self::HardRateLimit => {
                WafEngine::new().with_rule(RateLimitFilter::new())
            }
            Self::WebSocketLimit | Self::DeadBackend | Self::HungBackend => WafEngine::new(),
        };
        let edge = start_edge_with_templates(vec![domain], waf, templates).await;

        match self {
            Self::SoftRateLimit => {
                send(&edge, get("/")).await.assert_from_backend();
                send(&edge, get("/")).await
            }
            Self::HardRateLimit => {
                send(&edge, get("/")).await.assert_from_backend();
                send(&edge, get("/")).await;
                send(&edge, get("/")).await
            }
            Self::WebSocketLimit => send(&edge, websocket_upgrade()).await,
            _ => send(&edge, get("/")).await,
        }
    }
}

#[tokio::test]
async fn every_kind_of_rejection_honours_empty_body() {
    for trigger in Trigger::ALL {
        trigger
            .provoke(ErrorPageConfig::EmptyBody, &[])
            .await
            .assert_empty_rejection(trigger.status());
    }
}

#[tokio::test]
async fn every_kind_of_rejection_renders_the_default_template() {
    for trigger in Trigger::ALL {
        let reply = trigger.provoke(ErrorPageConfig::default(), &[]).await;

        reply.assert_default_page(trigger.status());
        assert!(!reply.text().contains(CLIENT_IP), "{trigger:?}");
    }
}

#[tokio::test]
async fn every_kind_of_rejection_renders_a_custom_template() {
    let pages = custom(&[
        (403, "page.html"),
        (429, "page.html"),
        (502, "page.html"),
        (504, "page.html"),
    ]);

    for trigger in Trigger::ALL {
        let reply = trigger
            .provoke(
                pages.clone(),
                &[(
                    "page.html",
                    "<p>{{status}} {{reason}}</p><p>Ray ID: {{ray_id}}</p><p>{{client_ip}}</p>",
                )],
            )
            .await;

        reply.assert_html_page(trigger.status());
        let status = trigger.status();
        let reason = status.canonical_reason().expect("reason");
        let expected = format!(
            "<p>{} {reason}</p><p>Ray ID: {}</p><p>{CLIENT_IP}</p>",
            status.as_str(),
            reply.ray_id()
        );
        assert_eq!(reply.text(), expected, "{trigger:?}");
    }
}

#[tokio::test]
async fn empty_body_is_only_a_status_header_on_the_wire_and_the_socket_closes() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![domain(
            HOST_NAME,
            format!("http://{}", backend.addr),
            ErrorPageConfig::EmptyBody,
        )],
        reject_all(DROP),
    )
    .await;

    let mut stream = connect_from(CLIENT_IP, edge.server.http_addr()).await;
    stream
        .write_all(format!("GET / HTTP/1.1\r\nHost: {HOST_NAME}\r\n\r\n").as_bytes())
        .await
        .expect("write");

    let mut raw = String::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut raw))
        .await
        .expect("the server must close a keep-alive connection by itself")
        .expect("read");

    let (head, body) = raw.split_once("\r\n\r\n").expect("complete head");
    let mut lines = head.split("\r\n");
    assert_eq!(lines.next(), Some("HTTP/1.1 403 Forbidden"));
    let mut names: Vec<String> = lines
        .map(|line| {
            let (name, _) = line.split_once(':').expect("header line");
            name.to_ascii_lowercase()
        })
        .collect();
    names.sort();
    assert_eq!(names, ["connection", "content-length", "date"]);
    assert!(body.is_empty());
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn a_full_drop_still_bans_whatever_the_page_mode() {
    #[derive(Default)]
    struct RecordingSink(Mutex<Vec<BanRequest>>);

    impl BanSink for RecordingSink {
        fn ban(&self, request: BanRequest) {
            self.0.lock().expect("sink lock").push(request);
        }
    }

    for error_pages in [ErrorPageConfig::EmptyBody, ErrorPageConfig::default()] {
        let backend = Backend::spawn().await;
        let sink = Arc::new(RecordingSink::default());
        let waf = WafEngine::new()
            .with_ban_sink(sink.clone())
            .with_rule(always(WafVerdict::from_action(WafAction::FullDrop, 60)));
        let edge = start_edge(
            vec![domain(
                HOST_NAME,
                format!("http://{}", backend.addr),
                error_pages,
            )],
            waf,
        )
        .await;

        assert_eq!(send(&edge, get("/")).await.status, StatusCode::FORBIDDEN);

        assert_eq!(
            *sink.0.lock().expect("sink lock"),
            [BanRequest {
                ip: CLIENT_IP.parse().expect("ip"),
                duration: Duration::from_secs(60),
                preset: BanPreset::DitchDdos,
            }]
        );
    }
}

#[tokio::test]
async fn each_rejection_gets_its_own_ray_id() {
    let edge = start_edge(
        vec![domain(
            HOST_NAME,
            dead_backend_url().await,
            ErrorPageConfig::default(),
        )],
        WafEngine::new(),
    )
    .await;

    let mut seen = HashSet::new();
    for _ in 0..20 {
        let reply = send(&edge, get("/")).await;
        assert!(seen.insert(reply.ray_id().to_string()));
    }
}

#[tokio::test]
async fn the_default_template_shows_the_client_ip_only_when_enabled() {
    let reply = Trigger::WafDrop
        .provoke(
            ErrorPageConfig::DefaultTemplate {
                show_client_ip: true,
            },
            &[],
        )
        .await;

    reply.assert_default_page(StatusCode::FORBIDDEN);
    assert!(
        reply.text().contains(&format!("Client IP: {CLIENT_IP}")),
        "{}",
        reply.text()
    );
}

#[tokio::test]
async fn domains_on_one_server_keep_their_own_modes_and_pages() {
    let backend = format!("http://{}", Backend::spawn().await.addr);
    let edge = start_edge_with_templates(
        vec![
            domain(
                "empty.example.com",
                backend.clone(),
                ErrorPageConfig::EmptyBody,
            ),
            domain(
                "default.example.com",
                backend.clone(),
                ErrorPageConfig::default(),
            ),
            domain(
                "first.example.com",
                backend.clone(),
                custom(&[(403, "first.html")]),
            ),
            domain(
                "second.example.com",
                backend,
                custom(&[(403, "second.html")]),
            ),
        ],
        reject_all(DROP),
        &[("first.html", "first page"), ("second.html", "second page")],
    )
    .await;

    let reply_for = |host: &'static str| {
        let edge = &edge;
        async move {
            let mut req = get("/");
            req.headers_mut()
                .insert(HOST, host.parse().expect("host header"));
            send(edge, req).await
        }
    };

    reply_for("empty.example.com")
        .await
        .assert_empty_rejection(StatusCode::FORBIDDEN);
    reply_for("default.example.com")
        .await
        .assert_default_page(StatusCode::FORBIDDEN);
    assert_eq!(reply_for("first.example.com").await.body, "first page");
    assert_eq!(reply_for("second.example.com").await.body, "second page");
}

#[tokio::test]
async fn templates_are_chosen_by_status_and_other_statuses_use_the_default_page() {
    let error_pages = custom(&[(403, "forbidden.html"), (429, "busy.html")]);

    let forbidden = Trigger::WafDrop
        .provoke(
            error_pages.clone(),
            &[("forbidden.html", "denied"), ("busy.html", "slow down")],
        )
        .await;
    let limited = Trigger::SoftRateLimit
        .provoke(
            error_pages.clone(),
            &[("forbidden.html", "denied"), ("busy.html", "slow down")],
        )
        .await;
    let unlisted = Trigger::DeadBackend
        .provoke(
            error_pages,
            &[("forbidden.html", "denied"), ("busy.html", "slow down")],
        )
        .await;

    assert_eq!(forbidden.body, "denied");
    assert_eq!(limited.body, "slow down");
    unlisted.assert_default_page(StatusCode::BAD_GATEWAY);
    assert!(!unlisted.text().contains(CLIENT_IP));
}

#[tokio::test]
async fn a_missing_custom_page_neither_stops_the_server_nor_blocks_the_rejection() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![domain(
            HOST_NAME,
            format!("http://{}", backend.addr),
            custom(&[(403, "never-uploaded.html")]),
        )],
        reject_all(DROP),
    )
    .await;

    send(&edge, get("/"))
        .await
        .assert_default_page(StatusCode::FORBIDDEN);
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn the_seeded_files_work_as_custom_templates() {
    let reply = Trigger::WafDrop
        .provoke(custom(&[(403, "403.html")]), &[])
        .await;

    reply.assert_default_page(StatusCode::FORBIDDEN);
    assert!(
        reply.text().contains(&format!("Client IP: {CLIENT_IP}")),
        "{}",
        reply.text()
    );
}

#[tokio::test]
async fn traffic_that_is_not_rejected_is_left_alone_in_every_mode() {
    for error_pages in [
        ErrorPageConfig::EmptyBody,
        ErrorPageConfig::default(),
        custom(&[(403, "403.html"), (200, "403.html")]),
    ] {
        let backend = Backend::spawn().await;
        let edge = start_edge(
            vec![domain(
                HOST_NAME,
                format!("http://{}", backend.addr),
                error_pages,
            )],
            WafEngine::new(),
        )
        .await;

        let reply = send(&edge, get("/")).await;

        reply.assert_from_backend();
        assert!(!reply.headers.contains_key(CACHE_CONTROL));
        assert_eq!(backend.hits(), 1);
    }
}

#[tokio::test]
async fn a_backends_own_error_response_is_relayed_unchanged() {
    for error_pages in [
        ErrorPageConfig::EmptyBody,
        ErrorPageConfig::default(),
        custom(&[(502, "502.html")]),
    ] {
        let backend = Backend::replying(StatusCode::BAD_GATEWAY, "origin outage page").await;
        let edge = start_edge(
            vec![domain(
                HOST_NAME,
                format!("http://{}", backend.addr),
                error_pages,
            )],
            WafEngine::new(),
        )
        .await;

        let reply = send(&edge, get("/")).await;

        assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
        assert_eq!(reply.body, "origin outage page");
        assert_eq!(reply.headers[FROM_BACKEND], "1");
    }
}

#[tokio::test]
async fn the_uptime_fail_body_is_not_an_error_page() {
    for error_pages in [ErrorPageConfig::EmptyBody, ErrorPageConfig::default()] {
        let mut domain = domain(HOST_NAME, dead_backend_url().await, error_pages);
        domain.uptime_monitor.enabled = true;
        domain.uptime_monitor.verify_mode = MonitorVerifyMode::UaOnly;
        let edge = start_edge(vec![domain], WafEngine::new()).await;

        let mut req = get("/");
        req.headers_mut()
            .insert(USER_AGENT, "UptimeRobot/2.0".parse().expect("agent"));
        let reply = send(&edge, req).await;

        assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
        assert_eq!(reply.body, "FAIL");
    }
}

#[tokio::test]
async fn challenges_and_unrelated_static_errors_stay_plain() {
    let root = TempDir::new().expect("root");
    let backend = Backend::spawn().await;
    let mut static_site = domain(
        "static.example.com",
        String::new(),
        ErrorPageConfig::EmptyBody,
    );
    static_site.mode = DomainMode::Static {
        root_dir: root.path().to_path_buf(),
    };
    let edge = start_edge(vec![static_site], WafEngine::new()).await;

    let mut missing = get("/absent.html");
    missing
        .headers_mut()
        .insert(HOST, "static.example.com".parse().expect("host"));
    let not_found = send(&edge, missing).await;

    assert_eq!(not_found.status, StatusCode::NOT_FOUND);
    assert_eq!(not_found.body, "Not Found\n");

    let edge = start_edge(
        vec![domain(
            HOST_NAME,
            format!("http://{}", backend.addr),
            ErrorPageConfig::EmptyBody,
        )],
        reject_all(WafVerdict::Challenge(None)),
    )
    .await;

    let challenged = send(&edge, get("/")).await;

    assert_eq!(challenged.status, StatusCode::FORBIDDEN);
    assert_eq!(challenged.body, "Challenge required\n");
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn static_domains_get_error_pages_for_waf_rejections() {
    let root = TempDir::new().expect("root");
    fs::write(root.path().join("index.html"), PAGE).expect("write index");
    let mut site = domain(HOST_NAME, String::new(), ErrorPageConfig::default());
    site.mode = DomainMode::Static {
        root_dir: root.path().to_path_buf(),
    };
    let edge = start_edge(vec![site], reject_all(DROP)).await;

    send(&edge, get("/index.html"))
        .await
        .assert_default_page(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn head_rejections_carry_headers_but_no_body() {
    for (error_pages, html) in [
        (ErrorPageConfig::EmptyBody, false),
        (ErrorPageConfig::default(), true),
        (custom(&[(403, "403.html")]), true),
    ] {
        let edge = start_edge(
            vec![domain(
                HOST_NAME,
                format!("http://{}", Backend::spawn().await.addr),
                error_pages,
            )],
            reject_all(DROP),
        )
        .await;

        let reply = send(&edge, request(Method::HEAD, "/")).await;

        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert!(reply.body.is_empty());
        assert_eq!(reply.headers.contains_key(CONTENT_TYPE), html);
    }
}

#[tokio::test]
async fn a_rejected_upload_is_answered_and_never_forwarded() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![domain(
            HOST_NAME,
            format!("http://{}", backend.addr),
            ErrorPageConfig::EmptyBody,
        )],
        reject_all(DROP),
    )
    .await;

    let req = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(HOST, HOST_NAME)
        .body(Full::new(Bytes::from_static(b"payload")))
        .expect("request");

    send(&edge, req)
        .await
        .assert_empty_rejection(StatusCode::FORBIDDEN);
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn pages_are_not_marked_as_gzip_or_cache_output() {
    let mut domain = domain(
        HOST_NAME,
        dead_backend_url().await,
        ErrorPageConfig::default(),
    );
    domain.optimization.gzip_min_bytes = 0;
    let edge = start_edge(vec![domain], WafEngine::new()).await;

    let mut req = get("/app.css");
    req.headers_mut()
        .insert(ACCEPT_ENCODING, "gzip".parse().expect("value"));
    let reply = send(&edge, req).await;

    reply.assert_default_page(StatusCode::BAD_GATEWAY);
    assert!(!reply.headers.contains_key(CONTENT_ENCODING));
    assert!(!reply.headers.contains_key("x-cache"));
}

#[tokio::test]
async fn a_rejection_on_a_cacheable_path_does_not_poison_the_cache() {
    let backend = Backend::spawn().await;
    let attacker: IpAddr = "127.0.0.3".parse().expect("ip");
    let waf = WafEngine::new().with_rule(move |request: &WafRequest<'_>| {
        (request.client_ip == attacker).then(|| WafDecision::new("test-rule", DROP))
    });
    let edge = start_edge(
        vec![domain(
            HOST_NAME,
            format!("http://{}", backend.addr),
            ErrorPageConfig::default(),
        )],
        waf,
    )
    .await;

    let stream = connect_from("127.0.0.3", edge.server.http_addr()).await;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection);
    let rejected = sender.send_request(get("/app.css")).await.expect("send");
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

    send(&edge, get("/app.css")).await.assert_from_backend();
    assert_eq!(backend.hits(), 1);
}

#[tokio::test]
async fn a_config_swap_changes_the_mode_on_the_next_request() {
    let edge = start_edge(
        vec![domain(
            HOST_NAME,
            dead_backend_url().await,
            ErrorPageConfig::default(),
        )],
        WafEngine::new(),
    )
    .await;

    send(&edge, get("/"))
        .await
        .assert_default_page(StatusCode::BAD_GATEWAY);

    edge.swap_error_pages(ErrorPageConfig::EmptyBody);

    send(&edge, get("/"))
        .await
        .assert_empty_rejection(StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn a_config_swap_to_a_new_custom_page_is_picked_up_without_a_reload() {
    let edge = start_edge(
        vec![domain(
            HOST_NAME,
            dead_backend_url().await,
            ErrorPageConfig::default(),
        )],
        WafEngine::new(),
    )
    .await;
    edge.write_template("late.html", "uploaded after startup");

    edge.swap_error_pages(custom(&[(502, "late.html")]));

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let reply = send(&edge, get("/")).await;
            assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
            if reply.body == "uploaded after startup" {
                break;
            }
            reply.assert_default_page(StatusCode::BAD_GATEWAY);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the page never appeared");
}

#[tokio::test]
async fn editing_a_page_takes_effect_on_reload_not_before() {
    let backend = Backend::spawn().await;
    let edge = start_edge_with_templates(
        vec![domain(
            HOST_NAME,
            format!("http://{}", backend.addr),
            custom(&[(403, "page.html")]),
        )],
        reject_all(DROP),
        &[("page.html", "version one")],
    )
    .await;

    assert_eq!(send(&edge, get("/")).await.body, "version one");

    edge.write_template("page.html", "version two");
    assert_eq!(send(&edge, get("/")).await.body, "version one");

    let report = edge.pages.reload(edge.engine.snapshot()).await;

    assert_eq!(report.loaded, 1);
    assert_eq!(send(&edge, get("/")).await.body, "version two");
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

async fn start_tls_edge(error_pages: ErrorPageConfig) -> TlsEdge {
    let backend = Backend::spawn().await;
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    engine
        .save_local(DitchConfig {
            domains: vec![domain(
                HOST_NAME,
                format!("http://{}", backend.addr),
                error_pages,
            )],
            ..DitchConfig::default()
        })
        .expect("save config");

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

    let server = L7Server::builder(engine)
        .cert_registry(registry)
        .waf_engine(reject_all(DROP))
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

async fn http2_replies(edge: &TlsEdge, methods: &[Method]) -> Vec<Reply> {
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

    let mut replies = Vec::new();
    for method in methods {
        let req = Request::builder()
            .method(method)
            .uri(format!("https://{HOST_NAME}/"))
            .version(Version::HTTP_2)
            .body(Empty::<Bytes>::new())
            .expect("request");
        let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
        replies.push(Reply {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await.expect("body").to_bytes(),
        });
    }
    replies
}

async fn http3_replies(edge: &TlsEdge, methods: &[Method]) -> Vec<Reply> {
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

    let mut replies = Vec::new();
    for method in methods {
        let req = Request::builder()
            .method(method)
            .uri(format!("https://{HOST_NAME}/"))
            .body(())
            .expect("request");
        let mut stream = sender.send_request(req).await.expect("send");
        stream.finish().await.expect("finish");

        let resp = stream.recv_response().await.expect("response");
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.expect("data") {
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        replies.push(Reply {
            status: resp.status(),
            headers: resp.headers().clone(),
            body: body.into(),
        });
    }

    drop(sender);
    driver.abort();
    replies
}

fn assert_multiplexed_empty_rejection(replies: &[Reply]) {
    assert_eq!(replies.len(), 2);
    for reply in replies {
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert!(reply.body.is_empty());
        assert_eq!(reply.headers[CONTENT_LENGTH], "0");
        assert!(!reply.headers.contains_key(CONNECTION));
        assert!(!reply.headers.contains_key(CONTENT_TYPE));
        assert!(!reply.headers.contains_key(ALT_SVC));
    }
}

fn assert_multiplexed_pages(replies: &[Reply]) {
    assert_eq!(replies.len(), 2);
    let (get, head) = (&replies[0], &replies[1]);

    get.assert_default_page(StatusCode::FORBIDDEN);
    assert!(!get.headers.contains_key(CONNECTION));

    assert_eq!(head.status, StatusCode::FORBIDDEN);
    assert!(head.body.is_empty());
    assert_eq!(head.headers[CONTENT_TYPE], "text/html; charset=utf-8");
    assert!(!head.headers.contains_key(CONNECTION));
}

#[tokio::test]
async fn http2_rejections_end_the_stream_and_keep_the_connection() {
    let methods = [Method::GET, Method::HEAD];

    let empty = start_tls_edge(ErrorPageConfig::EmptyBody).await;
    assert_multiplexed_empty_rejection(&http2_replies(&empty, &methods).await);

    let default = start_tls_edge(ErrorPageConfig::default()).await;
    assert_multiplexed_pages(&http2_replies(&default, &methods).await);
}

#[tokio::test]
async fn http3_rejections_end_the_stream_and_keep_the_connection() {
    let methods = [Method::GET, Method::HEAD];

    let empty = start_tls_edge(ErrorPageConfig::EmptyBody).await;
    assert_multiplexed_empty_rejection(&http3_replies(&empty, &methods).await);

    let default = start_tls_edge(ErrorPageConfig::default()).await;
    assert_multiplexed_pages(&http3_replies(&default, &methods).await);
}
