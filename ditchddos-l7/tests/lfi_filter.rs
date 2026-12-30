use bytes::Bytes;
use ditchddos_l7::config::{
    ChallengeConfig, ConfigEngine, CorsConfig, DitchConfig, DomainConfig, DomainLimits, DomainMode,
    DomainWafConfig, ErrorPageConfig, HeadersConfig, MAX_LFI_BODY_BYTES, OptimizationConfig,
    ProtocolConfig, TlsCertConfig, UptimeMonitorConfig, WafAction,
};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::waf::{BanRequest, BanSink, WafEngine};
use http::header::{CONTENT_TYPE, COOKIE, HOST};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};

const HOST_NAME: &str = "lfi.example.com";
const PAGE: &str = "backend page";

fn domain_config(mode: DomainMode) -> DomainConfig {
    DomainConfig {
        access: Default::default(),
        domain: HOST_NAME.to_string(),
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
        redirects: Vec::new(),
        waiting_room: Default::default(),
        grpc: Default::default(),
        rule_tests: Vec::new(),
    }
}

#[derive(Clone, Default)]
struct Backend {
    bodies: Arc<Mutex<Vec<Bytes>>>,
}

impl Backend {
    async fn spawn(&self) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind backend");
        let addr = listener.local_addr().expect("backend addr");
        let bodies = Arc::clone(&self.bodies);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let bodies = Arc::clone(&bodies);
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let bodies = Arc::clone(&bodies);
                        async move {
                            let body = req.into_body().collect().await.expect("body").to_bytes();
                            bodies.lock().expect("bodies").push(body);
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(PAGE))))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        addr
    }

    fn bodies(&self) -> Vec<Bytes> {
        self.bodies.lock().expect("bodies").clone()
    }
}

#[derive(Default)]
struct RecordingSink(Mutex<Vec<(BanRequest, String)>>);

impl BanSink for RecordingSink {
    fn ban(&self, request: BanRequest) {
        self.ban_for_rule(request, "");
    }

    fn ban_for_rule(&self, request: BanRequest, rule: &str) {
        self.0
            .lock()
            .expect("sink")
            .push((request, rule.to_owned()));
    }
}

struct Edge {
    _tmp: TempDir,
    server: L7Server,
    backend: Backend,
    sink: Arc<RecordingSink>,
}

impl Edge {
    async fn start(configure: impl FnOnce(&mut DomainConfig)) -> Self {
        let backend = Backend::default();
        let addr = backend.spawn().await;
        let mut domain = domain_config(DomainMode::proxy(format!("http://{addr}")));
        configure(&mut domain);

        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        engine
            .save_local(DitchConfig {
                domains: vec![domain],
                ..DitchConfig::default()
            })
            .expect("save config");
        let ip_sets = IpSetManager::load_from_layout(&layout)
            .await
            .expect("ip sets");
        let sink = Arc::new(RecordingSink::default());
        let server = L7Server::builder(engine)
            .ip_sets(ip_sets.clone())
            .waf_engine(WafEngine::standard(ip_sets).with_ban_sink(sink.clone()))
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");
        Self {
            _tmp: tmp,
            server,
            backend,
            sink,
        }
    }

    async fn send(&self, mut req: Request<Full<Bytes>>) -> StatusCode {
        // Without an agent a request would be judged as a command-line tool.
        req.headers_mut()
            .entry(http::header::USER_AGENT)
            .or_insert(http::HeaderValue::from_static("filter-test/1.0"));
        let (mut sender, connection) = handshake(self.server.http_addr()).await;
        tokio::spawn(connection);
        let response = sender.send_request(req).await.expect("send");
        let status = response.status();
        let _ = response.into_body().collect().await;
        status
    }

    async fn get_as(&self, target: &str, agent: &str) -> StatusCode {
        self.send(
            request(Method::GET, target)
                .header(http::header::USER_AGENT, agent)
                .body(Full::default())
                .expect("request"),
        )
        .await
    }

    async fn get(&self, target: &str) -> StatusCode {
        self.send(
            request(Method::GET, target)
                .body(Full::default())
                .expect("request"),
        )
        .await
    }

    async fn post(&self, content_type: &str, body: &'static str) -> StatusCode {
        self.send(
            request(Method::POST, "/submit")
                .header(CONTENT_TYPE, content_type)
                .body(Full::new(Bytes::from_static(body.as_bytes())))
                .expect("request"),
        )
        .await
    }

    fn bans(&self) -> Vec<(BanRequest, String)> {
        self.sink.0.lock().expect("sink").clone()
    }
}

async fn handshake<B>(
    addr: SocketAddr,
) -> (
    hyper::client::conn::http1::SendRequest<B>,
    hyper::client::conn::http1::Connection<TokioIo<TcpStream>, B>,
)
where
    B: hyper::body::Body + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let stream = TcpStream::connect(addr).await.expect("connect");
    hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake")
}

fn request(method: Method, target: &str) -> http::request::Builder {
    Request::builder()
        .method(method)
        .uri(target)
        .header(HOST, HOST_NAME)
}

const FORM: &str = "application/x-www-form-urlencoded";
const MULTIPART: &str = "multipart/form-data; boundary=XyZ";

#[tokio::test]
async fn query_values_are_inspected_and_full_drop_bans_with_the_lfi_rule() {
    let edge = Edge::start(|_| {}).await;

    assert_eq!(edge.get("/download?file=report.pdf").await, StatusCode::OK);
    assert_eq!(
        edge.get("/account?next=/account/settings").await,
        StatusCode::OK
    );
    for target in [
        "/download?file=%2Fetc%2Fpasswd",
        "/download?file=C:%5Cboot.ini",
        "/view?page=php://filter/resource=index.php",
        "/view?page=%uff0e%uff0e%u2215%uff0e%uff0e%u2215secret",
        "/view?page=uploads/x.jpg%00",
    ] {
        assert_eq!(edge.get(target).await, StatusCode::FORBIDDEN, "{target}");
    }

    let rules: Vec<String> = edge.bans().into_iter().map(|(_, rule)| rule).collect();
    assert_eq!(
        rules,
        [
            "lfi-target",
            "lfi-target",
            "lfi-wrapper",
            "lfi-traversal",
            "lfi-nul"
        ]
    );
}

#[tokio::test]
async fn the_lfi_block_can_be_turned_off_or_limited() {
    let edge = Edge::start(|domain| {
        let lfi = &mut domain.waf.path_filter.lfi;
        lfi.inspect_query = false;
        lfi.action = WafAction::Drop.into();
    })
    .await;
    assert_eq!(
        edge.get("/download?file=%2Fetc%2Fpasswd").await,
        StatusCode::OK
    );
    assert_eq!(edge.get("/etc/passwd").await, StatusCode::FORBIDDEN);
    assert!(edge.bans().is_empty(), "a drop does not ban");

    let edge = Edge::start(|domain| domain.waf.path_filter.lfi.enabled = false).await;
    assert_eq!(
        edge.get("/download?file=%2Fetc%2Fpasswd").await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn cookies_are_inspected_only_when_asked() {
    async fn cookie(edge: &Edge) -> StatusCode {
        edge.send(
            request(Method::GET, "/")
                .header(COOKIE, "theme=dark; template=../../../../etc/passwd")
                .body(Full::default())
                .expect("request"),
        )
        .await
    }

    let edge = Edge::start(|_| {}).await;
    assert_eq!(cookie(&edge).await, StatusCode::OK);

    let edge = Edge::start(|domain| domain.waf.path_filter.lfi.inspect_cookies = true).await;
    assert_eq!(cookie(&edge).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn extra_targets_join_the_dictionary() {
    let edge = Edge::start(|domain| {
        domain.waf.path_filter.lfi.extra_targets = vec!["/srv/app/config/secrets.yml".into()];
    })
    .await;
    assert_eq!(
        edge.get("/x?f=/srv/app/config/secrets.yml").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        edge.get("/x?f=/srv/app/config/public.yml").await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn form_bodies_are_inspected_only_when_enabled_and_reach_the_backend_whole() {
    let attack = "name=a&tpl=..%2F..%2F..%2Fetc%2Fpasswd";
    let clean = "name=a&next=%2Faccount%2Fsettings";

    let edge = Edge::start(|_| {}).await;
    assert_eq!(edge.post(FORM, attack).await, StatusCode::OK);

    let edge = Edge::start(|domain| {
        domain.waf.path_filter.lfi.inspect_form_body_bytes = 4096;
    })
    .await;
    assert_eq!(edge.post(FORM, attack).await, StatusCode::FORBIDDEN);
    assert_eq!(edge.post(FORM, clean).await, StatusCode::OK);
    assert_eq!(edge.post("application/json", attack).await, StatusCode::OK);
    assert_eq!(
        edge.backend.bodies(),
        [Bytes::from(clean), Bytes::from(attack)]
    );
}

#[tokio::test]
async fn a_large_form_body_is_scanned_off_the_async_workers_with_the_same_verdicts() {
    let padding = "a".repeat(200 * 1024);
    let attack: &'static str = format!("pad={padding}&tpl=..%2F..%2F..%2Fetc%2Fpasswd").leak();
    let clean: &'static str = format!("pad={padding}&next=%2Faccount").leak();
    let edge = Edge::start(|domain| {
        domain.waf.path_filter.lfi.inspect_form_body_bytes = 512 * 1024;
    })
    .await;
    assert_eq!(edge.post(FORM, attack).await, StatusCode::FORBIDDEN);
    assert_eq!(edge.post(FORM, clean).await, StatusCode::OK);
}

#[tokio::test]
async fn a_whitelisted_client_sends_any_form_body() {
    let attack = "tpl=..%2F..%2F..%2Fetc%2Fpasswd";
    let edge = Edge::start(|domain| {
        domain.waf.path_filter.lfi.inspect_form_body_bytes = 4096;
        domain.waf.ip_whitelist = vec!["127.0.0.1/32".into()];
    })
    .await;
    assert_eq!(edge.post(FORM, attack).await, StatusCode::OK);
    assert_eq!(edge.backend.bodies(), [Bytes::from(attack)]);
    assert!(edge.bans().is_empty());
}

#[tokio::test]
async fn multipart_text_fields_are_inspected_and_file_parts_are_not() {
    let edge = Edge::start(|domain| {
        domain.waf.path_filter.lfi.inspect_form_body_bytes = 4096;
    })
    .await;

    let upload = "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"notes.txt\"\r\n\
Content-Type: text/plain\r\n\r\nsee /etc/passwd\r\n--XyZ--\r\n";
    let field = "--XyZ\r\nContent-Disposition: form-data; name=\"page\"\r\n\r\n\
php://input\r\n--XyZ--\r\n";
    assert_eq!(edge.post(MULTIPART, upload).await, StatusCode::OK);
    assert_eq!(edge.post(MULTIPART, field).await, StatusCode::FORBIDDEN);

    // PHP splits on the first `boundary` substring, here inside `xboundary`.
    let ambiguous = "multipart/form-data; xboundary=AAA; boundary=XyZ";
    let php_field = "--AAA\r\nContent-Disposition: form-data; name=\"page\"\r\n\r\n\
php://filter/resource=/etc/passwd\r\n--AAA--\r\n";
    assert_eq!(edge.post(ambiguous, php_field).await, StatusCode::FORBIDDEN);
    let ambiguous_upload = upload.replace("XyZ", "AAA");
    let ambiguous_upload: &'static str = Box::leak(ambiguous_upload.into_boxed_str());
    assert_eq!(edge.post(ambiguous, ambiguous_upload).await, StatusCode::OK);
    let bare_lf =
        "--XyZ\nContent-Disposition: form-data; name=\"page\"\n\n../../../../etc/passwd\n--XyZ--\n";
    assert_eq!(edge.post(MULTIPART, bare_lf).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn only_the_configured_prefix_is_held_and_a_long_body_streams_on_intact() {
    let edge = Edge::start(|domain| {
        domain.waf.path_filter.lfi.inspect_form_body_bytes = 64;
    })
    .await;

    let chunks: Vec<Bytes> = (0..64)
        .map(|index| Bytes::from(format!("field{index:02}=value&").into_bytes()))
        .collect();
    let expected: Vec<u8> = chunks.iter().flat_map(|chunk| chunk.to_vec()).collect();
    let frames = futures_util::stream::iter(
        chunks
            .into_iter()
            .map(|chunk| Ok::<_, Infallible>(Frame::data(chunk))),
    );
    let (mut sender, connection) = handshake(edge.server.http_addr()).await;
    tokio::spawn(connection);
    let response = sender
        .send_request(
            request(Method::POST, "/submit")
                .header(CONTENT_TYPE, FORM)
                .header(http::header::USER_AGENT, "filter-test/1.0")
                .body(StreamBody::new(frames))
                .expect("request"),
        )
        .await
        .expect("send");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(edge.backend.bodies(), [Bytes::from(expected)]);

    let tail = format!("{}&tpl=/etc/passwd", "a=1&".repeat(40));
    let tail: &'static str = Box::leak(tail.into_boxed_str());
    assert_eq!(
        edge.post(FORM, tail).await,
        StatusCode::OK,
        "past the limit"
    );
}

#[tokio::test]
async fn a_stalled_body_is_scanned_as_far_as_it_arrived() {
    let edge = Edge::start(|domain| {
        domain.waf.path_filter.lfi.inspect_form_body_bytes = 4096;
        domain.limits.read_timeout_ms = 300;
    })
    .await;

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
    tx.send(Ok(Frame::data(Bytes::from_static(b"tpl=%2Fetc%2Fpasswd&"))))
        .await
        .expect("first chunk");
    let body = StreamBody::new(tokio_stream_from(rx));
    let (mut sender, connection) = handshake(edge.server.http_addr()).await;
    tokio::spawn(connection);
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        sender.send_request(
            request(Method::POST, "/submit")
                .header(CONTENT_TYPE, FORM)
                .body(body)
                .expect("request"),
        ),
    )
    .await
    .expect("answered while the body stalls")
    .expect("send");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    drop(tx);
}

fn tokio_stream_from<T: Send + 'static>(
    mut rx: tokio::sync::mpsc::Receiver<T>,
) -> impl futures_util::Stream<Item = T> {
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

#[test]
fn an_oversized_body_limit_is_a_configuration_error() {
    let mut domain = domain_config(DomainMode::proxy("http://127.0.0.1:9"));
    domain.waf.path_filter.lfi.inspect_form_body_bytes = MAX_LFI_BODY_BYTES + 1;
    let config = DitchConfig {
        domains: vec![domain],
        ..DitchConfig::default()
    };
    let err = WafEngine::validate(&config).expect_err("too large");
    assert!(err.to_string().contains("inspect_form_body_bytes"), "{err}");
}

#[test]
fn the_lfi_block_round_trips_through_json() {
    let json = r#"{ "enabled": true, "action": { "action": "full-drop" }, "inspect_query": true,
        "inspect_form_body_bytes": 0, "inspect_cookies": false, "extra_targets": [] }"#;
    let lfi: ditchddos_l7::config::LfiConfig = serde_json::from_str(json).expect("lfi block");
    assert_eq!(lfi, ditchddos_l7::config::LfiConfig::default());
}

// The SQL injection and XSS filters share the LFI filter's decoding and field walking.

fn injection(
    enabled: bool,
    action: WafAction,
    body_bytes: u64,
) -> ditchddos_l7::config::InjectionConfig {
    ditchddos_l7::config::InjectionConfig {
        enabled,
        action: action.into(),
        inspect_form_body_bytes: body_bytes,
        ..ditchddos_l7::config::InjectionConfig::default()
    }
}

#[tokio::test]
async fn sql_injection_and_xss_are_off_until_turned_on() {
    let edge = Edge::start(|_| {}).await;
    assert_eq!(
        edge.get("/s?q=1%27%20OR%20%271%27=%271").await,
        StatusCode::OK
    );
    assert_eq!(
        edge.get("/s?q=%3Cscript%3Ealert(1)%3C/script%3E").await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn sql_injection_is_caught_in_the_path_query_and_form_body() {
    let edge = Edge::start(|domain| {
        domain.waf.path_filter.sqli = injection(true, WafAction::FullDrop, 4096);
    })
    .await;

    for target in [
        "/s?q=1%27%20OR%20%271%27=%271",
        "/s?id=-1+UNION+ALL+SELECT+username,password+FROM+users",
        "/s?id=1;%20DROP%20TABLE%20users",
        "/items/1%27%20or%201=1--",
    ] {
        assert_eq!(edge.get(target).await, StatusCode::FORBIDDEN, "{target}");
    }
    assert_eq!(edge.get("/s?q=o%27reilly%20books").await, StatusCode::OK);
    assert_eq!(
        edge.get("/s?q=select+a+size+from+the+list").await,
        StatusCode::OK
    );
    assert_eq!(
        edge.post(FORM, "user=admin%27--&pass=x").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(edge.post(FORM, "user=admin&pass=x").await, StatusCode::OK);

    let rules: Vec<String> = edge.bans().into_iter().map(|(_, rule)| rule).collect();
    assert_eq!(
        rules,
        [
            "sqli-tautology",
            "sqli-union",
            "sqli-stacked",
            "sqli-tautology",
            "sqli-comment"
        ]
    );
    assert_eq!(
        edge.backend.bodies(),
        [Bytes::new(), Bytes::new(), Bytes::from("user=admin&pass=x")]
    );
}

#[tokio::test]
async fn sqli_is_checked_everywhere_before_xss_when_both_are_on() {
    let edge = Edge::start(|domain| {
        domain.waf.path_filter.sqli = injection(true, WafAction::FullDrop, 0);
        domain.waf.path_filter.sqli.inspect_cookies = true;
        domain.waf.path_filter.xss = injection(true, WafAction::Drop, 0);
        domain.waf.path_filter.xss.inspect_cookies = true;
    })
    .await;
    let with_cookie = |target: &str, cookie: &str| {
        request(Method::GET, target)
            .header(COOKIE, cookie)
            .body(Full::default())
            .expect("request")
    };
    let cases = [
        (
            with_cookie(
                "/%3Cscript%3Ealert(1)%3C/script%3E?id=1%27%20OR%20%271%27=%271",
                "a=b",
            ),
            true,
        ),
        (
            with_cookie(
                "/s?q=%3Cscript%3Ealert(1)%3C/script%3E",
                "id=1'%20OR%20'1'='1",
            ),
            true,
        ),
        (
            with_cookie(
                "/s?q=%3Cscript%3Ealert(1)%3C/script%3E&id=-1+UNION+SELECT+1",
                "a=b",
            ),
            true,
        ),
        (
            with_cookie("/s?q=%3Cimg%20src=x%20onerror=alert(1)%3E&x=y", "a=b"),
            false,
        ),
        (
            with_cookie(
                "/s?q=o%27reilly%20books",
                "s=%3Cscript%3Ealert(1)%3C/script%3E",
            ),
            false,
        ),
        (
            with_cookie("/s?q=o%27reilly%20books&n=red+shoes", "theme=dark"),
            false,
        ),
    ];
    let mut bans = 0;
    for (index, (req, sqli)) in cases.into_iter().enumerate() {
        let clean = index == 5;
        let status = edge.send(req).await;
        let expected = if clean {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(status, expected, "case {index}");
        bans += usize::from(sqli);
        assert_eq!(edge.bans().len(), bans, "case {index}");
    }
    let rules: Vec<String> = edge.bans().into_iter().map(|(_, rule)| rule).collect();
    assert_eq!(rules, ["sqli-tautology", "sqli-tautology", "sqli-union"]);
}

#[tokio::test]
async fn xss_is_caught_with_its_own_action() {
    let edge = Edge::start(|domain| {
        domain.waf.path_filter.xss = injection(true, WafAction::Drop, 0);
    })
    .await;
    for target in [
        "/s?q=%3Cscript%3Ealert(1)%3C/script%3E",
        "/s?q=%3Cimg%20src=x%20onerror=alert(1)%3E",
        "/r?next=javascript:alert(document.cookie)",
    ] {
        assert_eq!(edge.get(target).await, StatusCode::FORBIDDEN, "{target}");
    }
    assert_eq!(
        edge.get("/s?q=learn+javascript:+the+good+parts").await,
        StatusCode::OK
    );
    assert!(edge.bans().is_empty(), "Block does not ban");
}

#[tokio::test]
async fn custom_user_agent_rules_come_before_the_bot_categories() {
    let edge = Edge::start(|domain| {
        domain.waf.anti_bot.custom_user_agents = vec![
            ditchddos_l7::config::CustomUserAgentRule {
                id: "bad".to_string(),
                pattern: "evilbot".to_string(),
                match_type: ditchddos_l7::config::UserAgentMatch::Contains,
                action: WafAction::Drop.into(),
            },
            ditchddos_l7::config::CustomUserAgentRule {
                id: "partner".to_string(),
                pattern: "^Partner/[0-9]+".to_string(),
                match_type: ditchddos_l7::config::UserAgentMatch::Regex,
                action: WafAction::Pass.into(),
            },
        ];
        domain.waf.anti_bot.cli_tools_action = WafAction::Drop.into();
    })
    .await;
    assert_eq!(
        edge.get_as("/", "Mozilla/5.0 EvilBot/2").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(edge.get_as("/", "curl/8.0").await, StatusCode::FORBIDDEN);
    assert_eq!(edge.get_as("/", "Partner/3 curl/8.0").await, StatusCode::OK);
}

#[tokio::test]
async fn a_paused_domain_forwards_what_its_rules_would_stop() {
    let edge = Edge::start(|domain| {
        domain.waf.paused = true;
        domain.waf.path_filter.sqli = injection(true, WafAction::FullDrop, 4096);
        domain.waf.anti_bot.scanners_action = WafAction::FullDrop.into();
    })
    .await;
    assert_eq!(
        edge.get("/download?file=%2Fetc%2Fpasswd").await,
        StatusCode::OK
    );
    assert_eq!(
        edge.get("/s?q=1%27%20OR%20%271%27=%271").await,
        StatusCode::OK
    );
    assert_eq!(edge.get_as("/", "sqlmap/1.7").await, StatusCode::OK);
    assert_eq!(edge.post(FORM, "user=admin%27--").await, StatusCode::OK);
    assert!(edge.bans().is_empty());
}
