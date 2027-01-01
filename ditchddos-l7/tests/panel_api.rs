use bytes::Bytes;
use ditchddos_l7::bans::ManualBans;
use ditchddos_l7::cluster::ClusterManager;
use ditchddos_l7::config::{
    CertPairConfig, ClusterConfig, ConfigEngine, DitchConfig, PanelConfig, PanelTlsConfig,
};
use ditchddos_l7::error_pages::ErrorPages;
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::tls::{AcmeChallengeStore, AcmeManager, CertRegistry};
use ditchddos_l7::waf::{BanPreset, BanRequest, BanSink};
use ditchddos_l7::xdp::BanTable;
use ditchddos_l7::{
    LocalNode, NodeRefresh, OperatingMode, PanelContext, PanelError, PanelServer, ResponseCache,
};
use http::header::{
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, ETAG, HOST, IF_NONE_MATCH, ORIGIN, SET_COOKIE,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

mod common;
use common::seed_panel_password;

const HEADER: &str = "x-ditch-panel";

struct Harness {
    tmp: TempDir,
    layout: DirectoryLayout,
    engine: ConfigEngine,
    ip_sets: IpSetManager,
    bans: BanTable,
    manual: ManualBans,
    cache: ResponseCache,
    threats: ditchddos_l7::threats::ThreatStore,
    server: Option<PanelServer>,
    addr: SocketAddr,
    password: String,
}

fn password_in(dir: &TempDir) -> String {
    fs::read_to_string(dir.path().join("panel-initial-password"))
        .expect("initial password")
        .trim()
        .to_string()
}

async fn start(adjust: impl FnOnce(&mut DitchConfig)) -> Harness {
    start_with(|layout, config| {
        adjust(config);
        seed_panel_password(layout, config);
    })
    .await
}

async fn start_with(adjust: impl FnOnce(&DirectoryLayout, &mut DitchConfig)) -> Harness {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");

    let mut config = DitchConfig {
        node_id: "edge-1".to_string(),
        server_secret_key: "panel-test-secret-0123456789abcdef0123".to_string(),
        cluster: ClusterConfig::default(),
        ..DitchConfig::default()
    };
    config.listeners.panel_bind = "127.0.0.1:0".to_string();
    adjust(&layout, &mut config);
    // Loopback mocks; written before loading, since a default load would turn the
    // process-wide outbound policy back off under another test.
    config.allow_private_outbound = true;
    ConfigEngine::write_file(layout.config_file(), &config).expect("write");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");

    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
    let bans = BanTable::default();
    let cache = ResponseCache::new(1024 * 1024);
    let manager = ClusterManager::new(engine.clone(), layout.clone());
    let manual = ManualBans::load(layout.bans_file()).expect("manual bans");
    let certs = Arc::new(CertRegistry::new());
    // Ordering fails at once against a port nothing listens on.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("free port");
    let acme = AcmeManager::builder(
        engine.clone(),
        layout.clone(),
        Arc::clone(&certs),
        Arc::new(AcmeChallengeStore::new()),
    )
    .directory_url(format!("http://{closed}/directory"))
    .allow_plain_http_client()
    .build();

    let threats = ditchddos_l7::threats::ThreatStore::load(layout.threats_file());
    let server = PanelServer::start(PanelContext {
        threats: threats.clone(),
        engine: engine.clone(),
        layout: layout.clone(),
        ip_sets: ip_sets.clone(),
        manager,
        mode: OperatingMode::All,
        local: Some(LocalNode {
            xdp: Arc::new(bans.clone()),
            maps: None,
            cache: cache.clone(),
            refresh: NodeRefresh {
                layout: layout.clone(),
                certs,
                acme: Some(Arc::new(acme)),
                error_pages: ErrorPages::new(layout.templates_errors_dir()),
            },
            xdp_active: false,
            watch: ditchddos_l7::notify::NodeWatch::default(),
        }),
        manual_bans: manual.clone(),
        certificates: Default::default(),
        feeds: Some(
            ditchddos_l7::feeds::Feeds::new(
                engine.clone(),
                layout.clone(),
                ip_sets.clone(),
                OperatingMode::All,
                None,
            )
            .with_ripe(
                &format!("http://{closed}"),
                ditchddos_l7::feeds::Pacing {
                    gap: Duration::from_millis(1),
                    backoff: [Duration::from_millis(1); 3],
                },
            ),
        ),
        under_attack: ditchddos_l7::under_attack::UnderAttack::load(
            layout.under_attack_file(),
            layout.under_attack_local_file(),
        )
        .expect("under attack state"),
    })
    .await
    .expect("start panel");

    let addr = server.local_addr();
    let password = password_in(&tmp);
    Harness {
        tmp,
        layout,
        engine,
        ip_sets,
        bans,
        manual,
        cache,
        threats,
        server: Some(server),
        addr,
        password,
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("json body")
    }

    fn error(&self) -> String {
        self.json()["error"].as_str().expect("error").to_string()
    }
}

#[derive(Default, Clone)]
struct Call {
    cookie: Option<String>,
    origin: Option<String>,
    no_request_header: bool,
    if_none_match: Option<String>,
    bearer: Option<String>,
}

impl Harness {
    async fn send(&self, method: Method, path: &str, body: Vec<u8>, call: &Call) -> Reply {
        let stream = TcpStream::connect(self.addr).await.expect("connect");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("handshake");
        tokio::spawn(connection);

        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, format!("panel.test:{}", self.addr.port()));
        if !call.no_request_header {
            req = req.header(HEADER, "1");
        }
        if let Some(cookie) = &call.cookie {
            req = req.header(COOKIE, cookie);
        }
        if let Some(origin) = &call.origin {
            req = req.header(ORIGIN, origin);
        }
        if let Some(etag) = &call.if_none_match {
            req = req.header(IF_NONE_MATCH, etag);
        }
        if let Some(token) = &call.bearer {
            req = req.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let req = req.body(Full::new(Bytes::from(body))).expect("request");

        let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await.expect("body").to_bytes(),
        }
    }

    async fn login(&self) -> Call {
        self.login_with(&self.password.clone()).await
    }

    async fn login_with(&self, password: &str) -> Call {
        let body = json!({ "username": "admin", "password": password })
            .to_string()
            .into_bytes();
        let reply = self
            .send(Method::POST, "/api/login", body, &Call::default())
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);

        let cookie = reply.headers[SET_COOKIE].to_str().expect("cookie");
        Call {
            cookie: cookie.split(';').next().map(str::to_string),
            ..Call::default()
        }
    }

    async fn get(&self, path: &str, call: &Call) -> Reply {
        self.send(Method::GET, path, Vec::new(), call).await
    }

    async fn post_json(&self, method: Method, path: &str, body: &Value, call: &Call) -> Reply {
        self.send(method, path, body.to_string().into_bytes(), call)
            .await
    }

    async fn shutdown(mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown().await;
        }
    }
}

fn new_domain(name: &str) -> Value {
    json!({ "domain": {
        "domain": name,
        "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:8080" },
    }})
}

async fn with_domain(harness: &Harness, call: &Call, name: &str) -> Value {
    let created = harness
        .post_json(Method::POST, "/api/domains", &new_domain(name), call)
        .await;
    assert_eq!(created.status, StatusCode::OK, "{:?}", created.body);
    created.json()
}

#[tokio::test]
async fn the_shell_and_its_assets_are_served_with_their_types() {
    let harness = start(|_| {}).await;
    let call = Call::default();

    for (path, content_type) in [
        ("/", "text/html"),
        ("/js/main.js", "text/javascript"),
        ("/js/views/overview.js", "text/javascript"),
        ("/css/panel.css", "text/css"),
        ("/vendor/boxicons.min.css", "text/css"),
        ("/vendor/boxicons.woff2", "font/woff2"),
    ] {
        let reply = harness.get(path, &call).await;

        assert_eq!(reply.status, StatusCode::OK, "{path}");
        assert!(!reply.body.is_empty(), "{path}");
        assert!(
            reply.headers[CONTENT_TYPE]
                .to_str()
                .expect("type")
                .starts_with(content_type),
            "{path}"
        );
    }
}

#[tokio::test]
async fn nothing_outside_the_asset_list_can_be_fetched() {
    let harness = start(|_| {}).await;
    let call = Call::default();

    for path in [
        "/config.json",
        "/../Cargo.toml",
        "/js/../../Cargo.toml",
        "/js/%2e%2e/%2e%2e/config.json",
        "/panel-initial-password",
    ] {
        assert_eq!(
            harness.get(path, &call).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

#[tokio::test]
async fn assets_revalidate_with_their_etag() {
    let harness = start(|_| {}).await;
    let first = harness.get("/js/main.js", &Call::default()).await;

    let again = harness
        .get(
            "/js/main.js",
            &Call {
                if_none_match: Some(first.headers[ETAG].to_str().expect("etag").to_string()),
                ..Call::default()
            },
        )
        .await;

    assert_eq!(again.status, StatusCode::NOT_MODIFIED);
    assert!(again.body.is_empty());
}

#[tokio::test]
async fn every_response_forbids_framing_sniffing_and_foreign_scripts() {
    let harness = start(|_| {}).await;

    for path in ["/", "/api/session", "/api/domains", "/missing"] {
        let reply = harness.get(path, &Call::default()).await;
        let policy = reply.headers[CONTENT_SECURITY_POLICY]
            .to_str()
            .expect("csp");

        assert!(policy.contains("script-src 'self'"), "{path}");
        assert!(policy.contains("frame-ancestors 'none'"), "{path}");
        assert!(!policy.contains("unsafe"), "{path}");
        assert_eq!(reply.headers[X_CONTENT_TYPE_OPTIONS], "nosniff", "{path}");
        assert_eq!(reply.headers[X_FRAME_OPTIONS], "DENY", "{path}");
    }
}

/// Every panel route `make map` lists in `.agent/schema_summary.md`, with each `{param}` filled in.
fn mapped_api_routes() -> Vec<(Method, String)> {
    let map = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../.agent/schema_summary.md"
    ))
    .expect("read .agent/schema_summary.md");
    map.lines()
        .skip_while(|line| !line.starts_with("### Panel API"))
        .skip(1)
        .take_while(|line| !line.starts_with("### "))
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let method: Method = words.next()?.parse().ok()?;
            let path = words.next()?.strip_prefix("/api/")?;
            let filled: Vec<&str> = path
                .split('/')
                .map(|part| {
                    if part.starts_with('{') {
                        "a.example"
                    } else {
                        part
                    }
                })
                .collect();
            Some((method, format!("/api/{}", filled.join("/"))))
        })
        .collect()
}

#[tokio::test]
async fn every_api_route_needs_a_session() {
    const SIGNED_OUT: [(&str, &str); 4] = [
        ("POST", "/api/login"),
        ("POST", "/api/login/passkey/options"),
        ("POST", "/api/login/passkey"),
        ("GET", "/api/session"),
    ];
    let harness = start(|_| {}).await;
    let mapped = mapped_api_routes();
    assert!(mapped.len() > 100, "the route map looks truncated");
    for (method, path) in SIGNED_OUT {
        assert!(
            mapped.iter().any(|(m, p)| m == method && p == path),
            "{method} {path} is missing from the map"
        );
    }

    // Rest and guard patterns that the map cannot list.
    let unmapped = [
        (Method::PATCH, "/api/bans/192.0.2.1".to_string()),
        (Method::DELETE, "/api/bans/192.0.2.1".to_string()),
        (Method::DELETE, "/api/bans/2001:db8::/64".to_string()),
        (Method::PUT, "/api/settings/listeners".to_string()),
        (Method::PUT, "/api/settings/panel".to_string()),
        (Method::GET, "/api/templates/errors/502.html".to_string()),
        (Method::PUT, "/api/templates/errors/502.html".to_string()),
    ];
    for (method, path) in mapped.into_iter().chain(unmapped) {
        if SIGNED_OUT.contains(&(method.as_str(), path.as_str())) {
            continue;
        }
        for cookie in [None, Some("ditch_panel=forged".to_string())] {
            let call = Call {
                cookie,
                ..Call::default()
            };
            let reply = harness.send(method.clone(), &path, Vec::new(), &call).await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
        }
    }
}

#[tokio::test]
async fn the_session_cookie_is_locked_down() {
    let harness = start(|_| {}).await;
    let body = json!({ "username": "admin", "password": harness.password })
        .to_string()
        .into_bytes();

    let reply = harness
        .send(Method::POST, "/api/login", body, &Call::default())
        .await;

    let cookie = reply.headers[SET_COOKIE].to_str().expect("cookie");
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Strict"));
    assert!(cookie.contains("Path=/"));
}

#[tokio::test]
async fn a_wrong_password_is_refused_and_repeating_it_is_throttled() {
    let harness = start(|_| {}).await;
    let wrong = json!({ "username": "admin", "password": "wrong" });

    for _ in 0..5 {
        let reply = harness
            .post_json(Method::POST, "/api/login", &wrong, &Call::default())
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }

    let body = json!({ "username": "admin", "password": harness.password });
    let blocked = harness
        .post_json(Method::POST, "/api/login", &body, &Call::default())
        .await;
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn hanging_up_before_the_answer_does_not_keep_a_guess_uncounted() {
    let harness = start_with(|layout, config| {
        seed_panel_password(layout, config);
        // As slow as a real one, unlike the seeded hash.
        let (salt, hash) = ("07".repeat(16), "00".repeat(32));
        config.panel.password_hash = Some(format!("pbkdf2-sha256$600000${salt}${hash}"));
    })
    .await;
    let body = json!({ "username": "admin", "password": "wrong" }).to_string();
    let request = format!(
        "POST /api/login HTTP/1.1\r\nhost: panel\r\nx-ditch-panel: 1\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );

    for _ in 0..5 {
        let mut stream = TcpStream::connect(harness.addr).await.expect("connect");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("send the guess");
        // Long enough for the hash to begin, too short for it to end.
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(stream);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    let next = json!({ "username": "admin", "password": "another" });
    let blocked = harness
        .post_json(Method::POST, "/api/login", &next, &Call::default())
        .await;
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn logging_out_ends_the_session_at_once() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    assert_eq!(
        harness.get("/api/domains", &call).await.status,
        StatusCode::OK
    );

    let reply = harness
        .send(Method::POST, "/api/logout", Vec::new(), &call)
        .await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        harness.get("/api/domains", &call).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn changing_the_password_signs_everyone_out_and_removes_the_generated_one() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let change = json!({ "current": harness.password, "new": "a brand new passphrase" });

    let reply = harness
        .post_json(Method::POST, "/api/password", &change, &call)
        .await;

    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(
        harness.get("/api/domains", &call).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert!(!harness.tmp.path().join("panel-initial-password").exists());

    let old = harness
        .post_json(
            Method::POST,
            "/api/login",
            &json!({ "username": "admin", "password": harness.password }),
            &Call::default(),
        )
        .await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);

    let new = harness
        .post_json(
            Method::POST,
            "/api/login",
            &json!({ "username": "admin", "password": "a brand new passphrase" }),
            &Call::default(),
        )
        .await;
    assert_eq!(new.status, StatusCode::OK);
}

#[tokio::test]
async fn a_password_change_needs_the_current_one_and_a_long_enough_new_one() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let wrong = harness
        .post_json(
            Method::POST,
            "/api/password",
            &json!({ "current": "wrong", "new": "a brand new passphrase" }),
            &call,
        )
        .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);

    let short = harness
        .post_json(
            Method::POST,
            "/api/password",
            &json!({ "current": harness.password, "new": "short" }),
            &call,
        )
        .await;
    assert_eq!(short.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn the_generated_password_is_private_and_the_hash_survives_a_restart() {
    let harness = start_with(|_, _| {}).await;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = harness.tmp.path().join("panel-initial-password");
        let mode = fs::metadata(path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let on_disk = fs::read_to_string(harness.layout.config_file()).expect("config");
    assert!(on_disk.contains("pbkdf2-sha256"));
    assert!(!on_disk.contains(&harness.password));
}

#[tokio::test]
async fn cross_site_requests_are_refused_even_with_a_session() {
    let harness = start(|_| {}).await;
    let session = harness.login().await;

    let without_header = Call {
        no_request_header: true,
        ..session.clone()
    };
    let foreign_origin = Call {
        origin: Some("https://evil.example".to_string()),
        ..session.clone()
    };
    for call in [without_header, foreign_origin] {
        let reply = harness
            .post_json(
                Method::POST,
                "/api/domains",
                &new_domain("a.example.com"),
                &call,
            )
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
    }
    assert!(harness.engine.load().domains.is_empty());

    let same_origin = Call {
        origin: Some(format!("http://panel.test:{}", harness.addr.port())),
        ..session
    };
    let reply = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &new_domain("a.example.com"),
            &same_origin,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[tokio::test]
async fn login_itself_cannot_be_forged_cross_site() {
    let harness = start(|_| {}).await;
    let call = Call {
        no_request_header: true,
        ..Call::default()
    };
    let body = json!({ "username": "admin", "password": harness.password });

    let reply = harness
        .post_json(Method::POST, "/api/login", &body, &call)
        .await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn domains_can_be_created_changed_and_deleted() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let created = with_domain(&harness, &call, "Shop.Example.COM").await;
    assert_eq!(created["domain"]["domain"], "shop.example.com");
    assert_eq!(harness.engine.load().domains.len(), 1);

    let mut domain = created["domain"].clone();
    domain["limits"]["max_request_body_size"] = json!(1024);
    domain["waf"]["ip_blacklist"] = json!(["192.0.2.1"]);
    let update = json!({ "domain": domain, "revision": created["revision"] });
    let updated = harness
        .post_json(Method::PUT, "/api/domains/shop.example.com", &update, &call)
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.body);
    assert_eq!(
        harness.engine.load().domains[0]
            .limits
            .max_request_body_size,
        1024
    );

    let saved: DitchConfig =
        serde_json::from_slice(&fs::read(harness.layout.config_file()).expect("read"))
            .expect("json");
    assert_eq!(saved.domains[0].waf.ip_blacklist, ["192.0.2.1"]);

    let deleted = harness
        .send(
            Method::DELETE,
            "/api/domains/shop.example.com",
            Vec::new(),
            &call,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::OK);
    assert!(harness.engine.load().domains.is_empty());
}

#[tokio::test]
async fn wildcard_domains_can_be_addressed() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    with_domain(&harness, &call, "*.example.com").await;

    let deleted = harness
        .send(
            Method::DELETE,
            "/api/domains/%2A.example.com",
            Vec::new(),
            &call,
        )
        .await;

    assert_eq!(deleted.status, StatusCode::OK, "{:?}", deleted.body);
}

#[tokio::test]
async fn a_stale_edit_cannot_overwrite_a_newer_one() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let created = with_domain(&harness, &call, "shop.example.com").await;
    let stale = created["revision"].clone();

    let mut first = created["domain"].clone();
    first["limits"]["read_timeout_ms"] = json!(1111);
    harness
        .post_json(
            Method::PUT,
            "/api/domains/shop.example.com",
            &json!({ "domain": first, "revision": stale }),
            &call,
        )
        .await;

    let mut second = created["domain"].clone();
    second["limits"]["read_timeout_ms"] = json!(2222);
    let reply = harness
        .post_json(
            Method::PUT,
            "/api/domains/shop.example.com",
            &json!({ "domain": second, "revision": stale }),
            &call,
        )
        .await;

    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(
        harness.engine.load().domains[0].limits.read_timeout_ms,
        1111
    );
}

#[tokio::test]
async fn invalid_domains_are_refused_with_a_reason_and_nothing_is_saved() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let domain = |patch: Value| {
        let mut body = new_domain("a.example.com");
        let target = body["domain"].as_object_mut().expect("domain");
        for (key, value) in patch.as_object().expect("patch") {
            target.insert(key.clone(), value.clone());
        }
        body
    };

    for body in [
        domain(json!({ "domain": "not a domain" })),
        domain(json!({ "domain": "localhost" })),
        domain(json!({ "mode": { "type": "proxy", "backend_url": "ftp://backend" } })),
        domain(json!({ "mode": { "type": "static", "root_dir": "relative/path" } })),
        domain(json!({ "protocols": { "http1": false, "http2": false, "http3": false } })),
        domain(json!({ "protocols": { "tls12": false, "tls13": false } })),
        domain(json!({ "protocols": { "tls13": false, "http3": true } })),
        domain(json!({ "waf": { "ip_blacklist": ["not-an-ip"] } })),
        domain(json!({ "challenge": { "active_type": "turnstile" } })),
        domain(json!({ "waf": { "path_filter": { "custom_rules": [{
            "id": "x", "match_type": "regex", "pattern": "(", "action": "drop"
        }]}}})),
    ] {
        let reply = harness
            .post_json(Method::POST, "/api/domains", &body, &call)
            .await;

        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(!reply.error().is_empty());
    }
    assert!(harness.engine.load().domains.is_empty());
}

#[tokio::test]
async fn a_save_with_an_unknown_key_is_refused_and_names_it() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let created = with_domain(&harness, &call, "a.example.com").await;

    let mut body = new_domain("b.example.com");
    body["domain"]["limits"] = json!({ "read_timout_ms": 5 });
    let reply = harness
        .post_json(Method::POST, "/api/domains", &body, &call)
        .await;
    assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        reply.error().contains("domain.limits.read_timout_ms"),
        "{}",
        reply.error()
    );

    // What the panel was shown goes back unchanged, so it must hold no key a save refuses.
    let mut shown = json!({ "domain": created["domain"], "revision": created["revision"] });
    let saved = harness
        .post_json(Method::PUT, "/api/domains/a.example.com", &shown, &call)
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);
    shown["domain"]["wafx"] = json!({});
    shown["revision"] = saved.json()["revision"].clone();
    let refused = harness
        .post_json(Method::PUT, "/api/domains/a.example.com", &shown, &call)
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        refused.error().contains("domain.wafx"),
        "{}",
        refused.error()
    );
    assert_eq!(harness.engine.load().domains.len(), 1);
}

#[tokio::test]
async fn a_domain_name_can_only_be_used_once() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    with_domain(&harness, &call, "a.example.com").await;

    let reply = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &new_domain("A.EXAMPLE.COM."),
            &call,
        )
        .await;

    assert_eq!(reply.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn the_turnstile_secret_is_write_only() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let created = with_domain(&harness, &call, "a.example.com").await;

    let mut domain = created["domain"].clone();
    domain["challenge"]["active_type"] = json!("turnstile");
    domain["challenge"]["turnstile_site_key"] = json!("site");
    domain["challenge"]["turnstile_secret_key"] = json!("top-secret-value");
    let saved = harness
        .post_json(
            Method::PUT,
            "/api/domains/a.example.com",
            &json!({ "domain": domain }),
            &call,
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);

    let listed = harness.get("/api/domains", &call).await;
    assert!(!String::from_utf8_lossy(&listed.body).contains("top-secret-value"));
    let view = &listed.json()[0];
    assert_eq!(view["turnstile_secret_set"], true);

    let mut edited = view["domain"].clone();
    edited["limits"]["read_timeout_ms"] = json!(1234);
    let kept = harness
        .post_json(
            Method::PUT,
            "/api/domains/a.example.com",
            &json!({ "domain": edited, "revision": view["revision"] }),
            &call,
        )
        .await;
    assert_eq!(kept.status, StatusCode::OK, "{:?}", kept.body);

    let stored = harness.engine.load();
    assert_eq!(
        stored.domains[0].challenge.turnstile_secret_key.as_deref(),
        Some("top-secret-value")
    );
}

#[tokio::test]
async fn no_read_exposes_a_credential() {
    let harness = start(|config| {
        config.telemetry.postgres_url = Some("postgres://u:db-password@192.0.2.1/x".to_string());
        config.cluster.api_key = Some("cluster-api-key-value".to_string());
    })
    .await;
    let call = harness.login().await;

    for path in [
        "/api/session",
        "/api/settings",
        "/api/domains",
        "/api/ipsets",
        "/api/bans",
    ] {
        let reply = harness.get(path, &call).await;
        let text = String::from_utf8_lossy(&reply.body);

        for secret in [
            "db-password",
            "cluster-api-key-value",
            "pbkdf2",
            "panel-test-secret",
            &harness.password,
        ] {
            assert!(!text.contains(secret), "{path} exposes {secret}");
        }
    }
}

#[tokio::test]
async fn certificates_are_validated_and_their_key_stays_private() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    with_domain(&harness, &call, "a.example.com").await;
    let certified =
        rcgen::generate_simple_self_signed(vec!["a.example.com".to_string()]).expect("cert");
    let other =
        rcgen::generate_simple_self_signed(vec!["b.example.com".to_string()]).expect("cert");

    let mismatched = harness
        .post_json(
            Method::PUT,
            "/api/domains/a.example.com/certificate",
            &json!({
                "certificate_pem": certified.cert.pem(),
                "private_key_pem": other.signing_key.serialize_pem(),
            }),
            &call,
        )
        .await;
    assert_eq!(mismatched.status, StatusCode::UNPROCESSABLE_ENTITY);

    let uploaded = harness
        .post_json(
            Method::PUT,
            "/api/domains/a.example.com/certificate",
            &json!({
                "certificate_pem": certified.cert.pem(),
                "private_key_pem": certified.signing_key.serialize_pem(),
            }),
            &call,
        )
        .await;
    assert_eq!(uploaded.status, StatusCode::OK, "{:?}", uploaded.body);
    assert_eq!(uploaded.json()["domain"]["tls"]["mode"], "custom");

    let key = harness.layout.certs_custom_dir().join("a.example.com.key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(key.exists());
}

#[tokio::test]
async fn a_domain_is_added_without_a_certificate_or_with_one_in_the_same_request() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let proxy = json!({ "type": "proxy", "backend_url": "http://127.0.0.1:1" });
    let pair = |name: &str| {
        let certified = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("cert");
        json!({
            "certificate_pem": certified.cert.pem(),
            "private_key_pem": certified.signing_key.serialize_pem(),
        })
    };

    let empty_custom = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &json!({ "domain": { "domain": "c.example.com", "mode": proxy,
                "tls": { "mode": "custom", "cert_path": "", "key_path": "" } } }),
            &call,
        )
        .await;
    assert_eq!(empty_custom.status, StatusCode::UNPROCESSABLE_ENTITY);

    let plain = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &json!({ "domain": { "domain": "a.example.com", "mode": proxy, "tls": { "mode": "none" } } }),
            &call,
        )
        .await;
    assert_eq!(plain.status, StatusCode::OK, "{:?}", plain.body);
    assert_eq!(plain.json()["domain"]["tls"]["mode"], "none");
    let switched = harness
        .post_json(
            Method::PUT,
            "/api/domains/a.example.com/certificate",
            &pair("a.example.com"),
            &call,
        )
        .await;
    assert_eq!(switched.status, StatusCode::OK, "{:?}", switched.body);
    assert_eq!(switched.json()["domain"]["tls"]["mode"], "custom");

    let mismatched = {
        let certified =
            rcgen::generate_simple_self_signed(vec!["b.example.com".to_string()]).expect("cert");
        let other =
            rcgen::generate_simple_self_signed(vec!["b.example.com".to_string()]).expect("cert");
        json!({
            "certificate_pem": certified.cert.pem(),
            "private_key_pem": other.signing_key.serialize_pem(),
        })
    };
    let wrong_key = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &json!({ "domain": { "domain": "b.example.com", "mode": proxy },
                "certificate": mismatched }),
            &call,
        )
        .await;
    assert_eq!(wrong_key.status, StatusCode::UNPROCESSABLE_ENTITY);
    let missing = harness.get("/api/domains/b.example.com", &call).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let created = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &json!({ "domain": { "domain": "b.example.com", "mode": proxy },
                "certificate": pair("b.example.com") }),
            &call,
        )
        .await;
    assert_eq!(created.status, StatusCode::OK, "{:?}", created.body);
    let tls = &created.json()["domain"]["tls"];
    assert_eq!(tls["mode"], "custom");
    assert_eq!(tls["cert_path"], "b.example.com.pem");
    assert!(
        harness
            .layout
            .certs_custom_dir()
            .join("b.example.com.key")
            .exists()
    );

    let again = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &json!({ "domain": { "domain": "b.example.com", "mode": proxy },
                "certificate": pair("b.example.com") }),
            &call,
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_certificate_upload_never_overwrites_another_domains_files() {
    let domain = |name: &str, tls: Value| {
        serde_json::from_value(json!({
            "domain": name,
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
            "tls": tls,
        }))
        .expect("domain")
    };
    let harness = start(|config| {
        config.domains = vec![
            domain(
                "*.example.com",
                json!({ "mode": "custom", "cert_path": "wildcard.example.com.pem",
                        "key_path": "wildcard.example.com.key" }),
            ),
            domain("wildcard.example.com", json!({ "mode": "acme" })),
            domain("*.example.org", json!({ "mode": "acme" })),
            domain("wildcard.example.org", json!({ "mode": "acme" })),
        ];
    })
    .await;
    let call = harness.login().await;
    let upload = |name: &str| {
        let certified = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("cert");
        json!({
            "certificate_pem": certified.cert.pem(),
            "private_key_pem": certified.signing_key.serialize_pem(),
        })
    };

    let legacy = harness
        .post_json(
            Method::PUT,
            "/api/domains/wildcard.example.com/certificate",
            &upload("wildcard.example.com"),
            &call,
        )
        .await;
    assert_eq!(legacy.status, StatusCode::CONFLICT, "{:?}", legacy.body);
    assert!(
        !harness
            .layout
            .certs_custom_dir()
            .join("wildcard.example.com.pem")
            .exists()
    );

    for name in ["*.example.org", "wildcard.example.org"] {
        let reply = harness
            .post_json(
                Method::PUT,
                &format!("/api/domains/{name}/certificate"),
                &upload(name),
                &call,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{name}: {:?}", reply.body);
    }
    let dir = harness.layout.certs_custom_dir();
    assert!(dir.join("_wildcard_.example.org.pem").exists());
    assert!(dir.join("wildcard.example.org.pem").exists());
}

#[tokio::test]
async fn purging_empties_the_local_cache_of_that_domain() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    with_domain(&harness, &call, "a.example.com").await;

    let reply = harness
        .send(
            Method::POST,
            "/api/domains/a.example.com/purge",
            Vec::new(),
            &call,
        )
        .await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(harness.cache.entry_count(), 0);

    let missing = harness
        .send(
            Method::POST,
            "/api/domains/nope.example.com/purge",
            Vec::new(),
            &call,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ip_sets_can_be_uploaded_listed_and_deleted() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let uploaded = harness
        .send(
            Method::PUT,
            "/api/ipsets/geoip/pl.cidr",
            b"192.0.2.0/24\n2001:db8::/32\n".to_vec(),
            &call,
        )
        .await;
    assert_eq!(uploaded.status, StatusCode::OK, "{:?}", uploaded.body);
    let sets = uploaded.json();
    assert_eq!(sets[0]["name"], "PL");
    assert_eq!(sets[0]["ipv4_prefixes"], 1);
    assert_eq!(sets[0]["ipv6_prefixes"], 1);
    assert_eq!(sets[0]["xdp"], false);

    let country = {
        let snapshot = harness.ip_sets.load();
        snapshot
            .lookup("192.0.2.1".parse().expect("ip"))
            .country()
            .map(str::to_owned)
    };
    assert_eq!(country.as_deref(), Some("PL"));

    let deleted = harness
        .send(
            Method::DELETE,
            "/api/ipsets/geoip/pl.cidr",
            Vec::new(),
            &call,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::OK);
    assert!(deleted.json().as_array().expect("sets").is_empty());
}

#[tokio::test]
async fn a_bad_upload_never_replaces_a_good_list() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    harness
        .send(
            Method::PUT,
            "/api/ipsets/malicious/drop.cidr",
            b"192.0.2.0/24\n".to_vec(),
            &call,
        )
        .await;

    for (path, body, status) in [
        (
            "/api/ipsets/malicious/drop.cidr",
            b"<html>503</html>\n".to_vec(),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "/api/ipsets/malicious/..%2F..%2Fconfig.json",
            b"x".to_vec(),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "/api/ipsets/malicious/evil.exe",
            b"192.0.2.0/24\n".to_vec(),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "/api/ipsets/malicious/empty.csv",
            b"dest_ip,dest_port\nnot-an-address-1,80\n".to_vec(),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "/api/ipsets/template/x.cidr",
            b"192.0.2.0/24\n".to_vec(),
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/ipsets/nope/x.cidr",
            b"192.0.2.0/24\n".to_vec(),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let reply = harness.send(Method::PUT, path, body, &call).await;
        assert_eq!(reply.status, status, "{path}");
    }

    assert_eq!(
        fs::read_to_string(harness.layout.ipsets_malicious_dir().join("drop.cidr")).expect("read"),
        "192.0.2.0/24\n"
    );
    assert!(harness.layout.config_file().exists());
    assert!(
        !harness
            .layout
            .ipsets_malicious_dir()
            .join("empty.cidr")
            .exists()
    );

    let reply = harness
        .send(
            Method::PUT,
            "/api/ipsets/malicious/proxies.csv",
            b"dest_ip,dest_port\n198.51.100.7,8080\n\"2001:db8::1\",443\n".to_vec(),
            &call,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let stored = fs::read_to_string(harness.layout.ipsets_malicious_dir().join("proxies.cidr"))
        .expect("normalized file");
    assert!(
        stored.ends_with("198.51.100.7/32\n2001:db8::1/128\n"),
        "{stored}"
    );
    assert!(
        !harness
            .layout
            .ipsets_malicious_dir()
            .join("proxies.csv")
            .exists()
    );
}

#[tokio::test]
async fn a_name_differing_only_in_case_cannot_break_the_next_reload() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    harness
        .send(
            Method::PUT,
            "/api/ipsets/geoip/PL.cidr",
            b"192.0.2.0/24\n".to_vec(),
            &call,
        )
        .await;

    let reply = harness
        .send(
            Method::PUT,
            "/api/ipsets/geoip/pl.cidr",
            b"198.51.100.0/24\n".to_vec(),
            &call,
        )
        .await;

    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert!(harness.ip_sets.reload().await.is_ok());
}

#[tokio::test]
async fn sets_can_be_marked_for_xdp_and_that_follows_them_out() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let uploaded = harness
        .send(
            Method::PUT,
            "/api/ipsets/geoip/cn.cidr?xdp=true",
            b"192.0.2.0/24\n".to_vec(),
            &call,
        )
        .await;
    assert_eq!(uploaded.json()[0]["xdp"], true);
    assert_eq!(harness.engine.load().xdp.xdp_geoblock_sets, ["CN"]);

    let off = harness
        .post_json(
            Method::PUT,
            "/api/ipsets/geoip/cn.cidr/xdp",
            &json!({ "enabled": false }),
            &call,
        )
        .await;
    assert_eq!(off.json()[0]["xdp"], false);
    assert!(harness.engine.load().xdp.xdp_geoblock_sets.is_empty());

    harness
        .post_json(
            Method::PUT,
            "/api/ipsets/geoip/cn.cidr/xdp",
            &json!({ "enabled": true }),
            &call,
        )
        .await;
    harness
        .send(
            Method::DELETE,
            "/api/ipsets/geoip/cn.cidr",
            Vec::new(),
            &call,
        )
        .await;
    assert!(harness.engine.load().xdp.xdp_geoblock_sets.is_empty());
}

#[tokio::test]
async fn asn_sets_go_to_xdp_as_drops_or_passes_and_the_job_owns_its_files() {
    let harness = start(|config| {
        config.feeds = serde_json::from_value(json!({ "asns": {
            "numbers": ["AS64511"], "schedule": "manual",
        } }))
        .expect("feeds");
        config.domains = Vec::new();
    })
    .await;
    let call = harness.login().await;

    let uploaded = harness
        .send(
            Method::PUT,
            "/api/ipsets/asn/as64500.cidr?xdp=true",
            b"45.60.0.0/16\n".to_vec(),
            &call,
        )
        .await;
    assert_eq!(uploaded.status, StatusCode::OK, "{:?}", uploaded.body);
    let set = &uploaded.json()[0];
    assert_eq!(
        (set["category"].as_str(), set["name"].as_str()),
        (Some("asn"), Some("AS64500"))
    );
    assert_eq!(
        (set["xdp"].as_bool(), set["xdp_pass"].as_bool()),
        (Some(true), Some(false))
    );
    assert_eq!(harness.engine.load().xdp.xdp_asn_sets, ["AS64500"]);

    let pass = harness
        .post_json(
            Method::PUT,
            "/api/ipsets/asn/as64500.cidr/xdp",
            &json!({ "enabled": true, "pass": true }),
            &call,
        )
        .await;
    assert_eq!(pass.json()[0]["xdp_pass"], true);
    assert_eq!(harness.engine.load().xdp.xdp_asn_pass_sets, ["AS64500"]);
    assert!(
        harness.engine.load().xdp.xdp_asn_sets.is_empty(),
        "a set has one action"
    );
    let refused = harness
        .post_json(
            Method::PUT,
            "/api/ipsets/uptime/x.cidr/xdp",
            &json!({ "enabled": true, "pass": true }),
            &call,
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);

    let view = harness.get("/api/asns", &call).await.json();
    assert_eq!(view["used"]["AS64500"]["xdp"], false);
    assert_eq!(view["used"]["AS64500"]["xdp_pass"], true);
    let listed = view["nodes"][0]["report"]["asns"]
        .as_array()
        .expect("asns")
        .iter()
        .map(|asn| {
            (
                asn["name"].as_str().unwrap_or_default().to_owned(),
                asn["configured"].as_bool(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        listed,
        [
            ("AS64500".to_owned(), Some(false)),
            ("AS64511".to_owned(), Some(true))
        ]
    );

    harness
        .send(
            Method::DELETE,
            "/api/ipsets/asn/as64500.cidr",
            Vec::new(),
            &call,
        )
        .await;
    let xdp = harness.engine.load().xdp.clone();
    assert!(xdp.xdp_asn_sets.is_empty() && xdp.xdp_asn_pass_sets.is_empty());

    let owned = harness
        .send(
            Method::PUT,
            "/api/ipsets/asn/AS64511.cidr",
            b"45.61.0.0/16\n".to_vec(),
            &call,
        )
        .await;
    assert_eq!(owned.status, StatusCode::CONFLICT);
    assert!(owned.error().contains("feeds.asns"), "{}", owned.error());

    let added = harness
        .post_json(
            Method::POST,
            "/api/asns",
            &json!({ "number": "64512", "group": "group:Pay" }),
            &call,
        )
        .await;
    assert_eq!(added.status, StatusCode::OK, "{:?}", added.body);
    harness
        .post_json(
            Method::POST,
            "/api/asns",
            &json!({ "number": "as64511" }),
            &call,
        )
        .await;
    let asns = harness.engine.load().feeds.asns.clone().expect("asns");
    assert_eq!(asns.numbers, ["AS64511"], "added once");
    assert_eq!(asns.groups["pay"], ["AS64512"]);
    let bad = harness
        .post_json(
            Method::POST,
            "/api/asns",
            &json!({ "number": "AS0" }),
            &call,
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    activity_has(&harness, &call, |entry| {
        entry["summary"] == "Added AS64512 to the ASN group pay"
    })
    .await;

    let unreadable = harness
        .send(Method::GET, "/api/asns/lookup?ip=nope", Vec::new(), &call)
        .await;
    assert_eq!(unreadable.status, StatusCode::UNPROCESSABLE_ENTITY);
    let unreachable = harness
        .send(
            Method::GET,
            "/api/asns/lookup?ip=45.60.1.1",
            Vec::new(),
            &call,
        )
        .await;
    assert_eq!(unreachable.status, StatusCode::BAD_GATEWAY);

    let mut domain = new_domain("asn.example");
    domain["domain"]["waf"] =
        json!({ "asn_rules": { "group:pay": "drop", "AS64511": "challenge" } });
    let created = harness
        .post_json(Method::POST, "/api/domains", &domain, &call)
        .await;
    assert_eq!(created.status, StatusCode::OK, "{:?}", created.body);
    let used = harness.get("/api/asns", &call).await.json()["used"].clone();
    assert_eq!(used["group-pay"]["rules"], true);
    assert_eq!(used["AS64511"]["rules"], true);
    domain["domain"]["domain"] = json!("asn2.example");
    domain["domain"]["waf"] = json!({ "asn_rules": { "Amazon": "drop" } });
    let refused = harness
        .post_json(Method::POST, "/api/domains", &domain, &call)
        .await;
    assert_ne!(refused.status, StatusCode::OK);
}

#[tokio::test]
async fn uptime_sets_never_go_to_xdp() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let uploaded = harness
        .send(
            Method::PUT,
            "/api/ipsets/uptime/monitors.cidr",
            b"192.0.2.0/24\n".to_vec(),
            &call,
        )
        .await;
    assert_eq!(uploaded.json()[0]["xdp"], Value::Null);

    let reply = harness
        .post_json(
            Method::PUT,
            "/api/ipsets/uptime/monitors.cidr/xdp",
            &json!({ "enabled": true }),
            &call,
        )
        .await;

    assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn templates_can_be_read_and_written_inside_their_directory_only() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let seeded = harness.get("/api/templates/403.html", &call).await;
    assert_eq!(seeded.status, StatusCode::OK);
    assert!(
        seeded.json()["html"]
            .as_str()
            .expect("html")
            .contains("403")
    );

    let written = harness
        .send(
            Method::PUT,
            "/api/templates/site/403.html",
            b"<p>blocked</p>".to_vec(),
            &call,
        )
        .await;
    assert_eq!(written.status, StatusCode::OK, "{:?}", written.body);
    let read = harness.get("/api/templates/site/403.html", &call).await;
    assert_eq!(read.json()["html"], "<p>blocked</p>");

    for path in [
        "/api/templates/../../config.json",
        "/api/templates/..%2F..%2Fconfig.json",
        "/api/templates/%2e%2e/%2e%2e/config.json",
    ] {
        assert_ne!(
            harness.get(path, &call).await.status,
            StatusCode::OK,
            "{path}"
        );
    }
    let escaped = harness
        .send(
            Method::PUT,
            "/api/templates/../evil.html",
            b"x".to_vec(),
            &call,
        )
        .await;
    assert_ne!(escaped.status, StatusCode::OK);
    assert!(!harness.tmp.path().join("templates/evil.html").exists());
}

fn banned(harness: &Harness, ip: &str, preset: BanPreset) {
    harness.bans.ban(BanRequest {
        ip: ip.parse().expect("ip"),
        duration: Duration::from_secs(3600),
        preset,
    });
}

#[tokio::test]
async fn bans_can_be_listed_lifted_and_flushed() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    banned(&harness, "192.0.2.1", BanPreset::DitchDdos);
    banned(&harness, "192.0.2.2", BanPreset::RateLimit);
    banned(&harness, "192.0.2.3", BanPreset::RateLimit);

    let listed = harness.get("/api/bans", &call).await.json();
    assert_eq!(listed[0]["node"], "edge-1");
    assert_eq!(listed[0]["list"]["total"], 3);
    assert_eq!(listed[0]["list"]["enforced"], false);

    let unbanned = harness
        .send(Method::DELETE, "/api/bans/192.0.2.1", Vec::new(), &call)
        .await;
    assert_eq!(unbanned.json()["removed"], true);

    let flushed = harness
        .send(Method::DELETE, "/api/presets/ratelimit", Vec::new(), &call)
        .await;
    assert_eq!(flushed.json()["removed"], 2);
    assert_eq!(
        harness.get("/api/bans", &call).await.json()[0]["list"]["total"],
        0
    );

    let bad_ip = harness
        .send(Method::DELETE, "/api/bans/not-an-ip", Vec::new(), &call)
        .await;
    assert_eq!(bad_ip.status, StatusCode::BAD_REQUEST);
    let bad_preset = harness
        .send(Method::DELETE, "/api/presets/nope", Vec::new(), &call)
        .await;
    assert_eq!(bad_preset.status, StatusCode::NOT_FOUND);
}

async fn add_ban(harness: &Harness, call: &Call, ban: Value) -> Reply {
    harness
        .post_json(Method::POST, "/api/bans", &ban, call)
        .await
}

#[tokio::test]
async fn manual_bans_are_added_listed_changed_and_removed() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let added = add_ban(
        &harness,
        &call,
        json!({ "target": "198.51.100.9/24", "duration_secs": 3600, "note": "abuse report 42",
                "scope": ["edge-1"] }),
    )
    .await;
    assert_eq!(added.status, StatusCode::OK, "{:?}", added.body);
    let added = added.json();
    assert_eq!(added["target"], "198.51.100.0/24");
    assert_eq!(added["note"], "abuse report 42");
    assert_eq!(added["scope"], json!(["edge-1"]));
    assert!(
        added["remaining_secs"]
            .as_u64()
            .is_some_and(|left| left > 3590)
    );

    let file = harness.layout.bans_file();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&file).expect("bans.json").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(
        fs::read_to_string(&file)
            .expect("read")
            .contains("abuse report 42")
    );
    assert_eq!(harness.manual.snapshot().len(), 1);

    let again = add_ban(&harness, &call, json!({ "target": "198.51.100.0/24" })).await;
    assert_eq!(again.status, StatusCode::CONFLICT);

    let encoded = harness
        .post_json(
            Method::PATCH,
            "/api/bans/198.51.100.0%2F24",
            &json!({ "duration_secs": 0 }),
            &call,
        )
        .await;
    assert_eq!(encoded.status, StatusCode::OK, "{:?}", encoded.body);
    assert_eq!(encoded.json()["expires_at"], Value::Null);
    let split = harness
        .post_json(
            Method::PATCH,
            "/api/bans/198.51.100.0/24",
            &json!({ "note": "kept" }),
            &call,
        )
        .await;
    assert_eq!(split.json()["note"], "kept");
    assert_eq!(
        split.json()["expires_at"],
        Value::Null,
        "the note alone keeps the expiry"
    );

    let address = add_ban(&harness, &call, json!({ "target": "192.0.2.50" })).await;
    assert_eq!(address.status, StatusCode::OK);
    let listed = harness.get("/api/bans/manual", &call).await.json();
    assert_eq!(listed["bans"].as_array().map(Vec::len), Some(2));

    let removed = harness
        .send(
            Method::DELETE,
            "/api/bans/198.51.100.0/24",
            Vec::new(),
            &call,
        )
        .await;
    assert_eq!(removed.json(), json!({ "removed": true, "listed": true }));
    let gone = harness
        .send(
            Method::DELETE,
            "/api/bans/198.51.100.0/24",
            Vec::new(),
            &call,
        )
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    let lifted = harness
        .send(Method::DELETE, "/api/bans/192.0.2.50", Vec::new(), &call)
        .await
        .json();
    assert_eq!(
        (lifted["removed"].clone(), lifted["listed"].clone()),
        (json!(true), json!(true))
    );
    assert!(harness.manual.snapshot().is_empty());
}

#[tokio::test]
async fn protected_addresses_need_force_and_broad_subnets_are_never_blocked() {
    let harness = start(|config| {
        config.listeners.trusted_proxies = vec!["203.0.113.0/24".to_string()];
    })
    .await;
    let call = harness.login().await;

    for (target, reason) in [
        ("127.0.0.1", "loopback"),
        ("203.0.113.9", "trusted proxy"),
        ("203.0.0.0/16", "trusted proxy"),
    ] {
        let refused = add_ban(&harness, &call, json!({ "target": target })).await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{target}");
        assert!(
            refused.error().contains(reason),
            "{target}: {}",
            refused.error()
        );
        assert!(refused.error().contains("force"), "{target}");
    }
    let forced = add_ban(
        &harness,
        &call,
        json!({ "target": "203.0.113.9", "force": true }),
    )
    .await;
    assert_eq!(forced.status, StatusCode::OK, "{:?}", forced.body);

    for broad in ["10.0.0.0/7", "2001::/11"] {
        let refused = add_ban(&harness, &call, json!({ "target": broad, "force": true })).await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{broad}");
        assert!(refused.error().contains("too broad"), "{broad}");
    }

    for (body, status) in [
        (
            json!({ "target": "192.0.2.1", "note": "x".repeat(513) }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "target": "192.0.2.1", "forse": true }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "target": "192.0.2.1", "scope": "some" }),
            StatusCode::BAD_REQUEST,
        ),
        (json!({ "target": "192.0.2.1/33" }), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            add_ban(&harness, &call, body.clone()).await.status,
            status,
            "{body}"
        );
    }
    assert_eq!(harness.manual.snapshot().len(), 1);
}

#[tokio::test]
async fn flushing_manual_bans_empties_the_list_and_lifts_cli_bans() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    for target in ["192.0.2.60", "198.51.100.0/24"] {
        assert_eq!(
            add_ban(&harness, &call, json!({ "target": target }))
                .await
                .status,
            StatusCode::OK
        );
    }
    banned(&harness, "192.0.2.61", BanPreset::Manual);
    banned(&harness, "192.0.2.62", BanPreset::RateLimit);

    let flushed = harness
        .send(Method::DELETE, "/api/presets/manual", Vec::new(), &call)
        .await
        .json();

    assert_eq!(flushed["listed"], 2);
    assert_eq!(flushed["removed"], 1);
    assert!(harness.manual.snapshot().is_empty());
    assert_eq!(
        harness.get("/api/bans", &call).await.json()[0]["list"]["total"],
        1
    );
}

#[tokio::test]
async fn statistics_settings_apply_and_need_a_database_to_turn_on() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let settings = |mode: &str, url: Option<&str>| {
        json!({
            "mode": mode,
            "overall_retention_hours": 48,
            "full_retention_hours": 12,
            "postgres_url": url,
        })
    };

    let refused = harness
        .post_json(
            Method::PUT,
            "/api/settings/telemetry",
            &settings("full", None),
            &call,
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);

    let saved = harness
        .post_json(
            Method::PUT,
            "/api/settings/telemetry",
            &settings("overall", Some("postgres://u:p@127.0.0.1/x")),
            &call,
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);
    assert_eq!(saved.json()["telemetry"]["database_configured"], true);
    assert!(!String::from_utf8_lossy(&saved.body).contains("u:p@"));

    let config = harness.engine.load();
    assert_eq!(config.telemetry.overall_retention_hours, 48);
    assert_eq!(config.telemetry.full_retention_hours, 12);

    let kept = harness
        .post_json(
            Method::PUT,
            "/api/settings/telemetry",
            &settings("full", Some("  ")),
            &call,
        )
        .await;
    assert_eq!(kept.status, StatusCode::OK);
    assert_eq!(
        harness.engine.load().telemetry.postgres_url.as_deref(),
        Some("postgres://u:p@127.0.0.1/x")
    );
}

#[tokio::test]
async fn bans_name_who_made_them_and_manual_ones_keep_their_author() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    harness.bans.ban_for_rule(
        BanRequest {
            ip: "192.0.2.7".parse().expect("ip"),
            duration: Duration::from_secs(600),
            preset: BanPreset::DitchDdos,
        },
        "path-3",
    );
    banned(&harness, "192.0.2.8", BanPreset::RateLimit);

    let listed = harness.get("/api/bans", &call).await.json();
    let creator = |ip: &str| {
        listed[0]["list"]["bans"]
            .as_array()
            .expect("bans")
            .iter()
            .find(|ban| ban["ip"] == ip)
            .map(|ban| ban["creator"].clone())
            .expect("listed")
    };
    assert_eq!(
        creator("192.0.2.7"),
        json!({ "kind": "rule", "rule": "path-3" })
    );
    assert_eq!(creator("192.0.2.8"), json!({ "kind": "l7" }));

    let added = add_ban(&harness, &call, json!({ "target": "198.51.100.4" })).await;
    assert_eq!(added.json()["created_by"], "admin");
    let manual = harness.get("/api/bans/manual", &call).await.json();
    assert_eq!(manual["nodes"], json!(["edge-1"]));
    assert_eq!(manual["bans"][0]["created_by"], "admin");
}

#[tokio::test]
async fn a_manual_ban_can_move_to_other_nodes() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    add_ban(
        &harness,
        &call,
        json!({ "target": "198.51.100.4", "duration_secs": 60 }),
    )
    .await;

    let moved = harness
        .post_json(
            Method::PATCH,
            "/api/bans/198.51.100.4",
            &json!({ "scope": ["edge-2"] }),
            &call,
        )
        .await;

    assert_eq!(moved.status, StatusCode::OK, "{:?}", moved.body);
    assert_eq!(moved.json()["scope"], json!(["edge-2"]));
    assert!(
        moved.json()["remaining_secs"]
            .as_u64()
            .is_some_and(|left| left <= 60),
        "the expiry stays"
    );
    let empty = harness
        .post_json(
            Method::PATCH,
            "/api/bans/198.51.100.4",
            &json!({ "scope": [] }),
            &call,
        )
        .await;
    assert_eq!(empty.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn xdp_limits_are_validated_saved_and_handed_back() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let status = harness.get("/api/xdp", &call).await.json();
    assert_eq!(status["limits"], Value::Null);
    assert_eq!(status["defaults"]["syn_pps"], 200);
    assert_eq!(status["nodes"][0]["node"], "edge-1");
    assert_eq!(status["nodes"][0]["status"]["loaded"], false);
    assert_eq!(status["nodes"][0]["status"]["limits_managed"], false);

    let mut limits = status["defaults"].clone();
    limits["syn_pps"] = json!(500);
    limits["syn_burst"] = json!(100);
    let refused = harness
        .post_json(
            Method::PUT,
            "/api/xdp/limits",
            &json!({ "limits": limits }),
            &call,
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(refused.error().contains("syn_burst"), "{}", refused.error());
    assert_eq!(harness.engine.load().xdp.limits, None);

    limits["syn_burst"] = json!(1000);
    limits["amp_ports"] = json!([53, 123]);
    let saved = harness
        .post_json(
            Method::PUT,
            "/api/xdp/limits",
            &json!({ "limits": limits }),
            &call,
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);
    assert_eq!(saved.json()["limits"]["syn_pps"], 500);
    assert_eq!(saved.json()["nodes"][0]["status"]["limits_managed"], true);
    let stored: Value =
        serde_json::from_str(&fs::read_to_string(harness.layout.config_file()).expect("config"))
            .expect("json");
    assert_eq!(stored["xdp"]["limits"]["amp_ports"], json!([53, 123]));

    let typo = harness
        .post_json(
            Method::PUT,
            "/api/xdp/limits",
            &json!({ "limits": { "syn_ppps": 1 } }),
            &call,
        )
        .await;
    assert_eq!(typo.status, StatusCode::BAD_REQUEST);

    let handed_back = harness
        .post_json(
            Method::PUT,
            "/api/xdp/limits",
            &json!({ "limits": null }),
            &call,
        )
        .await;
    assert_eq!(handed_back.status, StatusCode::OK);
    assert_eq!(harness.engine.load().xdp.limits, None);
}

#[tokio::test]
async fn a_node_override_stays_on_the_node_and_out_of_what_is_pushed() {
    let harness = start(|config| {
        config.xdp.limits = Some(ditchddos_l7::config::XdpLimitsConfig::default());
    })
    .await;
    let call = harness.login().await;

    let saved = harness
        .post_json(
            Method::PUT,
            "/api/xdp/node-limits",
            &json!({ "node": "edge-1", "limits": { "v4_prefix": 24 } }),
            &call,
        )
        .await;

    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);
    assert_eq!(
        saved.json()["nodes"][0]["status"]["node_limits"],
        json!({ "v4_prefix": 24 })
    );
    let config = harness.engine.load();
    assert_eq!(config.xdp.effective_limits().expect("limits").v4_prefix, 24);
    let pushed = ditchddos_l7::cluster::shared_config(&config);
    assert_eq!(pushed.xdp.node_limits, None);
    assert!(pushed.xdp.limits.is_some());

    let cleared = harness
        .post_json(
            Method::PUT,
            "/api/xdp/node-limits",
            &json!({ "node": "edge-1", "limits": {} }),
            &call,
        )
        .await;
    assert_eq!(cleared.status, StatusCode::OK);
    assert_eq!(harness.engine.load().xdp.node_limits, None, "empty is none");

    let unknown = harness
        .post_json(
            Method::PUT,
            "/api/xdp/node-limits",
            &json!({ "node": "https://nowhere:9443", "limits": null }),
            &call,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn drop_history_starts_empty_with_its_bucket_size() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let hour = harness.get("/api/xdp/drops?hours=1", &call).await.json();
    let week = harness.get("/api/xdp/drops?hours=168", &call).await.json();

    assert_eq!(hour["bucket_secs"], 10);
    assert_eq!(week["bucket_secs"], 300);
    assert_eq!(hour["packets"], 0);
    let overview = harness.get("/api/overview?hours=1", &call).await.json();
    assert_eq!(overview["xdp"]["drops"]["bucket_secs"], 10);
}

#[tokio::test]
async fn ip_sets_say_whether_their_preset_is_on() {
    let harness = start(|config| config.xdp.preset_geoblock = false).await;
    let call = harness.login().await;
    harness
        .send(
            Method::PUT,
            "/api/ipsets/geoip/PL.cidr?xdp=true",
            b"192.0.2.0/24\n".to_vec(),
            &call,
        )
        .await;

    let sets = harness.get("/api/ipsets", &call).await.json();

    assert_eq!(sets[0]["xdp"], true);
    assert_eq!(sets[0]["preset_enabled"], false);
}

#[tokio::test]
async fn presets_can_be_switched() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let mut settings = harness.get("/api/settings", &call).await.json()["xdp"].clone();
    settings["preset_geoblock"] = json!(true);
    settings["preset_anti_amp"] = json!(false);

    let reply = harness
        .post_json(Method::PUT, "/api/settings/xdp", &settings, &call)
        .await;

    assert_eq!(reply.status, StatusCode::OK);
    let config = harness.engine.load();
    assert!(config.xdp.preset_geoblock);
    assert!(!config.xdp.preset_anti_amp);
}

#[tokio::test]
async fn the_overview_works_without_a_database_and_says_so() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    banned(&harness, "192.0.2.1", BanPreset::RateLimit);

    let overview = harness.get("/api/overview?hours=6", &call).await.json();

    assert_eq!(overview["hours"], 6);
    assert_eq!(overview["telemetry"]["store"]["state"], "none");
    assert_eq!(overview["summary"], Value::Null);
    assert_eq!(overview["xdp"]["banned"], 1);
    assert_eq!(overview["xdp"]["enforced"], false);
    assert_eq!(overview["local_node"], "edge-1");
}

#[tokio::test]
async fn an_unreachable_database_is_reported_and_breaks_nothing_else() {
    let harness = start(|config| {
        config.telemetry.postgres_url = Some("postgres://u:hidden@127.0.0.1:1/x".to_string());
    })
    .await;
    let call = harness.login().await;

    let reply = harness.get("/api/overview", &call).await;

    assert_eq!(reply.status, StatusCode::OK);
    let overview = reply.json();
    assert_eq!(overview["telemetry"]["store"]["state"], "unreachable");
    assert!(!String::from_utf8_lossy(&reply.body).contains("hidden"));

    let logs = harness.get("/api/logs", &call).await;
    assert_eq!(logs.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn log_filters_reject_what_is_not_an_address() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let reply = harness.get("/api/logs?ip=not-an-ip", &call).await;

    assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn config_edits_made_at_once_all_survive() {
    let harness = Arc::new(start(|_| {}).await);
    let call = harness.login().await;

    let edits = (0..32).map(|index| {
        let (harness, call) = (Arc::clone(&harness), call.clone());
        tokio::spawn(async move {
            let name = format!("site{index}.example.com");
            let reply = harness
                .post_json(Method::POST, "/api/domains", &new_domain(&name), &call)
                .await;
            assert_eq!(reply.status, StatusCode::OK);
        })
    });
    for edit in edits.collect::<Vec<_>>() {
        edit.await.expect("edit");
    }

    assert_eq!(harness.engine.load().domains.len(), 32);
}

async fn start_with_bind(panel: PanelConfig, bind: &str) -> Result<PanelServer, PanelError> {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let mut config = DitchConfig {
        panel,
        allow_private_outbound: true,
        ..DitchConfig::default()
    };
    config.listeners.panel_bind = bind.to_string();
    ConfigEngine::write_file(layout.config_file(), &config).expect("write");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");

    PanelServer::start(PanelContext {
        threats: ditchddos_l7::threats::ThreatStore::load(layout.threats_file()),
        manager: ClusterManager::new(engine.clone(), layout.clone()),
        engine,
        layout,
        ip_sets,
        mode: OperatingMode::PanelOnly,
        local: None,
        manual_bans: ManualBans::in_memory(),
        certificates: Default::default(),
        feeds: None,
        under_attack: Default::default(),
    })
    .await
}

#[tokio::test]
async fn unusable_panel_settings_stop_it_from_starting() {
    assert!(matches!(
        start_with_bind(PanelConfig::default(), "nonsense").await,
        Err(PanelError::InvalidBindAddress { .. })
    ));

    let panel = PanelConfig {
        tls: Some(PanelTlsConfig::Custom(CertPairConfig {
            cert_path: "missing.pem".into(),
            key_path: "missing.key".into(),
        })),
        ..PanelConfig::default()
    };
    assert!(matches!(
        start_with_bind(panel, "127.0.0.1:0").await,
        Err(PanelError::Tls(_))
    ));
}

#[tokio::test]
async fn a_panel_with_a_certificate_starts() {
    let tmp = TempDir::new().expect("tempdir");
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let (cert, key) = (tmp.path().join("panel.pem"), tmp.path().join("panel.key"));
    fs::write(&cert, certified.cert.pem()).expect("cert");
    fs::write(&key, certified.signing_key.serialize_pem()).expect("key");

    let server = start_with_bind(
        PanelConfig {
            tls: Some(PanelTlsConfig::Custom(CertPairConfig {
                cert_path: cert,
                key_path: key,
            })),
            ..PanelConfig::default()
        },
        "127.0.0.1:0",
    )
    .await
    .expect("start");

    server.shutdown().await;
}

#[tokio::test]
async fn stopping_the_panel_closes_its_port() {
    let harness = start(|_| {}).await;
    let addr = harness.addr;

    harness.shutdown().await;

    assert!(TcpStream::connect(addr).await.is_err());
}

#[tokio::test]
async fn certificates_report_their_renewal_state_and_renew_on_request() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    with_domain(&harness, &call, "a.example.com").await;

    let listed = harness.get("/api/certificates", &call).await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    let nodes = listed.json();
    assert_eq!(nodes[0]["node"], "edge-1");
    let fresh = &nodes[0]["certificates"][0];
    assert_eq!(fresh["domain"], "a.example.com");
    assert_eq!(fresh["auto_renew"], true);
    assert_eq!(fresh["renew_before_days"], 7);
    assert_eq!(fresh["expires_at"], Value::Null);
    assert_eq!(fresh["consecutive_failures"], 0);

    let renew = "/api/domains/A.example.com/certificate/renew";
    let renewed = harness
        .post_json(Method::POST, renew, &json!({}), &call)
        .await;
    assert_eq!(renewed.status, StatusCode::OK, "{:?}", renewed.body);
    let outcome = &renewed.json()[0];
    assert_eq!(outcome["node"], "edge-1");
    assert_eq!(outcome["status"], Value::Null);
    assert!(
        outcome["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty())
    );

    let failed = harness.get("/api/certificates", &call).await.json();
    let failed = &failed[0]["certificates"][0];
    assert_eq!(failed["consecutive_failures"], 1);
    assert!(failed["last_error"].is_string());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let next = failed["next_attempt"].as_u64().expect("next attempt");
    assert!(
        next.abs_diff(now + 3600) < 120,
        "retried in an hour: {next}"
    );

    let certified =
        rcgen::generate_simple_self_signed(vec!["a.example.com".to_string()]).expect("cert");
    let uploaded = harness
        .post_json(
            Method::PUT,
            "/api/domains/a.example.com/certificate",
            &json!({
                "certificate_pem": certified.cert.pem(),
                "private_key_pem": certified.signing_key.serialize_pem(),
            }),
            &call,
        )
        .await;
    assert_eq!(uploaded.status, StatusCode::OK);
    let custom = harness
        .post_json(Method::POST, renew, &json!({}), &call)
        .await;
    assert_eq!(custom.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        custom.error().contains("custom certificate"),
        "{}",
        custom.error()
    );

    let unknown = harness
        .post_json(
            Method::POST,
            "/api/domains/b.example.com/certificate/renew",
            &json!({}),
            &call,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    harness.shutdown().await;
}

async fn activity_has(harness: &Harness, call: &Call, wanted: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..200 {
        let entries = harness.get("/api/activity", call).await.json()["entries"].clone();
        if let Some(entry) = entries
            .as_array()
            .into_iter()
            .flatten()
            .find(|entry| wanted(entry))
        {
            return entry.clone();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let entries = harness.get("/api/activity", call).await;
    panic!(
        "no matching activity entry in {}: {}",
        entries.status,
        String::from_utf8_lossy(&entries.body)
    );
}

#[tokio::test]
async fn new_routes_need_a_session_too() {
    let harness = start(|_| {}).await;
    for (method, path) in [
        (Method::GET, "/api/upstreams"),
        (Method::POST, "/api/edge/check"),
        (Method::PUT, "/api/settings/ja4"),
        (Method::GET, "/api/settings/node"),
        (Method::PUT, "/api/settings/listeners"),
        (Method::PUT, "/api/settings/cluster"),
        (Method::POST, "/api/settings/cluster/rotate-key"),
        (Method::GET, "/api/tls"),
        (Method::PUT, "/api/domains/a.example/tls"),
        (Method::GET, "/api/account/sessions"),
        (Method::POST, "/api/account/sessions/end-all"),
        (Method::GET, "/api/activity"),
        (Method::GET, "/api/backup/config"),
        (Method::GET, "/api/backup/archive"),
        (Method::POST, "/api/backup/preview"),
        (Method::POST, "/api/backup/apply"),
        (Method::GET, "/api/under-attack"),
        (Method::POST, "/api/under-attack"),
        (Method::POST, "/api/domains/a.example/under-attack"),
        (Method::PUT, "/api/under-attack/settings"),
        (Method::GET, "/api/defense"),
        (Method::POST, "/api/defense/upstream"),
        (Method::PUT, "/api/defense/settings"),
        (Method::POST, "/api/feeds/schedule-preview"),
    ] {
        let reply = harness
            .send(method.clone(), path, Vec::new(), &Call::default())
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
}

#[tokio::test]
async fn the_edge_check_reports_every_error_and_previews_a_preflight() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let mut domain = new_domain("api.example.com")["domain"].clone();
    domain["cors"] = json!({ "mode": "edge", "allowed_origins": ["https://app.example.com"] });
    domain["headers"] = json!({ "response": [
        { "op": "set", "name": "X-A", "value": "{nope}" },
        { "op": "set", "name": "X-B", "value": "{ray_id}" },
    ]});

    let report = harness
        .post_json(
            Method::POST,
            "/api/edge/check",
            &json!({ "domain": domain, "preview": { "origin": "https://app.example.com", "method": "PUT" } }),
            &call,
        )
        .await
        .json();

    assert_eq!(report["errors"].as_array().map(Vec::len), Some(1));
    assert!(
        report["errors"][0]
            .as_str()
            .expect("error")
            .starts_with("headers.response[0]")
    );
    assert_eq!(report["preview"]["outcome"], "allowed");
    assert_eq!(report["preview"]["status"], 204);
}

#[tokio::test]
async fn ja4_lists_are_checked_and_the_shared_one_saved() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let bad = harness
        .post_json(
            Method::PUT,
            "/api/settings/ja4",
            &json!({ "fingerprints": ["curl"] }),
            &call,
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    let good = harness
        .post_json(
            Method::PUT,
            "/api/settings/ja4",
            &json!({ "fingerprints": [" T13D1516H2_8DAAF6152771_E5627EFA2AB1 "] }),
            &call,
        )
        .await;
    assert_eq!(good.status, StatusCode::OK, "{:?}", good.body);
    assert_eq!(
        harness.engine.load().ja4_tool_fingerprints,
        ["t13d1516h2_8daaf6152771_e5627efa2ab1"]
    );

    let created = with_domain(&harness, &call, "a.example").await;
    let mut domain = created["domain"].clone();
    domain["waf"]["anti_bot"]["ja4_tool_fingerprints"] = json!(["not a fingerprint"]);
    let refused = harness
        .post_json(
            Method::PUT,
            "/api/domains/a.example",
            &json!({ "domain": domain, "revision": created["revision"] }),
            &call,
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn node_settings_save_section_by_section_and_say_what_needs_a_restart() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    with_domain(&harness, &call, "a.example").await;
    let settings = harness.get("/api/settings/node", &call).await.json();
    assert_eq!(settings["node_id"], "edge-1");
    assert_eq!(settings["restart_required"], json!([]));
    assert_eq!(settings["cluster"]["api_key_set"], false);

    let cache = harness
        .post_json(
            Method::PUT,
            "/api/settings/cache",
            &json!({ "global_cache_max_bytes": 1_048_576, "gzip_min_bytes": 2048 }),
            &call,
        )
        .await;
    assert_eq!(cache.status, StatusCode::OK, "{:?}", cache.body);
    let config = harness.engine.load();
    assert_eq!(config.global_cache_max_bytes, 1_048_576);
    assert_eq!(config.domains[0].optimization.gzip_min_bytes, 2048);

    let email = harness
        .post_json(
            Method::PUT,
            "/api/settings/acme",
            &json!({ "contact_email": "nope", "staging": true, "auto_renew": false, "renew_before_days": 10 }),
            &call,
        )
        .await;
    assert_eq!(email.status, StatusCode::UNPROCESSABLE_ENTITY);
    let acme = harness
        .post_json(
            Method::PUT,
            "/api/settings/acme",
            &json!({ "contact_email": "ops@example.com", "staging": true, "auto_renew": false, "renew_before_days": 10 }),
            &call,
        )
        .await;
    assert_eq!(acme.status, StatusCode::OK);
    assert!(harness.engine.load().listeners.acme_staging);
    assert!(!harness.engine.load().acme.auto_renew);

    let mut listeners = settings["listeners"].clone();
    listeners["https_bind"] = json!("127.0.0.1:0");
    listeners["panel_bind"] = json!("127.0.0.1:1");
    listeners["max_connections_per_ip"] = json!(7);
    let saved = harness
        .post_json(Method::PUT, "/api/settings/listeners", &listeners, &call)
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);
    let saved = saved.json();
    assert_eq!(saved["listeners"]["max_connections_per_ip"], 7);
    assert_eq!(
        saved["listeners"]["panel_bind"], "127.0.0.1:0",
        "the panel section owns it"
    );
    assert_eq!(saved["restart_required"], json!(["listeners.https_bind"]));

    let short_session = harness
        .post_json(
            Method::PUT,
            "/api/settings/panel",
            &json!({ "panel_bind": "127.0.0.1:0", "host": null, "tls": null, "session_ttl_secs": 10 }),
            &call,
        )
        .await;
    assert_eq!(short_session.status, StatusCode::UNPROCESSABLE_ENTITY);

    let bad_worker = harness
        .post_json(
            Method::PUT,
            "/api/settings/cluster",
            &json!({ "worker_nodes": ["ftp://10.0.0.2"], "api_bind": "127.0.0.1:9443", "sync_interval_secs": 30, "tls": null }),
            &call,
        )
        .await;
    assert_eq!(bad_worker.status, StatusCode::UNPROCESSABLE_ENTITY);

    let token = harness
        .post_json(
            Method::PUT,
            "/api/settings/observability",
            &json!({ "metrics_enabled": false, "metrics_bind": "127.0.0.1:9100", "metrics_tls": null, "metrics_bearer_token": "short", "logging": { "format": "json" } }),
            &call,
        )
        .await;
    assert_eq!(token.status, StatusCode::UNPROCESSABLE_ENTITY);

    let generated = harness
        .send(
            Method::POST,
            "/api/settings/cluster/rotate-key",
            Vec::new(),
            &call,
        )
        .await
        .json();
    assert_eq!(generated["switched"], true);
    assert_eq!(
        harness
            .engine
            .load()
            .cluster
            .api_key
            .as_ref()
            .map(String::len),
        Some(64)
    );
    let shown = harness.get("/api/settings/node", &call).await;
    assert!(
        !String::from_utf8_lossy(&shown.body).contains(
            harness
                .engine
                .load()
                .cluster
                .api_key
                .as_deref()
                .expect("key")
        )
    );
}

#[tokio::test]
async fn certificate_policies_are_set_per_domain() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    with_domain(&harness, &call, "a.example").await;

    let overview = harness.get("/api/tls", &call).await.json();
    assert_eq!(overview["domains"][0]["source"], "acme");
    assert_eq!(overview["panel"]["mode"], "plaintext");

    let off = harness
        .post_json(
            Method::PUT,
            "/api/domains/a.example/tls",
            &json!({ "auto_renew": false }),
            &call,
        )
        .await;
    assert_eq!(off.status, StatusCode::OK, "{:?}", off.body);
    assert_eq!(off.json()["domains"][0]["auto_renew"], false);
    let sync = harness
        .post_json(
            Method::PUT,
            "/api/domains/a.example/tls",
            &json!({ "sync_to_workers": true }),
            &call,
        )
        .await;
    assert_eq!(sync.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn sessions_are_listed_and_can_be_ended_one_by_one_or_all_at_once() {
    let harness = start(|_| {}).await;
    let first = harness.login().await;
    let second = harness.login().await;

    let listed = harness.get("/api/account/sessions", &first).await.json();
    let sessions = listed["sessions"].as_array().expect("sessions").clone();
    assert_eq!(sessions.len(), 2);
    assert_eq!(
        sessions
            .iter()
            .filter(|session| session["current"] == true)
            .count(),
        1
    );
    assert_eq!(sessions[0]["address"], "127.0.0.1");
    let other = sessions
        .iter()
        .find(|session| session["current"] == false)
        .expect("other");

    let ended = harness
        .send(
            Method::DELETE,
            &format!(
                "/api/account/sessions/{}",
                other["id"].as_str().expect("id")
            ),
            Vec::new(),
            &first,
        )
        .await;
    assert_eq!(ended.status, StatusCode::OK);
    assert_eq!(
        harness.get("/api/session", &second).await.json()["signed_in"],
        false
    );

    harness
        .send(
            Method::POST,
            "/api/account/sessions/end-all",
            Vec::new(),
            &first,
        )
        .await;
    assert_eq!(
        harness.get("/api/account/sessions", &first).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn the_activity_log_records_who_changed_what_without_secrets() {
    let harness = start(|_| {}).await;
    let wrong = harness
        .post_json(
            Method::POST,
            "/api/login",
            &json!({ "username": "admin", "password": "wrong" }),
            &Call::default(),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let call = harness.login().await;
    with_domain(&harness, &call, "a.example").await;
    add_ban(
        &harness,
        &call,
        json!({ "target": "198.51.100.4", "note": "seen" }),
    )
    .await;
    harness
        .post_json(
            Method::POST,
            "/api/password",
            &json!({ "current": harness.password, "new": "an even longer password" }),
            &call,
        )
        .await;

    let failed = activity_has(
        &harness,
        &Call {
            ..harness.login_with("an even longer password").await
        },
        |entry| entry["kind"] == "sign_in_failed",
    )
    .await;
    assert_eq!(failed["actor"], "127.0.0.1");
    let call = harness.login_with("an even longer password").await;
    let domain = activity_has(&harness, &call, |entry| {
        entry["kind"] == "config"
            && entry["summary"]
                .as_str()
                .is_some_and(|summary| summary.contains("domains[a.example]"))
    })
    .await;
    assert_eq!(domain["actor"], "127.0.0.1");
    let ban = activity_has(&harness, &call, |entry| entry["kind"] == "ban").await;
    assert_eq!(ban["summary"], "Banned 198.51.100.4");
    let password = activity_has(&harness, &call, |entry| {
        entry["changes"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|change| change["path"] == "panel.password_hash")
    })
    .await;
    let hash = harness
        .engine
        .load()
        .panel
        .password_hash
        .clone()
        .expect("hash");
    assert!(!password.to_string().contains(&hash));
    assert!(!password.to_string().contains("pbkdf2"));
}

#[tokio::test]
async fn a_backup_exports_without_secrets_and_imports_with_a_preview() {
    let harness = start(|config| {
        config.cluster.api_key = Some("k".repeat(40));
    })
    .await;
    let call = harness.login().await;
    with_domain(&harness, &call, "a.example").await;
    fs::write(
        harness.layout.ipsets_geoip_dir().join("PL.cidr"),
        "192.0.2.0/24\n",
    )
    .expect("set");

    let export = harness.get("/api/backup/config", &call).await;
    assert_eq!(export.status, StatusCode::OK);
    assert!(
        export.headers[http::header::CONTENT_DISPOSITION]
            .to_str()
            .expect("header")
            .contains("ditchddos-config.json")
    );
    let text = String::from_utf8_lossy(&export.body).into_owned();
    assert!(!text.contains(&"k".repeat(40)));
    assert!(
        !text.contains(
            harness
                .engine
                .load()
                .panel
                .password_hash
                .as_deref()
                .expect("hash")
        )
    );
    assert!(text.contains("<redacted>"));

    let mut changed: Value = serde_json::from_str(&text).expect("json");
    changed["domains"][0]["mode"]["backend_url"] = json!("http://10.0.0.9:8080");
    let body = changed.to_string().into_bytes();
    let preview = harness
        .send(
            Method::POST,
            "/api/backup/preview?keep_node=true",
            body.clone(),
            &call,
        )
        .await;
    assert_eq!(preview.status, StatusCode::OK, "{:?}", preview.body);
    let preview = preview.json();
    assert_eq!(
        preview["changes"][0]["path"],
        "domains[a.example].mode.backend_url"
    );
    assert_eq!(preview["redacted_secrets_kept"], true);
    assert_eq!(
        harness.engine.load().domains[0].mode,
        ditchddos_l7::config::DomainMode::proxy("http://127.0.0.1:8080"),
        "nothing applied yet"
    );

    let applied = harness
        .send(
            Method::POST,
            "/api/backup/apply?keep_node=true",
            body,
            &call,
        )
        .await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.body);
    let config = harness.engine.load();
    assert_eq!(
        config.domains[0].mode,
        ditchddos_l7::config::DomainMode::proxy("http://10.0.0.9:8080")
    );
    assert_eq!(
        config.cluster.api_key.as_deref(),
        Some("k".repeat(40).as_str()),
        "secrets kept"
    );

    let archive = harness.get("/api/backup/archive", &call).await;
    assert_eq!(&archive.body[..2], &[0x1f, 0x8b]);
    fs::remove_file(harness.layout.ipsets_geoip_dir().join("PL.cidr")).expect("remove");
    let from_archive = harness
        .send(
            Method::POST,
            "/api/backup/preview",
            archive.body.to_vec(),
            &call,
        )
        .await
        .json();
    let files = from_archive["files"].as_array().expect("files");
    assert!(files.contains(&json!({ "kind": "geoip", "name": "PL.cidr", "status": "new" })));
    assert!(
        files
            .iter()
            .filter(|file| file["kind"] == "template")
            .all(|file| file["status"] == "same")
    );
    let restored = harness
        .send(
            Method::POST,
            "/api/backup/apply",
            archive.body.to_vec(),
            &call,
        )
        .await;
    assert_eq!(restored.status, StatusCode::OK, "{:?}", restored.body);
    assert!(harness.layout.ipsets_geoip_dir().join("PL.cidr").exists());

    let broken = harness
        .send(
            Method::POST,
            "/api/backup/preview",
            b"{\"domains\": 3}".to_vec(),
            &call,
        )
        .await;
    assert_eq!(broken.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn an_import_never_changes_the_sign_in_credentials() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let before = harness.engine.snapshot();
    let mut imported = serde_json::to_value(&*before).expect("json");
    imported["panel"]["admin_username"] = json!("intruder");
    imported["panel"]["password_hash"] = json!("pbkdf2-sha256$1$c2FsdA$aGFzaA");
    imported["panel"]["totp_secret"] = json!(null);

    let applied = harness
        .send(
            Method::POST,
            "/api/backup/apply?keep_node=false",
            serde_json::to_vec(&imported).expect("bytes"),
            &call,
        )
        .await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.body);
    let after = harness.engine.snapshot();
    assert_eq!(after.panel.admin_username, before.panel.admin_username);
    assert_eq!(after.panel.password_hash, before.panel.password_hash);
    assert_eq!(after.panel.totp_secret, before.panel.totp_secret);
}

#[tokio::test]
async fn upstream_health_lists_this_node() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let nodes = harness.get("/api/upstreams", &call).await.json();

    assert_eq!(
        nodes,
        json!([{ "node": "edge-1", "domains": [], "error": null }])
    );
}

/// Serves the same plain list to every request, for feeds to fetch.
async fn list_server(body: &'static str) -> String {
    use hyper::service::service_fn;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|_req| async move {
                    Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(Bytes::from(
                        body,
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    format!("http://{addr}/monitors.txt")
}

#[tokio::test]
async fn a_country_databases_licence_key_is_never_shown_and_survives_a_save() {
    let secret_url = "https://download.example/geo.zip?license_key=LICENCE123";
    let harness = start(move |config| {
        config.feeds = serde_json::from_value(json!({
            "sources": [{
                "name": "geo", "category": "geoip", "format": "csv", "url": secret_url,
            }],
            "countries": { "provider": "geo", "codes": ["PL"], "schedule": "manual" },
        }))
        .expect("feeds");
    })
    .await;
    let call = harness.login().await;

    let view = harness.get("/api/feeds", &call).await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    let view = view.json();
    assert!(!view.to_string().contains("LICENCE123"));
    assert_eq!(view["sources"][0]["url"], "<redacted>");

    let saved = harness
        .post_json(
            Method::PUT,
            "/api/feeds",
            &json!({ "sources": view["sources"] }),
            &call,
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);
    assert!(!saved.json().to_string().contains("LICENCE123"));

    // In a format that is no country database the URL would be shown.
    let mut plain = view["sources"][0].clone();
    plain["format"] = json!("plain");
    let refused = harness
        .post_json(
            Method::PUT,
            "/api/feeds",
            &json!({ "sources": [plain] }),
            &call,
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!refused.json().to_string().contains("LICENCE123"));
    let stored = harness.engine.snapshot();
    assert_eq!(stored.feeds.sources[0].url.as_deref(), Some(secret_url));
}

#[tokio::test]
async fn feeds_are_listed_updated_on_request_and_own_their_files() {
    let url = list_server("45.8.8.1\n45.8.8.2\n").await;
    let harness = start(move |config| {
        config.feeds = serde_json::from_value(json!({ "sources": [{
            "name": "monitors", "category": "uptime", "url": url, "allow_insecure": true,
        }] }))
        .expect("feeds");
    })
    .await;
    let call = harness.login().await;

    let view = harness.get("/api/feeds", &call).await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    let view = view.json();
    assert_eq!(view["fetch_on"], "panel");
    let presets: Vec<&str> = view["presets"]
        .as_array()
        .expect("presets")
        .iter()
        .filter_map(|preset| preset["name"].as_str())
        .collect();
    assert_eq!(
        presets,
        [
            "hetrixtools",
            "uptimerobot",
            "betterstack",
            "bitwire_inbound",
            "googlebot",
            "bingbot",
            "tor_exit",
            "open_proxies",
            "nordvpn",
            "x4b_vpn_v4",
            "x4b_vpn_v6",
            "x4b_datacenter_v4"
        ]
    );
    assert_eq!(view["nodes"][0]["node"], "edge-1");
    assert_eq!(
        view["nodes"][0]["report"]["feeds"][0]["file"],
        "uptime/monitors.cidr"
    );

    let updated = harness
        .send(
            Method::POST,
            "/api/feeds/monitors/update",
            Vec::new(),
            &call,
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.body);
    assert_eq!(
        updated.json()[0]["result"][0]["record"]["outcome"],
        "updated"
    );
    assert!(
        harness
            .ip_sets
            .load()
            .lookup("45.8.8.2".parse().expect("ip"))
            .is_uptime_monitor()
    );
    activity_has(&harness, &call, |entry| {
        entry["kind"] == "feed" && entry["summary"] == "Updated feed monitors now"
    })
    .await;

    let history = harness
        .get("/api/feeds/monitors/history", &call)
        .await
        .json();
    assert_eq!(history[0]["outcome"], "updated");
    let sets = harness.get("/api/ipsets", &call).await.json();
    assert_eq!(sets[0]["feed"], "monitors");

    for method in [Method::PUT, Method::DELETE] {
        let refused = harness
            .send(
                method.clone(),
                "/api/ipsets/uptime/Monitors.cidr",
                b"45.8.8.9\n".to_vec(),
                &call,
            )
            .await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{method}");
        assert!(
            refused.error().contains("feed monitors"),
            "{}",
            refused.error()
        );
    }

    let held = harness
        .send(
            Method::POST,
            "/api/feeds/monitors/apply-held",
            Vec::new(),
            &call,
        )
        .await;
    assert_eq!(held.status, StatusCode::CONFLICT);
    assert!(held.error().contains("no held result"), "{}", held.error());
    let unknown = harness
        .send(Method::POST, "/api/feeds/nope/update", Vec::new(), &call)
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    harness.shutdown().await;
}

#[tokio::test]
async fn countries_are_listed_imported_and_guarded_by_who_fills_them() {
    let harness = start(|config| {
        config.feeds = serde_json::from_value(json!({ "countries": {
            "provider": "upload", "codes": ["PL", "DE"], "overrides": { "DE": "ripe" },
            "schedule": "manual",
        } }))
        .expect("feeds");
        config.xdp.xdp_geoblock_sets = vec!["DE".into()];
    })
    .await;
    let call = harness.login().await;

    let renamed = harness
        .send(
            Method::PUT,
            "/api/ipsets/geoip/pl.txt",
            b"45.10.0.0-45.10.1.255\n".to_vec(),
            &call,
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{:?}", renamed.body);
    let sets = renamed.json();
    assert_eq!(sets[0]["file"], "pl.cidr");
    assert_eq!(sets[0]["ipv4_prefixes"], 1, "a range becomes its prefix");
    assert_eq!(sets[0]["in_l7"], true);

    let refused = harness
        .send(
            Method::PUT,
            "/api/ipsets/geoip/DE.cidr",
            b"45.1.1.1\n".to_vec(),
            &call,
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert!(refused.error().contains("RIPEstat"), "{}", refused.error());

    let csv =
        "45.20.0.0,45.20.255.255,DE\n45.40.0.0,45.40.255.255,FR\n45.50.0.0,45.50.255.255,ZZ\n";
    let preview = harness
        .send(
            Method::POST,
            "/api/countries/import?format=csv&layout=dbip_country_lite&dry_run=true",
            csv.as_bytes().to_vec(),
            &call,
        )
        .await;
    assert_eq!(preview.status, StatusCode::OK, "{:?}", preview.body);
    let preview = preview.json();
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["database"]["unknown_country"], 1);
    assert_eq!(preview["skipped"][0]["iso"], "DE");
    assert_eq!(preview["countries"][0]["iso"], "FR");

    let imported = harness
        .send(
            Method::POST,
            "/api/countries/import?format=csv",
            csv.as_bytes().to_vec(),
            &call,
        )
        .await;
    assert_eq!(imported.status, StatusCode::OK, "{:?}", imported.body);
    let country = harness
        .ip_sets
        .load()
        .lookup("45.40.0.1".parse().expect("ip"))
        .country()
        .map(str::to_owned);
    assert_eq!(country.as_deref(), Some("FR"));
    activity_has(&harness, &call, |entry| {
        entry["kind"] == "import" && entry["summary"] == "Imported country sets: FR"
    })
    .await;

    let view = harness.get("/api/countries", &call).await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    let view = view.json();
    assert_eq!(view["used"]["DE"]["xdp"], true);
    let report = &view["nodes"][0]["report"];
    assert_eq!(report["configured"], true);
    let listed: Vec<(&str, Value)> = report["countries"]
        .as_array()
        .expect("countries")
        .iter()
        .map(|country| {
            (
                country["iso"].as_str().unwrap_or(""),
                country["provider"].clone(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("DE", json!("ripe")),
            ("FR", Value::Null),
            ("PL", json!("upload")),
        ]
    );

    let not_ripe = harness
        .post_json(
            Method::POST,
            "/api/countries/update",
            &json!({ "codes": ["PL"] }),
            &call,
        )
        .await;
    assert_eq!(not_ripe.status, StatusCode::CONFLICT);
    assert!(
        not_ripe.error().contains("PL is filled by upload"),
        "{}",
        not_ripe.error()
    );
    let bad = harness
        .send(
            Method::POST,
            "/api/countries/import?format=zip",
            Vec::new(),
            &call,
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    let history = harness.get("/api/countries/FR/history", &call).await;
    assert_eq!(history.json()[0]["trigger"], "upload");
    harness.shutdown().await;
}

#[tokio::test]
async fn under_attack_switches_per_domain_and_for_every_domain() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    with_domain(&harness, &call, "shop.example").await;
    with_domain(&harness, &call, "blog.example").await;
    let switch = |path: &'static str, body: Value| {
        let harness = &harness;
        let call = &call;
        async move { harness.post_json(Method::POST, path, &body, call).await }
    };

    let reply = switch(
        "/api/domains/shop.example/under-attack",
        json!({ "mode": "on", "for_secs": 3600 }),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let view = reply.json();
    let shop = &view["domains"][0];
    assert_eq!(shop["domain"], "shop.example");
    assert_eq!(shop["active"]["source"], "manual");
    let until = shop["active"]["until"].as_u64().expect("until");
    assert!(until >= view["now"].as_u64().expect("now") + 3599);
    assert!(view["domains"][1]["active"].is_null());
    let saved = fs::read_to_string(harness.layout.under_attack_file()).expect("state file");
    assert!(saved.contains("shop.example"), "{saved}");

    for (path, body, status) in [
        (
            "/api/domains/nowhere.example/under-attack",
            json!({ "mode": "on" }),
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/domains/shop.example/under-attack",
            json!({ "mode": "on", "for_secs": 0 }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "/api/domains/shop.example/under-attack",
            json!({ "mode": "sideways" }),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(switch(path, body).await.status, status, "{path}");
    }

    let everywhere = switch("/api/under-attack", json!({ "mode": "on" }))
        .await
        .json();
    assert!(
        everywhere["domains"][1]["active"]["all_domains"]
            .as_bool()
            .expect("flag")
    );
    assert_eq!(everywhere["global"]["mode"], "on");

    let off = switch(
        "/api/domains/blog.example/under-attack",
        json!({ "mode": "off", "for_secs": 600 }),
    )
    .await
    .json();
    assert!(
        off["domains"][1]["active"].is_null(),
        "a domain's own setting wins"
    );
    assert!(
        off["domains"][1]["auto_suppressed"]["until"]
            .as_u64()
            .is_some()
    );

    let cleared = switch("/api/under-attack", json!({ "mode": "auto" }))
        .await
        .json();
    assert!(cleared["global"].is_null());
    assert_eq!(cleared["domains"][0]["active"]["source"], "manual");

    activity_has(&harness, &call, |entry| {
        entry["kind"] == "under_attack"
            && entry["summary"] == "Under Attack mode for shop.example: on for 1 h"
    })
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn under_attack_settings_save_with_their_l3_part_and_refuse_unknown_fields() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let view = harness
        .send(Method::GET, "/api/under-attack", Vec::new(), &call)
        .await
        .json();
    let mut settings = view["settings"].clone();
    settings["auto"] = json!(true);
    settings["rate_limit_factor"] = json!(0.25);
    settings["bypass_paths"] = json!([{ "match_type": "prefix", "pattern": "/api/" }]);
    let xdp = json!({ "synproxy": "off", "limits": { "syn_pps": 50 } });

    let saved = harness
        .post_json(
            Method::PUT,
            "/api/under-attack/settings",
            &json!({ "settings": settings, "xdp": xdp }),
            &call,
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);
    let saved = saved.json();
    assert_eq!(saved["settings"]["rate_limit_factor"], 0.25);
    assert_eq!(saved["xdp"], xdp);
    let config = harness.engine.snapshot();
    assert!(config.under_attack.auto);
    assert_eq!(
        config
            .xdp
            .under_attack
            .limits
            .as_ref()
            .expect("limits")
            .syn_pps,
        Some(50)
    );

    let mut unknown = settings.clone();
    unknown["cooldown_secs"] = json!(60);
    let mut too_lax = settings.clone();
    too_lax["rate_limit_factor"] = json!(2.0);
    for body in [
        json!({ "settings": unknown, "xdp": xdp }),
        json!({ "settings": too_lax, "xdp": xdp }),
    ] {
        let reply = harness
            .post_json(Method::PUT, "/api/under-attack/settings", &body, &call)
            .await;
        assert!(reply.status.is_client_error(), "{body}");
    }
    assert!(
        harness.engine.load().under_attack.auto,
        "a refused save changes nothing"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn a_schedule_preview_lists_the_next_runs_or_says_what_is_wrong() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let preview = |schedule: Value| {
        let harness = &harness;
        let call = &call;
        async move {
            harness
                .post_json(
                    Method::POST,
                    "/api/feeds/schedule-preview",
                    &json!({ "schedule": schedule }),
                    call,
                )
                .await
        }
    };

    let reply = preview(json!({ "cron": "15 */6 * * *" })).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let runs: Vec<i64> = serde_json::from_value(reply.json()["runs"].clone()).expect("runs");
    assert_eq!(runs.len(), 5);
    assert!(runs.windows(2).all(|pair| pair[1] - pair[0] == 6 * 3600));
    assert!(runs.iter().all(|run| run % 3600 == 15 * 60));

    let hourly = preview(json!({ "every": "1h" })).await.json();
    assert_eq!(hourly["runs"].as_array().expect("runs").len(), 5);
    let ripestat = harness
        .post_json(
            Method::POST,
            "/api/feeds/schedule-preview",
            &json!({ "schedule": { "every": "1h" }, "of": "ripestat" }),
            &call,
        )
        .await;
    assert_eq!(ripestat.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        ripestat.json()["error"]
            .as_str()
            .expect("error")
            .contains("the minimum is 6 hours")
    );

    for (schedule, says) in [
        (json!({ "cron": "* * * * *" }), "the minimum is 15 minutes"),
        (json!({ "cron": "0 0 31 2 *" }), "never runs"),
        (json!({ "cron": "not cron" }), ""),
    ] {
        let reply = preview(schedule.clone()).await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{schedule}");
        assert!(
            reply.json()["error"]
                .as_str()
                .expect("error")
                .contains(says),
            "{schedule}"
        );
    }
    harness.shutdown().await;
}

async fn create_token(
    harness: &Harness,
    call: &Call,
    name: &str,
    limits: Value,
) -> (String, String) {
    let mut body = json!({ "name": name, "expires_in_days": 30, "password": harness.password });
    body.as_object_mut()
        .expect("object")
        .extend(limits.as_object().expect("limits").clone());
    let created = harness
        .post_json(Method::POST, "/api/account/tokens", &body, call)
        .await;
    assert_eq!(created.status, StatusCode::OK, "{:?}", created.body);
    let body = created.json();
    let token = body["token"].as_str().expect("token").to_string();
    let id = body["tokens"]
        .as_array()
        .expect("tokens")
        .iter()
        .find(|entry| entry["name"] == name)
        .expect("listed")["id"]
        .as_str()
        .expect("id")
        .to_string();
    (token, id)
}

fn bearer(token: &str) -> Call {
    Call {
        bearer: Some(token.to_string()),
        no_request_header: true,
        ..Call::default()
    }
}

#[tokio::test]
async fn moving_the_telemetry_database_needs_the_system_area() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let (settings_only, _) = create_token(
        &harness,
        &call,
        "settings",
        json!({ "permissions": { "settings": "write" } }),
    )
    .await;
    let (system, _) = create_token(
        &harness,
        &call,
        "system",
        json!({ "permissions": { "settings": "write", "system": "write" } }),
    )
    .await;
    let body = |url: Option<&str>| {
        json!({
            "mode": "off", "overall_retention_hours": 24, "full_retention_hours": 24,
            "postgres_url": url,
        })
    };
    let put = |token: String, url: Option<&'static str>| {
        let harness = &harness;
        async move {
            harness
                .post_json(
                    Method::PUT,
                    "/api/settings/telemetry",
                    &body(url),
                    &bearer(&token),
                )
                .await
                .status
        }
    };

    let elsewhere = Some("postgres://reader:pw@203.0.113.9/logs");
    assert_eq!(
        put(settings_only.clone(), elsewhere).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(harness.engine.load().telemetry.postgres_url, None);
    assert_eq!(
        put(settings_only, None).await,
        StatusCode::OK,
        "retention alone"
    );
    assert_eq!(put(system, elsewhere).await, StatusCode::OK);
    assert_eq!(
        harness.engine.load().telemetry.postgres_url.as_deref(),
        elsewhere
    );
}

#[tokio::test]
async fn certificate_files_are_set_only_with_the_certificates_area_and_from_certs_custom() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let created = with_domain(&harness, &call, "shop.example.com").await;
    let (domains_only, _) = create_token(
        &harness,
        &call,
        "domains",
        json!({ "permissions": { "domains": "write" } }),
    )
    .await;
    let with_tls = |cert: &str, key: &str| {
        let mut domain = created["domain"].clone();
        domain["tls"] = json!({ "mode": "custom", "cert_path": cert, "key_path": key });
        json!({ "domain": domain })
    };

    let kept = harness
        .post_json(
            Method::PUT,
            "/api/domains/shop.example.com",
            &with_tls("/etc/shadow", "/etc/shadow"),
            &bearer(&domains_only),
        )
        .await;
    assert_eq!(kept.status, StatusCode::OK, "{:?}", kept.body);
    assert!(matches!(
        harness.engine.load().domains[0].tls,
        ditchddos_l7::config::TlsCertConfig::Acme { .. }
    ));

    let outside = harness
        .post_json(
            Method::PUT,
            "/api/domains/shop.example.com",
            &with_tls("/etc/shadow", "/etc/shadow"),
            &call,
        )
        .await;
    assert_eq!(outside.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_backend_cannot_be_this_nodes_own_admin_listener() {
    let harness = start(|config| config.metrics.bind = "127.0.0.1:9177".to_string()).await;
    let call = harness.login().await;
    for backend in [
        "http://127.0.0.1:9177",
        "https://localhost:9177/",
        "http://[::1]:9177",
    ] {
        let mut body = new_domain("panel.example.com");
        body["domain"]["mode"]["backend_url"] = json!(backend);
        let refused = harness
            .post_json(Method::POST, "/api/domains", &body, &call)
            .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{backend}"
        );
    }
    let mut body = new_domain("panel.example.com");
    body["domain"]["mode"]["backend_url"] = json!("http://127.0.0.1:9178");
    let allowed = harness
        .post_json(Method::POST, "/api/domains", &body, &call)
        .await;
    assert_eq!(allowed.status, StatusCode::OK, "{:?}", allowed.body);
}

#[tokio::test]
async fn protected_and_unbanned_addresses_never_reach_the_block_list() {
    let harness = start(|config| {
        config.listeners.trusted_proxies = vec!["203.0.113.50".to_string()];
    })
    .await;
    let call = harness.login().await;
    let (proxy, offender, unbanned) = (
        "203.0.113.50".parse().expect("ip"),
        "198.51.100.77".parse().expect("ip"),
        "198.51.100.78".parse().expect("ip"),
    );
    for ip in [proxy, offender, unbanned] {
        harness.threats.record(ip, "rate-limit", 1_000);
    }
    harness.bans.ban(BanRequest {
        ip: unbanned,
        duration: Duration::from_secs(600),
        preset: BanPreset::RateLimit,
    });
    let lifted = harness
        .send(Method::DELETE, "/api/bans/198.51.100.78", Vec::new(), &call)
        .await;
    assert_eq!(lifted.status, StatusCode::OK, "{:?}", lifted.body);
    assert!(
        harness.threats.get(unbanned).is_none(),
        "an unban forgets the record"
    );

    let promoted = harness
        .post_json(
            Method::POST,
            "/api/threats/promote",
            &json!({ "ips": ["203.0.113.50", "198.51.100.77"] }),
            &call,
        )
        .await;
    assert_eq!(promoted.status, StatusCode::OK, "{:?}", promoted.body);
    let promoted = promoted.json();
    assert_eq!(promoted["added"], 1);
    assert_eq!(promoted["protected"], json!(["203.0.113.50"]));
    let list = fs::read_to_string(
        harness
            .layout
            .ipsets_malicious_dir()
            .join("local-blocklist.cidr"),
    )
    .expect("block list");
    assert!(list.contains("198.51.100.77") && !list.contains("203.0.113.50"));
}

#[tokio::test]
async fn trusting_uptime_sets_node_wide_needs_the_xdp_area() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let created = with_domain(&harness, &call, "shop.example.com").await;
    let (domains_only, _) = create_token(
        &harness,
        &call,
        "domains",
        json!({ "permissions": { "domains": "write" }, "domains": ["shop.example.com"] }),
    )
    .await;
    let (with_xdp, _) = create_token(
        &harness,
        &call,
        "xdp",
        json!({ "permissions": { "domains": "write", "xdp": "write" } }),
    )
    .await;
    let mut domain = created["domain"].clone();
    domain["uptime_monitor"] = json!({ "enabled": true, "verify_mode": "ip_only" });
    let body = json!({ "domain": domain });

    let refused = harness
        .post_json(
            Method::PUT,
            "/api/domains/shop.example.com",
            &body,
            &bearer(&domains_only),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{:?}", refused.body);
    assert!(!harness.engine.load().domains[0].uptime_monitor.enabled);

    let allowed = harness
        .post_json(
            Method::PUT,
            "/api/domains/shop.example.com",
            &body,
            &bearer(&with_xdp),
        )
        .await;
    assert_eq!(allowed.status, StatusCode::OK, "{:?}", allowed.body);
}

#[tokio::test]
async fn api_tokens_hold_per_area_permissions_and_never_reach_the_account() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let refused = harness
        .post_json(
            Method::POST,
            "/api/account/tokens",
            &json!({ "name": "ci", "permissions": { "stats": "read" }, "password": "wrong password" }),
            &call,
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let nothing = harness
        .post_json(
            Method::POST,
            "/api/account/tokens",
            &json!({ "name": "ci", "permissions": {}, "password": harness.password }),
            &call,
        )
        .await;
    assert_eq!(nothing.status, StatusCode::UNPROCESSABLE_ENTITY);

    let (read, _) = create_token(
        &harness,
        &call,
        "reader",
        json!({ "permissions": { "domains": "read", "stats": "read" } }),
    )
    .await;
    let (write, write_id) = create_token(
        &harness,
        &call,
        "admin",
        json!({ "permissions": { "domains": "write", "cache": "write", "settings": "write" } }),
    )
    .await;
    let (as_read, as_write) = (bearer(&read), bearer(&write));

    assert_eq!(
        harness.get("/api/domains", &as_read).await.status,
        StatusCode::OK
    );
    let read_write = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &new_domain("read.example"),
            &as_read,
        )
        .await;
    assert_eq!(read_write.status, StatusCode::FORBIDDEN);
    assert!(read_write.error().contains("write access to `domains`"));
    let other_area = harness.get("/api/bans", &as_read).await;
    assert_eq!(other_area.status, StatusCode::FORBIDDEN);
    assert!(other_area.error().contains("`bans`"));

    // Without a cookie, neither the request header nor an Origin is needed.
    let written = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &new_domain("token.example"),
            &as_write,
        )
        .await;
    assert_eq!(written.status, StatusCode::OK, "{:?}", written.body);
    let one = harness.get("/api/domains/token.example", &as_read).await;
    assert_eq!(one.status, StatusCode::OK, "{:?}", one.body);
    assert_eq!(one.json()["domain"]["domain"], "token.example");

    let me = harness.get("/api/token", &as_read).await;
    assert_eq!(me.status, StatusCode::OK, "{:?}", me.body);
    assert_eq!(
        me.json()["permissions"],
        json!({ "domains": "read", "stats": "read" })
    );
    assert_eq!(
        harness.get("/api/token", &call).await.status,
        StatusCode::NOT_FOUND
    );

    for path in [
        "/api/account",
        "/api/account/tokens",
        "/api/account/sessions",
    ] {
        assert_eq!(
            harness.get(path, &as_write).await.status,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }

    let listed = harness.get("/api/account/tokens", &call).await.json();
    let entry = listed
        .as_array()
        .expect("list")
        .iter()
        .find(|token| token["id"] == write_id.as_str())
        .cloned()
        .expect("entry");
    assert!(entry["last_used"].as_u64().is_some());
    assert!(entry.get("digest").is_none());
    let config = fs::read_to_string(harness.layout.config_file()).expect("config");
    assert!(
        !config.contains(write.split('.').nth(1).expect("secret")),
        "the secret was written"
    );

    let activity = harness.get("/api/activity", &call).await.json();
    assert!(
        activity.to_string().contains("(API token admin)"),
        "{activity}"
    );

    let revoked = harness
        .send(
            Method::DELETE,
            &format!("/api/account/tokens/{write_id}"),
            Vec::new(),
            &Call {
                origin: Some(format!("http://panel.test:{}", harness.addr.port())),
                ..call.clone()
            },
        )
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{:?}", revoked.body);
    assert_eq!(
        harness.get("/api/domains", &as_write).await.status,
        StatusCode::UNAUTHORIZED
    );
    let forged = Call {
        bearer: Some(format!("{}x", &read[..read.len() - 1])),
        ..Call::default()
    };
    assert_eq!(
        harness.get("/api/domains", &forged).await.status,
        StatusCode::UNAUTHORIZED
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn domain_and_network_limits_hold_and_can_be_changed() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    with_domain(&harness, &call, "shop.example").await;
    with_domain(&harness, &call, "other.example").await;

    let refused = harness
        .post_json(
            Method::POST,
            "/api/account/tokens",
            &json!({
                "name": "bad", "permissions": { "domains": "read" },
                "domains": ["shop example"], "password": harness.password,
            }),
            &call,
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);

    let (token, id) = create_token(
        &harness,
        &call,
        "shop bot",
        json!({
            "permissions": { "domains": "write", "cache": "write", "stats": "read" },
            "domains": ["Shop.Example"],
        }),
    )
    .await;
    let shop = bearer(&token);

    let listed = harness.get("/api/domains", &shop).await.json();
    let names: Vec<&str> = listed
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|view| view["domain"]["domain"].as_str())
        .collect();
    assert_eq!(names, ["shop.example"]);
    assert_eq!(
        harness
            .send(
                Method::POST,
                "/api/domains/shop.example/purge",
                Vec::new(),
                &shop
            )
            .await
            .status,
        StatusCode::OK
    );
    for path in [
        "/api/domains/other.example",
        "/api/domains/other.example/cache",
    ] {
        assert_eq!(
            harness.get(path, &shop).await.status,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    let foreign = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &new_domain("third.example"),
            &shop,
        )
        .await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);
    assert_eq!(
        harness.get("/api/overview", &shop).await.status,
        StatusCode::FORBIDDEN
    );
    let analytics = harness
        .get("/api/analytics?domain=shop.example", &shop)
        .await;
    assert_eq!(analytics.status, StatusCode::OK, "{:?}", analytics.body);
    assert!(analytics.json()["drops"].is_null());

    let changed = harness
        .post_json(
            Method::PUT,
            &format!("/api/account/tokens/{id}"),
            &json!({
                "name": "shop bot", "permissions": { "domains": "read" },
                "networks": ["203.0.113.0/24"], "password": harness.password,
            }),
            &Call {
                origin: Some(format!("http://panel.test:{}", harness.addr.port())),
                ..call.clone()
            },
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    let elsewhere = harness.get("/api/token", &shop).await;
    assert_eq!(elsewhere.status, StatusCode::FORBIDDEN);
    assert!(elsewhere.error().contains("your address"));
    harness.shutdown().await;
}

#[tokio::test]
async fn appearance_is_kept_with_the_account() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    assert_eq!(
        harness.get("/api/account", &call).await.json()["appearance"],
        json!({ "theme": "dark", "accent": "orange" })
    );

    let saved = harness
        .post_json(
            Method::PUT,
            "/api/account/appearance",
            &json!({ "theme": "light", "accent": "purple" }),
            &call,
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);
    let bad = harness
        .post_json(
            Method::PUT,
            "/api/account/appearance",
            &json!({ "theme": "light", "accent": "pink" }),
            &call,
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    assert_eq!(
        harness.get("/api/account", &call).await.json()["appearance"],
        json!({ "theme": "light", "accent": "purple" })
    );
    assert_eq!(
        harness.engine.load().panel.appearance.accent,
        ditchddos_l7::config::PanelAccent::Purple
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn restore_points_are_made_listed_previewed_and_deleted() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    with_domain(&harness, &call, "kept.example").await;

    let made = harness
        .post_json(Method::POST, "/api/backup/points", &json!({}), &call)
        .await;
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.body);
    let points = made.json()["points"].as_array().expect("points").clone();
    assert_eq!(points.len(), 1);
    assert_eq!(points[0]["origin"], "manual");
    let name = points[0]["name"].as_str().expect("name").to_string();

    let file = harness.layout.state_dir().join("backups").join(&name);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&file).expect("file").permissions().mode() & 0o777,
            0o600
        );
    }

    let gone = harness
        .send(
            Method::DELETE,
            "/api/domains/kept.example",
            Vec::new(),
            &call,
        )
        .await;
    assert_eq!(gone.status, StatusCode::OK);
    let preview = harness
        .post_json(
            Method::POST,
            &format!("/api/backup/points/{name}/preview"),
            &json!({}),
            &call,
        )
        .await;
    assert_eq!(preview.status, StatusCode::OK, "{:?}", preview.body);
    assert!(
        preview.json()["changes"]
            .as_array()
            .expect("changes")
            .iter()
            .any(|change| change["path"]
                .as_str()
                .unwrap_or_default()
                .starts_with("domains"))
    );
    let applied = harness
        .post_json(
            Method::POST,
            &format!("/api/backup/points/{name}/apply"),
            &json!({}),
            &call,
        )
        .await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.body);
    assert!(
        harness
            .engine
            .load()
            .domains
            .iter()
            .any(|domain| domain.domain == "kept.example")
    );

    for bad in ["..%2Fconfig.json", "1-auto.tar", "config.json"] {
        assert_eq!(
            harness
                .get(&format!("/api/backup/points/{bad}"), &call)
                .await
                .status,
            StatusCode::NOT_FOUND,
            "{bad}"
        );
    }
    let schedule = harness
        .post_json(Method::PUT, "/api/backup/schedule", &json!({ "every_hours": 6, "keep": 0, "include_sets": true, "include_templates": true }), &call)
        .await;
    assert_eq!(
        schedule.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "keep 0 is refused"
    );

    let deleted = harness
        .send(
            Method::DELETE,
            &format!("/api/backup/points/{name}"),
            Vec::new(),
            &call,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::OK);
    assert!(!file.exists());
    harness.shutdown().await;
}

#[tokio::test]
async fn the_cache_inspector_and_error_page_preview_answer_for_a_domain() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    with_domain(&harness, &call, "page.example").await;

    let listing = harness
        .get("/api/domains/page.example/cache?search=%2F", &call)
        .await;
    assert_eq!(listing.status, StatusCode::OK, "{:?}", listing.body);
    assert_eq!(listing.json()["nodes"][0]["node"], "edge-1");
    assert_eq!(listing.json()["nodes"][0]["listing"]["matching"], 0);

    let preview = harness
        .get("/api/domains/page.example/error-pages/403", &call)
        .await;
    assert_eq!(preview.status, StatusCode::OK);
    let policy = preview.headers[CONTENT_SECURITY_POLICY]
        .to_str()
        .expect("csp");
    assert!(policy.starts_with("sandbox;"), "{policy}");
    assert_eq!(preview.headers[X_FRAME_OPTIONS], "SAMEORIGIN");
    assert!(String::from_utf8_lossy(&preview.body).contains("403"));
    assert_eq!(
        harness
            .get("/api/domains/page.example/error-pages/200", &call)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        harness
            .get(
                "/api/domains/page.example/error-pages/403",
                &Call::default()
            )
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    harness.shutdown().await;
}

/// Every route the router knows, with one value for each captured segment, then unknown routes
/// under each prefix. The two that end the session come last.
const ROUTE_MATRIX: &[(Method, &str)] = &[
    (Method::POST, "/api/login"),
    (Method::POST, "/api/login/passkey/options"),
    (Method::POST, "/api/login/passkey"),
    (Method::GET, "/api/session"),
    (Method::GET, "/api/token"),
    (Method::GET, "/api/domains"),
    (Method::GET, "/api/domains/a.example"),
    (Method::POST, "/api/domains"),
    (Method::PUT, "/api/domains/a.example"),
    (Method::DELETE, "/api/domains/a.example"),
    (Method::POST, "/api/domains/a.example/purge"),
    (Method::GET, "/api/domains/a.example/cache"),
    (Method::GET, "/api/domains/a.example/error-pages/403"),
    (Method::POST, "/api/domains/a.example/cache/test"),
    (Method::POST, "/api/domains/a.example/under-attack"),
    (Method::GET, "/api/under-attack"),
    (Method::POST, "/api/under-attack"),
    (Method::PUT, "/api/under-attack/settings"),
    (Method::GET, "/api/defense"),
    (Method::POST, "/api/defense/upstream"),
    (Method::PUT, "/api/defense/settings"),
    (Method::PUT, "/api/domains/a.example/certificate"),
    (Method::POST, "/api/domains/a.example/certificate/renew"),
    (Method::GET, "/api/certificates"),
    (Method::GET, "/api/domains/a.example/certificate"),
    (Method::GET, "/api/upstreams"),
    (Method::GET, "/api/tls"),
    (Method::PUT, "/api/domains/a.example/tls"),
    (Method::GET, "/api/xdp"),
    (Method::PUT, "/api/xdp/limits"),
    (Method::PUT, "/api/xdp/node-limits"),
    (Method::PUT, "/api/xdp/synproxy"),
    (Method::PUT, "/api/xdp/quic"),
    (Method::PUT, "/api/xdp/trusted"),
    (Method::GET, "/api/xdp/drops"),
    (Method::GET, "/api/feeds"),
    (Method::PUT, "/api/feeds"),
    (Method::POST, "/api/feeds/schedule-preview"),
    (Method::POST, "/api/feeds/monitors/update"),
    (Method::POST, "/api/feeds/monitors/apply-held"),
    (Method::GET, "/api/feeds/monitors/history"),
    (Method::GET, "/api/countries"),
    (Method::PUT, "/api/countries"),
    (Method::POST, "/api/countries/update"),
    (Method::POST, "/api/countries/import"),
    (Method::POST, "/api/countries/PL/apply-held"),
    (Method::GET, "/api/countries/PL/history"),
    (Method::GET, "/api/asns"),
    (Method::PUT, "/api/asns"),
    (Method::POST, "/api/asns"),
    (Method::POST, "/api/asns/update"),
    (Method::GET, "/api/asns/lookup"),
    (Method::POST, "/api/asns/AS1/apply-held"),
    (Method::GET, "/api/asns/AS1/history"),
    (Method::GET, "/api/threats"),
    (Method::POST, "/api/threats/promote"),
    (Method::POST, "/api/threats/forget"),
    (Method::GET, "/api/agents"),
    (Method::PUT, "/api/agents/sources"),
    (Method::POST, "/api/agents/test"),
    (Method::PUT, "/api/agents/bots/x.txt"),
    (Method::DELETE, "/api/agents/bots/x.txt"),
    (Method::GET, "/api/ipsets"),
    (Method::PUT, "/api/ipsets/geoip/PL.cidr"),
    (Method::DELETE, "/api/ipsets/geoip/PL.cidr"),
    (Method::PUT, "/api/ipsets/geoip/PL.cidr/xdp"),
    (Method::GET, "/api/bans"),
    (Method::GET, "/api/bans/manual"),
    (Method::POST, "/api/bans"),
    (Method::PATCH, "/api/bans/192.0.2.1"),
    (Method::DELETE, "/api/bans/192.0.2.1"),
    (Method::DELETE, "/api/presets/manual"),
    (Method::DELETE, "/api/presets/20"),
    (Method::GET, "/api/metrics/guide"),
    (Method::GET, "/api/reports"),
    (Method::PUT, "/api/reports/settings"),
    (Method::GET, "/api/reports/1-00000000"),
    (Method::DELETE, "/api/reports/1-00000000"),
    (Method::GET, "/api/overview"),
    (Method::GET, "/api/logs"),
    (Method::GET, "/api/analytics"),
    (Method::GET, "/api/traffic/domains"),
    (Method::GET, "/api/settings"),
    (Method::PUT, "/api/settings/telemetry"),
    (Method::PUT, "/api/settings/xdp"),
    (Method::POST, "/api/edge/check"),
    (Method::PUT, "/api/settings/ja4"),
    (Method::GET, "/api/settings/node"),
    (Method::PUT, "/api/settings/listeners"),
    (Method::PUT, "/api/settings/panel"),
    (Method::PUT, "/api/settings/acme"),
    (Method::PUT, "/api/settings/cache"),
    (Method::PUT, "/api/settings/observability"),
    (Method::PUT, "/api/settings/cluster"),
    (Method::PUT, "/api/settings/ipv6"),
    (Method::PUT, "/api/settings/identity"),
    (Method::POST, "/api/settings/cluster/rotate-key"),
    (Method::GET, "/api/activity"),
    (Method::GET, "/api/backup/config"),
    (Method::GET, "/api/backup/archive"),
    (Method::GET, "/api/backup/points"),
    (Method::POST, "/api/backup/points"),
    (Method::PUT, "/api/backup/schedule"),
    (Method::GET, "/api/backup/points/none.tar.gz"),
    (Method::DELETE, "/api/backup/points/none.tar.gz"),
    (Method::POST, "/api/backup/points/none.tar.gz/preview"),
    (Method::POST, "/api/backup/points/none.tar.gz/apply"),
    (Method::POST, "/api/backup/preview"),
    (Method::POST, "/api/backup/apply"),
    (Method::PUT, "/api/settings/scan"),
    (Method::PUT, "/api/settings/adaptive"),
    (Method::PUT, "/api/settings/pages"),
    (Method::PUT, "/api/settings/threats"),
    (Method::GET, "/api/templates/403.html"),
    (Method::PUT, "/api/templates/403.html"),
    (Method::GET, "/api/notifications"),
    (Method::PUT, "/api/notifications"),
    (Method::POST, "/api/notifications/test"),
    (Method::POST, "/api/domains/a.example/api/openapi"),
    (Method::POST, "/api/domains/a.example/api/keys"),
    (Method::POST, "/api/rules/test"),
    (Method::GET, "/api/rules/tests"),
    (Method::PUT, "/api/rules/tests/a.example"),
    (Method::GET, "/api/rules/sample"),
    (Method::PUT, "/api/rules/sample"),
    (Method::POST, "/api/domains/a.example/preview"),
    (Method::GET, "/api/signatures"),
    (Method::POST, "/api/signatures/a.example/sig1/enforce"),
    (Method::DELETE, "/api/signatures/a.example/sig1"),
    (Method::GET, "/api/cluster/sync"),
    (Method::POST, "/api/cluster/sync/promote"),
    (Method::POST, "/api/cluster/sync/demote"),
    (Method::POST, "/api/cluster/sync/held"),
    (Method::DELETE, "/api/cluster/sync/held"),
    (Method::GET, "/api/cluster/preview"),
    (Method::GET, "/api/xdp/captures"),
    (Method::POST, "/api/xdp/captures"),
    (Method::GET, "/api/xdp/captures/none.pcap"),
    (Method::DELETE, "/api/xdp/captures/none.pcap"),
    (Method::GET, "/api/xdp/firewall"),
    (Method::PUT, "/api/xdp/firewall"),
    (Method::POST, "/api/xdp/firewall/confirm"),
    (Method::PUT, "/api/xdp/protocols"),
    (Method::POST, "/api/password"),
    (Method::GET, "/api/account"),
    (Method::PUT, "/api/account/username"),
    (Method::GET, "/api/account/tokens"),
    (Method::POST, "/api/account/tokens"),
    (Method::PUT, "/api/account/tokens/none"),
    (Method::DELETE, "/api/account/tokens/none"),
    (Method::PUT, "/api/account/appearance"),
    (Method::POST, "/api/account/totp/setup"),
    (Method::POST, "/api/account/totp/enable"),
    (Method::POST, "/api/account/totp/disable"),
    (Method::POST, "/api/account/totp/recovery-codes"),
    (Method::POST, "/api/account/passkeys/options"),
    (Method::POST, "/api/account/passkeys"),
    (Method::POST, "/api/account/passkeys/none/remove"),
    (Method::GET, "/api/account/sessions"),
    (Method::DELETE, "/api/account/sessions/none"),
    (Method::GET, "/api/nope"),
    (Method::PATCH, "/api/domains"),
    (Method::GET, "/api/domains/a.example/nope"),
    (Method::POST, "/api/domains/a.example/api/nope"),
    (Method::GET, "/api/under-attack/nope"),
    (Method::GET, "/api/xdp/nope"),
    (Method::GET, "/api/xdp/captures/a/b"),
    (Method::GET, "/api/feeds/monitors/nope"),
    (Method::PATCH, "/api/bans/192.0.2.1/24/x"),
    (Method::DELETE, "/api/presets"),
    (Method::GET, "/api/metrics"),
    (Method::GET, "/api/settings/nope"),
    (Method::PUT, "/api/settings/nope"),
    (Method::POST, "/api/backup/nope"),
    (Method::GET, "/api/cluster/nope"),
    (Method::GET, "/api/signatures/a.example"),
    (Method::GET, "/api/account/nope"),
    (Method::GET, "/api/traffic"),
    (Method::POST, "/api/logout"),
    (Method::POST, "/api/account/sessions/end-all"),
];

const AREAS: [&str; 16] = [
    "stats",
    "reports",
    "activity",
    "domains",
    "cache",
    "certificates",
    "under_attack",
    "bans",
    "threats",
    "xdp",
    "datasets",
    "notifications",
    "settings",
    "system",
    "backup",
    "captures",
];

/// Puts back `a.example`, which a column with a write token or a session deletes.
async fn matrix_column(harness: &Harness, session: &Call, call: &Call) -> Vec<u16> {
    harness
        .post_json(
            Method::POST,
            "/api/domains",
            &new_domain("a.example"),
            session,
        )
        .await;
    let mut column = Vec::with_capacity(ROUTE_MATRIX.len());
    for (method, path) in ROUTE_MATRIX {
        let body = if *method == Method::GET {
            Vec::new()
        } else {
            b"{}".to_vec()
        };
        let reply = harness.send(method.clone(), path, body, call).await;
        column.push(reply.status.as_u16());
    }
    column
}

/// The status of every route signed out, with a session, with a read and a write token for each
/// area, and with a token limited to another domain, against `tests/panel_route_matrix.txt`.
/// `DITCHDDOS_BLESS_ROUTE_MATRIX=1` rewrites the file.
#[tokio::test]
async fn every_route_answers_each_credential_as_recorded() {
    let harness = start(|_| {}).await;
    let session = harness.login().await;

    let mut names = Vec::new();
    let mut columns = Vec::new();
    for area in AREAS {
        for access in ["read", "write"] {
            let name = format!("{access}-{area}");
            let (token, id) = create_token(
                &harness,
                &session,
                &name,
                json!({ "permissions": { area: access } }),
            )
            .await;
            columns.push(matrix_column(&harness, &session, &bearer(&token)).await);
            names.push(name);
            let revoked = harness
                .send(
                    Method::DELETE,
                    &format!("/api/account/tokens/{id}"),
                    Vec::new(),
                    &session,
                )
                .await;
            assert_eq!(revoked.status, StatusCode::OK, "{:?}", revoked.body);
        }
    }
    let everything: serde_json::Map<String, Value> = AREAS
        .iter()
        .map(|area| ((*area).to_string(), json!("write")))
        .collect();
    let (limited, _) = create_token(
        &harness,
        &session,
        "limited",
        json!({ "permissions": everything, "domains": ["other.example"] }),
    )
    .await;
    columns.push(matrix_column(&harness, &session, &bearer(&limited)).await);
    names.push("limited".to_string());
    columns.push(matrix_column(&harness, &session, &Call::default()).await);
    names.push("none".to_string());
    columns.push(matrix_column(&harness, &session, &session).await);
    names.push("session".to_string());

    let mut table = format!(
        "# route | {}
",
        names.join(" ")
    );
    for (row, (method, path)) in ROUTE_MATRIX.iter().enumerate() {
        let statuses: Vec<String> = columns
            .iter()
            .map(|column| column[row].to_string())
            .collect();
        table.push_str(&format!(
            "{method} {path} | {}
",
            statuses.join(" ")
        ));
    }
    let recorded =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/panel_route_matrix.txt");
    if std::env::var_os("DITCHDDOS_BLESS_ROUTE_MATRIX").is_some() {
        fs::write(&recorded, &table).expect("write the matrix");
    } else {
        let expected = fs::read_to_string(&recorded).expect("tests/panel_route_matrix.txt");
        for (want, got) in expected.lines().zip(table.lines()) {
            assert_eq!(got, want, "a route answers differently than recorded");
        }
        assert_eq!(expected.lines().count(), table.lines().count());
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn a_config_change_that_fails_to_save_leaves_no_activity_entry() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let mentions = |name: &'static str| move |entry: &Value| entry.to_string().contains(name);

    let config_file = harness.layout.config_file().to_path_buf();
    fs::remove_file(&config_file).expect("remove config.json");
    fs::create_dir(&config_file).expect("a directory where config.json was");
    let refused = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &new_domain("b.example"),
            &call,
        )
        .await;
    assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR);

    fs::remove_dir(&config_file).expect("remove the directory");
    let saved = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &new_domain("c.example"),
            &call,
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);
    activity_has(&harness, &call, mentions("c.example")).await;
    let entries = harness.get("/api/activity", &call).await.json()["entries"].clone();
    assert!(
        !entries
            .as_array()
            .expect("entries")
            .iter()
            .any(mentions("b.example")),
        "{entries}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn request_bodies_refuse_unknown_fields() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let created = harness
        .post_json(
            Method::POST,
            "/api/domains",
            &new_domain("a.example"),
            &call,
        )
        .await;
    assert_eq!(created.status, StatusCode::OK, "{:?}", created.body);

    let settings = harness.get("/api/settings", &call).await.json();
    let mut telemetry = settings["telemetry"].clone();
    let mut presets = settings["xdp"].clone();
    for (method, path, body) in [
        (Method::PUT, "/api/settings/telemetry", telemetry.clone()),
        (Method::PUT, "/api/settings/xdp", presets.clone()),
    ] {
        let saved = harness.post_json(method, path, &body, &call).await;
        assert_eq!(saved.status, StatusCode::OK, "{path}: {:?}", saved.body);
    }
    telemetry["retention"] = json!(1);
    presets["preset_typo"] = json!(true);

    let password = harness.password.clone();
    for (method, path, body) in [
        (
            Method::POST,
            "/api/password",
            json!({ "current": password, "new": "another long password", "end_token": true }),
        ),
        (
            Method::PUT,
            "/api/domains/a.example/certificate",
            json!({ "certificate_pem": "", "private_key_pem": "", "chain_pem": "" }),
        ),
        (Method::PUT, "/api/settings/telemetry", telemetry),
        (Method::PUT, "/api/settings/xdp", presets),
        (
            Method::PUT,
            "/api/ipsets/geoip/PL.cidr/xdp",
            json!({ "action": "drop", "enable": true }),
        ),
        (
            Method::POST,
            "/api/countries/update",
            json!({ "code": ["PL"] }),
        ),
        (
            Method::POST,
            "/api/asns/update",
            json!({ "number": ["AS1"] }),
        ),
        (
            Method::POST,
            "/api/asns",
            json!({ "number": "AS1", "grp": "x" }),
        ),
    ] {
        let refused = harness.post_json(method, path, &body, &call).await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{path}: {:?}",
            refused.body
        );
        assert!(
            refused.error().contains("unknown field"),
            "{path}: {}",
            refused.error()
        );
    }
    harness.login().await;
    harness.shutdown().await;
}

#[tokio::test]
async fn a_node_that_fetches_gets_a_join_command_for_this_nodes_address() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let added = harness
        .post_json(
            Method::POST,
            "/api/cluster/nodes",
            &json!({ "fetches": true, "name": "Backup DE", "address": "", "source_address": "203.0.113.5" }),
            &call,
        )
        .await;
    assert_eq!(added.status, StatusCode::OK, "{:?}", added.body);
    assert_eq!(added.json()["url"], "pull://backup-de");
    assert_eq!(added.json()["source_url"], "https://203.0.113.5:9443");
    assert!(
        added.json()["command"]
            .as_str()
            .is_some_and(|command| command.starts_with("echo 'ddjoin1."))
    );
    let config = harness.engine.load();
    assert_eq!(config.cluster.worker_nodes, ["pull://backup-de"]);
    let listener = config.cluster.pull_listener.clone().expect("listener");
    assert_eq!(
        (listener.address.as_str(), listener.bind.as_str()),
        ("203.0.113.5", "0.0.0.0:9443")
    );
    assert_eq!(config.cluster.display_name("pull://backup-de"), "Backup DE");

    let elsewhere = harness
        .post_json(
            Method::POST,
            "/api/cluster/nodes",
            &json!({ "fetches": true, "name": "Backup FR", "address": "", "source_address": "198.51.100.9" }),
            &call,
        )
        .await;
    assert_eq!(
        elsewhere.status,
        StatusCode::CONFLICT,
        "{:?}",
        elsewhere.body
    );

    let overview = harness
        .send(Method::GET, "/api/cluster", Vec::new(), &call)
        .await;
    assert_eq!(overview.json()["nodes"][0]["fetches"], true);
    assert_eq!(overview.json()["pull_port"], 9443);
}

#[tokio::test]
async fn a_domain_can_be_kept_off_every_node_before_it_exists() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;

    let kept = harness
        .post_json(
            Method::PUT,
            "/api/cluster/local-domains",
            &json!({ "domain": "Lab.Example.com", "local": true }),
            &call,
        )
        .await;
    assert_eq!(kept.status, StatusCode::OK, "{:?}", kept.body);
    with_domain(&harness, &call, "lab.example.com").await;
    assert_eq!(
        harness.engine.load().cluster.local_domains,
        ["lab.example.com"]
    );

    let shared = harness
        .post_json(
            Method::PUT,
            "/api/cluster/local-domains",
            &json!({ "domain": "lab.example.com", "local": false }),
            &call,
        )
        .await;
    assert_eq!(shared.status, StatusCode::OK);
    assert!(harness.engine.load().cluster.local_domains.is_empty());
}

#[tokio::test]
async fn attack_response_settings_keep_their_secrets_and_guard_the_requests() {
    let harness = start(|_| {}).await;
    let call = harness.login().await;
    let settings = json!({
        "link": {}, "carpet": {}, "escalation": { "mode": "enforce" },
        "shared_bans": { "mode": "observe" },
        "upstream": {
            "mode": "suggest",
            "own_networks": ["198.51.100.0/24"],
            "bgp": {
                "local_as": 64512, "router_id": "192.0.2.2",
                "peers": [{ "address": "192.0.2.1", "remote_as": 64496, "password": "md5-secret" }],
            },
            "http": [{
                "name": "api",
                "start": { "url": "https://api.example/on", "headers": { "Authorization": "key-secret" } },
                "stop": { "url": "https://api.example/off" },
            }],
        },
    });
    let put = |body: Value| {
        let (harness, call) = (&harness, &call);
        async move {
            harness
                .post_json(Method::PUT, "/api/defense/settings", &body, call)
                .await
        }
    };
    assert_eq!(put(json!({})).await.status, StatusCode::BAD_REQUEST);
    let saved = put(settings).await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);
    let view = saved.json();
    assert!(!view.to_string().contains("-secret"), "{view}");

    // The page sends back what it was shown.
    let mut again = view["settings"].clone();
    again["upstream"]["http"][0]["stop"]["headers"] = json!({ "Authorization": "<redacted>" });
    again["upstream"]["max_active"] = json!(3);
    assert_eq!(put(again.clone()).await.status, StatusCode::OK);
    let config = fs::read_to_string(harness.layout.config_file()).expect("config");
    assert!(config.contains("md5-secret") && config.contains("key-secret"));
    assert!(
        !config.contains("<redacted>"),
        "one that was never set is left out"
    );

    // A header does not follow the request to another host.
    again["upstream"]["http"][0]["start"]["url"] = json!("https://evil.example/on");
    assert_eq!(put(again).await.status, StatusCode::OK);
    let config = fs::read_to_string(harness.layout.config_file()).expect("config");
    assert!(!config.contains("key-secret"));
    harness.shutdown().await;
}

#[tokio::test]
async fn the_rule_test_answers_without_leaving_a_trace() {
    let harness = start(|config| {
        config.domains = ["a.example", "b.example"]
            .map(|name| {
                serde_json::from_value(json!({
                    "domain": name,
                    "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:8080" },
                    "waf": { "ip_blacklist": ["192.0.2.0/24"] },
                }))
                .expect("domain")
            })
            .into();
    })
    .await;
    let session = harness.login().await;
    let ask = |ip: &str, url: &str| json!({ "client_ip": ip, "url": url, "headers": [["user-agent", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"]] });
    let blocked = harness
        .post_json(
            Method::POST,
            "/api/rules/test",
            &ask("192.0.2.9", "https://a.example/admin"),
            &session,
        )
        .await;
    assert_eq!(blocked.status, StatusCode::OK, "{:?}", blocked.body);
    let blocked = blocked.json();
    assert_eq!(blocked["domain"], "a.example");
    assert_eq!(blocked["outcome"]["layer"], "network", "{blocked}");
    assert_eq!(blocked["steps"][0]["layer"], "ban");
    assert_eq!(blocked["steps"][0]["action"], "pass");

    let ban = json!({ "target": "198.51.100.7", "duration_secs": 3600 });
    let added = add_ban(&harness, &session, ban).await;
    assert_eq!(added.status, StatusCode::OK, "{:?}", added.body);
    let banned = harness
        .post_json(
            Method::POST,
            "/api/rules/test",
            &ask("198.51.100.7", "https://a.example/"),
            &session,
        )
        .await
        .json();
    assert_eq!(banned["outcome"]["rule"], "ban:manual", "{banned}");

    let (limited, _) = create_token(
        &harness,
        &session,
        "limited",
        json!({ "permissions": { "domains": "read", "bans": "read" }, "domains": ["b.example"] }),
    )
    .await;
    let limited = bearer(&limited);
    for (url, status) in [
        ("https://a.example/", StatusCode::FORBIDDEN),
        ("https://nowhere.example/", StatusCode::FORBIDDEN),
        ("https://b.example/", StatusCode::OK),
        ("ftp://b.example/", StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let reply = harness
            .post_json(
                Method::POST,
                "/api/rules/test",
                &ask("198.51.100.7", url),
                &limited,
            )
            .await;
        assert_eq!(reply.status, status, "{url}: {:?}", reply.body);
        if status == StatusCode::OK {
            let steps = reply.json()["steps"].clone();
            assert!(
                steps
                    .as_array()
                    .expect("steps")
                    .iter()
                    .all(|step| step["layer"] != "ban"),
                "bans of the node are not theirs to see"
            );
        }
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn a_change_that_breaks_a_saved_rule_test_has_to_be_confirmed() {
    let harness = start(|config| {
        config.domains = ["a.example", "b.example"]
            .map(|name| {
                serde_json::from_value(json!({
                    "domain": name,
                    "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:8080" },
                }))
                .expect("domain")
            })
            .into();
    })
    .await;
    let session = harness.login().await;
    let send = |method: Method, path: &'static str, body: serde_json::Value| {
        let (harness, session) = (&harness, &session);
        async move { harness.post_json(method, path, &body, session).await }
    };
    let agent = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
    let case = |name: &str, expect: &str, ip: &str| json!({ "name": name, "expect": expect, "client_ip": ip, "path": "/", "headers": [["user-agent", agent]] });

    let saved = send(
        Method::PUT,
        "/api/rules/tests/a.example",
        json!([
            case("the office", "pass", "192.0.2.9"),
            case("already wrong", "block", "198.51.100.1"),
        ]),
    )
    .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.body);
    let results = saved.json()[0]["results"].clone();
    assert_eq!(
        (&results[0]["holds"], &results[1]["holds"]),
        (&json!(true), &json!(false))
    );

    let nameless = send(
        Method::PUT,
        "/api/rules/tests/a.example",
        json!([case("", "pass", "192.0.2.9")]),
    )
    .await;
    assert_eq!(nameless.status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut sample = send(Method::PUT, "/api/rules/sample", json!({ "enabled": true })).await;
    assert_eq!(sample.status, StatusCode::OK, "{:?}", sample.body);
    assert_eq!(sample.json()["settings"]["enabled"], true);

    let view = harness
        .send(Method::GET, "/api/domains/a.example", Vec::new(), &session)
        .await
        .json();
    let mut changed = json!({ "domain": view["domain"], "revision": view["revision"] });
    changed["domain"]["waf"]["ip_blacklist"] = json!(["192.0.2.0/24"]);

    let preview = send(
        Method::POST,
        "/api/domains/a.example/preview",
        changed.clone(),
    )
    .await;
    assert_eq!(preview.status, StatusCode::OK, "{:?}", preview.body);
    let preview = preview.json();
    assert_eq!(preview["tests"][0]["broken"], true, "{preview}");
    assert_eq!(preview["tests"][0]["rule"], "ip-blacklist");
    assert_eq!(
        preview["tests"][1]["broken"], false,
        "it failed before the change too"
    );
    assert_eq!(preview["traffic"]["enabled"], true);

    let refused = send(Method::PUT, "/api/domains/a.example", changed.clone()).await;
    assert_eq!(refused.status, StatusCode::PRECONDITION_FAILED);
    let message = refused.json()["error"].to_string();
    assert!(
        message.contains("the office") && !message.contains("already wrong"),
        "{message}"
    );
    changed["ignore_rule_tests"] = json!(true);
    let kept = send(Method::PUT, "/api/domains/a.example", changed).await;
    assert_eq!(kept.status, StatusCode::OK, "{:?}", kept.body);

    let (limited, _) = create_token(
        &harness,
        &session,
        "limited",
        json!({ "permissions": { "domains": "read" }, "domains": ["b.example"] }),
    )
    .await;
    let limited = bearer(&limited);
    let seen = harness
        .send(Method::GET, "/api/rules/tests", Vec::new(), &limited)
        .await;
    assert_eq!(
        seen.json(),
        json!([]),
        "tests of a domain outside the token"
    );
    sample = harness
        .post_json(
            Method::POST,
            "/api/domains/a.example/preview",
            &json!({ "domain": view["domain"], "revision": view["revision"] }),
            &limited,
        )
        .await;
    assert_eq!(sample.status, StatusCode::FORBIDDEN);
    harness.shutdown().await;
}
