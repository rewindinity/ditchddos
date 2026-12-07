use bytes::Bytes;
use ditchddos_l7::config::{
    ConfigEngine, CorsConfig, CorsMode, DitchConfig, DomainConfig, HeadersConfig, RejectedOrigin,
};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::waf::WafEngine;
use http::header::{HOST, USER_AGENT};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpSocket};

const HOST_NAME: &str = "api.example.com";
const CLIENT: &str = "127.0.0.1";
const PL_IP: &str = "127.0.1.1";
const BLOCKED_IP: &str = "127.0.4.1";
const APP: &str = "https://app.example.com";
const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

/// Echoes the headers it received, one `name: value` line each, and answers with headers a
/// backend typically leaks.
struct Backend {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

impl Backend {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let hits = Arc::clone(&counter);
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let mut lines: Vec<String> = req
                            .headers()
                            .iter()
                            .map(|(name, value)| {
                                format!("{name}: {}", value.to_str().unwrap_or("?"))
                            })
                            .collect();
                        lines.sort();
                        let mut response = Response::builder()
                            .header("access-control-allow-origin", "https://backend.test")
                            .header("access-control-allow-credentials", "true")
                            .header("server", "backend/1.0")
                            .header("x-powered-by", "php")
                            .header(
                                "content-type",
                                if req.uri().path().ends_with(".js") {
                                    "text/javascript"
                                } else {
                                    "text/plain"
                                },
                            );
                        // The cache refuses responses that set cookies.
                        if !req.uri().path().ends_with(".js") {
                            response = response.header("set-cookie", "session=1");
                        }
                        let response = response
                            .body(Full::new(Bytes::from(lines.join("\n"))))
                            .expect("response");
                        async move { Ok::<_, Infallible>(response) }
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

struct Edge {
    _tmp: TempDir,
    engine: ConfigEngine,
    server: L7Server,
    backend: Backend,
}

fn domain(backend: &Backend) -> DomainConfig {
    serde_json::from_value(serde_json::json!({
        "domain": HOST_NAME,
        "mode": { "type": "proxy", "backend_url": format!("http://{}", backend.addr) },
        "waf": {
            "ip_blacklist": [BLOCKED_IP],
            "geoip_rules": { "PL": "challenge" },
            "rate_limit": { "enabled": false }
        },
    }))
    .expect("domain")
}

fn edge_cors(change: impl FnOnce(&mut CorsConfig)) -> CorsConfig {
    let mut cors = CorsConfig {
        mode: CorsMode::Edge,
        allowed_origins: vec![APP.into(), "https://*.partner.test".into()],
        allowed_methods: vec!["GET".into(), "POST".into(), "PUT".into()],
        allowed_headers: vec!["content-type".into(), "authorization".into()],
        expose_headers: vec!["x-request-id".into()],
        allow_credentials: true,
        ..CorsConfig::default()
    };
    change(&mut cors);
    cors
}

impl Edge {
    async fn start(configure: impl FnOnce(&Backend) -> DomainConfig) -> Self {
        let backend = Backend::spawn().await;
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        fs::write(layout.ipsets_geoip_dir().join("PL.cidr"), "127.0.1.0/24\n").expect("PL set");

        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        let config = DitchConfig {
            domains: vec![configure(&backend)],
            ..DitchConfig::default()
        };
        ditchddos_l7::config_check::validate_config(&config).expect("valid config");
        engine.save_local(config).expect("save");
        let ip_sets = IpSetManager::load_from_layout(&layout)
            .await
            .expect("ip sets");
        let server = L7Server::builder(engine.clone())
            .ip_sets(ip_sets.clone())
            .waf_engine(WafEngine::standard(ip_sets))
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");
        Self {
            _tmp: tmp,
            engine,
            server,
            backend,
        }
    }

    fn reconfigure(&self, change: impl FnOnce(&mut DomainConfig)) {
        let mut config = (**self.engine.load()).clone();
        change(&mut config.domains[0]);
        ditchddos_l7::config_check::validate_config(&config).expect("valid config");
        self.engine.save_local(config).expect("save");
    }

    async fn send(
        &self,
        source_ip: &str,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Reply {
        let socket = TcpSocket::new_v4().expect("socket");
        let source: IpAddr = source_ip.parse().expect("source");
        socket
            .bind(SocketAddr::new(source, 0))
            .expect("bind source");
        let stream = socket
            .connect(self.server.http_addr())
            .await
            .expect("connect");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("handshake");
        tokio::spawn(connection);

        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, HOST_NAME)
            .header(USER_AGENT, CHROME);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let req = builder.body(Empty::<Bytes>::new()).expect("request");
        let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8_lossy(&body.collect().await.expect("body").to_bytes())
                .into_owned(),
        }
    }

    async fn preflight(&self, source_ip: &str, origin: &str) -> Reply {
        self.send(
            source_ip,
            Method::OPTIONS,
            "/data",
            &[
                ("origin", origin),
                ("access-control-request-method", "PUT"),
                ("access-control-request-headers", "content-type"),
            ],
        )
        .await
    }

    async fn get_from(&self, source_ip: &str, origin: &str) -> Reply {
        self.send(source_ip, Method::GET, "/data", &[("origin", origin)])
            .await
    }
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .map(|value| value.to_str().expect("ascii header"))
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .get_all(name)
            .iter()
            .map(|value| value.to_str().expect("ascii header"))
            .collect()
    }

    fn has_cors(&self) -> bool {
        self.headers
            .keys()
            .any(|name| name.as_str().starts_with("access-control-"))
    }

    fn varies_by_origin(&self) -> bool {
        self.all("vary")
            .iter()
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("origin"))
    }

    fn received(&self, name: &str) -> Vec<&str> {
        let prefix = format!("{name}: ");
        self.body
            .lines()
            .filter_map(|line| line.strip_prefix(prefix.as_str()))
            .collect()
    }
}

#[tokio::test]
async fn preflights_are_answered_at_the_edge_and_never_reach_the_backend() {
    let edge = Edge::start(|backend| {
        let mut domain = domain(backend);
        domain.cors = edge_cors(|cors| cors.max_age_secs = 120);
        domain
    })
    .await;

    let allowed = edge.preflight(CLIENT, APP).await;
    assert_eq!(allowed.status, StatusCode::NO_CONTENT, "{allowed:?}");
    assert_eq!(allowed.header("access-control-allow-origin"), Some(APP));
    assert_eq!(
        allowed.header("access-control-allow-credentials"),
        Some("true")
    );
    assert_eq!(
        allowed.header("access-control-allow-methods"),
        Some("GET, POST, PUT")
    );
    assert_eq!(
        allowed.header("access-control-allow-headers"),
        Some("content-type, authorization")
    );
    assert_eq!(allowed.header("access-control-max-age"), Some("120"));
    assert!(allowed.varies_by_origin());

    let wildcard = edge.preflight(CLIENT, "https://shop.partner.test").await;
    assert_eq!(
        wildcard.header("access-control-allow-origin"),
        Some("https://shop.partner.test")
    );

    let stranger = edge.preflight(CLIENT, "https://evil.test").await;
    assert_eq!(stranger.status, StatusCode::NO_CONTENT);
    assert!(!stranger.has_cors(), "{stranger:?}");

    edge.reconfigure(|domain| domain.cors.rejected_origin = RejectedOrigin::Forbid);
    let forbidden = edge.preflight(CLIENT, "https://evil.test").await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert!(!forbidden.has_cors());

    assert_eq!(edge.backend.hits(), 0);
}

#[tokio::test]
async fn the_edge_replaces_the_backends_cors_headers() {
    let edge = Edge::start(|backend| {
        let mut domain = domain(backend);
        domain.cors = edge_cors(|_| {});
        domain
    })
    .await;

    let allowed = edge.get_from(CLIENT, APP).await;
    assert_eq!(allowed.status, StatusCode::OK);
    assert_eq!(allowed.all("access-control-allow-origin"), [APP]);
    assert_eq!(
        allowed.header("access-control-expose-headers"),
        Some("x-request-id")
    );
    assert!(allowed.varies_by_origin());

    let stranger = edge.get_from(CLIENT, "https://evil.test").await;
    assert_eq!(stranger.status, StatusCode::OK, "omit_headers still serves");
    assert!(!stranger.has_cors(), "{stranger:?}");

    let plain = edge.send(CLIENT, Method::GET, "/data", &[]).await;
    assert!(!plain.has_cors());
    assert!(plain.varies_by_origin());

    edge.reconfigure(|domain| domain.cors.rejected_origin = RejectedOrigin::Forbid);
    let hits = edge.backend.hits();
    let forbidden = edge.get_from(CLIENT, "https://evil.test").await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(edge.backend.hits(), hits);

    let own_site = edge
        .send(
            CLIENT,
            Method::POST,
            "/data",
            &[("origin", "https://api.example.com")],
        )
        .await;
    assert_eq!(own_site.status, StatusCode::OK, "{own_site:?}");
    assert_eq!(edge.backend.hits(), hits + 1);

    edge.reconfigure(|domain| domain.cors.mode = CorsMode::Off);
    let untouched = edge.get_from(CLIENT, "https://evil.test").await;
    assert_eq!(
        untouched.header("access-control-allow-origin"),
        Some("https://backend.test")
    );
}

#[tokio::test]
async fn preflights_still_meet_the_waf_but_not_its_challenges() {
    let edge = Edge::start(|backend| {
        let mut domain = domain(backend);
        domain.cors = edge_cors(|_| {});
        domain
    })
    .await;

    let challenged_preflight = edge.preflight(PL_IP, APP).await;
    assert_eq!(challenged_preflight.status, StatusCode::NO_CONTENT);
    assert_eq!(
        challenged_preflight.header("access-control-allow-origin"),
        Some(APP)
    );

    let challenged = edge.get_from(PL_IP, APP).await;
    assert_eq!(challenged.status, StatusCode::FORBIDDEN);
    assert_eq!(
        challenged.header("access-control-allow-origin"),
        Some(APP),
        "a script reads the status instead of a network error"
    );

    let blocked = edge.preflight(BLOCKED_IP, APP).await;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN);
    assert_eq!(blocked.header("access-control-allow-origin"), Some(APP));

    edge.reconfigure(|domain| domain.cors.cors_on_errors = false);
    let bare = edge.get_from(BLOCKED_IP, APP).await;
    assert_eq!(bare.status, StatusCode::FORBIDDEN);
    assert!(!bare.has_cors());
    assert!(bare.varies_by_origin());

    assert_eq!(edge.backend.hits(), 0);
}

#[tokio::test]
async fn request_rules_fill_variables_and_cannot_forge_forwarding_headers() {
    let edge = Edge::start(|backend| {
        let mut domain = domain(backend);
        domain.waf.geoip_rules.clear();
        domain.headers = serde_json::from_value(serde_json::json!({
            "request": [
                { "op": "set", "name": "X-Edge", "value": "ditchddos" },
                { "op": "set", "name": "X-Client-Country", "value": "{country}" },
                { "op": "set", "name": "X-Seen", "value": "{client_ip} via {scheme}://{host} for {domain}" },
                { "op": "remove", "name": "X-Debug-*" },
                { "op": "remove", "name": "X-*" ,
                  "when": { "match_type": "exact", "pattern": "/strip" } },
                { "op": "append", "name": "X-Write", "value": "yes", "when": { "methods": ["POST"] } }
            ]
        }))
        .expect("headers");
        domain
    })
    .await;

    let forged = [
        ("x-forwarded-for", "10.9.9.9"),
        ("x-client-country", "US"),
        ("x-debug-token", "secret"),
        ("x-debugger", "kept"),
    ];
    let polish = edge.send(PL_IP, Method::GET, "/data", &forged).await;
    assert_eq!(polish.status, StatusCode::OK, "{polish:?}");
    assert_eq!(polish.received("x-edge"), ["ditchddos"]);
    assert_eq!(polish.received("x-client-country"), ["PL"]);
    assert_eq!(
        polish.received("x-seen"),
        [format!("{PL_IP} via http://{HOST_NAME} for {HOST_NAME}")]
    );
    assert_eq!(polish.received("x-forwarded-for"), [PL_IP]);
    assert!(polish.received("x-debug-token").is_empty());
    assert_eq!(polish.received("x-debugger"), ["kept"]);
    assert!(polish.received("x-write").is_empty());

    let unknown = edge.send(CLIENT, Method::POST, "/data", &forged).await;
    assert_eq!(unknown.received("x-client-country"), [""]);
    assert_eq!(unknown.received("x-write"), ["yes"]);

    let stripped = edge.send(CLIENT, Method::GET, "/strip", &forged).await;
    assert!(stripped.received("x-edge").is_empty());
    assert!(stripped.received("x-debugger").is_empty());
    assert_eq!(stripped.received("x-forwarded-for"), [CLIENT]);
    assert_eq!(stripped.received("x-real-ip"), [CLIENT]);
    assert_eq!(stripped.received("x-forwarded-proto"), ["http"]);
}

#[tokio::test]
async fn response_rules_apply_at_serve_time_including_cache_hits() {
    let edge = Edge::start(|backend| {
        let mut domain = domain(backend);
        domain.waf.geoip_rules.clear();
        domain.headers = serde_json::from_value(serde_json::json!({
            "security_preset": "basic",
            "response": [
                { "op": "remove", "name": "Server" },
                { "op": "remove", "name": "X-Powered-By" },
                { "op": "set", "name": "Set-Cookie", "value": "edge=1" },
                { "op": "set_if_absent", "name": "Cache-Control", "value": "no-store",
                  "when": { "match_type": "prefix", "pattern": "/api/", "status": "2xx" } },
                { "op": "set", "name": "X-Frame-Options", "value": "DENY" }
            ]
        }))
        .expect("headers");
        domain
    })
    .await;

    let api = edge.send(CLIENT, Method::GET, "/api/users", &[]).await;
    assert_eq!(api.status, StatusCode::OK);
    assert_eq!(api.header("server"), None);
    assert_eq!(api.header("x-powered-by"), None);
    assert_eq!(api.all("set-cookie"), ["edge=1"]);
    assert_eq!(api.header("cache-control"), Some("no-store"));
    assert_eq!(api.header("x-frame-options"), Some("DENY"));
    assert_eq!(api.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(
        api.header("referrer-policy"),
        Some("strict-origin-when-cross-origin")
    );

    let first = edge.send(CLIENT, Method::GET, "/app.js", &[]).await;
    let second = edge.send(CLIENT, Method::GET, "/app.js", &[]).await;
    assert_eq!(first.header("x-cache"), Some("MISS"));
    assert_eq!(second.header("x-cache"), Some("HIT"));
    assert_eq!(edge.backend.hits(), 2);
    for reply in [&first, &second] {
        assert_eq!(reply.header("server"), None);
        assert_eq!(reply.header("cache-control"), None);
        assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
    }

    edge.reconfigure(|domain| {
        domain.headers.response.clear();
        domain.headers.security_preset = ditchddos_l7::config::SecurityPreset::Off;
    });
    let after = edge.send(CLIENT, Method::GET, "/app.js", &[]).await;
    assert_eq!(after.header("x-cache"), Some("HIT"));
    assert_eq!(after.header("server"), Some("backend/1.0"));
    assert_eq!(after.header("x-content-type-options"), None);
    assert_eq!(edge.backend.hits(), 2, "no purge was needed");
}

#[tokio::test]
async fn error_pages_get_rules_only_when_asked_and_challenges_never() {
    let edge = Edge::start(|backend| {
        let mut domain = domain(backend);
        domain.headers = serde_json::from_value(serde_json::json!({
            "security_preset": "basic",
            "response": [{ "op": "set", "name": "X-Ray", "value": "{ray_id}" }]
        }))
        .expect("headers");
        domain
    })
    .await;

    let rejected = edge.send(BLOCKED_IP, Method::GET, "/", &[]).await;
    assert_eq!(rejected.status, StatusCode::FORBIDDEN);
    assert_eq!(rejected.header("x-ray"), None);
    assert_eq!(rejected.header("x-content-type-options"), None);

    edge.reconfigure(|domain| domain.headers.apply_to_errors = true);
    let rejected = edge.send(BLOCKED_IP, Method::GET, "/", &[]).await;
    let ray_id = rejected.header("x-ray").expect("ray header");
    assert!(
        rejected.body.contains(&format!("Ray ID: {ray_id}")),
        "the header and the page name one Ray ID"
    );
    assert_eq!(rejected.header("x-content-type-options"), Some("nosniff"));

    let challenged = edge.send(PL_IP, Method::GET, "/", &[]).await;
    assert_eq!(challenged.status, StatusCode::FORBIDDEN);
    assert_eq!(challenged.header("x-ray"), None);
    assert_eq!(challenged.header("x-content-type-options"), None);

    let served = edge.send(CLIENT, Method::GET, "/", &[]).await;
    let ray_id = served.header("x-ray").expect("ray header");
    assert_eq!(ray_id.len(), 16);
    assert_eq!(edge.backend.hits(), 1);
}

#[test]
fn invalid_cors_and_header_rules_are_refused_by_validation() {
    let backend = Backend {
        addr: "127.0.0.1:1".parse().expect("addr"),
        hits: Arc::default(),
    };
    let check = |domain: DomainConfig| {
        ditchddos_l7::config_check::validate_config(&DitchConfig {
            domains: vec![domain],
            ..DitchConfig::default()
        })
    };

    let mut star = domain(&backend);
    star.cors = edge_cors(|cors| cors.allowed_origins = vec!["*".into()]);
    let err = check(star).expect_err("star with credentials");
    assert!(
        err.contains(HOST_NAME) && err.contains("allowed_origins"),
        "{err}"
    );

    let mut managed = domain(&backend);
    managed.headers = HeadersConfig {
        request: vec![
            serde_json::from_value(
                serde_json::json!({ "op": "set", "name": "X-Real-IP", "value": "1.1.1.1" }),
            )
            .expect("rule"),
        ],
        ..HeadersConfig::default()
    };
    let err = check(managed).expect_err("forwarding header");
    assert!(err.contains("X-Real-IP"), "{err}");

    let mut cors_owned = domain(&backend);
    cors_owned.cors = edge_cors(|_| {});
    cors_owned.headers.response = vec![
        serde_json::from_value(serde_json::json!({
            "op": "set", "name": "Access-Control-Max-Age", "value": "1"
        }))
        .expect("rule"),
    ];
    let err = check(cors_owned).expect_err("cors header");
    assert!(err.contains("CORS mode"), "{err}");
}

#[tokio::test]
async fn websocket_upgrades_carry_both_rule_sets_and_still_upgrade() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let ws_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|mut req: Request<Incoming>| {
                    let saw = req
                        .headers()
                        .get("x-edge")
                        .cloned()
                        .unwrap_or_else(|| http::HeaderValue::from_static("nothing"));
                    let upgrade = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        let _ = upgrade.await;
                    });
                    let response = Response::builder()
                        .status(StatusCode::SWITCHING_PROTOCOLS)
                        .header("connection", "Upgrade")
                        .header("upgrade", "websocket")
                        .header("sec-websocket-accept", "test")
                        .header("server", "backend/1.0")
                        .header("x-backend-saw", saw)
                        .header("x-debug-info", "internal")
                        .body(Empty::<Bytes>::new())
                        .expect("101");
                    async move { Ok::<_, Infallible>(response) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let edge = Edge::start(|backend| {
        let mut domain = domain(backend);
        domain.mode = ditchddos_l7::config::DomainMode::proxy(format!("http://{ws_addr}"));
        domain.headers = serde_json::from_value(serde_json::json!({
            "request": [{ "op": "set", "name": "X-Edge", "value": "{scheme}" }],
            "response": [
                { "op": "remove", "name": "Server" },
                { "op": "set", "name": "X-Tunnel", "value": "yes" },
                { "op": "remove", "name": "X-Debug-*", "when": { "status": "1xx" } }
            ]
        }))
        .expect("headers");
        domain
    })
    .await;

    let stream = tokio::net::TcpStream::connect(edge.server.http_addr())
        .await
        .expect("connect");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection.with_upgrades());
    let req = Request::builder()
        .uri("/socket")
        .header(HOST, HOST_NAME)
        .header(USER_AGENT, CHROME)
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Empty::<Bytes>::new())
        .expect("request");
    let mut response = sender.send_request(req).await.expect("upgrade response");

    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    let headers = response.headers();
    assert_eq!(headers["x-backend-saw"], "http");
    assert_eq!(headers.get("server"), None);
    assert_eq!(headers["x-tunnel"], "yes");
    assert_eq!(headers.get("x-debug-info"), None);
    assert_eq!(headers["upgrade"], "websocket");
    hyper::upgrade::on(&mut response)
        .await
        .expect("the upgrade survives the rules");
}

#[tokio::test]
async fn a_path_rule_picks_the_cors_set_without_any_header_rules() {
    let partner = "https://partner.example";
    let edge = Edge::start(|backend| {
        let mut domain = domain(backend);
        domain.cors = edge_cors(|cors| {
            cors.paths = vec![
                serde_json::from_value(serde_json::json!({
                    "match_type": "prefix",
                    "pattern": "/public/",
                    "allowed_origins": [partner],
                    "allow_credentials": false,
                }))
                .expect("path rule"),
            ];
        });
        domain
    })
    .await;

    let under = edge
        .send(CLIENT, Method::GET, "/public/feed", &[("origin", partner)])
        .await;
    assert_eq!(
        under.header("access-control-allow-origin"),
        Some(partner),
        "{under:?}"
    );
    assert_eq!(under.header("access-control-allow-credentials"), None);

    let elsewhere = edge
        .send(CLIENT, Method::GET, "/private/feed", &[("origin", partner)])
        .await;
    assert_eq!(
        elsewhere.header("access-control-allow-origin"),
        None,
        "{elsewhere:?}"
    );

    let base = edge
        .send(CLIENT, Method::GET, "/private/feed", &[("origin", APP)])
        .await;
    assert_eq!(base.header("access-control-allow-origin"), Some(APP));
    assert_eq!(
        base.header("access-control-allow-credentials"),
        Some("true")
    );
}
