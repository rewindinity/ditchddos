use bytes::Bytes;
use ditchddos_l7::bans::ManualBans;
use ditchddos_l7::cluster::{ClusterManager, WorkerApi, WorkerApiContext};
use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig};
use ditchddos_l7::error_pages::ErrorPages;
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::notify::{Discord, NodeWatch, Notifier};
use ditchddos_l7::server::L7Server;
use ditchddos_l7::waf::WafEngine;
use ditchddos_l7::xdp::BanTable;
use ditchddos_l7::{OperatingMode, PanelContext, PanelServer};
use http::header::{CONTENT_TYPE, COOKIE, HOST, SET_COOKIE, USER_AGENT};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};

const SITE: &str = "shop.example.test";
const WEBHOOK: &str = "https://discord.com/api/webhooks/42/secret-token";
const API_KEY: &str = "cluster-key-for-the-notifications-test";
const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
const WAIT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
struct Received {
    method: Method,
    path: String,
    host: String,
    authorization: Option<String>,
    headers: http::HeaderMap,
    raw: Bytes,
    body: Value,
}

/// Answers like Discord's webhook API and records every request.
struct MockDiscord {
    addr: SocketAddr,
    received: Arc<Mutex<Vec<Received>>>,
    throttle_next: Arc<AtomicBool>,
    /// Every request path, throttled ones too.
    attempted: Arc<Mutex<Vec<String>>>,
}

impl MockDiscord {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let received: Arc<Mutex<Vec<Received>>> = Arc::default();
        let throttle_next = Arc::new(AtomicBool::new(false));
        let attempted: Arc<Mutex<Vec<String>>> = Arc::default();
        let posted = Arc::new(AtomicUsize::new(0));
        let (log, throttle) = (Arc::clone(&received), Arc::clone(&throttle_next));
        let tried = Arc::clone(&attempted);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (log, throttle, posted, tried) = (
                    Arc::clone(&log),
                    Arc::clone(&throttle),
                    Arc::clone(&posted),
                    Arc::clone(&tried),
                );
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let (log, throttle, posted, tried) = (
                            Arc::clone(&log),
                            Arc::clone(&throttle),
                            Arc::clone(&posted),
                            Arc::clone(&tried),
                        );
                        async move {
                            let (parts, body) = req.into_parts();
                            let bytes = body.collect().await.expect("body").to_bytes();
                            tried.lock().expect("tried").push(
                                parts
                                    .uri
                                    .path_and_query()
                                    .map(ToString::to_string)
                                    .unwrap_or_default(),
                            );
                            if throttle.swap(false, Ordering::SeqCst) {
                                let limited = Response::builder()
                                    .status(StatusCode::TOO_MANY_REQUESTS)
                                    .header(CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(
                                        r#"{"message":"rate limited","retry_after":0.2,"global":false}"#,
                                    )))
                                    .expect("429");
                                return Ok::<_, Infallible>(limited);
                            }
                            log.lock().expect("log").push(Received {
                                method: parts.method.clone(),
                                path: parts
                                    .uri
                                    .path_and_query()
                                    .map(ToString::to_string)
                                    .unwrap_or_default(),
                                host: parts
                                    .headers
                                    .get(HOST)
                                    .and_then(|host| host.to_str().ok())
                                    .unwrap_or_default()
                                    .to_string(),
                                authorization: parts
                                    .headers
                                    .get(http::header::AUTHORIZATION)
                                    .and_then(|value| value.to_str().ok())
                                    .map(str::to_owned),
                                headers: parts.headers.clone(),
                                raw: bytes.clone(),
                                body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
                            });
                            let reply = if parts.method == Method::POST {
                                let id = posted.fetch_add(1, Ordering::SeqCst) + 1;
                                json!({ "id": format!("m{id}") })
                            } else {
                                json!({})
                            };
                            Ok(Response::builder()
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(reply.to_string())))
                                .expect("reply"))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            addr,
            received,
            throttle_next,
            attempted,
        }
    }

    fn discord(&self) -> Discord {
        Discord::new(
            Some(&format!("http://{}", self.addr)),
            Duration::from_millis(50),
        )
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().expect("log").clone()
    }

    async fn wait_for(&self, count: usize) -> Vec<Received> {
        let deadline = Instant::now() + WAIT;
        loop {
            let received = self.received();
            if received.len() >= count {
                return received;
            }
            assert!(
                Instant::now() < deadline,
                "expected {count} requests, got {received:#?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

async fn spawn_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

fn site(backend: SocketAddr) -> DomainConfig {
    serde_json::from_value(json!({
        "domain": SITE,
        "mode": { "type": "proxy", "backend_url": format!("http://{backend}") },
        "protocols": { "http3": false },
        "waf": {
            "rate_limit": { "enabled": false },
            "path_filter": { "custom_rules": [{
                "id": "no-admin", "match_type": "exact", "pattern": "/admin", "action": "drop"
            }] },
        },
        "uptime_monitor": { "enabled": false },
    }))
    .expect("domain")
}

fn detection() -> Value {
    json!({
        "mode": "fixed",
        "min_rps": 20,
        "start_after_secs": 1,
        "end_after_secs": 2,
        "update_every_secs": 1,
    })
}

struct Edge {
    _tmp: TempDir,
    server: L7Server,
    api: WorkerApi,
}

impl Edge {
    async fn start() -> Self {
        let backend = spawn_backend().await;
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        let mut config = DitchConfig {
            node_id: "edge-1".to_string(),
            domains: vec![site(backend)],
            ..DitchConfig::default()
        };
        config.cluster.api_key = Some(API_KEY.to_string());
        config.cluster.api_bind = "127.0.0.1:0".to_string();
        config.notifications.attack_detection =
            serde_json::from_value(detection()).expect("detection");
        ditchddos_l7::config_check::validate_config(&config).expect("valid");
        // Loopback mocks; written before loading, since a default load would turn the
        // process-wide outbound policy back off under another test.
        config.allow_private_outbound = true;
        ConfigEngine::write_file(layout.config_file(), &config).expect("write");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");

        let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
        let server = L7Server::builder(engine.clone())
            .ip_sets(ip_sets.clone())
            .waf_engine(WafEngine::standard(ip_sets.clone()))
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");
        let api = WorkerApi::start(WorkerApiContext {
            engine,
            layout: layout.clone(),
            ip_sets,
            error_pages: ErrorPages::new(layout.templates_errors_dir()),
            certs: Arc::clone(server.cert_registry()),
            acme: None,
            cache: server.response_cache().clone(),
            xdp: Arc::new(BanTable::default()),
            xdp_active: false,
            manual_bans: ManualBans::load(layout.bans_file()).expect("bans"),
            watch: NodeWatch {
                detector: server.detector().clone(),
                telemetry: server.telemetry().clone(),
                bans: None,
                upstreams: server.upstream_health().clone(),
                feeds: None,
                under_attack: server.under_attack().clone(),
                defense: None,
            },
        })
        .await
        .expect("start API")
        .expect("API enabled");
        Self {
            _tmp: tmp,
            server,
            api,
        }
    }

    /// Sends requests for `/admin`, which a path rule drops, until `stop` is set.
    fn flood(&self, stop: Arc<AtomicBool>) -> tokio::task::JoinHandle<()> {
        let addr = self.server.http_addr();
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let stream = TcpStream::connect(addr).await.expect("connect");
                let (mut sender, connection) =
                    hyper::client::conn::http1::handshake(TokioIo::new(stream))
                        .await
                        .expect("handshake");
                tokio::spawn(connection);
                for _ in 0..50 {
                    let req = Request::builder()
                        .uri("/admin")
                        .header(HOST, SITE)
                        .header(USER_AGENT, CHROME)
                        .body(Empty::<Bytes>::new())
                        .expect("request");
                    let Ok(reply) = sender.send_request(req).await else {
                        break;
                    };
                    let _ = reply.into_body().collect().await;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    }

    async fn wait_until(
        &self,
        what: &str,
        done: impl Fn(&[ditchddos_l7::notify::Incident]) -> bool,
    ) {
        let deadline = Instant::now() + WAIT;
        loop {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_secs();
            if done(&self.server.detector().incidents(now)) {
                return;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn panel_engine(tmp: &TempDir, worker: Option<SocketAddr>) -> (ConfigEngine, DirectoryLayout) {
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let mut config: DitchConfig = serde_json::from_value(json!({
        "node_id": "panel",
        "notifications": {
            "discord": [{
                "name": "ops",
                "webhook_url": WEBHOOK,
                "events": ["attack_l7", "node_down"],
                "mention_role_id": "999",
            }],
            "attack_detection": detection(),
        },
    }))
    .expect("panel config");
    config.listeners.panel_bind = "127.0.0.1:0".to_string();
    if let Some(worker) = worker {
        config.cluster.api_key = Some(API_KEY.to_string());
        config.cluster.worker_nodes = vec![format!("http://{worker}")];
    }
    ditchddos_l7::config_check::validate_config(&config).expect("valid");
    // Loopback mocks; written before loading, since a default load would turn the
    // process-wide outbound policy back off under another test.
    config.allow_private_outbound = true;
    ConfigEngine::write_file(layout.config_file(), &config).expect("write");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    (engine, layout)
}

fn title(received: &Received) -> &str {
    received.body["embeds"][0]["title"]
        .as_str()
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attack_on_a_worker_is_announced_edited_in_place_and_summarised() {
    let discord = MockDiscord::spawn().await;
    let ntfy = MockDiscord::spawn().await;
    let edge = Edge::start().await;
    let tmp = TempDir::new().expect("tempdir");
    let (engine, layout) = panel_engine(&tmp, Some(edge.api.local_addr().expect("listening")));
    let mut config = (*engine.snapshot()).clone();
    config.notifications.ntfy = vec![
        serde_json::from_value(json!({
            "name": "phone", "server_url": format!("http://{}", ntfy.addr), "topic": "ditch",
            "events": ["attack_l7"], "domains": [SITE],
        }))
        .expect("ntfy"),
    ];
    engine.save_local(config).expect("save");
    let reports = ditchddos_l7::notify::ReportStore::load(layout.reports_dir());
    let notifier = Notifier::new(
        engine.clone(),
        ClusterManager::new(engine, layout),
        None,
        ditchddos_l7::notify::Channels::with_discord(discord.discord()),
    )
    .with_reports(reports.clone());

    let stop = Arc::new(AtomicBool::new(false));
    let flood = edge.flood(Arc::clone(&stop));
    edge.wait_until("an open incident", |incidents| {
        incidents.iter().any(|incident| incident.ended_at.is_none())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1200)).await;

    notifier.poll().await;
    let start = discord.wait_for(1).await.remove(0);
    assert_eq!(start.method, Method::POST);
    assert_eq!(start.path, "/api/webhooks/42/secret-token?wait=true");
    assert_eq!(start.host, "discord.com");
    assert!(
        title(&start).starts_with("Attack on shop"),
        "{}",
        title(&start)
    );
    assert_eq!(start.body["content"], "<@&999>");
    assert_eq!(
        start.body["allowed_mentions"],
        json!({ "parse": [], "roles": ["999"] })
    );
    let incidents = notifier.incidents();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].domain.as_deref(), Some(SITE));
    assert_eq!(
        incidents[0].nodes,
        [format!(
            "http://{}",
            edge.api.local_addr().expect("listening")
        )]
    );
    assert_eq!(incidents[0].layer, "path rules");

    tokio::time::sleep(Duration::from_millis(1100)).await;
    notifier.poll().await;
    let update = discord.wait_for(2).await.remove(1);
    assert_eq!(update.method, Method::PATCH);
    assert_eq!(update.path, "/api/webhooks/42/secret-token/messages/m1");
    assert!(title(&update).ends_with("(ongoing)"));
    assert!(update.body.get("content").is_none());

    stop.store(true, Ordering::SeqCst);
    flood.await.expect("flood");
    edge.wait_until("the incident to end", |incidents| {
        incidents.iter().all(|incident| incident.ended_at.is_some())
    })
    .await;

    discord.throttle_next.store(true, Ordering::SeqCst);
    notifier.poll().await;
    let received = discord.wait_for(4).await;
    let ended = received
        .iter()
        .find(|message| title(message).ends_with("(ended)"))
        .expect("ended edit");
    assert_eq!(ended.method, Method::PATCH);
    let summary = received
        .iter()
        .find(|message| title(message).starts_with("Summary"))
        .expect("summary");
    assert_eq!(summary.method, Method::POST);
    assert!(summary.body.get("content").is_none());
    let fields = summary.body["embeds"][0]["fields"]
        .as_array()
        .expect("fields");
    let field = |name: &str| {
        fields
            .iter()
            .find(|field| field["name"] == name)
            .and_then(|field| field["value"].as_str())
            .unwrap_or_default()
            .to_string()
    };
    assert!(field("Top paths").starts_with("/admin — "), "{fields:#?}");
    assert!(
        field("Top rules").starts_with("path\\:no\\-admin — "),
        "{fields:#?}"
    );
    assert!(
        field("Top client IPs").starts_with("127\\.0\\.0\\.1 — "),
        "{fields:#?}"
    );
    assert!(notifier.incidents()[0].ended_at.is_some());

    let pushed = ntfy.wait_for(2).await;
    let titles: Vec<&str> = pushed
        .iter()
        .map(|message| message.body["title"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(
        titles,
        [
            format!("Attack on {SITE}"),
            format!("Summary: Attack on {SITE}")
        ],
        "a push service cannot edit, so updates stay on Discord"
    );
    assert_eq!(pushed[0].body["priority"], 4);

    let summary = reports
        .list()
        .into_iter()
        .next()
        .expect("a report was written");
    assert_eq!(summary.domain.as_deref(), Some(SITE));
    let saved = reports.get(&summary.id).expect("report");
    assert!(saved.incident.ended_at.is_some());
    let blocked: u64 = saved.timeline.iter().map(|second| second.blocked).sum();
    assert!(blocked > 0, "{:?}", saved.timeline);
    assert_eq!(saved.resolution_secs, 1);
    let client = &saved.clients[0];
    assert_eq!(client.ip, "127.0.0.1");
    assert!(client.blocked > 0 && client.passed == 0, "{client:?}");
    assert_eq!(
        client.state,
        Some(ditchddos_l7::notify::Mitigation::Blocked),
        "path rules drop without banning"
    );
    assert_eq!(pushed[1].body["priority"], 3);
    assert!(
        pushed[1].body["message"]
            .as_str()
            .is_some_and(|text| text.contains("Top paths: /admin — ")),
        "{:?}",
        pushed[1].body
    );

    edge.api.shutdown().await;
    edge.server.shutdown().await;
}

struct Panel {
    addr: SocketAddr,
    server: PanelServer,
    cookie: String,
}

impl Panel {
    async fn start(tmp: &TempDir, discord: Discord) -> Self {
        let (engine, layout) = panel_engine(tmp, None);
        let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
        let server = PanelServer::start_with_discord(
            PanelContext {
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
            },
            discord,
        )
        .await
        .expect("start panel");
        let addr = server.local_addr();
        let password = fs::read_to_string(tmp.path().join("panel-initial-password"))
            .expect("password")
            .trim()
            .to_string();
        let mut panel = Self {
            addr,
            server,
            cookie: String::new(),
        };
        let (status, headers, _) = panel
            .send(
                Method::POST,
                "/api/login",
                json!({ "username": "admin", "password": password }).to_string(),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        panel.cookie = headers[SET_COOKIE]
            .to_str()
            .expect("cookie")
            .split(';')
            .next()
            .expect("pair")
            .to_string();
        panel
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: String,
    ) -> (StatusCode, http::HeaderMap, String) {
        let stream = TcpStream::connect(self.addr).await.expect("connect");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("handshake");
        tokio::spawn(connection);
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, format!("panel.test:{}", self.addr.port()))
            .header("x-ditch-panel", "1")
            .header(COOKIE, &self.cookie)
            .body(Full::new(Bytes::from(body)))
            .expect("request");
        let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
        let body = body.collect().await.expect("body").to_bytes();
        (
            parts.status,
            parts.headers,
            String::from_utf8_lossy(&body).into_owned(),
        )
    }
}

#[tokio::test]
async fn the_panel_never_returns_a_webhook_url_and_sends_a_test_message() {
    let discord = MockDiscord::spawn().await;
    let tmp = TempDir::new().expect("tempdir");
    let panel = Panel::start(&tmp, discord.discord()).await;

    let (status, _, body) = panel
        .send(Method::GET, "/api/notifications", String::new())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("secret-token"), "{body}");
    let view: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(view["webhooks"][0]["name"], "ops");
    assert_eq!(view["webhooks"][0]["url_set"], true);

    let renamed = json!({ "webhooks": [{
        "name": "alerts", "previous_name": "ops", "events": ["attack_l7"],
        "mention_role_id": "",
    }] });
    let (status, _, body) = panel
        .send(Method::PUT, "/api/notifications", renamed.to_string())
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.contains("secret-token"), "{body}");
    let stored = fs::read_to_string(tmp.path().join("config.json")).expect("config");
    assert!(
        stored.contains(WEBHOOK),
        "the URL was kept under the new name"
    );

    let elsewhere = json!({ "webhooks": [{
        "name": "alerts", "webhook_url": "https://evil.example/hook/other-secret",
        "events": ["attack_l7"],
    }] });
    let (status, _, body) = panel
        .send(Method::PUT, "/api/notifications", elsewhere.to_string())
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!body.contains("other-secret"), "{body}");

    let (status, _, body) = panel
        .send(Method::POST, "/api/notifications/test", String::new())
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let deliveries: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(
        deliveries,
        json!([{ "channel": "discord", "name": "alerts", "error": null }])
    );
    let sent = discord.wait_for(1).await;
    assert_eq!(sent[0].path, "/api/webhooks/42/secret-token?wait=true");
    assert_eq!(sent[0].body["allowed_mentions"], json!({ "parse": [] }));

    let (status, _, _) = panel
        .send(
            Method::POST,
            "/api/notifications/test",
            json!({ "name": "nobody" }).to_string(),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    panel.server.shutdown().await;
}

#[tokio::test]
async fn webhook_urls_and_discord_settings_never_reach_a_worker() {
    let tmp = TempDir::new().expect("tempdir");
    let (engine, _layout) = panel_engine(&tmp, None);
    let pushed = ditchddos_l7::cluster::shared_config(&engine.load());

    assert!(pushed.notifications.discord.is_empty());
    assert_eq!(pushed.notifications.attack_detection.min_rps, 20);
}

/// Takes one session, answers like a relay that wants a login, and returns every line it read.
async fn smtp_relay() -> (u16, tokio::task::JoinHandle<Vec<String>>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        let mut seen = Vec::new();
        let mut data = false;
        write
            .write_all(b"220 relay ESMTP\r\n")
            .await
            .expect("greet");
        while let Ok(Some(line)) = lines.next_line().await {
            seen.push(line.clone());
            let answer: &[u8] = if data {
                if line != "." {
                    continue;
                }
                data = false;
                b"250 queued\r\n"
            } else if line.starts_with("EHLO") {
                b"250-relay\r\n250 AUTH PLAIN\r\n"
            } else if line.starts_with("AUTH") {
                b"235 ok\r\n"
            } else if line == "DATA" {
                data = true;
                b"354 go on\r\n"
            } else if line == "QUIT" {
                write.write_all(b"221 bye\r\n").await.expect("bye");
                break;
            } else {
                b"250 ok\r\n"
            };
            write.write_all(answer).await.expect("answer");
        }
        seen
    });
    (port, task)
}

#[tokio::test]
async fn ntfy_and_email_channels_keep_their_secrets_and_send_tests() {
    let ntfy = MockDiscord::spawn().await;
    let (smtp_port, smtp) = smtp_relay().await;
    let tmp = TempDir::new().expect("tempdir");
    let panel = Panel::start(&tmp, Discord::default()).await;

    let update = |token: Option<&str>, password: Option<&str>| {
        json!({
            "webhooks": [],
            "ntfy": [{
                "name": "phone",
                "server_url": format!("http://{}", ntfy.addr),
                "topic": "ditch-alerts",
                "auth": "token",
                "access_token": token,
                "priority": "urgent",
                "tags": ["shield"],
                "events": ["attack_l7"],
                "domains": [SITE],
            }],
            "email": [{
                "name": "oncall",
                "smtp_host": "127.0.0.1",
                "smtp_port": smtp_port,
                "tls": "none",
                "username": "alerts",
                "password": password,
                "from": "DitchDDoS <alerts@example.com>",
                "to": ["oncall@example.com"],
                "events": ["attack_l7", "node_down"],
            }],
        })
        .to_string()
    };
    let (status, _, body) = panel
        .send(
            Method::PUT,
            "/api/notifications",
            update(None, Some("smtp-pw")),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a token is needed: {body}"
    );

    let (status, _, body) = panel
        .send(
            Method::PUT,
            "/api/notifications",
            update(Some("tk_secret"), Some("smtp-pw")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        !body.contains("tk_secret") && !body.contains("smtp-pw"),
        "{body}"
    );
    let view: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(view["ntfy"][0]["auth"], "token");
    assert_eq!(view["ntfy"][0]["token_set"], true);
    assert_eq!(view["email"][0]["password_set"], true);

    let (status, _, body) = panel
        .send(Method::PUT, "/api/notifications", update(None, None))
        .await;
    assert_eq!(status, StatusCode::OK, "left-out secrets are kept: {body}");
    let stored = fs::read_to_string(tmp.path().join("config.json")).expect("config");
    assert!(stored.contains("tk_secret") && stored.contains("smtp-pw"));

    let (status, _, body) = panel
        .send(
            Method::POST,
            "/api/notifications/test",
            json!({ "channel": "ntfy", "name": "phone" }).to_string(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).expect("json"),
        json!([{ "channel": "ntfy", "name": "phone", "error": null }])
    );
    let published = &ntfy.wait_for(1).await[0];
    assert_eq!(
        (published.method.clone(), published.path.as_str()),
        (Method::POST, "/")
    );
    assert_eq!(published.authorization.as_deref(), Some("Bearer tk_secret"));
    assert_eq!(published.body["topic"], "ditch-alerts");
    assert_eq!(published.body["title"], "DitchDDoS test message");
    assert_eq!(published.body["priority"], 5);
    assert_eq!(
        published.body["tags"],
        json!(["information_source", "shield"])
    );
    assert!(
        published.body["message"]
            .as_str()
            .is_some_and(|text| text.contains("on panel reach") && !text.contains('*')),
        "{published:?}"
    );

    let (status, _, body) = panel
        .send(
            Method::POST,
            "/api/notifications/test",
            json!({ "channel": "email" }).to_string(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).expect("json"),
        json!([{ "channel": "email", "name": "oncall", "error": null }])
    );
    let session = smtp.await.expect("relay");
    assert!(
        session.iter().any(|line| line.starts_with("AUTH PLAIN ")),
        "{session:?}"
    );
    assert!(session.contains(&"MAIL FROM:<alerts@example.com>".to_string()));
    assert!(session.contains(&"RCPT TO:<oncall@example.com>".to_string()));
    assert!(
        session
            .iter()
            .any(|line| line.starts_with("Subject: [DitchDDoS] DitchDDoS test message"))
    );

    let (status, _, _) = panel
        .send(
            Method::POST,
            "/api/notifications/test",
            json!({ "channel": "discord" }).to_string(),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "no Discord webhook is left"
    );

    let pushed = ditchddos_l7::cluster::shared_config(
        &ConfigEngine::read_file(&tmp.path().join("config.json")).expect("read"),
    );
    assert!(pushed.notifications.ntfy.is_empty() && pushed.notifications.email.is_empty());

    panel.server.shutdown().await;
}

#[tokio::test]
async fn matrix_and_generic_webhooks_post_signed_localized_and_once() {
    use ditchddos_l7::notify::webhook_signature;

    let mock = MockDiscord::spawn().await;
    let tmp = TempDir::new().expect("tempdir");
    let panel = Panel::start(&tmp, Discord::default()).await;
    let update = json!({
        "webhooks": [],
        "language": "de",
        "matrix": [{
            "name": "room",
            "homeserver_url": format!("http://{}", mock.addr),
            "access_token": "mx_secret",
            "room_id": "!ops:example.org",
            "mentions": ["@admin:example.org"],
            "events": ["attack_l7"],
        }],
        "generic_webhooks": [{
            "name": "siem",
            "url": format!("http://{}/hook?source=ditch", mock.addr),
            "method": "PUT",
            "headers": { "Authorization": "Bearer siem_secret" },
            "secret": "hmac_secret",
            "events": ["attack_l7", "node_down"],
        }],
    });
    let (status, _, body) = panel
        .send(Method::PUT, "/api/notifications", update.to_string())
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for secret in ["mx_secret", "siem_secret", "hmac_secret"] {
        assert!(!body.contains(secret), "{secret} in {body}");
    }
    let view: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(view["generic_webhooks"][0]["secret_set"], true);
    assert_eq!(
        view["generic_webhooks"][0]["header_names"],
        json!(["Authorization"])
    );
    assert_eq!(view["matrix"][0]["token_set"], true);

    let (status, _, body) = panel
        .send(
            Method::POST,
            "/api/notifications/test",
            json!({ "channel": "webhook", "name": "siem" }).to_string(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hook = mock.wait_for(1).await[0].clone();
    assert_eq!(hook.method, Method::PUT);
    assert_eq!(hook.path, "/hook?source=ditch");
    assert_eq!(hook.authorization.as_deref(), Some("Bearer siem_secret"));
    assert_eq!(hook.body["version"], 1);
    assert_eq!(hook.body["node"], "panel");
    assert_eq!(hook.body["title"], "DitchDDoS-Testnachricht");
    let timestamp: u64 = hook.headers["x-ditch-timestamp"]
        .to_str()
        .expect("text")
        .parse()
        .expect("number");
    assert_eq!(
        hook.headers["x-ditch-signature"].to_str().expect("text"),
        webhook_signature("hmac_secret", timestamp, &hook.raw)
    );

    mock.throttle_next.store(true, Ordering::SeqCst);
    let (status, _, body) = panel
        .send(
            Method::POST,
            "/api/notifications/test",
            json!({ "channel": "matrix", "name": "room" }).to_string(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).expect("json"),
        json!([{ "channel": "matrix", "name": "room", "error": null }])
    );
    let room = mock.wait_for(2).await[1].clone();
    assert_eq!(room.method, Method::PUT);
    assert!(
        room.path.starts_with(
            "/_matrix/client/v3/rooms/%21ops%3Aexample%2Eorg/send/m.room.message/ditch-"
        ),
        "{}",
        room.path
    );
    assert_eq!(room.authorization.as_deref(), Some("Bearer mx_secret"));
    assert_eq!(
        room.body["m.mentions"]["user_ids"],
        json!(["@admin:example.org"])
    );
    let attempts: Vec<String> = mock
        .attempted
        .lock()
        .expect("attempts")
        .iter()
        .filter(|path| path.starts_with("/_matrix"))
        .cloned()
        .collect();
    assert_eq!(attempts.len(), 2, "one throttled attempt and its retry");
    assert_eq!(attempts[0], attempts[1], "a retry keeps its transaction id");
    server_down(panel).await;
}

async fn server_down(panel: Panel) {
    panel.server.shutdown().await;
}
