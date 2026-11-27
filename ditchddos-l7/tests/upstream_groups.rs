use bytes::Bytes;
use ditchddos_l7::config::{
    BackendConfig, Balancing, ConfigEngine, DitchConfig, DomainConfig, DomainMode,
    MonitorVerifyMode, ProxyConfig,
};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::ring_crypto_provider;
use http::header::{HOST, USER_AGENT};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpSocket};
use tokio_rustls::TlsAcceptor;

const HOST_NAME: &str = "app.example.com";
const MONITOR_AGENT: &str =
    "Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)";

/// Answers with its name, `/slow` after a second, `/healthz` with `health`, and anything else with
/// `status`.
struct Backend {
    name: &'static str,
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    status: Arc<AtomicU16>,
    health: Arc<AtomicU16>,
}

impl Backend {
    async fn spawn(name: &'static str) -> Self {
        Self::spawn_with_tls(name, None).await
    }

    async fn spawn_with_tls(name: &'static str, tls: Option<TlsAcceptor>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let status = Arc::new(AtomicU16::new(200));
        let health = Arc::new(AtomicU16::new(200));
        let (hits_bg, status_bg, health_bg) =
            (Arc::clone(&hits), Arc::clone(&status), Arc::clone(&health));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (hits, status, health, tls) = (
                    Arc::clone(&hits_bg),
                    Arc::clone(&status_bg),
                    Arc::clone(&health_bg),
                    tls.clone(),
                );
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let (hits, status, health) =
                            (Arc::clone(&hits), Arc::clone(&status), Arc::clone(&health));
                        async move {
                            let code = match req.uri().path() {
                                "/healthz" => health.load(Ordering::SeqCst),
                                "/slow" => {
                                    hits.fetch_add(1, Ordering::SeqCst);
                                    tokio::time::sleep(Duration::from_secs(1)).await;
                                    200
                                }
                                _ => {
                                    hits.fetch_add(1, Ordering::SeqCst);
                                    status.load(Ordering::SeqCst)
                                }
                            };
                            let mut resp = Response::new(Full::new(Bytes::from(name)));
                            *resp.status_mut() = StatusCode::from_u16(code).expect("status");
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let builder = hyper::server::conn::http1::Builder::new();
                    match tls {
                        Some(acceptor) => {
                            if let Ok(stream) = acceptor.accept(stream).await {
                                let _ = builder
                                    .serve_connection(TokioIo::new(stream), service)
                                    .await;
                            }
                        }
                        None => {
                            let _ = builder
                                .serve_connection(TokioIo::new(stream), service)
                                .await;
                        }
                    }
                });
            }
        });
        Self {
            name,
            addr,
            hits,
            status,
            health,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

/// A port nothing listens on, so connecting is refused at once.
/// Bound without `SO_REUSEADDR` and never listening, so connections are refused and no parallel
/// test can take the port. The socket is leaked to hold the port for the rest of the run.
async fn dead_url() -> String {
    let socket = TcpSocket::new_v4().expect("socket");
    socket
        .bind("127.0.0.1:0".parse().expect("addr"))
        .expect("bind");
    let addr = socket.local_addr().expect("addr");
    std::mem::forget(socket);
    format!("http://{addr}")
}

fn member(url: String, weight: u32, backup: bool) -> BackendConfig {
    BackendConfig {
        url,
        weight,
        backup,
    }
}

struct Edge {
    _tmp: TempDir,
    server: L7Server,
}

async fn start(proxy: ProxyConfig, change: impl FnOnce(&mut DomainConfig)) -> Edge {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": HOST_NAME,
        "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
        "optimization": { "cache_enabled": false },
        "waf": { "anti_bot": { "cli_tools_action": "pass" }, "rate_limit": { "enabled": false } }
    }))
    .expect("domain");
    domain.mode = DomainMode::Proxy(proxy);
    domain.limits.connect_timeout_ms = 1000;
    change(&mut domain);
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    engine
        .save_local(DitchConfig {
            domains: vec![domain],
            ..DitchConfig::default()
        })
        .expect("save");
    let server = L7Server::builder(engine)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind");
    Edge { _tmp: tmp, server }
}

async fn send(
    edge: &Edge,
    source: &str,
    method: Method,
    path: &str,
    agent: Option<&str>,
) -> (StatusCode, String) {
    let socket = TcpSocket::new_v4().expect("socket");
    socket
        .bind(SocketAddr::new(source.parse::<IpAddr>().expect("ip"), 0))
        .expect("bind");
    let stream = socket
        .connect(edge.server.http_addr())
        .await
        .expect("connect");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection);
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, HOST_NAME);
    if let Some(agent) = agent {
        builder = builder.header(USER_AGENT, agent);
    }
    let resp = sender
        .send_request(builder.body(Empty::<Bytes>::new()).expect("request"))
        .await
        .expect("send");
    let status = resp.status();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn get(edge: &Edge) -> (StatusCode, String) {
    send(edge, "127.0.0.1", Method::GET, "/", None).await
}

fn group(balancing: Balancing, backends: Vec<BackendConfig>) -> ProxyConfig {
    ProxyConfig {
        backends,
        balancing,
        ..ProxyConfig::default()
    }
}

#[tokio::test]
async fn round_robin_spreads_by_weight() {
    let (a, b) = (Backend::spawn("a").await, Backend::spawn("b").await);
    let edge = start(
        group(
            Balancing::RoundRobin,
            vec![member(a.url(), 2, false), member(b.url(), 1, false)],
        ),
        |_| {},
    )
    .await;

    for _ in 0..30 {
        assert_eq!(get(&edge).await.0, StatusCode::OK);
    }

    assert_eq!((a.hits(), b.hits()), (20, 10));
}

#[tokio::test]
async fn the_single_backend_form_still_works() {
    let a = Backend::spawn("a").await;
    let edge = start(
        ProxyConfig {
            backend_url: a.url(),
            ..ProxyConfig::default()
        },
        |_| {},
    )
    .await;

    assert_eq!(get(&edge).await, (StatusCode::OK, "a".to_string()));
}

#[tokio::test]
async fn consecutive_5xx_take_a_backend_out_until_its_cooldown_ends() {
    let (a, b) = (Backend::spawn("a").await, Backend::spawn("b").await);
    a.status.store(503, Ordering::SeqCst);
    let mut proxy = group(
        Balancing::RoundRobin,
        vec![member(a.url(), 1, false), member(b.url(), 1, false)],
    );
    proxy.fail_cooldown_secs = 1;
    let edge = start(proxy, |_| {}).await;

    for _ in 0..6 {
        get(&edge).await;
    }
    assert_eq!(a.hits(), 3);
    for _ in 0..6 {
        assert_eq!(get(&edge).await, (StatusCode::OK, "b".to_string()));
    }

    a.status.store(200, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let after: Vec<String> = get_many(&edge, 4).await;
    assert!(after.contains(&"a".to_string()), "{after:?}");
}

async fn get_many(edge: &Edge, count: usize) -> Vec<String> {
    let mut bodies = Vec::new();
    for _ in 0..count {
        bodies.push(get(edge).await.1);
    }
    bodies
}

#[tokio::test]
async fn an_idempotent_request_fails_over_and_a_post_does_not() {
    let b = Backend::spawn("b").await;
    let mut proxy = group(
        Balancing::RoundRobin,
        vec![
            member(dead_url().await, 1, false),
            member(b.url(), 1, false),
        ],
    );
    proxy.max_fails = 0;
    let edge = start(proxy, |_| {}).await;

    for method in [Method::GET, Method::HEAD, Method::OPTIONS, Method::GET] {
        let (status, _) = send(&edge, "127.0.0.1", method.clone(), "/", None).await;
        assert_eq!(status, StatusCode::OK, "{method}");
    }

    let mut posts = Vec::new();
    for _ in 0..4 {
        posts.push(send(&edge, "127.0.0.1", Method::POST, "/", None).await.0);
    }
    assert!(posts.contains(&StatusCode::BAD_GATEWAY), "{posts:?}");
    assert!(posts.contains(&StatusCode::OK), "{posts:?}");
}

#[tokio::test]
async fn a_backup_serves_only_once_every_primary_is_down() {
    let (primary, spare) = (
        Backend::spawn("primary").await,
        Backend::spawn("spare").await,
    );
    let edge = start(
        group(
            Balancing::RoundRobin,
            vec![
                member(primary.url(), 1, false),
                member(spare.url(), 1, true),
            ],
        ),
        |_| {},
    )
    .await;
    for _ in 0..4 {
        assert_eq!(get(&edge).await.1, "primary");
    }

    primary.status.store(502, Ordering::SeqCst);
    for _ in 0..3 {
        get(&edge).await;
    }

    assert_eq!(get(&edge).await, (StatusCode::OK, "spare".to_string()));
    assert_eq!(spare.hits(), 1);
}

#[tokio::test]
async fn failover_reaches_a_backup_when_the_only_primary_refuses() {
    let spare = Backend::spawn("spare").await;
    let edge = start(
        group(
            Balancing::RoundRobin,
            vec![
                member(dead_url().await, 1, false),
                member(spare.url(), 1, true),
            ],
        ),
        |_| {},
    )
    .await;

    assert_eq!(get(&edge).await, (StatusCode::OK, "spare".to_string()));
}

#[tokio::test]
async fn least_connections_steers_around_a_busy_backend() {
    let (a, b) = (Backend::spawn("a").await, Backend::spawn("b").await);
    let edge = Arc::new(
        start(
            group(
                Balancing::LeastConnections,
                vec![member(a.url(), 1, false), member(b.url(), 1, false)],
            ),
            |_| {},
        )
        .await,
    );
    let slow_edge = Arc::clone(&edge);
    let slow = tokio::spawn(async move {
        send(&slow_edge, "127.0.0.1", Method::GET, "/slow", None)
            .await
            .1
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let quick = get_many(&edge, 4).await;
    let busy = slow.await.expect("slow");

    assert!(
        quick.iter().all(|name| *name != busy),
        "{busy} also got {quick:?}"
    );
}

#[tokio::test]
async fn ip_hash_keeps_each_client_on_one_backend() {
    let (a, b, c) = (
        Backend::spawn("a").await,
        Backend::spawn("b").await,
        Backend::spawn("c").await,
    );
    let edge = start(
        group(
            Balancing::IpHash,
            vec![
                member(a.url(), 1, false),
                member(b.url(), 1, false),
                member(c.url(), 1, false),
            ],
        ),
        |_| {},
    )
    .await;

    let mut seen: HashMap<String, String> = HashMap::new();
    for round in 0..3 {
        for last in 1..=12 {
            let source = format!("127.0.1.{last}");
            let (_, name) = send(&edge, &source, Method::GET, "/", None).await;
            if round == 0 {
                seen.insert(source, name);
            } else {
                assert_eq!(seen[&source], name, "{source} moved");
            }
        }
    }
    let used: std::collections::HashSet<_> = seen.values().collect();
    assert!(used.len() > 1, "every client landed on one backend");
}

#[tokio::test]
async fn a_failing_health_check_takes_a_backend_out() {
    let (a, b) = (Backend::spawn("a").await, Backend::spawn("b").await);
    a.health.store(503, Ordering::SeqCst);
    let mut proxy = group(
        Balancing::RoundRobin,
        vec![member(a.url(), 1, false), member(b.url(), 1, false)],
    );
    proxy.health_path = Some("/healthz".to_string());
    proxy.health_interval_secs = 1;
    let edge = start(proxy, |_| {}).await;

    get(&edge).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = a.hits();
    for _ in 0..6 {
        assert_eq!(get(&edge).await.1, "b");
    }
    assert_eq!(a.hits(), before);

    a.health.store(200, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    get(&edge).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = get_many(&edge, 4).await;
    assert!(after.contains(&"a".to_string()), "{after:?}");
}

#[tokio::test]
async fn an_uptime_monitor_sees_the_group_healthy_while_one_backend_answers() {
    let b = Backend::spawn("b").await;
    let dead = dead_url().await;
    let healthy = start(
        group(
            Balancing::RoundRobin,
            vec![member(dead.clone(), 1, false), member(b.url(), 1, false)],
        ),
        |domain| {
            domain.uptime_monitor.enabled = true;
            domain.uptime_monitor.verify_mode = MonitorVerifyMode::UaOnly;
        },
    )
    .await;
    let down = start(
        group(Balancing::RoundRobin, vec![member(dead, 1, false)]),
        |domain| {
            domain.uptime_monitor.enabled = true;
            domain.uptime_monitor.verify_mode = MonitorVerifyMode::UaOnly;
        },
    )
    .await;

    assert_eq!(
        send(&healthy, "127.0.0.1", Method::GET, "/", Some(MONITOR_AGENT)).await,
        (StatusCode::OK, "OK".to_string())
    );
    assert_eq!(
        send(&down, "127.0.0.1", Method::GET, "/", Some(MONITOR_AGENT))
            .await
            .0,
        StatusCode::BAD_GATEWAY
    );
}

struct TlsBackend {
    backend: Backend,
    ca: PathBuf,
    _dir: TempDir,
}

/// Its certificate names only `backend.internal`, never the address it is reached at.
async fn tls_backend() -> TlsBackend {
    let certified =
        rcgen::generate_simple_self_signed(vec!["backend.internal".to_string()]).expect("cert");
    let dir = TempDir::new().expect("tempdir");
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, certified.cert.pem()).expect("ca");
    let key = rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
        .expect("key");
    let mut config = rustls::ServerConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)
        .expect("server config");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let backend = Backend::spawn_with_tls("tls", Some(TlsAcceptor::from(Arc::new(config)))).await;
    TlsBackend {
        backend,
        ca,
        _dir: dir,
    }
}

async fn through(tls: &TlsBackend, change: impl FnOnce(&mut ProxyConfig)) -> StatusCode {
    let mut proxy = ProxyConfig {
        backend_url: format!("https://{}", tls.backend.addr),
        ..ProxyConfig::default()
    };
    change(&mut proxy);
    let edge = start(proxy, |_| {}).await;
    get(&edge).await.0
}

#[tokio::test]
async fn https_backends_honour_ca_path_sni_and_verify_tls() {
    let tls = tls_backend().await;

    assert_eq!(
        through(&tls, |_| {}).await,
        StatusCode::BAD_GATEWAY,
        "unknown CA"
    );
    assert_eq!(
        through(&tls, |proxy| proxy.ca_path = Some(tls.ca.clone())).await,
        StatusCode::BAD_GATEWAY,
        "trusted CA, but the name is an address the certificate does not hold"
    );
    assert_eq!(
        through(&tls, |proxy| {
            proxy.ca_path = Some(tls.ca.clone());
            proxy.sni = Some("backend.internal".to_string());
        })
        .await,
        StatusCode::OK
    );
    assert_eq!(
        through(&tls, |proxy| proxy.verify_tls = false).await,
        StatusCode::OK
    );
    assert_eq!(tls.backend.hits(), 2);
    assert_eq!(tls.backend.name, "tls");
}
