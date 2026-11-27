use bytes::Bytes;
use ditchddos_l7::VERIFY_POW_PATH;
use ditchddos_l7::config::{
    ApiPathsAction, BypassPath, ConfigEngine, CustomPathRule, DitchConfig, DomainConfig, Factor,
    NewClientPolicy, PathMatchType, RuleAction, UnderAttackOverride, WafAction,
};
use ditchddos_l7::control::{
    ControlReply, ControlRequest, ControlServer, ControlTargets, ControlUnderAttack, send,
};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes, ring_crypto_provider};
use ditchddos_l7::under_attack::{Scope, Source, Switch};
use ditchddos_l7::waf::{BanPreset, WafEngine};
use ditchddos_l7::xdp::{BanCreator, BanTable, XdpControl};
use http::header::{CONTENT_TYPE, COOKIE, HOST, HeaderMap, SET_COOKIE, USER_AGENT};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

const HOST_NAME: &str = "attacked.example.com";
const CLIENT_IP: &str = "127.0.0.2";
const OFFICE_IP: &str = "127.0.0.9";
const BROWSER: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36";
const SECRET: &str = "0123456789abcdef0123456789abcdef";
const PAGE: &str = "<html>backend page</html>";
const NOTICE: &str = "under heightened protection";
const BASE_ZEROS: u8 = 2;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

async fn spawn_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|_: Request<Incoming>| async {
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

fn domain(backend: SocketAddr) -> DomainConfig {
    let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": HOST_NAME,
        "mode": { "type": "proxy", "backend_url": format!("http://{backend}") },
        "uptime_monitor": { "enabled": false },
    }))
    .expect("domain");
    domain.challenge.pow_difficulty_zeros = BASE_ZEROS;
    domain.waf.path_filter.custom_rules = vec![CustomPathRule {
        id: "gate".to_string(),
        match_type: PathMatchType::Exact,
        pattern: "/gate".to_string(),
        allowed_sources: Vec::new(),
        action: WafAction::Challenge.into(),
    }];
    domain.waf.path_filter.custom_rules.push(CustomPathRule {
        id: "forbidden".to_string(),
        match_type: PathMatchType::Exact,
        pattern: "/forbidden".to_string(),
        allowed_sources: Vec::new(),
        action: WafAction::Drop.into(),
    });
    domain
}

struct Edge {
    _tmp: TempDir,
    layout: DirectoryLayout,
    server: L7Server,
    engine: ConfigEngine,
    root: CertificateDer<'static>,
    bans: BanTable,
}

impl Edge {
    async fn start(change: impl FnOnce(&mut DitchConfig)) -> Self {
        let backend = spawn_backend().await;
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");

        let certified =
            rcgen::generate_simple_self_signed(vec![HOST_NAME.to_string()]).expect("cert");
        let registry = Arc::new(CertRegistry::new());
        let key = load_certified_key_from_pem_bytes(
            certified.cert.pem().as_bytes(),
            certified.signing_key.serialize_pem().as_bytes(),
            HOST_NAME,
        )
        .expect("key");
        registry.upsert(HOST_NAME, key);

        let mut config = DitchConfig {
            server_secret_key: SECRET.to_string(),
            domains: vec![domain(backend)],
            ..DitchConfig::default()
        };
        config.under_attack.trusted_window_secs = 0;
        change(&mut config);
        ditchddos_l7::config_check::validate_config(&config).expect("valid");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        engine.save_local(config).expect("save");

        let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
        let under_attack = ditchddos_l7::under_attack::UnderAttack::load(
            layout.under_attack_file(),
            layout.under_attack_local_file(),
        )
        .expect("state");
        let bans = BanTable::default();
        let server = L7Server::builder(engine.clone())
            .cert_registry(registry)
            .ip_sets(ip_sets.clone())
            .waf_engine(WafEngine::standard(ip_sets).with_ban_sink(Arc::new(bans.clone())))
            .under_attack(under_attack)
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");
        Self {
            _tmp: tmp,
            layout,
            server,
            engine,
            root: certified.cert.der().clone(),
            bans,
        }
    }

    fn switch(&self, switch: Switch, since: u64) {
        let state = self.server.under_attack();
        state
            .set_manual(Scope::Shared, HOST_NAME, switch, None, None, since)
            .expect("switch");
        state.refresh(&self.engine.snapshot(), now());
    }

    fn tls(&self) -> Arc<rustls::ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.root.clone()).expect("root");
        let mut config = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }

    async fn send(&self, from: &str, req: Request<Full<Bytes>>) -> Reply {
        let socket = TcpSocket::new_v4().expect("socket");
        socket
            .bind(SocketAddr::new(from.parse::<IpAddr>().expect("ip"), 0))
            .expect("bind");
        let tcp = socket
            .connect(self.server.https_tcp_addr())
            .await
            .expect("connect");
        let tls = TlsConnector::from(self.tls())
            .connect(ServerName::try_from(HOST_NAME).expect("sni"), tcp)
            .await
            .expect("handshake");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .expect("http1");
        tokio::spawn(connection);
        let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await.expect("body").to_bytes(),
        }
    }

    async fn get(&self, from: &str, path: &str, cookie: Option<&str>) -> Reply {
        let mut builder = Request::builder()
            .uri(path)
            .header(HOST, HOST_NAME)
            .header(USER_AGENT, BROWSER);
        if let Some(cookie) = cookie {
            builder = builder.header(COOKIE, cookie);
        }
        self.send(from, builder.body(Full::default()).expect("request"))
            .await
    }

    /// Solves the page `path` serves and returns the clearance cookie and its `Set-Cookie`.
    async fn clear(&self, path: &str) -> (String, String) {
        let page = self.get(CLIENT_IP, path, None).await;
        let (salt, zeros) = page.puzzle();
        let nonce = (0u64..)
            .map(|nonce| nonce.to_string())
            .find(|nonce| hex_zeros(&salt, nonce) >= zeros)
            .expect("nonce");
        let body = format!(
            "challenge_salt={salt}&nonce={nonce}&return_to={}",
            utf8_percent_encode(path, NON_ALPHANUMERIC)
        );
        let verified = self
            .send(
                CLIENT_IP,
                Request::builder()
                    .method(Method::POST)
                    .uri(VERIFY_POW_PATH)
                    .header(HOST, HOST_NAME)
                    .header(USER_AGENT, BROWSER)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Full::new(Bytes::from(body)))
                    .expect("request"),
            )
            .await;
        let set_cookie = verified.headers[SET_COOKIE]
            .to_str()
            .expect("ascii")
            .to_string();
        let pair = set_cookie.split(';').next().expect("pair").to_string();
        (pair, set_cookie)
    }
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Reply {
    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).expect("utf8")
    }

    fn puzzle(&self) -> (String, usize) {
        assert_eq!(self.status, StatusCode::FORBIDDEN, "{self:?}");
        let attribute = |marker: &str| {
            let (_, rest) = self.text().split_once(marker).expect("page field");
            rest.split_once('"').expect("quote").0.to_string()
        };
        (
            attribute(r#"name="challenge_salt" value=""#),
            attribute(r#"data-zeros=""#).parse().expect("zeros"),
        )
    }

    fn assert_reached_backend(&self) {
        assert_eq!(self.status, StatusCode::OK, "{self:?}");
        assert_eq!(self.body, PAGE);
    }
}

fn hex_zeros(salt: &str, nonce: &str) -> usize {
    let digest = Sha256::new()
        .chain_update(salt)
        .chain_update(nonce)
        .finalize();
    let mut zeros = 0;
    for byte in digest {
        for nibble in [byte >> 4, byte & 0x0f] {
            if nibble != 0 {
                return zeros;
            }
            zeros += 1;
        }
    }
    zeros
}

#[tokio::test]
async fn the_mode_challenges_every_visitor_with_a_harder_puzzle_and_a_shorter_clearance() {
    let edge = Edge::start(|config| config.under_attack.clearance_ttl_secs = 600).await;
    edge.get(CLIENT_IP, "/", None)
        .await
        .assert_reached_backend();
    let ordinary = edge.get(CLIENT_IP, "/gate", None).await;
    assert_eq!(ordinary.puzzle().1, usize::from(BASE_ZEROS));
    assert!(!ordinary.text().contains(NOTICE));

    edge.switch(Switch::On, now());
    let page = edge.get(CLIENT_IP, "/", None).await;
    assert_eq!(page.puzzle().1, usize::from(BASE_ZEROS) + 1);
    assert!(page.text().contains(NOTICE));

    let (cookie, set_cookie) = edge.clear("/").await;
    assert!(set_cookie.contains("Max-Age=600"), "{set_cookie}");
    edge.get(CLIENT_IP, "/", Some(&cookie))
        .await
        .assert_reached_backend();

    edge.switch(Switch::Auto, now());
    edge.get(CLIENT_IP, "/", None)
        .await
        .assert_reached_backend();
}

#[tokio::test]
async fn a_fresh_clearance_is_required_only_when_asked_for() {
    let edge = Edge::start(|config| config.under_attack.require_fresh = true).await;
    let (cookie, _) = edge.clear("/gate").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    edge.switch(Switch::On, now());
    let refused = edge.get(CLIENT_IP, "/", Some(&cookie)).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.text().contains(NOTICE));

    let (fresh, _) = edge.clear("/").await;
    edge.get(CLIENT_IP, "/", Some(&fresh))
        .await
        .assert_reached_backend();

    let lenient = Edge::start(|_| {}).await;
    let (cookie, _) = lenient.clear("/gate").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    lenient.switch(Switch::On, now());
    lenient
        .get(CLIENT_IP, "/", Some(&cookie))
        .await
        .assert_reached_backend();
}

#[tokio::test]
async fn api_paths_and_bypass_sets_are_never_challenged() {
    let edge = Edge::start(|config| {
        config.under_attack.bypass_paths = vec![BypassPath {
            match_type: PathMatchType::Prefix,
            pattern: "/api/".to_string(),
        }];
        config.under_attack.bypass_sets = vec![format!("{OFFICE_IP}/32")];
    })
    .await;
    edge.switch(Switch::On, now());

    edge.get(CLIENT_IP, "/api/orders", None)
        .await
        .assert_reached_backend();
    edge.get(OFFICE_IP, "/", None)
        .await
        .assert_reached_backend();
    assert_eq!(
        edge.get(CLIENT_IP, "/", None).await.status,
        StatusCode::FORBIDDEN
    );

    let dropping = Edge::start(|config| {
        config.domains[0].waf.under_attack = UnderAttackOverride {
            bypass_paths: Some(vec![BypassPath {
                match_type: PathMatchType::Regex,
                pattern: "^/api/".to_string(),
            }]),
            api_paths_action: Some(ApiPathsAction::Drop),
            ..UnderAttackOverride::default()
        };
    })
    .await;
    dropping
        .get(CLIENT_IP, "/api/orders", None)
        .await
        .assert_reached_backend();
    dropping.switch(Switch::On, now());
    let dropped = dropping.get(CLIENT_IP, "/api/orders", None).await;
    assert_eq!(dropped.status, StatusCode::FORBIDDEN);
    assert!(!dropped.text().contains(NOTICE), "a drop, not a challenge");
}

#[tokio::test]
async fn rate_limits_tighten_by_the_factor_while_the_mode_is_on() {
    let edge = Edge::start(|config| {
        config.under_attack.rate_limit_factor = Factor(0.5);
        config.under_attack.bypass_paths = vec![BypassPath {
            match_type: PathMatchType::Prefix,
            pattern: "/api/".to_string(),
        }];
        let rate = &mut config.domains[0].waf.rate_limit;
        rate.window_secs = 60;
        rate.soft_limit_requests = 4;
        rate.soft_limit_action = RuleAction::from(WafAction::Drop);
        rate.hard_limit_requests = 1000;
    })
    .await;
    for _ in 0..3 {
        edge.get(CLIENT_IP, "/api/x", None)
            .await
            .assert_reached_backend();
    }

    edge.switch(Switch::On, now());
    let other = "127.0.0.3";
    edge.get(other, "/api/x", None)
        .await
        .assert_reached_backend();
    edge.get(other, "/api/x", None)
        .await
        .assert_reached_backend();
    assert_eq!(
        edge.get(other, "/api/x", None).await.status,
        StatusCode::TOO_MANY_REQUESTS,
        "half of the soft limit"
    );
}

#[tokio::test]
async fn the_control_socket_switches_and_reports_the_mode() {
    let edge = Edge::start(|_| {}).await;
    let socket = edge.layout.control_socket();
    let control = ControlServer::start_with(
        &socket,
        ControlTargets {
            acme: None,
            feeds: None,
            under_attack: Some(ControlUnderAttack {
                state: edge.server.under_attack().clone(),
                engine: edge.engine.clone(),
                manager: None,
            }),
        },
    )
    .await
    .expect("control socket");

    let reply = send(
        &socket,
        &ControlRequest::UnderAttack {
            domain: Some(HOST_NAME.to_uppercase()),
            switch: Some(Switch::On),
            for_secs: Some(900),
        },
    )
    .await
    .expect("reply");
    let ControlReply::UnderAttack { domains } = reply else {
        panic!("{reply:?}");
    };
    let active = domains[0].active.as_ref().expect("on");
    assert_eq!(active.source, Source::Manual);
    assert!(active.until.is_some_and(|until| until > now() + 800));
    assert_eq!(
        edge.get(CLIENT_IP, "/", None).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        edge.server.under_attack().entries(Scope::Local).len(),
        1,
        "a node without a panel changes only its own switches"
    );

    let reply = send(
        &socket,
        &ControlRequest::UnderAttack {
            domain: Some("nowhere.example".to_string()),
            switch: Some(Switch::On),
            for_secs: None,
        },
    )
    .await
    .expect("reply");
    assert!(matches!(reply, ControlReply::Failed { .. }), "{reply:?}");

    let reply = send(
        &socket,
        &ControlRequest::UnderAttack {
            domain: None,
            switch: None,
            for_secs: None,
        },
    )
    .await
    .expect("reply");
    assert!(
        matches!(reply, ControlReply::UnderAttack { ref domains } if domains[0].active.is_some())
    );
    control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_domain_flooded_by_many_sources_switches_under_attack_on() {
    let edge = Edge::start(|config| {
        config.notifications.attack_detection = serde_json::from_value(serde_json::json!({
            "mode": "baseline",
            "min_rps": 50,
            "start_after_secs": 2,
        }))
        .expect("detection");
        config.under_attack.auto = true;
    })
    .await;

    // Every source stays far under any per-client limit; only the domain's total is a flood.
    let stop = Arc::new(AtomicBool::new(false));
    let addr = edge.server.http_addr();
    let passed = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let floods: Vec<_> = (10..110)
        .map(|host| {
            let passed = Arc::clone(&passed);
            let flooding = Arc::clone(&stop);
            tokio::spawn(async move {
                let from: IpAddr = format!("127.0.1.{host}").parse().expect("ip");
                while !flooding.load(Ordering::SeqCst) {
                    let socket = TcpSocket::new_v4().expect("socket");
                    socket.bind(SocketAddr::new(from, 0)).expect("bind");
                    let Ok(stream) = socket.connect(addr).await else {
                        continue;
                    };
                    let Ok((mut sender, connection)) =
                        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
                    else {
                        continue;
                    };
                    tokio::spawn(connection);
                    for _ in 0..20 {
                        let req = Request::builder()
                            .uri("/")
                            .header(HOST, HOST_NAME)
                            .header(USER_AGENT, BROWSER)
                            .body(Empty::<Bytes>::new())
                            .expect("request");
                        let Ok(reply) = sender.send_request(req).await else {
                            break;
                        };
                        if reply.status() == StatusCode::OK {
                            passed.fetch_add(1, Ordering::Relaxed);
                        }
                        let _ = reply.into_body().collect().await;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            })
        })
        .collect();

    let state = edge.server.under_attack().clone();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !state.node_active() {
        assert!(Instant::now() < deadline, "the flood was learnt as normal");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop.store(true, Ordering::SeqCst);
    for flood in floods {
        flood.await.expect("flood");
    }
    let (active, _) = state.resolve(HOST_NAME, now());
    assert_eq!(active.expect("on").source, Source::Auto);
    assert!(
        passed.load(Ordering::Relaxed) > 500,
        "the flood looked like visitors"
    );
}

#[tokio::test]
async fn auto_mode_follows_an_incident_and_holds_after_it() {
    let edge = Edge::start(|config| {
        config.notifications.attack_detection = serde_json::from_value(serde_json::json!({
            "mode": "fixed",
            "min_rps": 20,
            "start_after_secs": 1,
            "end_after_secs": 2,
            "update_every_secs": 1,
        }))
        .expect("detection");
        config.under_attack.auto = true;
        config.under_attack.min_active_secs = 1;
        config.under_attack.auto_off_after_secs = 2;
    })
    .await;

    let stop = Arc::new(AtomicBool::new(false));
    let addr = edge.server.http_addr();
    let flooding = Arc::clone(&stop);
    let flood = tokio::spawn(async move {
        while !flooding.load(Ordering::SeqCst) {
            let stream = TcpStream::connect(addr).await.expect("connect");
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .expect("handshake");
            tokio::spawn(connection);
            for _ in 0..50 {
                let req = Request::builder()
                    .uri("/")
                    .header(HOST, HOST_NAME)
                    .header(USER_AGENT, BROWSER)
                    .body(Empty::<Bytes>::new())
                    .expect("request");
                let Ok(reply) = sender.send_request(req).await else {
                    break;
                };
                let _ = reply.into_body().collect().await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });

    let state = edge.server.under_attack().clone();
    let wait = |on: bool| {
        let state = state.clone();
        async move {
            let deadline = Instant::now() + Duration::from_secs(30);
            while state.node_active() != on {
                assert!(Instant::now() < deadline, "timed out waiting for {on}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };
    wait(true).await;
    let (active, _) = state.resolve(HOST_NAME, now());
    let active = active.expect("on");
    assert_eq!(active.source, Source::Auto);
    assert!(active.incident.is_some());
    assert_eq!(state.entries(Scope::Local).len(), 1, "kept for a restart");
    assert_eq!(
        edge.get(CLIENT_IP, "/", None).await.status,
        StatusCode::FORBIDDEN
    );

    stop.store(true, Ordering::SeqCst);
    flood.await.expect("flood");
    wait(false).await;
    edge.get(CLIENT_IP, "/", None)
        .await
        .assert_reached_backend();
}

#[test]
fn bad_settings_are_configuration_errors() {
    let mut config = DitchConfig::default();
    config.under_attack.rate_limit_factor = Factor(2.0);
    assert!(ditchddos_l7::config_check::validate_config(&config).is_err());

    let mut config = DitchConfig {
        server_secret_key: SECRET.to_string(),
        domains: vec![domain("127.0.0.1:9".parse().expect("addr"))],
        ..DitchConfig::default()
    };
    config.domains[0].waf.under_attack.bypass_paths = Some(vec![BypassPath {
        match_type: PathMatchType::Regex,
        pattern: "(".to_string(),
    }]);
    assert!(WafEngine::validate(&config).is_err());

    config.domains[0].waf.under_attack = UnderAttackOverride {
        challenge: Some(ditchddos_l7::config::ChallengeType::Turnstile),
        ..UnderAttackOverride::default()
    };
    let err = WafEngine::validate(&config).expect_err("no Turnstile keys");
    assert!(err.to_string().contains("Turnstile"), "{err}");
}

#[tokio::test]
async fn a_client_seen_clean_before_the_attack_is_not_challenged_and_a_stranger_is() {
    let edge = Edge::start(|config| {
        config.under_attack.trusted_window_secs = 300;
        config.under_attack.trusted_min_age_secs = 0;
    })
    .await;
    edge.get(CLIENT_IP, "/", None)
        .await
        .assert_reached_backend();

    edge.switch(Switch::On, now());
    edge.get(CLIENT_IP, "/", None)
        .await
        .assert_reached_backend();
    assert_eq!(
        edge.get("127.0.0.3", "/", None).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn standing_earned_just_before_an_activation_does_not_count() {
    let edge = Edge::start(|config| config.under_attack.trusted_window_secs = 300).await;
    edge.get(CLIENT_IP, "/", None)
        .await
        .assert_reached_backend();

    edge.switch(Switch::On, now());
    assert!(edge.get(CLIENT_IP, "/", None).await.text().contains(NOTICE));
}

#[tokio::test]
async fn standing_cannot_be_earned_during_the_attack() {
    let edge = Edge::start(|config| {
        config.under_attack.trusted_window_secs = 300;
        config.under_attack.trusted_min_age_secs = 0;
    })
    .await;
    edge.switch(Switch::On, now());
    let first = edge.get(CLIENT_IP, "/", None).await;
    assert_eq!(first.status, StatusCode::FORBIDDEN);

    edge.switch(Switch::Off, now());
    edge.get(CLIENT_IP, "/", None)
        .await
        .assert_reached_backend();
}

#[tokio::test]
async fn a_violation_before_the_attack_costs_the_client_its_standing() {
    let edge = Edge::start(|config| {
        config.under_attack.trusted_window_secs = 300;
        config.under_attack.trusted_min_age_secs = 0;
    })
    .await;
    edge.get(CLIENT_IP, "/", None)
        .await
        .assert_reached_backend();
    let refused = edge.get(CLIENT_IP, "/forbidden", None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{refused:?}");

    edge.switch(Switch::On, now());
    assert!(edge.get(CLIENT_IP, "/", None).await.text().contains(NOTICE));
}

#[tokio::test]
async fn a_new_client_policy_of_drop_refuses_without_a_puzzle() {
    let edge = Edge::start(|config| {
        config.under_attack.trusted_window_secs = 300;
        config.under_attack.trusted_min_age_secs = 0;
        config.under_attack.new_client_policy = NewClientPolicy::Drop;
    })
    .await;
    edge.get(CLIENT_IP, "/", None)
        .await
        .assert_reached_backend();

    edge.switch(Switch::On, now());
    let stranger = edge.get("127.0.0.3", "/", None).await;
    assert_eq!(stranger.status, StatusCode::FORBIDDEN);
    assert!(!stranger.text().contains("challenge_salt"));
    edge.get(CLIENT_IP, "/", None)
        .await
        .assert_reached_backend();
}

#[tokio::test]
async fn a_client_that_keeps_ignoring_challenges_is_banned_and_one_that_solves_them_is_not() {
    let edge = Edge::start(|config| config.under_attack.unsolved_challenges = 3).await;
    let flood = "127.0.0.3";
    edge.switch(Switch::On, now());
    for _ in 0..3 {
        let page = edge.get(flood, "/", None).await;
        assert!(page.text().contains("challenge_salt"), "{page:?}");
    }
    let refused = edge.get(flood, "/", None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(!refused.text().contains("challenge_salt"));
    let banned = edge.bans.bans(10).bans;
    assert_eq!(banned.len(), 1, "{banned:?}");
    assert_eq!(banned[0].ip.to_string(), flood);
    assert_eq!(banned[0].preset, BanPreset::DitchDdos);
    assert_eq!(
        banned[0].creator,
        Some(BanCreator::Rule {
            rule: "under-attack:unsolved".to_string()
        })
    );

    for _ in 0..2 {
        edge.get(CLIENT_IP, "/", None).await;
    }
    let (cookie, _) = edge.clear("/").await;
    edge.get(CLIENT_IP, "/", Some(&cookie))
        .await
        .assert_reached_backend();
    for _ in 0..3 {
        let page = edge.get(CLIENT_IP, "/", None).await;
        assert!(page.text().contains("challenge_salt"), "{page:?}");
    }
    assert_eq!(edge.bans.bans(10).total, 1);
}

#[tokio::test]
async fn requests_another_page_makes_are_challenged_but_never_get_the_visitor_banned() {
    let edge = Edge::start(|config| config.under_attack.unsolved_challenges = 3).await;
    edge.switch(Switch::On, now());
    let visitor = "127.0.0.4";
    for _ in 0..10 {
        // What an iframe on another site's page sends for every visitor who opens that page.
        let req = Request::builder()
            .uri("/")
            .header(HOST, HOST_NAME)
            .header(USER_AGENT, BROWSER)
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", "iframe")
            .body(Full::new(Bytes::new()))
            .expect("request");
        let page = edge.send(visitor, req).await;
        assert!(
            page.text().contains("challenge_salt"),
            "still challenged: {page:?}"
        );
    }
    assert_eq!(edge.bans.bans(10).total, 0);
}

#[tokio::test]
async fn challenges_are_not_counted_while_the_mode_is_off() {
    let edge = Edge::start(|config| config.under_attack.unsolved_challenges = 1).await;
    for _ in 0..4 {
        let page = edge.get(CLIENT_IP, "/gate", None).await;
        assert!(page.text().contains("challenge_salt"), "{page:?}");
    }
    assert_eq!(edge.bans.bans(10).total, 0);
}
