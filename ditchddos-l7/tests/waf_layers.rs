use bytes::Bytes;
use clap::Parser;
use ditchddos_l7::config::{
    ChallengeConfig, ConfigEngine, CorsConfig, CustomPathRule, DitchConfig, DomainConfig,
    DomainLimits, DomainMode, DomainWafConfig, ErrorPageConfig, HeadersConfig, MonitorVerifyMode,
    OptimizationConfig, PathMatchType, PathRateLimitRule, ProtocolConfig, RuleAction,
    TlsCertConfig, UptimeMonitorConfig, WafAction,
};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::{L7Server, ServerError};
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes, ring_crypto_provider};
use ditchddos_l7::waf::{BanPreset, BanRequest, BanSink, WafConfigError, WafEngine, WafRequest};
use ditchddos_l7::{CliArgs, RuntimeContext, XdpControl};
use http::header::{HOST, USER_AGENT};
use http::{HeaderMap, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

const OTHER_IP: &str = "127.0.0.2";
const PL_IP: &str = "127.0.1.1";
const DK_IP: &str = "127.0.2.1";
const MALICIOUS_IP: &str = "127.0.3.1";

const PAGE: &str = "<html>backend page</html>";
const CHALLENGE: &str = "Challenge required\n";
const HOST_NAME: &str = "protected.example.com";
const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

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

fn domain_named(name: &str, backend: &Backend) -> DomainConfig {
    DomainConfig {
        domain: name.to_string(),
        mode: DomainMode::proxy(format!("http://{}", backend.addr)),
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

fn domain(backend: &Backend) -> DomainConfig {
    domain_named(HOST_NAME, backend)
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

fn prepare_layout() -> (TempDir, DirectoryLayout) {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");

    let write = |dir: &std::path::Path, file: &str, content: &str| {
        fs::write(dir.join(file), content).expect("write .cidr file");
    };
    write(layout.ipsets_geoip_dir(), "PL.cidr", "127.0.1.0/24\n");
    write(layout.ipsets_geoip_dir(), "DK.cidr", "127.0.2.0/24\n");
    write(
        layout.ipsets_malicious_dir(),
        "spamhaus.cidr",
        "127.0.3.0/24\n",
    );
    write(layout.ipsets_uptime_dir(), "monitors.cidr", "127.0.5.1\n");
    write(layout.ipsets_asn_dir(), "AS64500.cidr", "127.0.6.0/23\n");
    write(layout.ipsets_asn_dir(), "AS64501.cidr", "127.0.7.0/24\n");
    write(
        layout.ipsets_asn_dir(),
        "group-hosting.cidr",
        "127.0.6.0/23\n",
    );
    write(layout.ipsets_asn_dir(), "AS64502.cidr", "127.0.1.0/25\n");
    fs::create_dir_all(layout.agents_dir().join("partners")).expect("agents dir");
    write(
        &layout.agents_dir().join("partners"),
        "acme.txt",
        "# partner crawlers\n*AcmePartnerBot*\n",
    );
    (tmp, layout)
}

fn config_with(domains: Vec<DomainConfig>) -> DitchConfig {
    DitchConfig {
        domains,
        ..DitchConfig::default()
    }
}

struct Edge {
    _tmp: TempDir,
    layout: DirectoryLayout,
    engine: ConfigEngine,
    ip_sets: IpSetManager,
    sink: Arc<RecordingSink>,
    server: L7Server,
}

impl Edge {
    async fn start(domains: Vec<DomainConfig>) -> Self {
        Self::start_with(domains, |waf| waf).await
    }

    async fn start_with(
        domains: Vec<DomainConfig>,
        extend: impl FnOnce(WafEngine) -> WafEngine,
    ) -> Self {
        let (tmp, layout) = prepare_layout();
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        engine
            .save_local(config_with(domains))
            .expect("save config");
        let ip_sets = IpSetManager::load_from_layout(&layout)
            .await
            .expect("load IP sets");
        let sink = Arc::new(RecordingSink::default());

        let waf = extend(WafEngine::standard(ip_sets.clone()).with_ban_sink(sink.clone()));
        let server = L7Server::builder(engine.clone())
            .ip_sets(ip_sets.clone())
            .waf_engine(waf)
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");

        Self {
            _tmp: tmp,
            layout,
            engine,
            ip_sets,
            sink,
            server,
        }
    }

    async fn send(&self, source_ip: &str, host: &str, path: &str, agent: Option<&str>) -> Reply {
        send_to(self.server.http_addr(), source_ip, host, path, agent).await
    }

    async fn get(&self, source_ip: &str, path: &str) -> Reply {
        self.send(source_ip, HOST_NAME, path, None).await
    }

    async fn agent(&self, source_ip: &str, agent: &str) -> Reply {
        self.send(source_ip, HOST_NAME, "/", Some(agent)).await
    }
}

async fn send_to(
    addr: SocketAddr,
    source_ip: &str,
    host: &str,
    path: &str,
    agent: Option<&str>,
) -> Reply {
    let socket = TcpSocket::new_v4().expect("socket");
    let source: IpAddr = source_ip.parse().expect("source ip");
    socket
        .bind(SocketAddr::new(source, 0))
        .expect("bind source");
    let stream = socket.connect(addr).await.expect("connect");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection);

    // Without an agent of its own a request would be judged as a command-line tool.
    let req = Request::builder()
        .uri(path)
        .header(HOST, host)
        .header(USER_AGENT, agent.unwrap_or("layer-test/1.0"))
        .body(Empty::<Bytes>::new())
        .expect("request");

    let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
    Reply {
        status: parts.status,
        _headers: parts.headers,
        body: body.collect().await.expect("body").to_bytes(),
    }
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    _headers: HeaderMap,
    body: Bytes,
}

impl Reply {
    fn assert_allowed(&self) {
        assert_eq!(self.status, StatusCode::OK);
        assert_eq!(self.body, PAGE);
    }

    fn assert_rejected(&self) {
        assert_eq!(self.status, StatusCode::FORBIDDEN);
        assert_ne!(self.body, PAGE);
        assert_ne!(self.body, CHALLENGE);
    }

    fn assert_challenged(&self) {
        assert_eq!(self.status, StatusCode::FORBIDDEN);
        assert_eq!(self.body, CHALLENGE);
    }

    fn assert_limited(&self) {
        assert_eq!(self.status, StatusCode::TOO_MANY_REQUESTS);
    }
}

fn custom_rule(
    match_type: PathMatchType,
    pattern: &str,
    allowed_sources: &[&str],
    action: WafAction,
) -> CustomPathRule {
    CustomPathRule {
        id: "custom".to_string(),
        match_type,
        pattern: pattern.to_string(),
        allowed_sources: allowed_sources.iter().map(ToString::to_string).collect(),
        action: action.into(),
    }
}

#[tokio::test]
async fn whitelist_skips_every_later_layer() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.ip_whitelist = vec!["127.0.3.0/24".to_string()];
    domain.waf.ip_blacklist = vec![MALICIOUS_IP.to_string()];
    domain.waf.rate_limit.soft_limit_requests = 1;
    domain.waf.rate_limit.soft_limit_action = WafAction::Drop.into();
    let edge = Edge::start(vec![domain]).await;

    for _ in 0..3 {
        edge.send(MALICIOUS_IP, HOST_NAME, "/.env", Some("sqlmap/1.8"))
            .await
            .assert_allowed();
    }

    assert!(edge.sink.bans().is_empty());
}

#[tokio::test]
async fn blacklist_drops_without_banning() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.ip_blacklist = vec!["127.0.4.0/24".to_string()];
    let edge = Edge::start(vec![domain]).await;

    edge.get("127.0.4.9", "/").await.assert_rejected();
    edge.get(OTHER_IP, "/").await.assert_allowed();

    assert!(edge.sink.bans().is_empty());
    assert_eq!(backend.hits(), 1);
}

#[tokio::test]
async fn malicious_network_is_full_dropped_for_the_domain_ban_duration() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.full_drop_ban_secs = 77;
    let edge = Edge::start(vec![domain]).await;

    edge.get(MALICIOUS_IP, "/").await.assert_rejected();

    assert_eq!(backend.hits(), 0);
    assert_eq!(
        edge.sink.bans(),
        [BanRequest {
            ip: MALICIOUS_IP.parse().expect("ip"),
            duration: Duration::from_secs(77),
            preset: BanPreset::DitchDdos,
        }]
    );
}

#[tokio::test]
async fn malicious_action_pass_still_reaches_the_geoip_rules() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.malicious_ipset_action = WafAction::Pass.into();
    domain.waf.geoip_default_action = WafAction::Drop.into();
    let edge = Edge::start(vec![domain]).await;

    edge.get(MALICIOUS_IP, "/").await.assert_rejected();

    assert!(edge.sink.bans().is_empty());
}

fn timed(action: WafAction, ban_secs: u64) -> RuleAction {
    RuleAction {
        action,
        ban_secs: Some(ban_secs),
        challenge: None,
    }
}

#[tokio::test]
async fn a_malicious_rule_overrides_the_domain_action_for_its_set() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.malicious_rules =
        HashMap::from([("SPAMHAUS.cidr".to_string(), timed(WafAction::Pass, 0))]);
    let edge = Edge::start(vec![domain]).await;

    edge.get(MALICIOUS_IP, "/").await.assert_allowed();

    assert!(edge.sink.bans().is_empty());
}

#[tokio::test]
async fn a_domain_can_limit_itself_to_the_malicious_sets_it_names() {
    let backend = Backend::spawn().await;
    let mut listed = domain(&backend);
    listed.waf.malicious_ipset_action = WafAction::Pass.into();
    listed.waf.malicious_rules = HashMap::from([("spamhaus".to_string(), WafAction::Drop.into())]);
    let edge = Edge::start(vec![listed]).await;

    edge.get(MALICIOUS_IP, "/").await.assert_rejected();

    let mut other = domain(&backend);
    other.waf.malicious_ipset_action = WafAction::Pass.into();
    other.waf.malicious_rules = HashMap::from([("tor_exit".to_string(), WafAction::Drop.into())]);
    let edge = Edge::start(vec![other]).await;

    edge.get(MALICIOUS_IP, "/").await.assert_allowed();
}

#[tokio::test]
async fn a_custom_user_agent_category_works_in_both_waf_modes() {
    let backend = Backend::spawn().await;
    let agent = Some("Mozilla/5.0 (compatible; AcmePartnerBot/3.1)");
    let mut basic = domain(&backend);
    basic
        .waf
        .anti_bot
        .agent_rules
        .insert("partners".to_string(), WafAction::Drop.into());
    let edge = Edge::start(vec![basic]).await;
    edge.send(OTHER_IP, HOST_NAME, "/", agent)
        .await
        .assert_rejected();
    edge.send(OTHER_IP, HOST_NAME, "/", Some("AcmeOtherBot/1"))
        .await
        .assert_allowed();

    let mut advanced = domain(&backend);
    advanced.waf = serde_json::from_value(serde_json::json!({
        "mode": "advanced",
        "expression_rules": [{
            "name": "partners only on /partner",
            "when": { "type": "all", "of": [
                { "type": "match", "field": "agent_set", "op": "eq", "value": "partners" },
                { "type": "match", "field": "uri_path", "op": "ne", "value": "/partner" }
            ] },
            "then": "block"
        }]
    }))
    .expect("waf");
    let edge = Edge::start(vec![advanced]).await;
    edge.send(OTHER_IP, HOST_NAME, "/", agent)
        .await
        .assert_rejected();
    edge.send(OTHER_IP, HOST_NAME, "/partner", agent)
        .await
        .assert_allowed();
}

#[tokio::test]
async fn the_strictest_list_wins_for_an_address_on_several() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.malicious_ipset_action = WafAction::Pass.into();
    domain.waf.malicious_rules = HashMap::from([
        ("a_first".to_string(), WafAction::Challenge.into()),
        ("spamhaus".to_string(), timed(WafAction::FullDrop, 900)),
        ("z_last".to_string(), WafAction::Drop.into()),
    ]);
    let edge = Edge::start(vec![domain]).await;
    for list in ["a_first.cidr", "z_last.cidr"] {
        let path = edge.layout.ipsets_malicious_dir().join(list);
        fs::write(path, "127.0.3.0/24\n").expect("write .cidr file");
    }
    edge.ip_sets.reload().await.expect("reload IP sets");

    edge.get(MALICIOUS_IP, "/").await.assert_rejected();

    assert_eq!(edge.sink.bans()[0].duration, Duration::from_secs(900));
}

#[tokio::test]
async fn each_kind_of_rule_can_set_its_own_ban_duration() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.full_drop_ban_secs = 60;
    domain.waf.geoip_rules = HashMap::from([("DK".to_string(), timed(WafAction::FullDrop, 111))]);
    domain.waf.path_filter.builtin_action = timed(WafAction::FullDrop, 222);
    domain.waf.path_filter.custom_rules = vec![CustomPathRule {
        action: timed(WafAction::FullDrop, 333),
        ..custom_rule(PathMatchType::Prefix, "/private/*", &[], WafAction::Pass)
    }];
    domain.waf.anti_bot.scanners_action = timed(WafAction::FullDrop, 444);
    domain.waf.malicious_ipset_action = timed(WafAction::FullDrop, 555);
    let edge = Edge::start(vec![domain]).await;

    edge.get(DK_IP, "/").await.assert_rejected();
    edge.get(OTHER_IP, "/.env").await.assert_rejected();
    edge.get(OTHER_IP, "/private/x").await.assert_rejected();
    edge.agent(OTHER_IP, "sqlmap/1.8").await.assert_rejected();
    edge.get(MALICIOUS_IP, "/").await.assert_rejected();

    let durations: Vec<u64> = edge
        .sink
        .bans()
        .iter()
        .map(|ban| ban.duration.as_secs())
        .collect();
    assert_eq!(durations, [111, 222, 333, 444, 555]);
}

#[tokio::test]
async fn a_full_drop_without_its_own_duration_uses_the_domain_default() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.full_drop_ban_secs = 77;
    let edge = Edge::start(vec![domain]).await;

    edge.get(OTHER_IP, "/.env").await.assert_rejected();

    assert_eq!(edge.sink.bans()[0].duration, Duration::from_secs(77));
}

#[tokio::test]
async fn path_variants_cannot_reach_a_protected_path() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.path_filter.builtin_action = WafAction::Drop.into();
    domain.waf.path_filter.custom_rules = vec![custom_rule(
        PathMatchType::Prefix,
        "/admin/*",
        &[],
        WafAction::Drop,
    )];
    let edge = Edge::start(vec![domain]).await;

    for path in [
        "/ADMIN",
        "/Admin/users",
        "/admin%00",
        "/admin%00/users",
        "/admin%20",
        "/admin%09/users",
        "/admin./x",
        "/.env%00",
        "/.env%00.txt",
        "/.env%20",
        "/.env%09",
        "/.git%00/config",
        "/wp-config.php%00.txt",
        "/backup.sql%00",
        "/.env~",
        "/wp-config.php~",
        "/.env::$DATA",
        "/..%00/etc/passwd",
        "/%25252561dmin",
        "/%2525252eenv",
        "/%c0%ae%c0%ae/etc/passwd",
        "/..%c0%af/etc/passwd",
    ] {
        let reply = edge.get(OTHER_IP, path).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(backend.hits(), 0);

    for path in [
        "/",
        "/index.html",
        "/my%20files/",
        "/file..txt",
        "/v1.2/api",
    ] {
        let reply = edge.get(OTHER_IP, path).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn geoip_rules_apply_per_country_with_a_default_for_the_rest() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.geoip_rules = HashMap::from([
        ("PL.cidr".to_string(), WafAction::Pass.into()),
        ("dk".to_string(), WafAction::Drop.into()),
    ]);
    domain.waf.geoip_default_action = WafAction::Challenge.into();
    let edge = Edge::start(vec![domain]).await;

    edge.get(PL_IP, "/").await.assert_allowed();
    edge.get(DK_IP, "/").await.assert_rejected();
    edge.get(OTHER_IP, "/").await.assert_challenged();

    assert_eq!(backend.hits(), 1);
}

#[tokio::test]
async fn geoip_pass_does_not_skip_later_layers() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.geoip_rules = HashMap::from([("PL".to_string(), WafAction::Pass.into())]);
    let edge = Edge::start(vec![domain]).await;

    edge.get(PL_IP, "/.env").await.assert_rejected();

    assert_eq!(edge.sink.bans().len(), 1);
}

const AS64500_IP: &str = "127.0.6.5";
const AS64501_IP: &str = "127.0.7.5";
const PL_AS64502_IP: &str = "127.0.1.5";

async fn asn_edge(domain: DomainConfig, hosting: &[&str]) -> Edge {
    let edge = Edge::start(vec![domain.clone()]).await;
    let mut config = config_with(vec![domain]);
    config.feeds = serde_json::from_value(serde_json::json!({
        "asns": { "groups": { "hosting": hosting }, "schedule": "manual" },
    }))
    .expect("feeds");
    edge.engine.save_local(config).expect("save config");
    edge
}

#[tokio::test]
async fn an_as_rule_wins_over_its_group_and_the_longest_prefix_picks_the_as() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.asn_rules = HashMap::from([
        ("group:hosting".to_string(), timed(WafAction::FullDrop, 222)),
        ("AS64501".to_string(), WafAction::Pass.into()),
    ]);
    let edge = asn_edge(domain, &["AS64500", "AS64501"]).await;

    edge.get(AS64501_IP, "/").await.assert_allowed();
    edge.get(OTHER_IP, "/").await.assert_allowed();
    edge.get(AS64500_IP, "/").await.assert_rejected();
    let bans = edge.sink.bans();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].duration, Duration::from_secs(222));
}

#[tokio::test]
async fn a_group_rule_follows_the_as_that_announces_the_longest_prefix() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.asn_rules = HashMap::from([("group:Hosting".to_string(), WafAction::Drop.into())]);
    let edge = asn_edge(domain.clone(), &["AS64500"]).await;

    edge.get(AS64500_IP, "/").await.assert_rejected();
    edge.get(AS64501_IP, "/").await.assert_allowed();

    let both = asn_edge(domain, &["AS64500", "AS64501"]).await;
    both.get(AS64501_IP, "/").await.assert_rejected();
}

#[tokio::test]
async fn asn_rules_come_after_malicious_sets_and_before_countries() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.asn_rules = HashMap::from([("as64502".to_string(), WafAction::Challenge.into())]);
    domain.waf.geoip_rules = HashMap::from([("PL".to_string(), WafAction::Drop.into())]);
    let edge = Edge::start(vec![domain]).await;

    edge.get(PL_AS64502_IP, "/").await.assert_challenged();
    edge.get("127.0.1.200", "/").await.assert_rejected();
}

#[tokio::test]
async fn path_rules_can_allow_an_as_or_a_group() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.path_filter.custom_rules = vec![
        custom_rule(
            PathMatchType::Prefix,
            "/admin",
            &["AS64501"],
            WafAction::Drop,
        ),
        custom_rule(
            PathMatchType::Prefix,
            "/staff",
            &["group:hosting"],
            WafAction::Drop,
        ),
    ];
    let edge = Edge::start(vec![domain]).await;

    edge.get(AS64501_IP, "/admin").await.assert_allowed();
    edge.get(AS64500_IP, "/admin").await.assert_rejected();
    edge.get(AS64500_IP, "/staff").await.assert_allowed();
    edge.get(OTHER_IP, "/staff").await.assert_rejected();
}

#[test]
fn an_asn_rule_must_name_an_as_or_a_group() {
    let backend_free = DomainConfig {
        domain: HOST_NAME.to_string(),
        mode: DomainMode::proxy("http://127.0.0.1:1".to_string()),
        protocols: ProtocolConfig::default(),
        tls: TlsCertConfig::default(),
        limits: DomainLimits::default(),
        optimization: OptimizationConfig::default(),
        uptime_monitor: UptimeMonitorConfig::default(),
        waf: DomainWafConfig {
            asn_rules: HashMap::from([("amazon".to_string(), WafAction::Drop.into())]),
            ..DomainWafConfig::default()
        },
        error_pages: ErrorPageConfig::default(),
        challenge: ChallengeConfig::default(),
        cors: CorsConfig::default(),
        headers: HeadersConfig::default(),
    };
    let err = WafEngine::validate(&config_with(vec![backend_free])).expect_err("refused");
    assert!(
        matches!(err, WafConfigError::InvalidAsnRule { ref key, .. } if key == "amazon"),
        "{err}"
    );
}

#[tokio::test]
async fn bot_categories_apply_their_configured_actions() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(vec![domain(&backend)]).await;

    edge.agent(OTHER_IP, "AhrefsBot/7.0")
        .await
        .assert_rejected();
    edge.agent(OTHER_IP, "GPTBot/1.1").await.assert_rejected();
    edge.agent(OTHER_IP, "curl/8.5.0").await.assert_challenged();
    edge.agent(OTHER_IP, "Googlebot/2.1").await.assert_allowed();
    edge.agent(OTHER_IP, CHROME).await.assert_allowed();
    assert!(edge.sink.bans().is_empty());

    edge.agent(OTHER_IP, "sqlmap/1.8").await.assert_rejected();

    assert_eq!(edge.sink.bans().len(), 1);
    assert_eq!(backend.hits(), 2);
}

#[tokio::test]
async fn each_bot_category_can_be_reconfigured() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.anti_bot.cli_tools_action = WafAction::Pass.into();
    domain.waf.anti_bot.scanners_action = WafAction::Challenge.into();
    let edge = Edge::start(vec![domain]).await;

    edge.agent(OTHER_IP, "curl/8.5.0").await.assert_allowed();
    edge.agent(OTHER_IP, "sqlmap/1.8").await.assert_challenged();

    assert!(edge.sink.bans().is_empty());
}

fn client_tls_config(root: &CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).expect("add root");
    static VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let mut config = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(VERSIONS)
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

async fn send_over_tls(
    addr: SocketAddr,
    root: &CertificateDer<'static>,
    agent: &str,
) -> StatusCode {
    let connector = TlsConnector::from(client_tls_config(root));
    let tcp = TcpStream::connect(addr).await.expect("connect");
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
        .uri(format!("https://{HOST_NAME}/"))
        .version(Version::HTTP_2)
        .header(USER_AGENT, agent)
        .body(Empty::<Bytes>::new())
        .expect("request");
    sender.send_request(req).await.expect("send").status()
}

struct TlsEdge {
    _tmp: TempDir,
    engine: ConfigEngine,
    server: L7Server,
    root: CertificateDer<'static>,
    observed: Arc<Mutex<Option<String>>>,
}

impl TlsEdge {
    async fn start(backend: &Backend) -> Self {
        let (tmp, layout) = prepare_layout();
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

        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        engine
            .save_local(config_with(vec![domain(backend)]))
            .expect("save config");
        let ip_sets = IpSetManager::load_from_layout(&layout)
            .await
            .expect("load IP sets");

        let observed = Arc::new(Mutex::new(None));
        let observed_by_rule = Arc::clone(&observed);
        let waf = WafEngine::standard(ip_sets).with_rule(move |request: &WafRequest<'_>| {
            let fingerprint = request.ctx.connection().ja4().map(ToString::to_string);
            *observed_by_rule.lock().expect("lock") = fingerprint;
            None
        });
        let server = L7Server::builder(engine.clone())
            .cert_registry(registry)
            .waf_engine(waf)
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");

        Self {
            _tmp: tmp,
            engine,
            server,
            root: certified.cert.der().clone(),
            observed,
        }
    }

    /// Only requests that pass every standard layer reach the observing rule.
    fn last_fingerprint(&self) -> String {
        self.observed
            .lock()
            .expect("lock")
            .take()
            .expect("the handshake produced a JA4")
    }

    fn list_tool(&self, fingerprint: String) {
        let mut config = (**self.engine.load()).clone();
        config.domains[0].waf.anti_bot.ja4_tool_fingerprints = vec![fingerprint];
        self.engine.save_local(config).expect("save config");
    }
}

#[tokio::test]
async fn browser_claim_over_a_tool_tls_stack_is_rejected() {
    let backend = Backend::spawn().await;
    let edge = TlsEdge::start(&backend).await;
    let tls_addr = edge.server.https_tcp_addr();
    let root = &edge.root;

    assert_eq!(
        send_over_tls(tls_addr, root, CHROME).await,
        StatusCode::OK,
        "this client's fingerprint is not listed yet"
    );
    edge.list_tool(edge.last_fingerprint());

    assert_eq!(
        send_over_tls(tls_addr, root, CHROME).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_over_tls(tls_addr, root, "InternalService/2.0").await,
        StatusCode::FORBIDDEN,
        "a listed stack is a command-line tool under any agent"
    );
    send_to(
        edge.server.http_addr(),
        OTHER_IP,
        HOST_NAME,
        "/",
        Some(CHROME),
    )
    .await
    .assert_allowed();
}

/// TLS 1.2 support makes rustls send `session_ticket` on a full handshake and swap it for
/// `pre_shared_key` when it resumes TLS 1.3, as Firefox does.
fn resuming_tls_config(root: &CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).expect("add root");
    let mut config = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

async fn send_with_session(
    tls: &Arc<rustls::ClientConfig>,
    addr: SocketAddr,
    agent: &str,
) -> StatusCode {
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let stream = TlsConnector::from(Arc::clone(tls))
        .connect(ServerName::try_from(HOST_NAME).expect("sni"), tcp)
        .await
        .expect("tls");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("http1 handshake");
    tokio::spawn(connection);

    let req = Request::builder()
        .uri("/")
        .header(HOST, HOST_NAME)
        .header(USER_AGENT, agent)
        .body(Empty::<Bytes>::new())
        .expect("request");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    resp.into_body().collect().await.expect("body");
    status
}

/// A listed tool once got a fresh 403 and then a 200 by resuming its TLS session, because
/// resumption changes the JA4 `c` section.
#[tokio::test]
async fn a_listed_tool_stays_rejected_when_it_resumes_its_session() {
    let backend = Backend::spawn().await;
    let edge = TlsEdge::start(&backend).await;
    let tls_addr = edge.server.https_tcp_addr();
    let tool = resuming_tls_config(&edge.root);
    let honest = "InternalService/2.0";

    assert_eq!(
        send_with_session(&tool, tls_addr, CHROME).await,
        StatusCode::OK
    );
    let full = edge.last_fingerprint();
    assert_eq!(
        send_with_session(&tool, tls_addr, honest).await,
        StatusCode::OK
    );
    let resumed = edge.last_fingerprint();
    assert_ne!(full, resumed, "the second handshake must resume");

    edge.list_tool(full);

    assert_eq!(
        send_with_session(&tool, tls_addr, CHROME).await,
        StatusCode::FORBIDDEN,
        "resumed"
    );
    assert_eq!(
        send_with_session(&resuming_tls_config(&edge.root), tls_addr, CHROME).await,
        StatusCode::FORBIDDEN,
        "fresh"
    );
    assert_eq!(
        send_with_session(&tool, tls_addr, honest).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn builtin_filters_catch_traversal_and_sensitive_files() {
    for path in [
        "/.env",
        "/.git/config",
        "/.htaccess",
        "/wp-config.php",
        "/backup.sql",
        "/app/.env.production",
        "/.ENV",
        "/%2eenv",
        "//.env",
        "/../etc/passwd",
        "/%2e%2e/etc/passwd",
        "/a/..%2f..%2fetc/passwd",
        "/%252e%252e/etc/passwd",
        "/get?file=../../etc/passwd",
    ] {
        let backend = Backend::spawn().await;
        let edge = Edge::start(vec![domain(&backend)]).await;

        edge.get(OTHER_IP, path).await.assert_rejected();

        assert_eq!(backend.hits(), 0, "{path}");
        assert_eq!(edge.sink.bans().len(), 1, "{path}");
    }
}

#[tokio::test]
async fn builtin_filters_leave_ordinary_paths_alone_and_can_be_disabled() {
    let backend = Backend::spawn().await;
    let mut unfiltered = domain_named("open.example.com", &backend);
    unfiltered.waf.path_filter.builtin_security_filters = false;
    let edge = Edge::start(vec![domain(&backend), unfiltered]).await;

    for path in ["/", "/env", "/about.html", "/.well-known/security.txt"] {
        edge.get(OTHER_IP, path).await.assert_allowed();
    }

    edge.send(OTHER_IP, "open.example.com", "/.env", None)
        .await
        .assert_allowed();
}

#[tokio::test]
async fn custom_rule_restricts_a_path_to_a_country_or_ip_list() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.path_filter.custom_rules = vec![custom_rule(
        PathMatchType::Prefix,
        "/admin/*",
        &["PL.cidr", "127.0.6.0/24"],
        WafAction::Drop,
    )];
    let edge = Edge::start(vec![domain]).await;

    edge.get(PL_IP, "/admin/users").await.assert_allowed();
    edge.get("127.0.6.7", "/admin").await.assert_allowed();
    edge.get(OTHER_IP, "/public").await.assert_allowed();

    for path in [
        "/admin",
        "/admin/",
        "/admin/users",
        "/%61dmin/users",
        "//admin/users",
        "/./admin",
        "/admin;x=1/users",
    ] {
        edge.get(OTHER_IP, path).await.assert_rejected();
    }
}

#[tokio::test]
async fn custom_rule_supports_exact_regex_and_challenge() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.path_filter.custom_rules = vec![
        custom_rule(PathMatchType::Exact, "/login", &[], WafAction::Challenge),
        custom_rule(
            PathMatchType::Regex,
            r"^/api/v\d+/internal",
            &[],
            WafAction::Drop,
        ),
    ];
    let edge = Edge::start(vec![domain]).await;

    edge.get(OTHER_IP, "/login").await.assert_challenged();
    edge.get(OTHER_IP, "/login/help").await.assert_allowed();
    edge.get(OTHER_IP, "/api/v2/internal/x")
        .await
        .assert_rejected();
    edge.get(OTHER_IP, "/api/v2/public").await.assert_allowed();
}

#[tokio::test]
async fn first_matching_custom_rule_decides() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.path_filter.custom_rules = vec![
        custom_rule(PathMatchType::Prefix, "/admin/public", &[], WafAction::Pass),
        custom_rule(PathMatchType::Prefix, "/admin", &[], WafAction::Drop),
    ];
    let edge = Edge::start(vec![domain]).await;

    edge.get(OTHER_IP, "/admin/public/x").await.assert_allowed();
    edge.get(OTHER_IP, "/admin/secret").await.assert_rejected();
}

#[tokio::test]
async fn misspelled_custom_rule_source_fails_closed() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.path_filter.custom_rules = vec![custom_rule(
        PathMatchType::Prefix,
        "/admin",
        &["PLL.cidr", "127.0.1.0/99"],
        WafAction::Drop,
    )];
    let edge = Edge::start(vec![domain]).await;

    edge.get(PL_IP, "/admin").await.assert_rejected();
}

fn limited(domain: &mut DomainConfig, soft: u64, action: WafAction, hard: u64, ban_secs: u64) {
    let limit = &mut domain.waf.rate_limit;
    limit.soft_limit_requests = soft;
    limit.soft_limit_action = action.into();
    limit.hard_limit_requests = hard;
    limit.hard_limit_ban_secs = ban_secs;
}

#[tokio::test]
async fn soft_then_hard_rate_limits_escalate() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    limited(&mut domain, 3, WafAction::Drop, 5, 90);
    let edge = Edge::start(vec![domain]).await;

    for _ in 0..3 {
        edge.get(OTHER_IP, "/").await.assert_allowed();
    }
    edge.get(OTHER_IP, "/").await.assert_limited();
    edge.get(OTHER_IP, "/").await.assert_limited();
    assert!(edge.sink.bans().is_empty());

    edge.get(OTHER_IP, "/").await.assert_limited();

    assert_eq!(backend.hits(), 3);
    assert_eq!(
        edge.sink.bans(),
        [BanRequest {
            ip: OTHER_IP.parse().expect("ip"),
            duration: Duration::from_secs(90),
            preset: BanPreset::RateLimit,
        }]
    );
    edge.get(PL_IP, "/").await.assert_allowed();
}

#[tokio::test]
async fn requests_rejected_by_a_path_rule_still_use_up_the_rate_budget() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.path_filter.custom_rules = vec![custom_rule(
        PathMatchType::Exact,
        "/private",
        &[],
        WafAction::Drop,
    )];
    limited(&mut domain, 2, WafAction::Drop, 4, 30);
    let edge = Edge::start(vec![domain]).await;

    for _ in 0..4 {
        edge.get(OTHER_IP, "/private").await.assert_rejected();
    }
    assert!(
        edge.sink.bans().is_empty(),
        "a drop is not relaxed or escalated"
    );

    edge.get(OTHER_IP, "/private").await.assert_limited();
    assert_eq!(
        edge.sink.bans().len(),
        1,
        "the hard limit escalates to a ban"
    );
    assert_eq!(edge.sink.bans()[0].preset, BanPreset::RateLimit);
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn a_challenged_flood_reaches_the_hard_limit_and_its_ban() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.geoip_default_action = WafAction::Challenge.into();
    limited(&mut domain, 2, WafAction::Drop, 3, 60);
    let edge = Edge::start(vec![domain]).await;

    edge.get(OTHER_IP, "/").await.assert_challenged();
    edge.get(OTHER_IP, "/").await.assert_challenged();
    edge.get(OTHER_IP, "/").await.assert_limited();
    assert!(edge.sink.bans().is_empty());

    edge.get(OTHER_IP, "/").await.assert_limited();

    assert_eq!(
        edge.sink.bans(),
        [BanRequest {
            ip: OTHER_IP.parse().expect("ip"),
            duration: Duration::from_secs(60),
            preset: BanPreset::RateLimit,
        }]
    );
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn a_challenge_is_not_relaxed_by_a_soft_limit_of_pass() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.anti_bot.cli_tools_action = WafAction::Challenge.into();
    limited(&mut domain, 1, WafAction::Pass, 0, 0);
    let edge = Edge::start(vec![domain]).await;

    for _ in 0..3 {
        edge.agent(OTHER_IP, "curl/8.5.0").await.assert_challenged();
    }
}

#[tokio::test]
async fn soft_limit_can_challenge() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    limited(&mut domain, 1, WafAction::Challenge, 0, 0);
    let edge = Edge::start(vec![domain]).await;

    edge.get(OTHER_IP, "/").await.assert_allowed();
    edge.get(OTHER_IP, "/").await.assert_challenged();
}

#[tokio::test]
async fn rate_limit_window_recovers() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    limited(&mut domain, 1, WafAction::Drop, 0, 0);
    domain.waf.rate_limit.window_secs = 1;
    let edge = Edge::start(vec![domain]).await;

    edge.get(OTHER_IP, "/").await.assert_allowed();
    edge.get(OTHER_IP, "/").await.assert_limited();

    tokio::time::sleep(Duration::from_millis(2_100)).await;

    edge.get(OTHER_IP, "/").await.assert_allowed();
}

#[tokio::test]
async fn domains_are_limited_independently() {
    let backend = Backend::spawn().await;
    let mut first = domain_named("first.example.com", &backend);
    let mut second = domain_named("second.example.com", &backend);
    limited(&mut first, 1, WafAction::Drop, 0, 0);
    limited(&mut second, 1, WafAction::Drop, 0, 0);
    let edge = Edge::start(vec![first, second]).await;

    edge.send(OTHER_IP, "first.example.com", "/", None)
        .await
        .assert_allowed();
    edge.send(OTHER_IP, "first.example.com", "/", None)
        .await
        .assert_limited();

    edge.send(OTHER_IP, "second.example.com", "/", None)
        .await
        .assert_allowed();
}

#[tokio::test]
async fn path_rules_are_limited_separately_from_the_domain() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.waf.rate_limit.path_rules = vec![PathRateLimitRule {
        id: "login".to_string(),
        match_type: PathMatchType::Exact,
        pattern: "/login".to_string(),
        window_secs: 10,
        soft_limit_requests: 2,
        soft_limit_action: WafAction::Drop.into(),
        hard_limit_requests: 3,
        hard_limit_ban_secs: 45,
    }];
    let edge = Edge::start(vec![domain]).await;

    edge.get(OTHER_IP, "/login").await.assert_allowed();
    edge.get(OTHER_IP, "/login").await.assert_allowed();
    edge.get(OTHER_IP, "/login").await.assert_limited();
    edge.get(OTHER_IP, "/").await.assert_allowed();
    assert!(edge.sink.bans().is_empty());

    edge.get(OTHER_IP, "/login").await.assert_limited();

    let bans = edge.sink.bans();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].preset, BanPreset::RateLimit);
    assert_eq!(bans[0].duration, Duration::from_secs(45));
}

#[tokio::test]
async fn disabling_rate_limiting_also_disables_path_limits() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    limited(&mut domain, 1, WafAction::Drop, 1, 60);
    domain.waf.rate_limit.enabled = false;
    domain.waf.rate_limit.path_rules = vec![PathRateLimitRule {
        id: "all".to_string(),
        match_type: PathMatchType::Prefix,
        pattern: "/".to_string(),
        window_secs: 10,
        soft_limit_requests: 1,
        soft_limit_action: WafAction::Drop.into(),
        hard_limit_requests: 0,
        hard_limit_ban_secs: 0,
    }];
    let edge = Edge::start(vec![domain]).await;

    for _ in 0..5 {
        edge.get(OTHER_IP, "/").await.assert_allowed();
    }
}

#[tokio::test]
async fn config_changes_take_effect_without_a_restart() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(vec![domain(&backend)]).await;
    edge.get(OTHER_IP, "/").await.assert_allowed();

    let mut config = (**edge.engine.load()).clone();
    config.domains[0].waf.ip_blacklist = vec![OTHER_IP.to_string()];
    edge.engine.save_local(config).expect("save config");

    edge.get(OTHER_IP, "/").await.assert_rejected();
    edge.get(PL_IP, "/").await.assert_allowed();
}

#[tokio::test]
async fn ip_set_reload_takes_effect_without_a_restart() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(vec![domain(&backend)]).await;
    edge.get(OTHER_IP, "/").await.assert_allowed();

    fs::write(
        edge.layout.ipsets_malicious_dir().join("spamhaus.cidr"),
        format!("{OTHER_IP}\n"),
    )
    .expect("rewrite list");
    edge.ip_sets.reload().await.expect("reload");

    edge.get(OTHER_IP, "/").await.assert_rejected();
    edge.get(MALICIOUS_IP, "/").await.assert_allowed();
}

#[tokio::test]
async fn invalid_rule_swapped_in_at_runtime_leaves_the_others_working() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(vec![domain(&backend)]).await;

    let mut config = (**edge.engine.load()).clone();
    let waf = &mut config.domains[0].waf;
    waf.ip_blacklist = vec!["not-an-ip".to_string(), DK_IP.to_string()];
    waf.path_filter.custom_rules = vec![
        custom_rule(PathMatchType::Regex, "(", &[], WafAction::Drop),
        custom_rule(PathMatchType::Exact, "/private", &[], WafAction::Drop),
    ];
    edge.engine.save_local(config).expect("save config");

    edge.get(DK_IP, "/").await.assert_rejected();
    edge.get(OTHER_IP, "/private").await.assert_rejected();
    edge.get(OTHER_IP, "/").await.assert_allowed();
}

#[tokio::test]
async fn verified_monitors_are_answered_before_any_layer() {
    let backend = Backend::spawn().await;
    let mut domain = domain(&backend);
    domain.uptime_monitor.enabled = true;
    domain.uptime_monitor.verify_mode = MonitorVerifyMode::IpOnly;
    domain.waf.geoip_default_action = WafAction::Drop.into();
    let edge = Edge::start(vec![domain]).await;

    let poll = edge
        .send("127.0.5.1", HOST_NAME, "/.env", Some("curl/8.5.0"))
        .await;

    assert_eq!(poll.status, StatusCode::OK);
    assert_eq!(poll.body, "OK");
    assert!(edge.sink.bans().is_empty());
}

#[tokio::test]
async fn standard_layers_run_in_plan_order() {
    let backend = Backend::spawn().await;
    let seen = Arc::new(AtomicUsize::new(0));
    let seen_by_rule = Arc::clone(&seen);
    let edge = Edge::start_with(vec![domain(&backend)], move |waf| {
        waf.with_rule(move |_: &WafRequest<'_>| {
            seen_by_rule.fetch_add(1, Ordering::SeqCst);
            None
        })
    })
    .await;

    edge.send(MALICIOUS_IP, HOST_NAME, "/.env", Some("sqlmap/1.8"))
        .await
        .assert_rejected();
    assert_eq!(seen.load(Ordering::SeqCst), 0);

    edge.get(OTHER_IP, "/").await.assert_allowed();
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}

async fn bootstrap(tmp: &TempDir) -> RuntimeContext {
    let args = CliArgs::try_parse_from([
        "ditchddos",
        "--waf-only",
        "--no-xdp",
        "--base-dir",
        tmp.path().to_str().expect("utf8 path"),
    ])
    .expect("parse args");
    RuntimeContext::bootstrap(&args).await.expect("bootstrap")
}

fn save_runtime_config(layout: &DirectoryLayout, domain: DomainConfig) {
    ConfigEngine::load_or_init_local(layout.config_file())
        .expect("config")
        .save_local(config_with(vec![domain]))
        .expect("save config");
}

#[tokio::test]
async fn production_startup_enables_the_standard_layers() {
    let backend = Backend::spawn().await;
    let (tmp, layout) = prepare_layout();
    save_runtime_config(&layout, domain(&backend));
    let runtime = bootstrap(&tmp).await;

    let server = L7Server::from_runtime(&runtime)
        .expect("server builder")
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");
    let addr = server.http_addr();

    send_to(addr, OTHER_IP, HOST_NAME, "/", Some(CHROME))
        .await
        .assert_allowed();
    let challenged = send_to(addr, OTHER_IP, HOST_NAME, "/", Some("curl/8.5.0")).await;
    assert_eq!(challenged.status, StatusCode::TEMPORARY_REDIRECT);
    send_to(addr, OTHER_IP, HOST_NAME, "/.env", Some(CHROME))
        .await
        .assert_rejected();
    send_to(addr, MALICIOUS_IP, HOST_NAME, "/", Some(CHROME))
        .await
        .assert_rejected();
}

#[tokio::test]
async fn without_xdp_a_banned_client_is_rejected_at_l7_until_unbanned() {
    let backend = Backend::spawn().await;
    let (tmp, layout) = prepare_layout();
    save_runtime_config(&layout, domain(&backend));
    let runtime = bootstrap(&tmp).await;
    let server = L7Server::from_runtime(&runtime)
        .expect("server builder")
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");
    let get = |path: &'static str, source_ip: &'static str| {
        send_to(server.http_addr(), source_ip, HOST_NAME, path, Some(CHROME))
    };

    get("/", OTHER_IP).await.assert_allowed();
    get("/.env", OTHER_IP).await.assert_rejected();

    let banned = get("/", OTHER_IP).await;
    banned.assert_rejected();
    assert!(
        String::from_utf8_lossy(&banned.body).contains("Ray ID"),
        "the domain's error page: {banned:?}"
    );
    get("/", PL_IP).await.assert_allowed();
    assert_eq!(backend.hits(), 2);

    let mut config = (**runtime.config_engine.load()).clone();
    config.xdp.preset_ditchddos = false;
    runtime
        .config_engine
        .save_local(config)
        .expect("save config");
    get("/", OTHER_IP).await.assert_allowed();

    let mut config = (**runtime.config_engine.load()).clone();
    config.xdp.preset_ditchddos = true;
    runtime
        .config_engine
        .save_local(config)
        .expect("save config");
    get("/", OTHER_IP).await.assert_rejected();

    assert!(runtime.bans.unban(OTHER_IP.parse().expect("ip")));
    get("/", OTHER_IP).await.assert_allowed();
}

#[tokio::test]
async fn production_startup_refuses_an_invalid_regex() {
    let backend = Backend::spawn().await;
    let (tmp, layout) = prepare_layout();
    let mut domain = domain(&backend);
    domain.waf.path_filter.custom_rules =
        vec![custom_rule(PathMatchType::Regex, "(", &[], WafAction::Drop)];
    save_runtime_config(&layout, domain);
    let runtime = bootstrap(&tmp).await;

    let err = L7Server::from_runtime(&runtime)
        .err()
        .expect("startup fails");

    assert!(matches!(
        err,
        ServerError::Waf(WafConfigError::InvalidRegex { .. })
    ));
    assert!(err.to_string().contains(HOST_NAME));
}

#[tokio::test]
async fn one_domains_missing_certificate_does_not_stop_the_node() {
    let backend = Backend::spawn().await;
    let (tmp, layout) = prepare_layout();
    let mut domain = domain(&backend);
    domain.tls = ditchddos_l7::config::TlsCertConfig::Custom {
        cert_path: "missing.pem".into(),
        key_path: "missing.key".into(),
        sync_to_workers: false,
    };
    save_runtime_config(&layout, domain);
    let runtime = bootstrap(&tmp).await;

    assert!(L7Server::from_runtime(&runtime).is_ok());
}

#[tokio::test]
async fn production_startup_refuses_an_invalid_whitelist_entry() {
    let backend = Backend::spawn().await;
    let (tmp, layout) = prepare_layout();
    let mut domain = domain(&backend);
    domain.waf.ip_whitelist = vec!["10.0.0.0/99".to_string()];
    save_runtime_config(&layout, domain);
    let runtime = bootstrap(&tmp).await;

    let err = L7Server::from_runtime(&runtime)
        .err()
        .expect("startup fails");

    assert!(matches!(
        err,
        ServerError::Waf(WafConfigError::InvalidCidr { .. })
    ));
}
