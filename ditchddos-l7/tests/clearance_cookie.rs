use bytes::{Buf, Bytes};
use ditchddos_l7::config::{
    ChallengeType, ConfigEngine, CustomPathRule, DitchConfig, DomainConfig, DomainMode,
    PathMatchType, RuleAction, WafAction,
};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::handler::{DefaultL7Handler, RequestHandler, full_response_body};
use ditchddos_l7::server::{L7Server, ReqBody, RequestContext, RespBody};
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes};
use ditchddos_l7::waf::{BanPreset, BanRequest, BanSink, WafEngine};
use http::header::{COOKIE, HOST, SET_COOKIE, USER_AGENT};
use http::{HeaderValue, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, ServerName};
use std::convert::Infallible;
use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_rustls::TlsConnector;

mod common;
use common::{browser_tls, connect_from, tls_config};

const CLIENT_IP: &str = "127.0.0.2";
const OTHER_IP: &str = "127.0.0.3";
const BROWSER: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36";
const HOST_NAME: &str = "protected.example.com";
const OTHER_HOST: &str = "other.example.com";
const SECRET: &str = "0123456789abcdef0123456789abcdef";
const PAGE: &str = "<html>backend page</html>";

const SOLVE_PATH: &str = "/solve";
const FINGERPRINT_PATH: &str = "/fingerprint";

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

/// Stands in for the verify endpoints of the later Stage 3 steps: solving always succeeds here.
struct SolvingHandler {
    waf: WafEngine,
    inner: DefaultL7Handler,
}

impl RequestHandler for SolvingHandler {
    fn handle<'a>(
        &'a self,
        req: Request<ReqBody>,
        ctx: RequestContext,
    ) -> Pin<Box<dyn Future<Output = Response<RespBody>> + Send + 'a>> {
        Box::pin(async move {
            match req.uri().path() {
                SOLVE_PATH => {
                    let mut resp = fingerprint_response(&ctx);
                    if let Some(cookie) = self.waf.issue_clearance(&req, &ctx, solved_tier(&req)) {
                        resp.headers_mut().insert(SET_COOKIE, cookie);
                    }
                    resp
                }
                FINGERPRINT_PATH => fingerprint_response(&ctx),
                _ => self.inner.handle(req, ctx).await,
            }
        })
    }
}

/// `/solve?tier=balloons` earns that tier, and a bare `/solve` the lowest.
fn solved_tier(req: &Request<ReqBody>) -> ChallengeType {
    req.uri()
        .query()
        .and_then(|query| query.strip_prefix("tier="))
        .map_or(ChallengeType::JsPow, |tier| {
            serde_json::from_value(serde_json::Value::String(tier.to_string())).expect("tier")
        })
}

fn fingerprint_response(ctx: &RequestContext) -> Response<RespBody> {
    let body = ctx
        .connection()
        .ja4()
        .map_or_else(String::new, |ja4| format!("{ja4} {}", ja4.client_stack()));
    Response::new(full_response_body(body))
}

#[derive(Default)]
struct RecordingSink(Mutex<Vec<BanRequest>>);

impl BanSink for RecordingSink {
    fn ban(&self, request: BanRequest) {
        self.0.lock().expect("sink lock").push(request);
    }
}

impl RecordingSink {
    fn bans(&self) -> Vec<BanRequest> {
        self.0.lock().expect("sink lock").clone()
    }
}

fn domain(name: &str, backend: &Backend) -> DomainConfig {
    let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": name,
        "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
    }))
    .expect("domain config");
    domain.mode = DomainMode::proxy(format!("http://{}", backend.addr));
    domain
}

/// With no country data, every client lands on the default GeoIP action.
fn challenge_everyone(mut domain: DomainConfig) -> DomainConfig {
    domain.waf.geoip_default_action = WafAction::Challenge.into();
    domain
}

struct EdgeOptions {
    secret: &'static str,
    malicious_cidr: Option<&'static str>,
    sink: Arc<RecordingSink>,
}

impl Default for EdgeOptions {
    fn default() -> Self {
        Self {
            secret: SECRET,
            malicious_cidr: None,
            sink: Arc::default(),
        }
    }
}

struct Edge {
    _tmp: TempDir,
    server: L7Server,
    engine: ConfigEngine,
    root: CertificateDer<'static>,
}

async fn start_edge(domains: Vec<DomainConfig>, options: EdgeOptions) -> Edge {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    if let Some(cidr) = options.malicious_cidr {
        fs::write(layout.ipsets_malicious_dir().join("listed.cidr"), cidr).expect("write set");
    }

    let names: Vec<String> = domains.iter().map(|domain| domain.domain.clone()).collect();
    let certified = rcgen::generate_simple_self_signed(names.clone()).expect("self-signed cert");
    let registry = Arc::new(CertRegistry::new());
    for name in &names {
        let key = load_certified_key_from_pem_bytes(
            certified.cert.pem().as_bytes(),
            certified.signing_key.serialize_pem().as_bytes(),
            name,
        )
        .expect("load key");
        registry.upsert(name, key);
    }

    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    engine
        .save_local(DitchConfig {
            server_secret_key: options.secret.to_string(),
            domains,
            ..DitchConfig::default()
        })
        .expect("save config");

    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
    let waf = WafEngine::standard(ip_sets).with_ban_sink(options.sink);
    let server = L7Server::builder(engine.clone())
        .cert_registry(registry)
        .handler(SolvingHandler {
            waf: waf.clone(),
            inner: DefaultL7Handler::new().with_waf(waf),
        })
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");

    Edge {
        _tmp: tmp,
        server,
        engine,
        root: certified.cert.der().clone(),
    }
}

impl Edge {
    fn update_config(&self, change: impl FnOnce(&mut DitchConfig)) {
        let mut config = (**self.engine.load()).clone();
        change(&mut config);
        self.engine.save_local(config).expect("save config");
    }
}

/// A different cipher list is the kind of change a bot's TLS library makes.
fn bot_tls(root: &CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut provider = ring::default_provider();
    provider.cipher_suites.truncate(1);
    tls_config(root, provider, b"http/1.1")
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    set_cookie: Option<String>,
    body: Bytes,
}

impl Reply {
    fn assert_reached_backend(&self) {
        assert_eq!(self.status, StatusCode::OK, "{self:?}");
        assert_eq!(self.body, PAGE);
    }

    fn is_challenge_page(&self) -> bool {
        let needle: &[u8] = b"name=\"challenge_salt\"";
        self.body
            .windows(needle.len())
            .any(|window| window == needle)
    }

    fn assert_challenged(&self) {
        assert_eq!(self.status, StatusCode::FORBIDDEN, "{self:?}");
        assert!(self.is_challenge_page(), "{self:?}");
    }

    fn assert_served_captcha(&self) {
        assert_eq!(self.status, StatusCode::FORBIDDEN, "{self:?}");
        let needle: &[u8] = b"name=\"challenge_token\"";
        assert!(
            self.body
                .windows(needle.len())
                .any(|window| window == needle),
            "{self:?}"
        );
    }

    fn assert_rejected(&self) {
        assert_eq!(self.status, StatusCode::FORBIDDEN, "{self:?}");
        assert!(!self.is_challenge_page(), "{self:?}");
    }

    fn cookie_pair(&self) -> String {
        let set_cookie = self.set_cookie.as_ref().expect("Set-Cookie");
        set_cookie.split(';').next().expect("pair").to_string()
    }
}

async fn into_reply(resp: Response<Incoming>) -> Reply {
    let (parts, body) = resp.into_parts();
    Reply {
        status: parts.status,
        set_cookie: parts
            .headers
            .get(SET_COOKIE)
            .map(|value| value.to_str().expect("ascii").to_string()),
        body: body.collect().await.expect("body").to_bytes(),
    }
}

#[derive(Clone)]
struct Client {
    source_ip: &'static str,
    user_agent: &'static str,
    host: &'static str,
    tls: Arc<rustls::ClientConfig>,
}

impl Client {
    fn browser(edge: &Edge) -> Self {
        Self {
            source_ip: CLIENT_IP,
            user_agent: BROWSER,
            host: HOST_NAME,
            tls: browser_tls(&edge.root, b"http/1.1"),
        }
    }

    fn request(&self, path: &str, cookie: Option<&str>) -> Request<Empty<Bytes>> {
        let mut builder = Request::builder()
            .uri(path)
            .header(HOST, self.host)
            .header(USER_AGENT, self.user_agent);
        if let Some(cookie) = cookie {
            builder = builder.header(COOKIE, cookie);
        }
        builder.body(Empty::new()).expect("request")
    }

    /// Opens a new connection each time, as a browser may between any two requests.
    async fn get(&self, edge: &Edge, path: &str, cookie: Option<&str>) -> Reply {
        let tcp = connect_from(self.source_ip, edge.server.https_tcp_addr()).await;
        let sni = ServerName::try_from(self.host).expect("sni");
        let tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(sni, tcp)
            .await
            .expect("tls handshake");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .expect("http1 handshake");
        tokio::spawn(connection);

        let resp = sender
            .send_request(self.request(path, cookie))
            .await
            .expect("send");
        into_reply(resp).await
    }

    async fn solve(&self, edge: &Edge) -> String {
        self.solve_tier(edge, ChallengeType::JsPow).await
    }

    async fn solve_tier(&self, edge: &Edge, tier: ChallengeType) -> String {
        let path = format!("{SOLVE_PATH}?tier={}", tier.as_str());
        let reply = self.get(edge, &path, None).await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.cookie_pair()
    }
}

#[tokio::test]
async fn a_client_is_challenged_until_it_presents_its_clearance() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![challenge_everyone(domain(HOST_NAME, &backend))],
        EdgeOptions::default(),
    )
    .await;
    let client = Client::browser(&edge);

    client.get(&edge, "/", None).await.assert_challenged();
    assert_eq!(backend.hits(), 0);

    let cookie = client.solve(&edge).await;
    client
        .get(&edge, "/", Some(&cookie))
        .await
        .assert_reached_backend();

    assert_eq!(backend.hits(), 1);
}

#[tokio::test]
async fn the_cookie_carries_the_required_attributes_and_is_set_only_on_solving() {
    let backend = Backend::spawn().await;
    let mut protected = challenge_everyone(domain(HOST_NAME, &backend));
    protected.challenge.clearance_cookie_ttl_secs = 600;
    let edge = start_edge(vec![protected], EdgeOptions::default()).await;
    let client = Client::browser(&edge);

    let reply = client.get(&edge, SOLVE_PATH, None).await;

    let set_cookie = reply.set_cookie.expect("Set-Cookie");
    let (pair, attributes) = set_cookie.split_once("; ").expect("attributes");
    assert_eq!(
        attributes,
        "Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax"
    );
    let value = pair.strip_prefix("__ditch_clearance=").expect("name");
    let fields: Vec<&str> = value.split('.').collect();
    assert_eq!(fields.len(), 5, "{value}");
    let (expires_at, issued_at) = fields[0].split_once('-').expect("expiry and issue time");
    let (expires_at, issued_at) = (
        expires_at.parse::<u64>().expect("expiry"),
        issued_at.parse::<u64>().expect("issue time"),
    );
    assert_eq!(expires_at - issued_at, 600);
    assert_eq!(fields[1], ChallengeType::JsPow.id().to_string());
    assert_ne!(fields[2], "-", "bound to the TCP stack it was earned on");
    assert_eq!(fields[3], "-");
    assert_eq!(fields[4].len(), 64);

    assert!(client.get(&edge, "/", None).await.set_cookie.is_none());
}

fn fingerprints(reply: &Reply) -> (String, String) {
    let text = std::str::from_utf8(&reply.body).expect("utf8");
    let (ja4, stack) = text.split_once(' ').expect("two values");
    (ja4.to_string(), stack.to_string())
}

#[tokio::test]
async fn a_clearance_earned_on_a_fresh_handshake_survives_tls_resumption() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![challenge_everyone(domain(HOST_NAME, &backend))],
        EdgeOptions::default(),
    )
    .await;
    let client = Client::browser(&edge);

    let solved = client.get(&edge, SOLVE_PATH, None).await;
    let (fresh_ja4, fresh_stack) = fingerprints(&solved);
    let (resumed_ja4, resumed_stack) =
        fingerprints(&client.get(&edge, FINGERPRINT_PATH, None).await);

    assert_ne!(fresh_ja4, resumed_ja4, "the second handshake must resume");
    assert_eq!(fresh_stack, resumed_stack);
    client
        .get(&edge, "/", Some(&solved.cookie_pair()))
        .await
        .assert_reached_backend();
}

#[tokio::test]
async fn a_clearance_earned_on_a_resumed_handshake_works_on_a_fresh_one() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![challenge_everyone(domain(HOST_NAME, &backend))],
        EdgeOptions::default(),
    )
    .await;
    let client = Client::browser(&edge);

    let (fresh_ja4, _) = fingerprints(&client.get(&edge, FINGERPRINT_PATH, None).await);
    let solved = client.get(&edge, SOLVE_PATH, None).await;
    assert_ne!(fingerprints(&solved).0, fresh_ja4, "solving must resume");

    let without_session = Client::browser(&edge);
    without_session
        .get(&edge, "/", Some(&solved.cookie_pair()))
        .await
        .assert_reached_backend();
}

#[tokio::test]
async fn a_copied_cookie_fails_everywhere_but_on_the_client_it_was_issued_to() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![
            challenge_everyone(domain(HOST_NAME, &backend)),
            challenge_everyone(domain(OTHER_HOST, &backend)),
        ],
        EdgeOptions::default(),
    )
    .await;
    let client = Client::browser(&edge);
    let cookie = client.solve(&edge).await;

    let copies = [
        Client {
            source_ip: OTHER_IP,
            ..client.clone()
        },
        Client {
            user_agent: "python-requests/2.32.3",
            ..client.clone()
        },
        Client {
            tls: bot_tls(&edge.root),
            ..client.clone()
        },
        Client {
            host: OTHER_HOST,
            ..client.clone()
        },
    ];
    for copy in copies {
        copy.get(&edge, "/", Some(&cookie))
            .await
            .assert_challenged();
    }

    assert_eq!(backend.hits(), 0);
    client
        .get(&edge, "/", Some(&cookie))
        .await
        .assert_reached_backend();
}

#[tokio::test]
async fn forged_tampered_and_expired_cookies_are_challenged() {
    let backend = Backend::spawn().await;
    let mut protected = challenge_everyone(domain(HOST_NAME, &backend));
    protected.challenge.clearance_cookie_ttl_secs = 0;
    let edge = start_edge(vec![protected], EdgeOptions::default()).await;
    let client = Client::browser(&edge);
    let expired = client.solve(&edge).await;

    edge.update_config(|config| config.domains[0].challenge.clearance_cookie_ttl_secs = 600);
    let valid = client.solve(&edge).await;
    let (name_and_expiry, signature) = valid.split_once('.').expect("format");
    let (expiry, issued) = name_and_expiry
        .strip_prefix("__ditch_clearance=")
        .expect("name")
        .split_once('-')
        .expect("expiry and issue time");
    let later = format!(
        "{}-{issued}",
        expiry.parse::<u64>().expect("expiry") + 86_400
    );

    let flipped = if signature.starts_with('0') { '1' } else { '0' };
    for cookie in [
        expired,
        format!("{name_and_expiry}.{flipped}{}", &signature[1..]),
        format!("__ditch_clearance={later}.{signature}"),
        format!("__ditch_clearance={later}.{}", "0".repeat(64)),
        "__ditch_clearance=garbage".to_string(),
    ] {
        client
            .get(&edge, "/", Some(&cookie))
            .await
            .assert_challenged();
    }

    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn a_new_server_key_invalidates_every_clearance() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![challenge_everyone(domain(HOST_NAME, &backend))],
        EdgeOptions::default(),
    )
    .await;
    let client = Client::browser(&edge);
    let cookie = client.solve(&edge).await;

    edge.update_config(|config| config.server_secret_key = "f".repeat(64));

    client
        .get(&edge, "/", Some(&cookie))
        .await
        .assert_challenged();
}

#[tokio::test]
async fn nothing_is_issued_or_accepted_under_the_shipped_placeholder_secret() {
    let backend = Backend::spawn().await;
    let placeholder: &'static str = DitchConfig::default().server_secret_key.leak();
    let edge = start_edge(
        vec![challenge_everyone(domain(HOST_NAME, &backend))],
        EdgeOptions {
            secret: placeholder,
            ..EdgeOptions::default()
        },
    )
    .await;
    let client = Client::browser(&edge);

    let reply = client.get(&edge, SOLVE_PATH, None).await;

    assert!(reply.set_cookie.is_none());
    let refused = client
        .get(&edge, "/", Some("__ditch_clearance=4102444800.00"))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.body, "Challenge required\n");
}

#[tokio::test]
async fn plain_http_requests_cannot_use_a_clearance() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![challenge_everyone(domain(HOST_NAME, &backend))],
        EdgeOptions::default(),
    )
    .await;
    let client = Client::browser(&edge);
    let cookie = client.solve(&edge).await;

    let stream = connect_from(CLIENT_IP, edge.server.http_addr()).await;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection);
    let resp = sender
        .send_request(client.request("/", Some(&cookie)))
        .await
        .expect("send");

    let reply = into_reply(resp).await;
    assert_eq!(reply.status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn http2_clients_can_split_their_cookies_across_header_fields() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![challenge_everyone(domain(HOST_NAME, &backend))],
        EdgeOptions::default(),
    )
    .await;

    let tcp = connect_from(CLIENT_IP, edge.server.https_tcp_addr()).await;
    let tls = TlsConnector::from(browser_tls(&edge.root, b"h2"))
        .connect(ServerName::try_from(HOST_NAME).expect("sni"), tcp)
        .await
        .expect("tls");
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2 handshake");
    tokio::spawn(connection);

    let h2_request = |path: &str, cookies: &[&str]| {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .uri(format!("https://{HOST_NAME}{path}"))
            .header(USER_AGENT, BROWSER)
            .body(Empty::<Bytes>::new())
            .expect("request");
        for cookie in cookies {
            req.headers_mut()
                .append(COOKIE, HeaderValue::from_str(cookie).expect("cookie"));
        }
        req
    };

    let solved = sender
        .send_request(h2_request(SOLVE_PATH, &[]))
        .await
        .expect("solve");
    let cookie = into_reply(solved).await.cookie_pair();

    let page = sender
        .send_request(h2_request("/", &["theme=dark", &cookie, "session=1"]))
        .await
        .expect("page");

    into_reply(page).await.assert_reached_backend();
}

async fn h3_get(
    edge: &Edge,
    tls: &Arc<rustls::ClientConfig>,
    path: &str,
    cookie: Option<&str>,
) -> (StatusCode, Option<String>, Vec<u8>) {
    let crypto = QuicClientConfig::try_from((**tls).clone()).expect("quic config");
    let source = SocketAddr::new(CLIENT_IP.parse().expect("ip"), 0);
    let mut endpoint = quinn::Endpoint::client(source).expect("endpoint");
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

    let mut builder = Request::builder()
        .uri(format!("https://{HOST_NAME}{path}"))
        .header(USER_AGENT, BROWSER);
    if let Some(cookie) = cookie {
        builder = builder.header(COOKIE, cookie);
    }
    let mut stream = sender
        .send_request(builder.body(()).expect("request"))
        .await
        .expect("send");
    stream.finish().await.expect("finish");

    let resp = stream.recv_response().await.expect("response");
    let set_cookie = resp
        .headers()
        .get(SET_COOKIE)
        .map(|value| value.to_str().expect("ascii").to_string());
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("data") {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }

    drop(sender);
    driver.abort();
    (resp.status(), set_cookie, body)
}

#[tokio::test]
async fn http3_clients_can_earn_and_use_a_clearance() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![challenge_everyone(domain(HOST_NAME, &backend))],
        EdgeOptions::default(),
    )
    .await;
    let tls = browser_tls(&edge.root, b"h3");

    let (_, set_cookie, _) = h3_get(&edge, &tls, SOLVE_PATH, None).await;
    let set_cookie = set_cookie.expect("Set-Cookie");
    let cookie = set_cookie.split(';').next().expect("pair");

    let (status, _, body) = h3_get(&edge, &tls, "/", Some(cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, PAGE.as_bytes());
}

fn cookie_of(set_cookie: &str) -> &str {
    set_cookie.split(';').next().expect("pair")
}

/// JA4 fingerprints the transport as well, so the stack of HTTP/3 is one the cookie has not seen.
#[tokio::test]
async fn a_clearance_follows_a_browser_to_http3_and_then_holds_both_stacks() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![challenge_everyone(domain(HOST_NAME, &backend))],
        EdgeOptions::default(),
    )
    .await;
    let client = Client::browser(&edge);
    let h3 = browser_tls(&edge.root, b"h3");
    let cookie = client.solve(&edge).await;

    let (status, refreshed, body) = h3_get(&edge, &h3, "/", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, PAGE.as_bytes());
    let refreshed = refreshed.expect("the cookie is refreshed for both transports");
    let both = cookie_of(&refreshed).to_string();
    let stacks: Vec<&str> = both.split('.').skip(2).take(2).collect();
    assert!(stacks.iter().all(|stack| *stack != "-"), "{both}");

    let (status, again, _) = h3_get(&edge, &h3, "/", Some(&both)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again, None, "nothing left to refresh");
    let back = client.get(&edge, "/", Some(&both)).await;
    back.assert_reached_backend();
    assert_eq!(back.set_cookie, None);
    assert_eq!(backend.hits(), 3);
}

#[tokio::test]
async fn crossing_transports_still_needs_the_same_agent() {
    let backend = Backend::spawn().await;
    let edge = start_edge(
        vec![challenge_everyone(domain(HOST_NAME, &backend))],
        EdgeOptions::default(),
    )
    .await;
    let impostor = Client {
        user_agent: "Mozilla/5.0 (Windows NT 10.0) Firefox/131.0",
        ..Client::browser(&edge)
    };
    let cookie = impostor.solve(&edge).await;

    let (status, _, body) =
        h3_get(&edge, &browser_tls(&edge.root, b"h3"), "/", Some(&cookie)).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("name=\"challenge_salt\""));
    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn a_strict_domain_keeps_a_clearance_on_the_transport_it_was_earned_on() {
    let backend = Backend::spawn().await;
    let mut strict = challenge_everyone(domain(HOST_NAME, &backend));
    strict.challenge.clearance_strict_transport = true;
    let edge = start_edge(vec![strict], EdgeOptions::default()).await;
    let cookie = Client::browser(&edge).solve(&edge).await;

    let (status, refreshed, body) =
        h3_get(&edge, &browser_tls(&edge.root, b"h3"), "/", Some(&cookie)).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refreshed, None);
    assert_eq!(backend.hits(), 0);
    let page = String::from_utf8(body).expect("utf8");
    assert!(page.contains("name=\"challenge_salt\""), "{page}");
}

#[tokio::test]
async fn a_tool_stack_on_the_other_transport_cannot_borrow_a_clearance() {
    let backend = Backend::spawn().await;
    let mut protected = challenge_everyone(domain(HOST_NAME, &backend));
    // Only the clearance may refuse it here, not the anti-bot rules that also read the stack.
    protected.waf.anti_bot.cli_tools_action = WafAction::Pass.into();
    protected.waf.anti_bot.ja4_mismatch_action = WafAction::Pass.into();
    let edge = start_edge(vec![protected], EdgeOptions::default()).await;
    let h3 = browser_tls(&edge.root, b"h3");
    let (_, _, fingerprint) = h3_get(&edge, &h3, FINGERPRINT_PATH, None).await;
    let quic_stack = String::from_utf8(fingerprint)
        .expect("utf8")
        .rsplit(' ')
        .next()
        .expect("stack")
        .to_string();
    edge.update_config(|config| config.ja4_tool_fingerprints = vec![quic_stack]);
    let cookie = Client::browser(&edge).solve(&edge).await;

    let (status, refreshed, body) = h3_get(&edge, &h3, "/", Some(&cookie)).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("name=\"challenge_salt\""));
    assert_eq!(refreshed, None);
    assert_eq!(backend.hits(), 0);
}

fn demanding(mut domain: DomainConfig, path: &str, kind: ChallengeType) -> DomainConfig {
    domain.waf.path_filter.custom_rules.push(CustomPathRule {
        id: format!("{}-only", kind.as_str()),
        match_type: PathMatchType::Exact,
        pattern: path.to_string(),
        allowed_sources: Vec::new(),
        action: RuleAction::challenge(kind),
    });
    domain
}

#[tokio::test]
async fn an_easier_clearance_does_not_open_a_rule_that_demands_a_harder_challenge() {
    let backend = Backend::spawn().await;
    let protected = demanding(
        challenge_everyone(domain(HOST_NAME, &backend)),
        "/vault",
        ChallengeType::Balloons,
    );
    let edge = start_edge(vec![protected], EdgeOptions::default()).await;
    let client = Client::browser(&edge);

    let easy = client.solve(&edge).await;
    client
        .get(&edge, "/", Some(&easy))
        .await
        .assert_reached_backend();
    client
        .get(&edge, "/vault", Some(&easy))
        .await
        .assert_served_captcha();
    let same_level = client.solve_tier(&edge, ChallengeType::Math).await;
    client
        .get(&edge, "/vault", Some(&same_level))
        .await
        .assert_served_captcha();

    let hard = client.solve_tier(&edge, ChallengeType::Turnstile).await;
    client
        .get(&edge, "/vault", Some(&hard))
        .await
        .assert_reached_backend();
    client
        .get(&edge, "/", Some(&hard))
        .await
        .assert_reached_backend();
    assert_eq!(backend.hits(), 3);
}

#[tokio::test]
async fn reordering_the_tiers_applies_to_cookies_already_issued() {
    let backend = Backend::spawn().await;
    let protected = demanding(
        challenge_everyone(domain(HOST_NAME, &backend)),
        "/vault",
        ChallengeType::Balloons,
    );
    let edge = start_edge(vec![protected], EdgeOptions::default()).await;
    let client = Client::browser(&edge);
    let easy = client.solve(&edge).await;
    client
        .get(&edge, "/vault", Some(&easy))
        .await
        .assert_served_captcha();

    edge.update_config(|config| {
        config.domains[0].challenge.tiers = serde_json::from_value(serde_json::json!([
            ["js_pow", "balloons"],
            ["total_basic"],
            ["math", "color", "turnstile"],
        ]))
        .expect("tiers");
    });

    client
        .get(&edge, "/vault", Some(&easy))
        .await
        .assert_reached_backend();
}

#[tokio::test]
async fn a_cleared_client_still_faces_every_later_layer() {
    let backend = Backend::spawn().await;
    let sink = Arc::new(RecordingSink::default());
    let edge = start_edge(
        vec![challenge_everyone(domain(HOST_NAME, &backend))],
        EdgeOptions {
            sink: Arc::clone(&sink),
            ..EdgeOptions::default()
        },
    )
    .await;
    let client = Client::browser(&edge);
    let cookie = client.solve(&edge).await;

    let reply = client.get(&edge, "/.env", Some(&cookie)).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(backend.hits(), 0);
    assert_eq!(sink.bans().len(), 1);
    assert_eq!(sink.bans()[0].preset, BanPreset::DitchDdos);
}

#[tokio::test]
async fn a_clearance_lifts_the_soft_rate_limit_but_not_the_hard_one() {
    let backend = Backend::spawn().await;
    let sink = Arc::new(RecordingSink::default());
    let mut protected = domain(HOST_NAME, &backend);
    protected.waf.rate_limit.soft_limit_requests = 1;
    protected.waf.rate_limit.soft_limit_action = WafAction::Challenge.into();
    protected.waf.rate_limit.hard_limit_requests = 4;
    protected.waf.rate_limit.window_secs = 60;
    let edge = start_edge(
        vec![protected],
        EdgeOptions {
            sink: Arc::clone(&sink),
            ..EdgeOptions::default()
        },
    )
    .await;
    let client = Client::browser(&edge);
    let cookie = client.solve(&edge).await;

    client.get(&edge, "/", None).await.assert_reached_backend();
    client.get(&edge, "/", None).await.assert_challenged();
    client
        .get(&edge, "/", Some(&cookie))
        .await
        .assert_reached_backend();
    client
        .get(&edge, "/", Some(&cookie))
        .await
        .assert_reached_backend();

    let reply = client.get(&edge, "/", Some(&cookie)).await;

    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(sink.bans()[0].preset, BanPreset::RateLimit);
    assert_eq!(sink.bans()[0].duration, Duration::from_secs(3600));
}

#[tokio::test]
async fn a_settled_malicious_challenge_does_not_hide_the_geoip_rules() {
    let backend = Backend::spawn().await;
    let mut protected = domain(HOST_NAME, &backend);
    protected.waf.malicious_ipset_action = WafAction::Challenge.into();
    protected.waf.geoip_default_action = WafAction::Drop.into();
    let edge = start_edge(
        vec![protected],
        EdgeOptions {
            malicious_cidr: Some("127.0.0.2/32\n"),
            ..EdgeOptions::default()
        },
    )
    .await;
    let client = Client::browser(&edge);
    let cookie = client.solve(&edge).await;

    client.get(&edge, "/", None).await.assert_challenged();
    client
        .get(&edge, "/", Some(&cookie))
        .await
        .assert_rejected();

    assert_eq!(backend.hits(), 0);
}

#[tokio::test]
async fn a_settled_bot_challenge_does_not_hide_the_ja4_mismatch_rule() {
    let backend = Backend::spawn().await;
    let mut protected = domain(HOST_NAME, &backend);
    protected.waf.anti_bot.cli_tools_action = WafAction::Challenge.into();
    protected.waf.anti_bot.ja4_mismatch_action = WafAction::Drop.into();
    let edge = start_edge(vec![protected], EdgeOptions::default()).await;
    let client = Client {
        user_agent: "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0 curl/8.10.0",
        ..Client::browser(&edge)
    };
    let cookie = client.solve(&edge).await;

    client.get(&edge, "/", None).await.assert_challenged();
    client
        .get(&edge, "/", Some(&cookie))
        .await
        .assert_reached_backend();

    let (ja4, _) = fingerprints(&client.get(&edge, FINGERPRINT_PATH, None).await);
    edge.update_config(|config| config.ja4_tool_fingerprints.push(ja4));

    client
        .get(&edge, "/", Some(&cookie))
        .await
        .assert_rejected();
}

#[tokio::test]
async fn a_settled_builtin_path_challenge_does_not_hide_the_custom_rules() {
    let backend = Backend::spawn().await;
    let mut protected = domain(HOST_NAME, &backend);
    protected.waf.path_filter.builtin_action = WafAction::Challenge.into();
    protected.waf.path_filter.custom_rules.push(CustomPathRule {
        id: "admin".to_string(),
        match_type: PathMatchType::Prefix,
        pattern: "/admin/*".to_string(),
        allowed_sources: Vec::new(),
        action: WafAction::Drop.into(),
    });
    let edge = start_edge(vec![protected], EdgeOptions::default()).await;
    let client = Client::browser(&edge);
    let cookie = client.solve(&edge).await;

    client
        .get(&edge, "/admin/.env", None)
        .await
        .assert_challenged();
    client
        .get(&edge, "/admin/.env", Some(&cookie))
        .await
        .assert_rejected();
    client
        .get(&edge, "/.env", Some(&cookie))
        .await
        .assert_reached_backend();
}

#[tokio::test]
async fn a_clearance_changes_nothing_for_drops() {
    let backend = Backend::spawn().await;
    let mut protected = domain(HOST_NAME, &backend);
    protected.waf.geoip_default_action = WafAction::Drop.into();
    let edge = start_edge(vec![protected], EdgeOptions::default()).await;
    let client = Client::browser(&edge);
    let cookie = client.solve(&edge).await;

    let reply = client.get(&edge, "/", Some(&cookie)).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(backend.hits(), 0);
}

async fn key_exchange_over_tcp(edge: &Edge, tls: Arc<rustls::ClientConfig>) -> (u16, Reply) {
    let tcp = connect_from(CLIENT_IP, edge.server.https_tcp_addr()).await;
    let sni = ServerName::try_from(HOST_NAME).expect("sni");
    let stream = TlsConnector::from(tls)
        .connect(sni, tcp)
        .await
        .expect("tls handshake");
    let group = stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("group")
        .name();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("http1 handshake");
    tokio::spawn(connection);
    let request = Client::browser(edge).request(FINGERPRINT_PATH, None);
    let reply = into_reply(sender.send_request(request).await.expect("send")).await;
    (u16::from(group), reply)
}

#[tokio::test]
async fn post_quantum_clients_get_the_hybrid_key_exchange_and_keep_their_fingerprint() {
    let backend = Backend::spawn().await;
    let edge = start_edge(vec![domain(HOST_NAME, &backend)], EdgeOptions::default()).await;
    // A ClientHello with an ML-KEM share spans more than one packet, which JA4 must still read.
    let (group, reply) = key_exchange_over_tcp(&edge, browser_tls(&edge.root, b"http/1.1")).await;
    assert_eq!(group, ditchddos_l7::tls::X25519_MLKEM768);
    assert!(!fingerprints(&reply).0.is_empty());

    let classic = tls_config(&edge.root, ring::default_provider(), b"http/1.1");
    let (group, reply) = key_exchange_over_tcp(&edge, classic).await;
    assert_eq!(
        group, 0x001d,
        "a client without ML-KEM falls back to X25519"
    );
    assert!(!fingerprints(&reply).0.is_empty());

    let before = ditchddos_l7::metrics::metrics().tls_handshakes().0;
    let (status, _, fingerprint) = h3_get(
        &edge,
        &browser_tls(&edge.root, b"h3"),
        FINGERPRINT_PATH,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fingerprint.starts_with(b"q"),
        "the QUIC handshake keeps its JA4"
    );
    assert!(ditchddos_l7::metrics::metrics().tls_handshakes().0 > before);
}
