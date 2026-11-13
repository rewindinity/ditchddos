use bytes::{Buf, Bytes};
use ditchddos_l7::config::{ChallengeType, ConfigEngine, DitchConfig, DomainConfig, WafAction};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes, ring_crypto_provider};
use ditchddos_l7::waf::{BanPreset, BanRequest, BanSink, WafEngine};
use ditchddos_l7::{VERIFY_CAPTCHA_PATH, VERIFY_POW_PATH};
use http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, HeaderMap, LOCATION,
    SET_COOKIE, USER_AGENT,
};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::RootCertStore;
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, ServerName};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

const CLIENT_IP: &str = "127.0.0.2";
const OTHER_IP: &str = "127.0.0.3";
const BROWSER: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36";
const HOST_NAME: &str = "protected.example.com";
const OTHER_HOST: &str = "other.example.com";
const SECRET: &str = "0123456789abcdef0123456789abcdef";
const PAGE: &str = "<html>backend page</html>";

struct Backend {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Backend {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("backend addr");
        let requests = Arc::new(Mutex::new(Vec::new()));

        let seen = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        seen.lock().expect("lock").push(req.uri().to_string());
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

        Self { addr, requests }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("lock").clone()
    }
}

#[derive(Default)]
struct RecordingSink(Mutex<Vec<BanRequest>>);

impl BanSink for RecordingSink {
    fn ban(&self, request: BanRequest) {
        self.0.lock().expect("sink lock").push(request);
    }
}

fn domain(name: &str, backend: &Backend) -> DomainConfig {
    let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": name,
        "mode": { "type": "proxy", "backend_url": format!("http://{}", backend.addr) }
    }))
    .expect("domain config");
    domain.waf.geoip_default_action = WafAction::Challenge.into();
    domain.challenge.pow_difficulty_zeros = 2;
    domain
}

struct Options {
    secret: String,
    malicious_cidr: Option<&'static str>,
    sink: Arc<RecordingSink>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            secret: SECRET.to_string(),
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

impl Edge {
    async fn start(domains: Vec<DomainConfig>, options: Options) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        if let Some(cidr) = options.malicious_cidr {
            fs::write(layout.ipsets_malicious_dir().join("listed.cidr"), cidr).expect("write");
        }

        let names: Vec<String> = domains.iter().map(|domain| domain.domain.clone()).collect();
        let certified = rcgen::generate_simple_self_signed(names.clone()).expect("cert");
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
                server_secret_key: options.secret,
                domains,
                ..DitchConfig::default()
            })
            .expect("save config");

        let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
        let server = L7Server::builder(engine.clone())
            .cert_registry(registry)
            .waf_engine(WafEngine::standard(ip_sets).with_ban_sink(options.sink))
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");

        Self {
            _tmp: tmp,
            server,
            engine,
            root: certified.cert.der().clone(),
        }
    }

    async fn protecting(backend: &Backend) -> Self {
        Self::start(vec![domain(HOST_NAME, backend)], Options::default()).await
    }

    fn update_config(&self, change: impl FnOnce(&mut DitchConfig)) {
        let mut config = (**self.engine.load()).clone();
        change(&mut config);
        self.engine.save_local(config).expect("save config");
    }
}

fn tls_config(
    root: &CertificateDer<'static>,
    provider: CryptoProvider,
    alpn: &[u8],
) -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).expect("add root");
    static VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(VERSIONS)
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

fn browser_tls(root: &CertificateDer<'static>, alpn: &[u8]) -> Arc<rustls::ClientConfig> {
    tls_config(root, Arc::unwrap_or_clone(ring_crypto_provider()), alpn)
}

async fn connect_from(source_ip: &str, addr: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().expect("socket");
    let source: IpAddr = source_ip.parse().expect("source ip");
    socket.bind(SocketAddr::new(source, 0)).expect("bind");
    socket.connect(addr).await.expect("connect")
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

    fn header(&self, name: http::HeaderName) -> &str {
        self.headers[name].to_str().expect("ascii")
    }

    fn cookie_pair(&self) -> &str {
        let set_cookie = self.header(SET_COOKIE);
        set_cookie.split(';').next().expect("pair")
    }

    fn puzzle(&self) -> Puzzle {
        assert_eq!(self.status, StatusCode::FORBIDDEN, "{self:?}");
        let attribute = |marker: &str| {
            let (_, rest) = self.text().split_once(marker).expect("page field");
            rest.split_once('"').expect("closing quote").0.to_string()
        };
        Puzzle {
            salt: attribute(r#"name="challenge_salt" value=""#),
            zeros: attribute(r#"data-zeros=""#).parse().expect("zeros"),
            return_to: attribute(r#"name="return_to" value=""#).replace("&amp;", "&"),
        }
    }

    fn assert_reached_backend(&self) {
        assert_eq!(self.status, StatusCode::OK, "{self:?}");
        assert_eq!(self.body, PAGE);
    }

    fn assert_no_clearance(&self) {
        assert!(!self.headers.contains_key(SET_COOKIE), "{self:?}");
    }
}

async fn into_reply(resp: Response<Incoming>) -> Reply {
    let (parts, body) = resp.into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.expect("body").to_bytes(),
    }
}

#[derive(Debug, Clone)]
struct Puzzle {
    salt: String,
    zeros: usize,
    return_to: String,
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

impl Puzzle {
    fn solve(&self) -> String {
        (0u64..)
            .map(|nonce| nonce.to_string())
            .find(|nonce| hex_zeros(&self.salt, nonce) >= self.zeros)
            .expect("a nonce exists")
    }

    fn wrong_nonce(&self) -> String {
        (0u64..)
            .map(|nonce| nonce.to_string())
            .find(|nonce| hex_zeros(&self.salt, nonce) == 0)
            .expect("a nonce exists")
    }

    fn form(&self, nonce: &str) -> String {
        form(&self.salt, nonce, &self.return_to)
    }

    fn solved_form(&self) -> String {
        self.form(&self.solve())
    }
}

fn form(salt: &str, nonce: &str, return_to: &str) -> String {
    let return_to = utf8_percent_encode(return_to, NON_ALPHANUMERIC);
    format!("challenge_salt={salt}&nonce={nonce}&return_to={return_to}")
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

    fn request(
        &self,
        method: Method,
        path: &str,
        cookie: Option<&str>,
        body: Vec<u8>,
    ) -> Request<Full<Bytes>> {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, self.host)
            .header(USER_AGENT, self.user_agent);
        if let Some(cookie) = cookie {
            builder = builder.header(COOKIE, cookie);
        }
        if !body.is_empty() {
            builder = builder.header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        }
        builder.body(Full::new(Bytes::from(body))).expect("request")
    }

    async fn send(&self, edge: &Edge, req: Request<Full<Bytes>>) -> Reply {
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

        into_reply(sender.send_request(req).await.expect("send")).await
    }

    async fn get(&self, edge: &Edge, path: &str, cookie: Option<&str>) -> Reply {
        let req = self.request(Method::GET, path, cookie, Vec::new());
        self.send(edge, req).await
    }

    async fn post(&self, edge: &Edge, form: String) -> Reply {
        let req = self.request(Method::POST, VERIFY_POW_PATH, None, form.into_bytes());
        self.send(edge, req).await
    }

    async fn puzzle(&self, edge: &Edge) -> Puzzle {
        self.get(edge, "/", None).await.puzzle()
    }
}

#[tokio::test]
async fn solving_the_page_returns_the_browser_to_its_page_with_a_clearance() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);
    let target = "/shop/item?id=1&sort=asc";

    let puzzle = client.get(&edge, target, None).await.puzzle();
    assert_eq!(puzzle.return_to, target);
    assert!(backend.requests().is_empty());

    let verified = client.post(&edge, puzzle.solved_form()).await;

    assert_eq!(verified.status, StatusCode::SEE_OTHER);
    assert_eq!(verified.header(LOCATION), target);
    assert_eq!(verified.header(CACHE_CONTROL), "no-store");
    assert!(
        verified
            .header(SET_COOKIE)
            .ends_with("; Path=/; Max-Age=1800; HttpOnly; Secure; SameSite=Lax")
    );

    client
        .get(&edge, target, Some(verified.cookie_pair()))
        .await
        .assert_reached_backend();
    assert_eq!(backend.requests(), [target]);
}

#[tokio::test]
async fn the_page_cannot_be_cached_framed_or_scripted_and_grants_nothing_by_itself() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, "/", None).await;

    assert_eq!(page.header(CONTENT_TYPE), "text/html; charset=utf-8");
    assert_eq!(page.header(CACHE_CONTROL), "no-store");
    page.assert_no_clearance();
    let policy = page.header(CONTENT_SECURITY_POLICY);
    assert!(policy.starts_with("default-src 'none'; script-src 'sha256-"));
    assert!(policy.contains("worker-src blob:"));
    assert!(policy.contains("form-action 'self'"));
    assert!(policy.contains("frame-ancestors 'none'"));
    assert!(!policy.contains("unsafe-eval"));
}

#[tokio::test]
async fn head_requests_get_the_headers_without_the_page() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);

    let req = client.request(Method::HEAD, "/", None, Vec::new());
    let reply = client.send(&edge, req).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.header(CACHE_CONTROL), "no-store");
    assert!(reply.body.is_empty());
}

#[tokio::test]
async fn each_page_gets_its_own_salt_at_the_domain_difficulty() {
    let backend = Backend::spawn().await;
    let mut protected = domain(HOST_NAME, &backend);
    protected.challenge.pow_difficulty_zeros = 3;
    let edge = Edge::start(vec![protected], Options::default()).await;
    let client = Client::browser(&edge);

    let first = client.puzzle(&edge).await;
    let second = client.puzzle(&edge).await;

    assert_eq!(first.zeros, 3);
    assert_ne!(first.salt, second.salt);
}

#[tokio::test]
async fn a_wrong_nonce_goes_back_to_the_challenge_without_a_clearance() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);
    let puzzle = client.get(&edge, "/account", None).await.puzzle();

    let reply = client.post(&edge, puzzle.form(&puzzle.wrong_nonce())).await;

    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(reply.header(LOCATION), "/account");
    reply.assert_no_clearance();
    client.get(&edge, "/account", None).await.puzzle();
    assert!(backend.requests().is_empty());
}

#[tokio::test]
async fn a_solved_salt_buys_one_clearance() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);
    let puzzle = client.get(&edge, "/account", None).await.puzzle();

    let first = client.post(&edge, puzzle.solved_form()).await;
    let replayed = client.post(&edge, puzzle.solved_form()).await;

    assert_eq!(first.status, StatusCode::SEE_OTHER);
    assert!(!first.cookie_pair().is_empty());
    assert_eq!(replayed.status, StatusCode::SEE_OTHER);
    assert_eq!(replayed.header(LOCATION), "/account");
    replayed.assert_no_clearance();
}

#[tokio::test]
async fn a_solution_is_worthless_to_any_other_client() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(
        vec![domain(HOST_NAME, &backend), domain(OTHER_HOST, &backend)],
        Options::default(),
    )
    .await;
    let client = Client::browser(&edge);
    let solved = client.puzzle(&edge).await.solved_form();

    let mut other_stack = ring::default_provider();
    other_stack.cipher_suites.truncate(1);
    for other in [
        Client {
            source_ip: OTHER_IP,
            ..client.clone()
        },
        Client {
            user_agent: "python-requests/2.32.3",
            ..client.clone()
        },
        Client {
            tls: tls_config(&edge.root, other_stack, b"http/1.1"),
            ..client.clone()
        },
        Client {
            host: OTHER_HOST,
            ..client.clone()
        },
    ] {
        other
            .post(&edge, solved.clone())
            .await
            .assert_no_clearance();
    }

    assert_eq!(
        client.post(&edge, solved).await.status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn raising_the_difficulty_retires_the_salts_already_handed_out() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);
    let puzzle = client.puzzle(&edge).await;
    let solved = puzzle.solved_form();

    edge.update_config(|config| config.domains[0].challenge.pow_difficulty_zeros = 3);

    client.post(&edge, solved).await.assert_no_clearance();
    assert_eq!(client.puzzle(&edge).await.zeros, 3);
}

#[tokio::test]
async fn the_verify_endpoint_takes_only_well_formed_posts() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);

    for method in [Method::GET, Method::HEAD, Method::PUT, Method::DELETE] {
        let req = client.request(method.clone(), VERIFY_POW_PATH, None, Vec::new());

        let reply = client.send(&edge, req).await;

        assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert_eq!(reply.header(ALLOW), "POST");
        assert_eq!(reply.body.is_empty(), method == Method::HEAD);
    }

    let oversized = format!("nonce=1&challenge_salt={}", "a".repeat(16 * 1024));
    for form in [
        String::new(),
        "nonce=1".to_string(),
        "challenge_salt=a".to_string(),
        oversized,
    ] {
        let reply = client.post(&edge, form).await;

        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        reply.assert_no_clearance();
    }

    let req = client.request(Method::POST, VERIFY_POW_PATH, None, vec![0xff, 0xfe]);
    assert_eq!(
        client.send(&edge, req).await.status,
        StatusCode::BAD_REQUEST
    );
    assert!(backend.requests().is_empty());
}

#[tokio::test]
async fn the_verify_path_never_reaches_the_backend_even_for_a_cleared_client() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);
    let verified = client
        .post(&edge, client.puzzle(&edge).await.solved_form())
        .await;

    let reply = client
        .get(&edge, VERIFY_POW_PATH, Some(verified.cookie_pair()))
        .await;

    assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(backend.requests().is_empty());
}

#[tokio::test]
async fn a_domain_that_uses_another_challenge_cannot_be_cleared_by_pow() {
    let backend = Backend::spawn().await;
    let mut protected = domain(HOST_NAME, &backend);
    protected.challenge.active_type = ChallengeType::Math;
    let edge = Edge::start(vec![protected.clone()], Options::default()).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, "/", None).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(page.text().contains(VERIFY_CAPTCHA_PATH));

    let pow_edge = Edge::protecting(&backend).await;
    let solved = Client::browser(&pow_edge)
        .puzzle(&pow_edge)
        .await
        .solved_form();
    let reply = client.post(&edge, solved).await;

    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    reply.assert_no_clearance();
}

#[tokio::test]
async fn nothing_is_offered_under_the_shipped_placeholder_secret() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(
        vec![domain(HOST_NAME, &backend)],
        Options {
            secret: DitchConfig::default().server_secret_key,
            ..Options::default()
        },
    )
    .await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, "/", None).await;
    let verify = client
        .post(&edge, "nonce=1&challenge_salt=a".to_string())
        .await;

    assert_eq!(page.body, "Challenge required\n");
    assert_eq!(verify.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_return_path_cannot_leave_the_site() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);

    for return_to in [
        "//evil.com/",
        "/\\evil.com",
        "https://evil.com/",
        "/\t/evil.com",
        "/a\r\nSet-Cookie: stolen=1",
        "",
    ] {
        let puzzle = client.puzzle(&edge).await;
        let body = form(&puzzle.salt, &puzzle.solve(), return_to);

        let reply = client.post(&edge, body).await;

        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{return_to:?}");
        assert_eq!(reply.header(LOCATION), "/", "{return_to:?}");
        assert!(reply.cookie_pair().starts_with("__ditch_clearance="));
    }
}

#[tokio::test]
async fn a_missing_return_path_lands_on_the_home_page() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);
    let puzzle = client.puzzle(&edge).await;

    let body = format!("challenge_salt={}&nonce={}", puzzle.salt, puzzle.solve());
    let reply = client.post(&edge, body).await;

    assert_eq!(reply.header(LOCATION), "/");
    assert!(reply.headers.contains_key(SET_COOKIE));
}

#[tokio::test]
async fn drops_still_stop_a_client_at_the_verify_endpoint() {
    let backend = Backend::spawn().await;
    let mut protected = domain(HOST_NAME, &backend);
    protected.waf.malicious_ipset_action = WafAction::Challenge.into();
    protected.waf.geoip_default_action = WafAction::Drop.into();
    let edge = Edge::start(
        vec![protected],
        Options {
            malicious_cidr: Some("127.0.0.2/32\n"),
            ..Options::default()
        },
    )
    .await;
    let client = Client::browser(&edge);

    let puzzle = client.puzzle(&edge).await;
    let reply = client.post(&edge, puzzle.solved_form()).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    reply.assert_no_clearance();
}

#[tokio::test]
async fn the_verify_endpoint_counts_towards_the_rate_limit() {
    let backend = Backend::spawn().await;
    let sink = Arc::new(RecordingSink::default());
    let mut protected = domain(HOST_NAME, &backend);
    protected.waf.rate_limit.soft_limit_requests = 0;
    // The challenge page is a challenged request, which counts as well.
    protected.waf.rate_limit.hard_limit_requests = 3;
    protected.waf.rate_limit.window_secs = 60;
    let edge = Edge::start(
        vec![protected],
        Options {
            sink: Arc::clone(&sink),
            ..Options::default()
        },
    )
    .await;
    let client = Client::browser(&edge);
    let solved = client.puzzle(&edge).await.solved_form();

    assert_eq!(
        client.post(&edge, solved.clone()).await.status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        client.post(&edge, solved.clone()).await.status,
        StatusCode::SEE_OTHER
    );
    let reply = client.post(&edge, solved).await;

    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    reply.assert_no_clearance();
    let bans = sink.0.lock().expect("sink lock").clone();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].preset, BanPreset::RateLimit);
}

#[tokio::test]
async fn a_client_held_at_the_soft_rate_limit_can_solve_its_way_through() {
    let backend = Backend::spawn().await;
    let mut protected = domain(HOST_NAME, &backend);
    protected.waf.geoip_default_action = WafAction::Pass.into();
    protected.waf.rate_limit.soft_limit_requests = 1;
    protected.waf.rate_limit.soft_limit_action = WafAction::Challenge.into();
    protected.waf.rate_limit.hard_limit_requests = 50;
    protected.waf.rate_limit.window_secs = 60;
    let edge = Edge::start(vec![protected], Options::default()).await;
    let client = Client::browser(&edge);

    client.get(&edge, "/", None).await.assert_reached_backend();
    let puzzle = client.puzzle(&edge).await;
    let verified = client.post(&edge, puzzle.solved_form()).await;

    client
        .get(&edge, "/", Some(verified.cookie_pair()))
        .await
        .assert_reached_backend();
}

#[tokio::test]
async fn plain_http_is_redirected_to_https_keeping_the_path() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);

    let stream = connect_from(CLIENT_IP, edge.server.http_addr()).await;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection);

    let req = client.request(Method::GET, "/shop?id=1", None, Vec::new());
    let reply = into_reply(sender.send_request(req).await.expect("send")).await;

    assert_eq!(reply.status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        reply.header(LOCATION),
        format!("https://{HOST_NAME}/shop?id=1")
    );
    assert!(backend.requests().is_empty());
}

#[tokio::test]
async fn plain_http_cannot_earn_a_clearance_with_a_stolen_solution() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);
    let solved = client.puzzle(&edge).await.solved_form();

    let stream = connect_from(CLIENT_IP, edge.server.http_addr()).await;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection);

    let req = client.request(Method::POST, VERIFY_POW_PATH, None, solved.into_bytes());
    let reply = into_reply(sender.send_request(req).await.expect("send")).await;

    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    reply.assert_no_clearance();
}

#[tokio::test]
async fn http2_browsers_complete_the_whole_flow_on_one_connection() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;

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

    let h2 = |method: Method, path: &str, cookie: Option<&str>, body: String| {
        let mut builder = Request::builder()
            .method(method)
            .version(Version::HTTP_2)
            .uri(format!("https://{HOST_NAME}{path}"))
            .header(USER_AGENT, BROWSER);
        if let Some(cookie) = cookie {
            builder = builder.header(COOKIE, cookie);
        }
        builder.body(Full::new(Bytes::from(body))).expect("request")
    };

    let resp = sender
        .send_request(h2(Method::GET, "/page?a=1", None, String::new()))
        .await
        .expect("page");
    let puzzle = into_reply(resp).await.puzzle();

    let resp = sender
        .send_request(h2(
            Method::POST,
            VERIFY_POW_PATH,
            None,
            puzzle.solved_form(),
        ))
        .await
        .expect("verify");
    let verified = into_reply(resp).await;
    assert_eq!(verified.header(LOCATION), "/page?a=1");

    let resp = sender
        .send_request(h2(
            Method::GET,
            "/page?a=1",
            Some(verified.cookie_pair()),
            String::new(),
        ))
        .await
        .expect("target");
    into_reply(resp).await.assert_reached_backend();
}

struct H3Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

async fn h3_request(
    edge: &Edge,
    tls: &Arc<rustls::ClientConfig>,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    form: Option<String>,
) -> H3Reply {
    let crypto = QuicClientConfig::try_from((**tls).clone()).expect("quic config");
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

    let mut builder = Request::builder()
        .method(method)
        .uri(format!("https://{HOST_NAME}{path}"))
        .header(USER_AGENT, BROWSER);
    if let Some(cookie) = cookie {
        builder = builder.header(COOKIE, cookie);
    }
    let mut stream = sender
        .send_request(builder.body(()).expect("request"))
        .await
        .expect("send");
    if let Some(form) = form {
        stream.send_data(Bytes::from(form)).await.expect("form");
    }
    stream.finish().await.expect("finish");

    let resp = stream.recv_response().await.expect("response");
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("data") {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }

    drop(sender);
    driver.abort();
    H3Reply {
        status: resp.status(),
        headers: resp.headers().clone(),
        body,
    }
}

impl H3Reply {
    fn puzzle(self) -> Puzzle {
        Reply {
            status: self.status,
            headers: self.headers,
            body: Bytes::from(self.body),
        }
        .puzzle()
    }
}

#[tokio::test]
async fn http3_browsers_complete_the_whole_flow() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let tls = browser_tls(&edge.root, b"h3");

    let puzzle = h3_request(&edge, &tls, Method::GET, "/page", None, None)
        .await
        .puzzle();
    let verified = h3_request(
        &edge,
        &tls,
        Method::POST,
        VERIFY_POW_PATH,
        None,
        Some(puzzle.solved_form()),
    )
    .await;
    assert_eq!(verified.status, StatusCode::SEE_OTHER);
    assert_eq!(verified.headers[LOCATION], "/page");

    let set_cookie = verified.headers[SET_COOKIE].to_str().expect("ascii");
    let cookie = set_cookie.split(';').next().expect("pair");
    let page = h3_request(&edge, &tls, Method::GET, "/page", Some(cookie), None).await;

    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.body, PAGE.as_bytes());
}

#[tokio::test]
async fn a_browser_that_moves_to_http3_while_solving_recovers_on_the_next_page() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);
    let tls = browser_tls(&edge.root, b"h3");
    let tcp_puzzle = client.get(&edge, "/page", None).await.puzzle();

    let moved = h3_request(
        &edge,
        &tls,
        Method::POST,
        VERIFY_POW_PATH,
        None,
        Some(tcp_puzzle.solved_form()),
    )
    .await;

    assert_eq!(moved.status, StatusCode::SEE_OTHER);
    assert_eq!(moved.headers[LOCATION], "/page");
    assert!(!moved.headers.contains_key(SET_COOKIE));

    let quic_puzzle = h3_request(&edge, &tls, Method::GET, "/page", None, None)
        .await
        .puzzle();
    let verified = h3_request(
        &edge,
        &tls,
        Method::POST,
        VERIFY_POW_PATH,
        None,
        Some(quic_puzzle.solved_form()),
    )
    .await;

    assert!(verified.headers.contains_key(SET_COOKIE));
}

fn served_worker(page: &str) -> &str {
    let (_, rest) = page
        .split_once(r#"<script id="pow-solver">"#)
        .expect("worker block");
    rest.split_once("</script>").expect("end of worker").0
}

/// Runs what the browser would run, because a Rust solver cannot prove the served JavaScript right.
fn run_worker(worker: &str, salt: &str, zeros: usize) -> Option<String> {
    const HARNESS: &str = r"
        const vm = require('node:vm');
        class WorkerGlobalScope {}
        const scope = { WorkerGlobalScope, self: new WorkerGlobalScope(), onmessage: null, postMessage: (nonce) => console.log(nonce) };
        vm.createContext(scope);
        vm.runInContext(process.env.WORKER, scope);
        scope.onmessage({ data: { salt: process.env.SALT, zeros: Number(process.env.ZEROS) } });
    ";

    let output = Command::new("node")
        .args(["-e", HARNESS])
        .env("WORKER", worker)
        .env("SALT", salt)
        .env("ZEROS", zeros.to_string())
        .output();
    match output {
        Ok(output) => {
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let nonce = String::from_utf8(output.stdout).expect("utf8");
            Some(nonce.trim().to_string())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipped: node is not installed, so the worker script was not exercised");
            None
        }
        Err(err) => panic!("failed to start node: {err}"),
    }
}

#[tokio::test]
async fn the_served_worker_solves_a_puzzle_the_edge_accepts() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let client = Client::browser(&edge);
    let page = client.get(&edge, "/", None).await;
    let puzzle = page.puzzle();

    let Some(nonce) = run_worker(served_worker(page.text()), &puzzle.salt, puzzle.zeros) else {
        return;
    };

    let verified = client.post(&edge, puzzle.form(&nonce)).await;
    client
        .get(&edge, "/", Some(verified.cookie_pair()))
        .await
        .assert_reached_backend();
}

#[tokio::test]
async fn the_served_worker_agrees_with_sha256_at_every_block_boundary() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let page = Client::browser(&edge).get(&edge, "/", None).await;
    let worker = served_worker(page.text());

    for length in 1..=200 {
        let salt = "s".repeat(length);

        let Some(nonce) = run_worker(worker, &salt, 2) else {
            return;
        };

        assert!(hex_zeros(&salt, &nonce) >= 2, "length {length}: {nonce}");
    }
}

#[tokio::test]
async fn the_served_worker_counts_zeros_in_hex_digits_across_word_boundaries() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend).await;
    let page = Client::browser(&edge).get(&edge, "/", None).await;
    let worker = served_worker(page.text());

    for zeros in 0..=5 {
        let salt = format!("zeros-{zeros}");

        let Some(nonce) = run_worker(worker, &salt, zeros) else {
            return;
        };

        assert!(hex_zeros(&salt, &nonce) >= zeros, "{zeros}: {nonce}");
        let first = (0u64..)
            .map(|nonce| nonce.to_string())
            .find(|nonce| hex_zeros(&salt, nonce) >= zeros)
            .expect("a nonce exists");
        assert_eq!(nonce, first, "the worker skipped a valid nonce");
    }
}
