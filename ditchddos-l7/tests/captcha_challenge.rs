use bytes::{Buf, Bytes};
use ditchddos_l7::config::{ChallengeType, ConfigEngine, DitchConfig, DomainConfig, WafAction};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes, ring_crypto_provider};
use ditchddos_l7::waf::{BanPreset, BanRequest, BanSink, WafConfigError, WafEngine};
use ditchddos_l7::{TurnstileClient, VERIFY_CAPTCHA_PATH, VERIFY_POW_PATH};
use http::header::{
    ALLOW, ALT_SVC, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, HeaderMap,
    LOCATION, SET_COOKIE, USER_AGENT,
};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::RootCertStore;
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, ServerName};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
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
const SITE_KEY: &str = "site-key-1";
const SECRET_KEY: &str = "secret key&1";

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

/// Answers like Cloudflare's `siteverify` and records what it was asked.
struct FakeSiteverify {
    url: String,
    calls: Arc<AtomicUsize>,
    forms: Arc<Mutex<Vec<String>>>,
}

impl FakeSiteverify {
    async fn spawn(status: StatusCode, reply: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!(
            "http://{}/turnstile/v0/siteverify",
            listener.local_addr().expect("addr")
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let forms = Arc::new(Mutex::new(Vec::new()));

        let (calls_bg, forms_bg) = (Arc::clone(&calls), Arc::clone(&forms));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (calls, forms) = (Arc::clone(&calls_bg), Arc::clone(&forms_bg));
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let (calls, forms) = (Arc::clone(&calls), Arc::clone(&forms));
                        async move {
                            assert_eq!(req.method(), Method::POST);
                            assert_eq!(req.uri().path(), "/turnstile/v0/siteverify");
                            assert_eq!(
                                req.headers()[CONTENT_TYPE],
                                "application/x-www-form-urlencoded"
                            );
                            let body = req.into_body().collect().await.expect("body").to_bytes();
                            calls.fetch_add(1, Ordering::SeqCst);
                            forms
                                .lock()
                                .expect("lock")
                                .push(String::from_utf8(body.to_vec()).expect("utf8"));

                            let mut resp =
                                Response::new(Full::new(Bytes::from_static(reply.as_bytes())));
                            *resp.status_mut() = status;
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        Self { url, calls, forms }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct RecordingSink(Mutex<Vec<BanRequest>>);

impl BanSink for RecordingSink {
    fn ban(&self, request: BanRequest) {
        self.0.lock().expect("sink lock").push(request);
    }
}

fn domain(name: &str, backend: &Backend, active_type: ChallengeType) -> DomainConfig {
    let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": name,
        "mode": { "type": "proxy", "backend_url": format!("http://{}", backend.addr) }
    }))
    .expect("domain config");
    domain.waf.geoip_default_action = WafAction::Challenge.into();
    domain.challenge.active_type = active_type;
    domain.challenge.min_solve_time_ms = 0;
    domain.challenge.pow_difficulty_zeros = 2;
    domain.challenge.turnstile_site_key = Some(SITE_KEY.to_string());
    domain.challenge.turnstile_secret_key = Some(SECRET_KEY.to_string());
    domain
}

struct Options {
    secret: String,
    malicious_cidr: Option<&'static str>,
    sink: Arc<RecordingSink>,
    turnstile: Option<TurnstileClient>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            secret: SECRET.to_string(),
            malicious_cidr: None,
            sink: Arc::default(),
            turnstile: None,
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
        let mut builder = L7Server::builder(engine.clone())
            .cert_registry(registry)
            .waf_engine(WafEngine::standard(ip_sets).with_ban_sink(options.sink))
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"));
        if let Some(turnstile) = options.turnstile {
            builder = builder.turnstile(turnstile);
        }
        let server = builder.bind_and_spawn().await.expect("bind edge");

        Self {
            _tmp: tmp,
            server,
            engine,
            root: certified.cert.der().clone(),
        }
    }

    async fn protecting(backend: &Backend, active_type: ChallengeType) -> Self {
        Self::start(
            vec![domain(HOST_NAME, backend, active_type)],
            Options::default(),
        )
        .await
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

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let (_, rest) = text
        .split_once(start)
        .unwrap_or_else(|| panic!("no {start}"));
    rest.split_once(end).expect("closing marker").0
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
        self.header(SET_COOKIE).split(';').next().expect("pair")
    }

    fn token(&self) -> String {
        between(self.text(), r#"name="challenge_token" value=""#, r#"""#).to_string()
    }

    fn return_to(&self) -> String {
        between(self.text(), r#"name="return_to" value=""#, r#"""#).replace("&amp;", "&")
    }

    fn assert_reached_backend(&self) {
        assert_eq!(self.status, StatusCode::OK, "{self:?}");
        assert_eq!(self.body, PAGE);
    }

    fn assert_no_clearance(&self) {
        assert!(!self.headers.contains_key(SET_COOKIE), "{self:?}");
    }

    fn assert_is_captcha_page(&self) {
        assert_eq!(self.status, StatusCode::FORBIDDEN, "{self:?}");
        assert!(self.text().contains(VERIFY_CAPTCHA_PATH), "{self:?}");
    }

    fn assert_is_pow_page(&self) {
        assert_eq!(self.status, StatusCode::FORBIDDEN, "{self:?}");
        assert!(self.text().contains(VERIFY_POW_PATH), "{self:?}");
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

fn encoded(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

/// Puts the equation back together from the CSS, which is what a browser shows.
fn solve_math(page: &str) -> i32 {
    let mut shown: Vec<(usize, char)> = Vec::new();
    for span in page.split(r#"<i class=""#).skip(1) {
        let (class, rest) = span.split_once(r#"">"#).expect("class");
        let ch = rest.chars().next().expect("character");
        if let Some((_, order)) = page.split_once(&format!(".{class}{{order:")) {
            let order = order.split_once('}').expect("rule end").0;
            shown.push((order.parse().expect("order"), ch));
        }
    }
    shown.sort_unstable();
    let equation: String = shown.into_iter().map(|(_, ch)| ch).collect();

    let equation = equation.strip_suffix('=').expect("ends with =");
    let index = equation.rfind(['+', '-']).expect("operator");
    let (a, b) = equation.split_at(index);
    let (a, b): (i32, i32) = (a.parse().expect("a"), b[1..].parse().expect("b"));
    if equation.as_bytes()[index] == b'+' {
        a + b
    } else {
        a - b
    }
}

struct ColorButton {
    value: String,
    dom_text: String,
    shown_label: String,
}

fn color_buttons(page: &str) -> Vec<ColorButton> {
    page.split("<button ")
        .skip(1)
        .map(|button| {
            let (attributes, rest) = button.split_once('>').expect("tag end");
            let classes = between(attributes, r#"class=""#, r#"""#);
            let one_time = classes.split_once(' ').expect("two classes").1;
            let variable = between(page, &format!(".{one_time}::after{{content:var(--"), ")");

            ColorButton {
                value: between(attributes, r#"value=""#, r#"""#).to_string(),
                dom_text: rest.split_once('<').expect("text end").0.to_string(),
                shown_label: between(page, &format!("--{variable}:\""), "\"").to_string(),
            }
        })
        .collect()
}

fn color_target(page: &str) -> String {
    between(page, "Click the ", " button").to_string()
}

fn unlock_basic(page: &str) -> String {
    let bytes = |name: &str| -> Vec<u8> {
        let hex = between(page, &format!(r#"{name}=""#), r#"""#);
        (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("hex"))
            .collect()
    };
    let unlocked: Vec<u8> = bytes("data-locked")
        .iter()
        .zip(bytes("data-mask"))
        .map(|(byte, mask)| byte ^ mask)
        .collect();
    String::from_utf8(unlocked).expect("ascii token")
}

/// An independent copy of the integer paths, so these tests would notice the server drifting.
fn balloon_position(seed: u32, index: usize, ms: i64) -> (i64, i64) {
    const WIDTH: i64 = 480;
    const HEIGHT: i64 = 320;
    const RADIUS: i64 = 26;
    let mut state = seed;
    let mut draw = |range: i64| {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        i64::from(state >> 16) % range
    };
    let mut balloon = (0, 0, 0, 0);
    for _ in 0..=index {
        let x = RADIUS + draw(WIDTH - 2 * RADIUS + 1);
        let y = RADIUS + draw(HEIGHT - 2 * RADIUS + 1);
        let mut speed = || {
            let pixels = 50 + draw(61);
            if draw(2) == 0 { pixels } else { -pixels }
        };
        let (vx, vy) = (speed(), speed());
        balloon = (x, y, vx, vy);
    }

    let axis = |start: i64, speed: i64, size: i64| {
        let span = (size - 2 * RADIUS) * 1000;
        let phase = ((start - RADIUS) * 1000 + speed * ms).rem_euclid(2 * span);
        let moved = if phase <= span {
            phase
        } else {
            2 * span - phase
        };
        (RADIUS * 1000 + moved) / 1000
    };
    (
        axis(balloon.0, balloon.2, WIDTH),
        axis(balloon.1, balloon.3, HEIGHT),
    )
}

fn balloon_hits(page: &str, spacing_ms: i64) -> (String, i64) {
    let seed: u32 = between(page, r#"data-seed=""#, r#"""#)
        .parse()
        .expect("seed");
    let count: usize = between(page, r#"data-count=""#, r#"""#)
        .parse()
        .expect("count");
    let hits: Vec<String> = (0..count)
        .map(|index| {
            let ms = (index as i64 + 1) * spacing_ms;
            let (x, y) = balloon_position(seed, index, ms);
            format!("{x}.{y}.{ms}")
        })
        .collect();
    (hits.join("_"), count as i64 * spacing_ms)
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

    async fn post(&self, edge: &Edge, path: &str, form: String) -> Reply {
        let req = self.request(Method::POST, path, None, form.into_bytes());
        self.send(edge, req).await
    }

    async fn submit(&self, edge: &Edge, page: &Reply, token: &str, fields: &str) -> Reply {
        let form = format!(
            "challenge_token={token}&return_to={}&{fields}",
            encoded(&page.return_to())
        );
        self.post(edge, VERIFY_CAPTCHA_PATH, form).await
    }
}

async fn assert_flow_clears_the_client(
    edge: &Edge,
    backend: &Backend,
    client: &Client,
    page: Reply,
    verified: Reply,
) {
    assert_eq!(verified.status, StatusCode::SEE_OTHER, "{verified:?}");
    assert_eq!(verified.header(LOCATION), page.return_to());
    assert_eq!(verified.header(CACHE_CONTROL), "no-store");
    assert!(
        verified
            .header(SET_COOKIE)
            .ends_with("; Path=/; Max-Age=1800; HttpOnly; Secure; SameSite=Lax")
    );

    let target = page.return_to();
    client
        .get(edge, &target, Some(verified.cookie_pair()))
        .await
        .assert_reached_backend();
    assert_eq!(backend.requests(), [target]);
}

const TARGET: &str = "/shop/item?id=1&sort=asc";

#[tokio::test]
async fn total_basic_clears_a_client_that_unlocks_the_token() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::TotalBasic).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, TARGET, None).await;
    page.assert_is_captcha_page();
    assert!(page.text().contains("I'm not a robot"));
    assert!(!page.text().contains(r#"name="challenge_token" value="#));

    let token = unlock_basic(page.text());
    let verified = client.submit(&edge, &page, &token, "").await;

    assert_flow_clears_the_client(&edge, &backend, &client, page, verified).await;
}

#[tokio::test]
async fn total_basic_gives_a_scraper_nothing_to_submit() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::TotalBasic).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, "/", None).await;
    let locked = between(page.text(), r#"data-locked=""#, r#"""#).to_string();

    client
        .submit(&edge, &page, &locked, "")
        .await
        .assert_no_clearance();
}

#[tokio::test]
async fn math_clears_a_client_that_answers_correctly() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Math).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, TARGET, None).await;
    page.assert_is_captcha_page();
    let answer = solve_math(page.text());
    let verified = client
        .submit(&edge, &page, &page.token(), &format!("answer={answer}"))
        .await;

    assert_flow_clears_the_client(&edge, &backend, &client, page, verified).await;
}

#[tokio::test]
async fn math_goes_back_to_the_challenge_on_a_wrong_answer() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Math).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, TARGET, None).await;
    let wrong = solve_math(page.text()) + 1;
    let reply = client
        .submit(&edge, &page, &page.token(), &format!("answer={wrong}"))
        .await;

    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(reply.header(LOCATION), TARGET);
    reply.assert_no_clearance();
    client
        .get(&edge, TARGET, None)
        .await
        .assert_is_captcha_page();
    assert!(backend.requests().is_empty());
}

#[tokio::test]
async fn a_captcha_token_takes_one_answer() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Math).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, TARGET, None).await;
    let answer = solve_math(page.text());
    client
        .submit(
            &edge,
            &page,
            &page.token(),
            &format!("answer={}", answer + 1),
        )
        .await
        .assert_no_clearance();
    client
        .submit(&edge, &page, &page.token(), &format!("answer={answer}"))
        .await
        .assert_no_clearance();

    let page = client.get(&edge, TARGET, None).await;
    let answer = format!("answer={}", solve_math(page.text()));
    let first = client.submit(&edge, &page, &page.token(), &answer).await;
    assert!(first.headers.contains_key(SET_COOKIE), "{first:?}");
    client
        .submit(&edge, &page, &page.token(), &answer)
        .await
        .assert_no_clearance();
}

#[tokio::test]
async fn color_clears_a_client_that_clicks_what_it_sees() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Color).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, TARGET, None).await;
    page.assert_is_captcha_page();
    let target = color_target(page.text());
    let buttons = color_buttons(page.text());
    let visible = buttons
        .iter()
        .find(|button| button.shown_label == target)
        .expect("a visible target");
    let verified = client
        .submit(
            &edge,
            &page,
            &page.token(),
            &format!("choice={}", visible.value),
        )
        .await;

    assert_flow_clears_the_client(&edge, &backend, &client, page, verified).await;
}

#[tokio::test]
async fn color_catches_a_bot_that_trusts_the_html_source() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Color).await;
    let client = Client::browser(&edge);

    for _ in 0..10 {
        let page = client.get(&edge, "/", None).await;
        let target = color_target(page.text());
        let buttons = color_buttons(page.text());
        let decoy = buttons
            .iter()
            .find(|button| button.dom_text == target)
            .or_else(|| buttons.iter().find(|button| button.shown_label != target))
            .expect("a wrong button");

        client
            .submit(
                &edge,
                &page,
                &page.token(),
                &format!("choice={}", decoy.value),
            )
            .await
            .assert_no_clearance();
    }
}

#[tokio::test]
async fn balloons_clear_a_client_that_pops_them_all() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Balloons).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, TARGET, None).await;
    page.assert_is_captcha_page();
    let (hits, last_ms) = balloon_hits(page.text(), 20);
    tokio::time::sleep(Duration::from_millis(last_ms.unsigned_abs() + 50)).await;
    let verified = client
        .submit(&edge, &page, &page.token(), &format!("hits={hits}"))
        .await;

    assert_flow_clears_the_client(&edge, &backend, &client, page, verified).await;
}

#[tokio::test]
async fn balloons_refuse_clicks_dated_after_the_submission() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Balloons).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, "/", None).await;
    let (hits, _) = balloon_hits(page.text(), 2_000);

    client
        .submit(&edge, &page, &page.token(), &format!("hits={hits}"))
        .await
        .assert_no_clearance();
}

async fn turnstile_edge(backend: &Backend, siteverify: &FakeSiteverify) -> Edge {
    Edge::start(
        vec![domain(HOST_NAME, backend, ChallengeType::Turnstile)],
        Options {
            turnstile: Some(TurnstileClient::with_endpoint(&siteverify.url).expect("url")),
            ..Options::default()
        },
    )
    .await
}

#[tokio::test]
async fn turnstile_clears_a_client_cloudflare_vouches_for() {
    let backend = Backend::spawn().await;
    let siteverify = FakeSiteverify::spawn(StatusCode::OK, r#"{"success":true}"#).await;
    let edge = turnstile_edge(&backend, &siteverify).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, TARGET, None).await;
    page.assert_is_captcha_page();
    assert!(
        page.text()
            .contains(&format!(r#"data-sitekey="{SITE_KEY}""#))
    );
    assert!(
        page.text()
            .contains("https://challenges.cloudflare.com/turnstile/v0/api.js")
    );
    assert!(
        !page.text().contains("secret key"),
        "the secret must stay on the server"
    );

    let verified = client
        .submit(
            &edge,
            &page,
            &page.token(),
            "cf-turnstile-response=cf.token-1",
        )
        .await;

    assert_flow_clears_the_client(&edge, &backend, &client, page, verified).await;
    let form = siteverify.forms.lock().expect("lock")[0].clone();
    let field = |name: &str| -> String {
        let value = form
            .split('&')
            .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or_else(|| panic!("no {name} in {form}"));
        percent_decode_str(value)
            .decode_utf8()
            .expect("utf8")
            .into_owned()
    };
    assert_eq!(field("secret"), SECRET_KEY);
    assert_eq!(field("response"), "cf.token-1");
    assert_eq!(field("remoteip"), CLIENT_IP);
}

#[tokio::test]
async fn turnstile_refuses_every_reply_that_is_not_a_clear_yes() {
    for (status, reply) in [
        (
            StatusCode::OK,
            r#"{"success":false,"error-codes":["invalid-input-response"]}"#,
        ),
        (StatusCode::OK, r#"{"success":"true"}"#),
        (StatusCode::OK, "{}"),
        (StatusCode::OK, "not json"),
        (StatusCode::INTERNAL_SERVER_ERROR, "oops"),
    ] {
        let backend = Backend::spawn().await;
        let siteverify = FakeSiteverify::spawn(status, reply).await;
        let edge = turnstile_edge(&backend, &siteverify).await;
        let client = Client::browser(&edge);

        let page = client.get(&edge, "/", None).await;
        client
            .submit(&edge, &page, &page.token(), "cf-turnstile-response=token")
            .await
            .assert_no_clearance();

        assert_eq!(siteverify.calls(), 1, "{reply}");
    }
}

#[tokio::test]
async fn turnstile_makes_no_outbound_call_for_a_submission_that_fails_cheap_checks() {
    let backend = Backend::spawn().await;
    let siteverify = FakeSiteverify::spawn(StatusCode::OK, r#"{"success":true}"#).await;
    let edge = turnstile_edge(&backend, &siteverify).await;
    let client = Client::browser(&edge);
    let page = client.get(&edge, "/", None).await;
    let token = page.token();
    let response = "cf-turnstile-response=token";

    client
        .submit(&edge, &page, "forged", response)
        .await
        .assert_no_clearance();
    client
        .submit(&edge, &page, &token, "")
        .await
        .assert_no_clearance();

    let other = Client {
        source_ip: OTHER_IP,
        ..client.clone()
    };
    other
        .submit(&edge, &page, &token, response)
        .await
        .assert_no_clearance();

    edge.update_config(|config| config.domains[0].challenge.min_solve_time_ms = 60_000);
    client
        .submit(&edge, &page, &token, response)
        .await
        .assert_no_clearance();

    assert_eq!(siteverify.calls(), 0);
}

#[tokio::test]
async fn an_unreachable_cloudflare_never_grants_a_clearance() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(
        vec![domain(HOST_NAME, &backend, ChallengeType::Turnstile)],
        Options {
            turnstile: Some(TurnstileClient::with_endpoint("http://127.0.0.1:1/x").expect("url")),
            ..Options::default()
        },
    )
    .await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, "/", None).await;
    let reply = client
        .submit(&edge, &page, &page.token(), "cf-turnstile-response=token")
        .await;

    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    reply.assert_no_clearance();
}

#[tokio::test]
async fn pages_are_uncacheable_and_locked_down() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Math).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, "/", None).await;

    assert_eq!(page.header(CONTENT_TYPE), "text/html; charset=utf-8");
    assert_eq!(page.header(CACHE_CONTROL), "no-store");
    assert!(
        page.header(CONTENT_SECURITY_POLICY)
            .starts_with("default-src 'none'")
    );
    page.assert_no_clearance();
}

#[tokio::test]
async fn head_requests_get_no_page_body() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Math).await;
    let client = Client::browser(&edge);

    let req = client.request(Method::HEAD, "/", None, Vec::new());
    let reply = client.send(&edge, req).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(reply.body.is_empty());
}

#[tokio::test]
async fn an_answer_faster_than_a_person_could_type_is_refused() {
    let backend = Backend::spawn().await;
    let mut protected = domain(HOST_NAME, &backend, ChallengeType::Math);
    protected.challenge.min_solve_time_ms = 400;
    let edge = Edge::start(vec![protected], Options::default()).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, "/", None).await;
    let fields = format!("answer={}", solve_math(page.text()));

    client
        .submit(&edge, &page, &page.token(), &fields)
        .await
        .assert_no_clearance();

    tokio::time::sleep(Duration::from_millis(450)).await;
    let verified = client.submit(&edge, &page, &page.token(), &fields).await;

    assert!(verified.headers.contains_key(SET_COOKIE), "{verified:?}");
}

#[tokio::test]
async fn a_solved_token_is_worthless_to_any_other_client() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(
        vec![
            domain(HOST_NAME, &backend, ChallengeType::Math),
            domain(OTHER_HOST, &backend, ChallengeType::Math),
        ],
        Options::default(),
    )
    .await;
    let client = Client::browser(&edge);
    let page = client.get(&edge, "/", None).await;
    let fields = format!("answer={}", solve_math(page.text()));
    let token = page.token();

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
            .submit(&edge, &page, &token, &fields)
            .await
            .assert_no_clearance();
    }

    let verified = client.submit(&edge, &page, &token, &fields).await;
    assert!(verified.headers.contains_key(SET_COOKIE));
}

#[tokio::test]
async fn a_token_cannot_outlive_a_change_of_challenge() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Math).await;
    let client = Client::browser(&edge);
    let page = client.get(&edge, "/", None).await;
    let fields = format!("answer={}", solve_math(page.text()));

    edge.update_config(|config| {
        config.domains[0].challenge.active_type = ChallengeType::Color;
    });

    client
        .submit(&edge, &page, &page.token(), &fields)
        .await
        .assert_no_clearance();
}

#[tokio::test]
async fn the_return_path_cannot_leave_the_site() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Math).await;
    let client = Client::browser(&edge);

    for return_to in [
        "//evil.com/",
        "/\\evil.com",
        "https://evil.com/",
        "/a\r\nX: 1",
    ] {
        let page = client.get(&edge, "/", None).await;
        let form = format!(
            "challenge_token={}&answer={}&return_to={}",
            page.token(),
            solve_math(page.text()),
            encoded(return_to)
        );

        let reply = client.post(&edge, VERIFY_CAPTCHA_PATH, form).await;

        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{return_to:?}");
        assert_eq!(reply.header(LOCATION), "/", "{return_to:?}");
    }
}

#[tokio::test]
async fn the_verify_endpoint_takes_only_well_formed_posts() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Math).await;
    let client = Client::browser(&edge);

    for method in [Method::GET, Method::HEAD, Method::PUT, Method::DELETE] {
        let req = client.request(method.clone(), VERIFY_CAPTCHA_PATH, None, Vec::new());

        let reply = client.send(&edge, req).await;

        assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert_eq!(reply.header(ALLOW), "POST");
        assert_eq!(reply.body.is_empty(), method == Method::HEAD);
    }

    let oversized = format!("challenge_token={}", "a".repeat(16 * 1024));
    for form in [String::new(), "answer=1".to_string(), oversized] {
        let reply = client.post(&edge, VERIFY_CAPTCHA_PATH, form).await;

        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        reply.assert_no_clearance();
    }
    assert!(backend.requests().is_empty());
}

#[tokio::test]
async fn the_verify_path_never_reaches_the_backend_on_any_domain() {
    let backend = Backend::spawn().await;
    let mut unchallenged = domain(HOST_NAME, &backend, ChallengeType::JsPow);
    unchallenged.waf.geoip_default_action = WafAction::Pass.into();
    let edge = Edge::start(vec![unchallenged], Options::default()).await;
    let client = Client::browser(&edge);

    let reply = client.get(&edge, VERIFY_CAPTCHA_PATH, None).await;

    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert!(backend.requests().is_empty());
}

#[tokio::test]
async fn a_pow_domain_cannot_be_cleared_through_the_captcha_endpoint() {
    let backend = Backend::spawn().await;
    let math = Edge::protecting(&backend, ChallengeType::Math).await;
    let pow = Edge::protecting(&backend, ChallengeType::JsPow).await;
    let page = Client::browser(&math).get(&math, "/", None).await;
    let fields = format!("answer={}", solve_math(page.text()));

    let reply = Client::browser(&pow)
        .submit(&pow, &page, &page.token(), &fields)
        .await;

    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_token_from_another_edge_key_does_not_open() {
    let backend = Backend::spawn().await;
    let first = Edge::protecting(&backend, ChallengeType::Math).await;
    let second = Edge::start(
        vec![domain(HOST_NAME, &backend, ChallengeType::Math)],
        Options {
            secret: "f".repeat(64),
            ..Options::default()
        },
    )
    .await;
    let page = Client::browser(&first).get(&first, "/", None).await;
    let fields = format!("answer={}", solve_math(page.text()));

    Client {
        tls: browser_tls(&second.root, b"http/1.1"),
        ..Client::browser(&second)
    }
    .submit(&second, &page, &page.token(), &fields)
    .await
    .assert_no_clearance();
}

#[tokio::test]
async fn nothing_is_offered_under_the_shipped_placeholder_secret() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(
        vec![domain(HOST_NAME, &backend, ChallengeType::Math)],
        Options {
            secret: DitchConfig::default().server_secret_key,
            ..Options::default()
        },
    )
    .await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, "/", None).await;
    let verify = client
        .post(&edge, VERIFY_CAPTCHA_PATH, "challenge_token=a".to_string())
        .await;

    assert_eq!(page.body, "Challenge required\n");
    assert_eq!(verify.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn drops_still_stop_a_client_at_the_verify_endpoint() {
    let backend = Backend::spawn().await;
    let mut protected = domain(HOST_NAME, &backend, ChallengeType::Math);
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

    let page = client.get(&edge, "/", None).await;
    let fields = format!("answer={}", solve_math(page.text()));
    let reply = client.submit(&edge, &page, &page.token(), &fields).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    reply.assert_no_clearance();
}

#[tokio::test]
async fn the_verify_endpoint_counts_towards_the_rate_limit() {
    let backend = Backend::spawn().await;
    let sink = Arc::new(RecordingSink::default());
    let mut protected = domain(HOST_NAME, &backend, ChallengeType::Math);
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
    let page = client.get(&edge, "/", None).await;
    let token = page.token();

    for _ in 0..2 {
        let reply = client.submit(&edge, &page, &token, "answer=999").await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
    }
    let reply = client.submit(&edge, &page, &token, "answer=999").await;

    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    let bans = sink.0.lock().expect("sink lock").clone();
    assert_eq!(bans[0].preset, BanPreset::RateLimit);
}

fn first_tier(backend: &Backend, active_type: ChallengeType) -> DomainConfig {
    let mut domain = domain(HOST_NAME, backend, active_type);
    domain.challenge.pow_first_tier = true;
    domain
}

fn solve_pow(page: &Reply) -> (String, String) {
    let salt = between(page.text(), r#"name="challenge_salt" value=""#, r#"""#).to_string();
    let zeros: usize = between(page.text(), r#"data-zeros=""#, r#"""#)
        .parse()
        .expect("zeros");
    let nonce = (0u64..)
        .map(|nonce| nonce.to_string())
        .find(|nonce| {
            let digest = Sha256::new()
                .chain_update(&salt)
                .chain_update(nonce)
                .finalize();
            digest
                .iter()
                .flat_map(|byte| [byte >> 4, byte & 0x0f])
                .take(zeros)
                .all(|nibble| nibble == 0)
        })
        .expect("a nonce exists");
    (salt, nonce)
}

async fn pass_first_tier(edge: &Edge, client: &Client, path: &str) -> Reply {
    let page = client.get(edge, path, None).await;
    page.assert_is_pow_page();
    let (salt, nonce) = solve_pow(&page);
    let form = format!(
        "challenge_salt={salt}&nonce={nonce}&return_to={}",
        encoded(&page.return_to())
    );
    client.post(edge, VERIFY_POW_PATH, form).await
}

#[tokio::test]
async fn the_first_tier_serves_the_captcha_only_after_a_valid_proof() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(
        vec![first_tier(&backend, ChallengeType::Math)],
        Options::default(),
    )
    .await;
    let client = Client::browser(&edge);

    let captcha = pass_first_tier(&edge, &client, TARGET).await;

    captcha.assert_is_captcha_page();
    captcha.assert_no_clearance();
    assert_eq!(captcha.return_to(), TARGET);

    let answer = solve_math(captcha.text());
    let verified = client
        .submit(
            &edge,
            &captcha,
            &captcha.token(),
            &format!("answer={answer}"),
        )
        .await;
    assert_flow_clears_the_client(&edge, &backend, &client, captcha, verified).await;
}

#[tokio::test]
async fn the_first_tier_alone_never_grants_a_clearance() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(
        vec![first_tier(&backend, ChallengeType::Math)],
        Options::default(),
    )
    .await;
    let client = Client::browser(&edge);

    pass_first_tier(&edge, &client, "/").await;

    client.get(&edge, "/", None).await.assert_is_pow_page();
    assert!(backend.requests().is_empty());
}

#[tokio::test]
async fn a_failed_proof_never_reaches_the_captcha() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(
        vec![first_tier(&backend, ChallengeType::Math)],
        Options::default(),
    )
    .await;
    let client = Client::browser(&edge);
    let page = client.get(&edge, "/", None).await;
    let (salt, _) = solve_pow(&page);

    let wrong = (0u64..)
        .map(|nonce| nonce.to_string())
        .find(|nonce| {
            Sha256::new()
                .chain_update(&salt)
                .chain_update(nonce)
                .finalize()[0]
                >= 0x10
        })
        .expect("a nonce exists");
    let reply = client
        .post(
            &edge,
            VERIFY_POW_PATH,
            format!("challenge_salt={salt}&nonce={wrong}&return_to=%2F"),
        )
        .await;

    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert!(!reply.text().contains("challenge_token"));
}

#[tokio::test]
async fn a_wrong_answer_after_the_first_tier_starts_over_at_the_proof() {
    let backend = Backend::spawn().await;
    let edge = Edge::start(
        vec![first_tier(&backend, ChallengeType::Math)],
        Options::default(),
    )
    .await;
    let client = Client::browser(&edge);

    let captcha = pass_first_tier(&edge, &client, "/page").await;
    let reply = client
        .submit(&edge, &captcha, &captcha.token(), "answer=999")
        .await;

    reply.assert_no_clearance();
    client
        .submit(&edge, &captcha, &captcha.token(), "answer=998")
        .await
        .assert_no_clearance();
    client
        .get(&edge, reply.header(LOCATION), None)
        .await
        .assert_is_pow_page();
}

#[tokio::test]
async fn a_turnstile_domain_without_keys_refuses_at_runtime_and_at_startup() {
    let backend = Backend::spawn().await;
    let mut unusable = domain(HOST_NAME, &backend, ChallengeType::Turnstile);
    unusable.challenge.turnstile_secret_key = None;
    let edge = Edge::start(vec![unusable.clone()], Options::default()).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, "/", None).await;

    assert_eq!(page.body, "Challenge required\n");
    let config = DitchConfig {
        domains: vec![unusable],
        ..DitchConfig::default()
    };
    assert!(matches!(
        WafEngine::validate(&config),
        Err(WafConfigError::MissingTurnstileKeys { .. })
    ));
}

#[tokio::test]
async fn http3_is_only_advertised_once_a_client_is_past_the_challenge() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Math).await;
    let client = Client::browser(&edge);

    let page = client.get(&edge, "/", None).await;
    let wrong = client
        .submit(&edge, &page, &page.token(), "answer=999")
        .await;
    let retry = client.get(&edge, "/", None).await;
    let fields = format!("answer={}", solve_math(retry.text()));
    let verified = client.submit(&edge, &retry, &retry.token(), &fields).await;
    let reached = client.get(&edge, "/", Some(verified.cookie_pair())).await;

    assert!(!page.headers.contains_key(ALT_SVC));
    assert!(!wrong.headers.contains_key(ALT_SVC));
    assert!(!verified.headers.contains_key(ALT_SVC));
    reached.assert_reached_backend();
    assert!(reached.headers.contains_key(ALT_SVC));
}

#[tokio::test]
async fn http2_browsers_complete_the_whole_flow_on_one_connection() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Math).await;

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
        .send_request(h2(Method::GET, "/page", None, String::new()))
        .await
        .expect("page");
    let page = into_reply(resp).await;
    let form = format!(
        "challenge_token={}&answer={}&return_to=%2Fpage",
        page.token(),
        solve_math(page.text())
    );
    let resp = sender
        .send_request(h2(Method::POST, VERIFY_CAPTCHA_PATH, None, form))
        .await
        .expect("verify");
    let verified = into_reply(resp).await;

    let resp = sender
        .send_request(h2(
            Method::GET,
            "/page",
            Some(verified.cookie_pair()),
            String::new(),
        ))
        .await
        .expect("target");
    into_reply(resp).await.assert_reached_backend();
}

async fn h3_request(
    edge: &Edge,
    tls: &Arc<rustls::ClientConfig>,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    form: Option<String>,
) -> Reply {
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
    Reply {
        status: resp.status(),
        headers: resp.headers().clone(),
        body: Bytes::from(body),
    }
}

#[tokio::test]
async fn http3_browsers_complete_the_whole_flow() {
    let backend = Backend::spawn().await;
    let edge = Edge::protecting(&backend, ChallengeType::Math).await;
    let tls = browser_tls(&edge.root, b"h3");

    let page = h3_request(&edge, &tls, Method::GET, "/page", None, None).await;
    page.assert_is_captcha_page();
    let form = format!(
        "challenge_token={}&answer={}&return_to=%2Fpage",
        page.token(),
        solve_math(page.text())
    );
    let verified = h3_request(
        &edge,
        &tls,
        Method::POST,
        VERIFY_CAPTCHA_PATH,
        None,
        Some(form),
    )
    .await;
    assert_eq!(verified.status, StatusCode::SEE_OTHER);

    h3_request(
        &edge,
        &tls,
        Method::GET,
        "/page",
        Some(verified.cookie_pair()),
        None,
    )
    .await
    .assert_reached_backend();
}
