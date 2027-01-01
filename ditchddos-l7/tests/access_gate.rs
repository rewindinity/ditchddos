//! The access gate end to end: a sign-in at a mock OpenID provider, and TLS client certificates.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{CertRegistry, crypto_provider, load_certified_key_from_pem_bytes};
use ditchddos_l7::waf::WafEngine;
use http::header::{ACCEPT, COOKIE, HOST, LOCATION, SET_COOKIE};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

mod common;

const SITE: &str = "panel.example.com";
const OTHER_SITE: &str = "open.example.com";

/// Answers with the request's own headers, so a test sees what the backend was told.
async fn backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|req: Request<Incoming>| async move {
                    let mut lines = String::from("backend\n");
                    for (name, value) in req.headers() {
                        lines.push_str(&format!("{name}: {}\n", value.to_str().unwrap_or("?")));
                    }
                    let mut response = Response::new(Full::new(Bytes::from(lines)));
                    response.headers_mut().insert(
                        http::header::CACHE_CONTROL,
                        http::HeaderValue::from_static("public, max-age=600"),
                    );
                    Ok::<_, Infallible>(response)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

struct Edge {
    _tmp: TempDir,
    engine: ConfigEngine,
    server: L7Server,
    root: CertificateDer<'static>,
}

impl Edge {
    async fn start(domains: Vec<Value>) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        let domains: Vec<DomainConfig> = domains
            .into_iter()
            .map(|domain| serde_json::from_value(domain).expect("domain"))
            .collect();
        let config = DitchConfig {
            server_secret_key: "a-test-secret-that-is-long-enough-000".to_string(),
            allow_private_outbound: true,
            domains,
            ..DitchConfig::default()
        };
        // Written before the engine loads it: loading a default first would switch the
        // process-wide outbound policy back off under another test's sign-in.
        ConfigEngine::write_file(layout.config_file(), &config).expect("write config");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        let (cert, key, root) = common::generate_test_cert(&[SITE, OTHER_SITE]);
        let registry = Arc::new(CertRegistry::new());
        for name in [SITE, OTHER_SITE] {
            let key = load_certified_key_from_pem_bytes(cert.as_bytes(), key.as_bytes(), name)
                .expect("load key");
            registry.upsert(name, key);
        }
        let server = L7Server::builder(engine.clone())
            .cert_registry(registry)
            .waf_engine(WafEngine::default())
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");
        Self {
            _tmp: tmp,
            engine,
            server,
            root,
        }
    }

    fn client(
        &self,
        identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
    ) -> Arc<rustls::ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.root.clone()).expect("root");
        let builder = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots);
        let mut config = match identity {
            Some((cert, key)) => builder
                .with_client_auth_cert(vec![cert], key)
                .expect("client certificate"),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }

    /// `sni` and `host` differ in the test of a certificate meant for another domain.
    async fn try_get(
        &self,
        config: Arc<rustls::ClientConfig>,
        sni: &str,
        host: &str,
        path: &str,
        headers: &[(http::HeaderName, String)],
    ) -> Result<Reply, String> {
        let tcp = TcpStream::connect(self.server.https_tcp_addr())
            .await
            .expect("connect");
        let name = ServerName::try_from(sni.to_owned()).expect("name");
        let tls = TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .map_err(|err| err.to_string())?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|err| err.to_string())?;
        tokio::spawn(connection);
        let mut req = Request::builder()
            .uri(path)
            .header(HOST, host)
            .header("user-agent", "gate-test/1.0");
        for (name, value) in headers {
            req = req.header(name, value);
        }
        let response = sender
            .send_request(req.body(Empty::<Bytes>::new()).expect("request"))
            .await
            .map_err(|err| err.to_string())?;
        let (parts, body) = response.into_parts();
        let body = body.collect().await.map_err(|err| err.to_string())?;
        Ok(Reply {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8_lossy(&body.to_bytes()).into_owned(),
        })
    }

    async fn get(&self, path: &str, headers: &[(http::HeaderName, String)]) -> Reply {
        self.try_get(self.client(None), SITE, SITE, path, headers)
            .await
            .expect("answer")
    }
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    fn location(&self) -> &str {
        self.headers[LOCATION].to_str().expect("location")
    }

    /// The cookies set, as a browser sends them back.
    fn cookies(&self) -> String {
        self.headers
            .get_all(SET_COOKIE)
            .iter()
            .map(|cookie| cookie.to_str().expect("cookie"))
            .filter(|cookie| !cookie.contains("Max-Age=0;"))
            .map(|cookie| cookie.split(';').next().expect("pair"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn param(url: &str, name: &str) -> String {
    let query = url.split_once('?').expect("query").1;
    let raw = query
        .split('&')
        .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name} in {url}"));
    percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .expect("utf-8")
        .into_owned()
}

fn page() -> (http::HeaderName, String) {
    (ACCEPT, "text/html".to_string())
}

fn b64(raw: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(raw)
}

/// What the provider puts into the next ID token.
#[derive(Default)]
struct Claims {
    nonce: String,
    email: Value,
    extra: Value,
    challenge: String,
}

struct Provider {
    issuer: String,
    claims: Arc<Mutex<Claims>>,
    exchanges: Arc<AtomicUsize>,
}

async fn provider() -> Provider {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let issuer = format!("http://{}", listener.local_addr().expect("addr"));
    let claims = Arc::new(Mutex::new(Claims::default()));
    let exchanges = Arc::new(AtomicUsize::new(0));
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("key");
    let key = Arc::new(
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .expect("key"),
    );
    let state = (
        issuer.clone(),
        Arc::clone(&claims),
        Arc::clone(&exchanges),
        key,
    );
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let state = state.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let state = state.clone();
                    async move { Ok::<_, Infallible>(answer(req, state).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    Provider {
        issuer,
        claims,
        exchanges,
    }
}

type ProviderState = (
    String,
    Arc<Mutex<Claims>>,
    Arc<AtomicUsize>,
    Arc<EcdsaKeyPair>,
);

async fn answer(
    req: Request<Incoming>,
    (issuer, claims, exchanges, key): ProviderState,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    let authorization = req.headers().get("authorization").cloned();
    let body = req.into_body().collect().await.expect("body").to_bytes();
    let form = format!("?{}", String::from_utf8_lossy(&body));
    let reply = match path.as_str() {
        "/.well-known/openid-configuration" => json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/keys"),
        }),
        "/keys" => {
            let point = key.public_key().as_ref();
            json!({"keys": [{
                "kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256",
                "x": b64(&point[1..33]), "y": b64(&point[33..65]),
            }]})
        }
        "/token" => {
            exchanges.fetch_add(1, Ordering::SeqCst);
            let claims = claims.lock().expect("claims");
            let basic = base64::engine::general_purpose::STANDARD.encode("ditch:s3cret");
            assert_eq!(
                authorization
                    .expect("client credentials")
                    .to_str()
                    .expect("text"),
                format!("Basic {basic}")
            );
            assert_eq!(param(&form, "code"), "the-code");
            assert_eq!(
                param(&form, "redirect_uri"),
                format!("https://{SITE}/_ditch/access/callback")
            );
            let verifier = param(&form, "code_verifier");
            let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
            assert_eq!(b64(digest), claims.challenge, "PKCE");
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_secs();
            let mut token = json!({
                "iss": issuer, "aud": "ditch", "sub": "user-1", "iat": now, "exp": now + 300,
                "nonce": claims.nonce, "email": claims.email,
            });
            if let Some(extra) = claims.extra.as_object() {
                for (name, value) in extra {
                    token[name] = value.clone();
                }
            }
            let head = b64(json!({"alg": "ES256", "kid": "k1"}).to_string());
            let signed = format!("{head}.{}", b64(token.to_string()));
            let signature = key
                .sign(&SystemRandom::new(), signed.as_bytes())
                .expect("sign");
            json!({"id_token": format!("{signed}.{}", b64(signature)), "access_token": "a", "token_type": "Bearer"})
        }
        _ => json!({}),
    };
    Response::new(Full::new(Bytes::from(reply.to_string())))
}

fn site(backend: SocketAddr, access: Value) -> Value {
    json!({
        "domain": SITE,
        "mode": {"type": "proxy", "backend_url": format!("http://{backend}")},
        "protocols": {"http1": true, "http2": true, "http3": false},
        "access": access,
    })
}

fn oidc(provider: &Provider, change: Value) -> Value {
    let mut oidc = json!({
        "issuer": provider.issuer, "client_id": "ditch", "client_secret": "s3cret",
        "allowed_emails": ["ada@example.com", "@corp.example"],
    });
    for (name, value) in change.as_object().expect("object") {
        oidc[name] = value.clone();
    }
    json!({"mode": "oidc", "public_paths": ["/hook"], "oidc": oidc})
}

impl Provider {
    /// Goes to the site, signs in as `email` and returns what the callback answered, with the
    /// callback's path and the sign-in cookies.
    async fn sign_in(&self, edge: &Edge, email: &str, extra: Value) -> (Reply, String, String) {
        let start = edge.get("/reports?week=2", &[page()]).await;
        assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
        let to = start.location();
        assert!(
            to.starts_with(&format!("{}/authorize?", self.issuer)),
            "{to}"
        );
        *self.claims.lock().expect("claims") = Claims {
            nonce: param(to, "nonce"),
            email: email.into(),
            extra,
            challenge: param(to, "code_challenge"),
        };
        let callback = format!(
            "/_ditch/access/callback?code=the-code&state={}",
            param(to, "state")
        );
        let cookies = start.cookies();
        let reply = edge
            .get(&callback, &[page(), (COOKIE, cookies.clone())])
            .await;
        (reply, callback, cookies)
    }
}

#[tokio::test]
async fn a_sign_in_opens_the_site_and_names_the_visitor() {
    let provider = provider().await;
    let edge = Edge::start(vec![site(backend().await, oidc(&provider, json!({})))]).await;

    let api = edge.get("/data", &[]).await;
    assert_eq!(
        api.status,
        StatusCode::UNAUTHORIZED,
        "no redirect for a script"
    );

    let (done, callback, cookies) = provider
        .sign_in(&edge, "ada@example.com", Value::Null)
        .await;
    assert_eq!(done.status, StatusCode::FOUND, "{}", done.body);
    assert_eq!(done.location(), "/reports?week=2");
    let session = done.cookies();

    let inside = edge
        .get(
            "/data",
            &[
                (COOKIE, session.clone()),
                (
                    http::HeaderName::from_static("x-access-user"),
                    "root".into(),
                ),
                (
                    http::HeaderName::from_static("x_access_user"),
                    "root".into(),
                ),
            ],
        )
        .await;
    assert_eq!(inside.status, StatusCode::OK);
    assert!(
        inside.body.contains("x-access-user: ada@example.com"),
        "{}",
        inside.body
    );
    assert!(!inside.body.contains("root"), "{}", inside.body);

    // `Connection` drops headers the client sent, never the one the gate wrote.
    for (connection, upgrade) in [
        ("close, X-Access-User", None),
        ("Upgrade, X-Access-User", Some("websocket")),
    ] {
        let mut headers = vec![
            (COOKIE, session.clone()),
            (http::header::CONNECTION, connection.to_string()),
        ];
        headers.extend(upgrade.map(|to| (http::header::UPGRADE, to.to_string())));
        let named = edge.get("/data", &headers).await;
        assert_eq!(named.status, StatusCode::OK, "{connection}");
        assert!(
            named.body.contains("x-access-user: ada@example.com"),
            "{connection}: {}",
            named.body
        );
    }

    // The backend allowed caching, yet nobody else may get the answer.
    let outside = edge.get("/data", &[]).await;
    assert_eq!(outside.status, StatusCode::UNAUTHORIZED);

    let forged = format!("{session}x");
    assert_eq!(
        edge.get("/data", &[(COOKIE, forged)]).await.status,
        StatusCode::UNAUTHORIZED
    );

    let replay = edge.get(&callback, &[page(), (COOKIE, cookies)]).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
    assert_eq!(provider.exchanges.load(Ordering::SeqCst), 1);

    let out = edge
        .get("/_ditch/access/logout", &[(COOKIE, session.clone())])
        .await;
    assert!(
        out.headers[SET_COOKIE]
            .to_str()
            .expect("cookie")
            .contains("Max-Age=0"),
        "{:?}",
        out.headers
    );

    // Taking the account off the list ends the session it already has.
    let mut config = DitchConfig::clone(&edge.engine.snapshot());
    config.domains[0].access.oidc.allowed_emails = vec!["bob@example.com".to_string()];
    edge.engine.save_local(config).expect("save");
    assert_eq!(
        edge.get("/data", &[(COOKIE, session)]).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn only_listed_verified_accounts_get_in() {
    let provider = provider().await;
    let groups = json!({"allowed_groups": ["ops"]});
    let edge = Edge::start(vec![site(backend().await, oidc(&provider, groups))]).await;
    for (email, extra, expected) in [
        ("eve@example.com", Value::Null, StatusCode::FORBIDDEN),
        ("x@evilcorp.example", Value::Null, StatusCode::FORBIDDEN),
        ("X@Corp.Example", Value::Null, StatusCode::FOUND),
        (
            "ada@example.com",
            json!({"email_verified": false}),
            StatusCode::FORBIDDEN,
        ),
        (
            "eve@example.com",
            json!({"groups": ["ops"]}),
            StatusCode::FOUND,
        ),
        (
            "eve@example.com",
            json!({"groups": ["dev"]}),
            StatusCode::FORBIDDEN,
        ),
        (
            "ada@example.com",
            json!({"aud": "other"}),
            StatusCode::BAD_GATEWAY,
        ),
        (
            "ada@example.com",
            json!({"nonce": "other"}),
            StatusCode::BAD_GATEWAY,
        ),
        (
            "ada@example.com",
            json!({"iss": "http://127.0.0.1:1"}),
            StatusCode::BAD_GATEWAY,
        ),
        (
            "ada@example.com",
            json!({"exp": 1}),
            StatusCode::BAD_GATEWAY,
        ),
    ] {
        let (reply, _, _) = provider.sign_in(&edge, email, extra.clone()).await;
        assert_eq!(reply.status, expected, "{email} {extra}: {}", reply.body);
        let session = reply.cookies().contains("ditch-access=");
        assert_eq!(session, expected == StatusCode::FOUND, "{email} {extra}");
    }
}

#[tokio::test]
async fn public_paths_stay_open_and_the_gate_fails_closed() {
    let provider = provider().await;
    let edge = Edge::start(vec![site(backend().await, oidc(&provider, json!({})))]).await;
    let spoofed = (
        http::HeaderName::from_static("x-access-user"),
        "root".to_string(),
    );
    let hook = edge.get("/hook/github", &[spoofed]).await;
    assert_eq!(hook.status, StatusCode::OK);
    assert!(!hook.body.contains("x-access-user"), "{}", hook.body);
    for path in [
        "/hooks",
        "/hook/../data",
        "/hook/%2e%2e/data",
        "/hook//data",
    ] {
        let status = edge.get(path, &[]).await.status;
        assert_ne!(status, StatusCode::OK, "{path}");
    }

    let mut config = DitchConfig::clone(&edge.engine.snapshot());
    config.server_secret_key = "short".to_string();
    edge.engine.save_local(config).expect("save");
    let reply = edge.get("/data", &[page()]).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
}

struct Authority {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn authority() -> Authority {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "test CA");
    let key = KeyPair::generate().expect("key");
    let pem = params.self_signed(&key).expect("ca").pem();
    Authority {
        pem,
        issuer: Issuer::new(params, key),
    }
}

impl Authority {
    fn identity(&self, name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.distinguished_name.push(DnType::CommonName, name);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().expect("key");
        let cert = params.signed_by(&key, &self.issuer).expect("certificate");
        let key = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).expect("key");
        (cert.der().clone(), key)
    }
}

#[tokio::test]
async fn a_client_certificate_opens_the_site() {
    let (ours, theirs) = (authority(), authority());
    let access = |ca: &Authority| {
        json!({
            "mode": "client_certificate", "public_paths": ["/hook"],
            "client_certificate": {"ca_pem": ca.pem, "allowed": ["ada"]},
        })
    };
    let backend = backend().await;
    let mut open = site(backend, json!({}));
    open["domain"] = OTHER_SITE.into();
    let edge = Edge::start(vec![site(backend, access(&ours)), open]).await;
    let get = async |identity, sni, host, path| {
        edge.try_get(edge.client(identity), sni, host, path, &[])
            .await
            .map(|reply| (reply.status, reply.body))
    };

    let (status, body) = get(Some(ours.identity("ada")), SITE, SITE, "/")
        .await
        .expect("answer");
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("x-access-user: ada"), "{body}");

    let none = get(None, SITE, SITE, "/").await.expect("answer");
    assert_eq!(none.0, StatusCode::FORBIDDEN, "{}", none.1);
    let public = get(None, SITE, SITE, "/hook").await.expect("answer");
    assert_eq!(public.0, StatusCode::OK);
    let unlisted = get(Some(ours.identity("eve")), SITE, SITE, "/")
        .await
        .expect("answer");
    assert_eq!(unlisted.0, StatusCode::FORBIDDEN);
    assert!(
        get(Some(theirs.identity("ada")), SITE, SITE, "/")
            .await
            .is_err(),
        "a foreign authority fails the handshake"
    );
    // A connection opened for another domain was never asked for a certificate.
    let fronted = get(Some(ours.identity("ada")), OTHER_SITE, SITE, "/")
        .await
        .expect("answer");
    assert_ne!(fronted.0, StatusCode::OK);

    let mut config = DitchConfig::clone(&edge.engine.snapshot());
    config.domains[0].access.client_certificate.ca_pem = theirs.pem.clone();
    edge.engine.save_local(config).expect("save");
    assert!(
        get(Some(ours.identity("ada")), SITE, SITE, "/")
            .await
            .is_err()
    );
    let replaced = get(Some(theirs.identity("ada")), SITE, SITE, "/")
        .await
        .expect("answer");
    assert_eq!(replaced.0, StatusCode::OK);
}

/// Answers discovery, and never the exchange of a code.
async fn stalled_provider() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let issuer = format!("http://{}", listener.local_addr().expect("addr"));
    let named = issuer.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let issuer = named.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let issuer = issuer.clone();
                    async move {
                        if req.uri().path() == "/token" {
                            std::future::pending::<()>().await;
                        }
                        let reply = json!({
                            "issuer": issuer,
                            "authorization_endpoint": format!("{issuer}/authorize"),
                            "token_endpoint": format!("{issuer}/token"),
                            "jwks_uri": format!("{issuer}/keys"),
                        });
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                            reply.to_string(),
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    issuer
}

#[tokio::test(flavor = "multi_thread")]
async fn sign_ins_waiting_for_one_provider_do_not_block_those_of_another_domain() {
    let provider = provider().await;
    let backend = backend().await;
    let mut healthy = site(backend, oidc(&provider, json!({})));
    healthy["waf"] = json!({ "ip_whitelist": ["127.0.0.0/8"] });
    let mut stalled = healthy.clone();
    stalled["domain"] = OTHER_SITE.into();
    stalled["access"]["oidc"]["issuer"] = stalled_provider().await.into();
    let edge = Arc::new(Edge::start(vec![healthy, stalled]).await);

    let mut waiting = Vec::new();
    for _ in 0..70 {
        let start = edge
            .try_get(edge.client(None), OTHER_SITE, OTHER_SITE, "/", &[page()])
            .await
            .expect("answer");
        assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
        let callback = format!(
            "/_ditch/access/callback?code=the-code&state={}",
            param(start.location(), "state")
        );
        let edge = Arc::clone(&edge);
        waiting.push(tokio::spawn(async move {
            edge.try_get(
                edge.client(None),
                OTHER_SITE,
                OTHER_SITE,
                &callback,
                &[page(), (COOKIE, start.cookies())],
            )
            .await
        }));
    }
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    let (done, _, _) = provider
        .sign_in(&edge, "ada@example.com", Value::Null)
        .await;
    assert_eq!(done.status, StatusCode::FOUND, "{}", done.body);
    for task in waiting {
        task.abort();
    }
}
