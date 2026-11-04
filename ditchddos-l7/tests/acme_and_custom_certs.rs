use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
use bytes::Bytes;
use ditchddos_l7::config::{
    ChallengeConfig, ConfigEngine, CorsConfig, DitchConfig, DomainConfig, DomainLimits, DomainMode,
    DomainWafConfig, ErrorPageConfig, HeadersConfig, OptimizationConfig, ProtocolConfig,
    TlsCertConfig, UptimeMonitorConfig,
};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::{
    FnRequestHandler, L7Server, ReqBody, RequestContext, RespBody, empty_response_body,
    full_response_body,
};
use ditchddos_l7::tls::{
    ACME_CHALLENGE_PREFIX, AcmeChallengeStore, AcmeManager, CertRegistry, ring_crypto_provider,
};
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HOST, LOCATION};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use instant_acme::RetryPolicy;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName, IsCa,
    Issuer, KeyPair,
};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, CertificateSigningRequestDer, ServerName};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

fn make_domain_config(domain: &str, tls: TlsCertConfig) -> DomainConfig {
    DomainConfig {
        domain: domain.to_string(),
        mode: DomainMode::proxy("http://127.0.0.1:9999".to_string()),
        protocols: ProtocolConfig::default(),
        tls,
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

fn generate_self_signed_cert(
    domain: &str,
    lifetime_days: i64,
) -> (String, String, CertificateDer<'static>) {
    let mut params = CertificateParams::new(vec![domain.to_string()]).expect("cert params");
    let now = OffsetDateTime::now_utc();
    params.not_before = now - TimeDuration::hours(1);
    params.not_after = now + TimeDuration::days(lifetime_days);
    let key = KeyPair::generate().expect("keypair");
    let cert = params.self_signed(&key).expect("self signed");
    let der = cert.der().clone();
    (cert.pem(), key.serialize_pem(), der)
}

fn build_tls_client_config(roots: &[CertificateDer<'static>]) -> Arc<rustls::ClientConfig> {
    let mut root_store = RootCertStore::empty();
    for root in roots {
        root_store.add(root.clone()).expect("add root cert");
    }

    static VERSIONS: &[&rustls::SupportedProtocolVersion] =
        &[&rustls::version::TLS13, &rustls::version::TLS12];
    let mut cfg = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(VERSIONS)
        .expect("protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

async fn send_plain_http_request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    host: &str,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let tcp = TcpStream::connect(addr).await.expect("connect HTTP");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("http1 handshake");
    tokio::spawn(conn);

    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, host)
        .body(Empty::<Bytes>::new())
        .expect("build request");
    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, headers, body)
}

#[tokio::test]
async fn internal_acme_challenge_router_serves_from_ram_and_bypasses_waf_handler() {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");

    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut cfg = DitchConfig::default();
    cfg.domains
        .push(make_domain_config("waf.example.com", TlsCertConfig::Acme));
    config_engine.save_local(cfg).expect("save config");

    let handler_invocations = Arc::new(AtomicUsize::new(0));
    let counter_for_handler = Arc::clone(&handler_invocations);

    let blocking_waf_handler =
        FnRequestHandler::new(move |_req: Request<ReqBody>, _ctx: RequestContext| {
            let counter = Arc::clone(&counter_for_handler);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut resp = Response::new(full_response_body("Blocked by WAF/Captcha"));
                *resp.status_mut() = StatusCode::FORBIDDEN;
                resp
            }
        });

    let server = L7Server::builder(config_engine)
        .handler(blocking_waf_handler)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind server");

    let (normal_status, _, _) =
        send_plain_http_request(server.http_addr(), Method::GET, "/login", "waf.example.com").await;
    assert_eq!(normal_status, StatusCode::FORBIDDEN);
    assert_eq!(handler_invocations.load(Ordering::SeqCst), 1);

    let token = "r8xK9_testToken-0123456789abcdef";
    let key_auth = "r8xK9_testToken-0123456789abcdef.JwkThumbprintValue_XYZ";
    server.acme_challenges().insert(token, key_auth);

    let challenge_path = format!("{ACME_CHALLENGE_PREFIX}{token}");
    let (chall_status, chall_headers, chall_body) = send_plain_http_request(
        server.http_addr(),
        Method::GET,
        &challenge_path,
        "waf.example.com",
    )
    .await;
    assert_eq!(chall_status, StatusCode::OK);
    assert_eq!(
        chall_headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    assert_eq!(
        chall_headers
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(chall_body.as_ref(), key_auth.as_bytes());
    assert_eq!(
        handler_invocations.load(Ordering::SeqCst),
        1,
        "ACME challenge router must bypass WAF/Captcha handler"
    );

    let (missing_status, _, _) = send_plain_http_request(
        server.http_addr(),
        Method::GET,
        "/.well-known/acme-challenge/unknown_token",
        "waf.example.com",
    )
    .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(handler_invocations.load(Ordering::SeqCst), 1);

    let (post_status, _, _) = send_plain_http_request(
        server.http_addr(),
        Method::POST,
        &challenge_path,
        "waf.example.com",
    )
    .await;
    assert_eq!(post_status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(handler_invocations.load(Ordering::SeqCst), 1);

    server.shutdown().await;
}

#[tokio::test]
async fn custom_pem_certificates_load_from_configured_paths_and_hot_swap_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");

    let (cert_v1_pem, key_v1_pem, cert_v1_der) =
        generate_self_signed_cert("custom.example.com", 45);
    let (cert_v2_pem, key_v2_pem, cert_v2_der) =
        generate_self_signed_cert("custom.example.com", 90);
    assert_ne!(cert_v1_der.as_ref(), cert_v2_der.as_ref());

    let cert_path = layout.certs_custom_dir().join("custom.pem");
    let key_path = layout.certs_custom_dir().join("custom.key");
    fs::write(&cert_path, &cert_v1_pem).expect("write v1 cert");
    fs::write(&key_path, &key_v1_pem).expect("write v1 key");

    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut cfg = DitchConfig::default();
    cfg.domains.push(make_domain_config(
        "custom.example.com",
        TlsCertConfig::Custom {
            cert_path: "custom.pem".into(),
            key_path: "custom.key".into(),
        },
    ));
    config_engine.save_local(cfg).expect("save config");

    let registry = Arc::new(
        CertRegistry::from_config_and_layout(&config_engine.load(), &layout)
            .expect("load custom cert"),
    );

    let server = L7Server::builder(config_engine.clone())
        .cert_registry(Arc::clone(&registry))
        .handler(FnRequestHandler::new(
            |_req: Request<ReqBody>, _ctx: RequestContext| async {
                let mut ok = Response::new(full_response_body("ok"));
                *ok.status_mut() = StatusCode::OK;
                ok
            },
        ))
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind server");

    let client_cfg = build_tls_client_config(&[cert_v1_der.clone(), cert_v2_der.clone()]);
    let connector = TlsConnector::from(client_cfg);

    let tcp_first = TcpStream::connect(server.https_tcp_addr())
        .await
        .expect("connect first");
    let sni = ServerName::try_from("custom.example.com").expect("sni");
    let tls_first = connector
        .connect(sni.clone(), tcp_first)
        .await
        .expect("handshake first");
    let presented_first = tls_first
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .expect("peer cert v1")
        .clone();
    assert_eq!(presented_first.as_ref(), cert_v1_der.as_ref());

    let (mut active_sender, active_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tls_first))
            .await
            .expect("h1 first");
    tokio::spawn(active_conn);

    let req1 = Request::builder()
        .uri("/before-swap")
        .header(HOST, "custom.example.com")
        .body(Empty::<Bytes>::new())
        .expect("req1");
    let resp1 = active_sender.send_request(req1).await.expect("resp1");
    assert_eq!(resp1.status(), StatusCode::OK);

    fs::write(&cert_path, &cert_v2_pem).expect("write v2 cert");
    fs::write(&key_path, &key_v2_pem).expect("write v2 key");
    registry
        .sync_from_config(&config_engine.load(), &layout)
        .expect("hot-reload custom cert");

    let req2 = Request::builder()
        .uri("/after-swap-same-conn")
        .header(HOST, "custom.example.com")
        .body(Empty::<Bytes>::new())
        .expect("req2");
    let resp2 = active_sender
        .send_request(req2)
        .await
        .expect("existing TLS connection must remain open across cert hot-swap");
    assert_eq!(resp2.status(), StatusCode::OK);

    let tcp_second = TcpStream::connect(server.https_tcp_addr())
        .await
        .expect("connect second");
    let tls_second = connector
        .connect(sni, tcp_second)
        .await
        .expect("handshake second");
    let presented_second = tls_second
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .expect("peer cert v2")
        .clone();
    assert_eq!(presented_second.as_ref(), cert_v2_der.as_ref());

    server.shutdown().await;
}

#[derive(Deserialize)]
struct JwsEnvelope {
    protected: String,
    payload: String,
}

#[derive(Deserialize)]
struct JwsProtectedHeader {
    jwk: Option<JwkPublic>,
    kid: Option<String>,
}

#[derive(Deserialize)]
struct JwkPublic {
    crv: String,
    kty: String,
    x: String,
    y: String,
}

#[derive(Serialize)]
struct CanonicalJwkThumb<'a> {
    crv: &'a str,
    kty: &'a str,
    x: &'a str,
    y: &'a str,
}

impl JwkPublic {
    /// RFC 7638 lexicographically ordered JWK SHA-256 thumbprint.
    fn thumbprint(&self) -> String {
        let canonical = serde_json::to_vec(&CanonicalJwkThumb {
            crv: &self.crv,
            kty: &self.kty,
            x: &self.x,
            y: &self.y,
        })
        .expect("serialize canonical JWK");
        BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(&canonical))
    }
}

#[derive(Deserialize)]
struct NewAccountBody {
    #[serde(default)]
    contact: Vec<String>,
}

#[derive(Deserialize)]
struct IdentifierJson {
    r#type: String,
    value: String,
}

#[derive(Deserialize)]
struct NewOrderBody {
    identifiers: Vec<IdentifierJson>,
}

#[derive(Deserialize)]
struct FinalizeBody {
    csr: String,
}

struct MockOrderRecord {
    domain: String,
    account_url: String,
    token: String,
    authz_status: &'static str,
    chall_status: &'static str,
    order_status: &'static str,
    cert_pem: Option<String>,
}

struct MockCaState {
    next_id: u64,
    accounts: HashMap<String, String>,
    account_contacts: Vec<Vec<String>>,
    orders: HashMap<u64, MockOrderRecord>,
    domain_order_counts: HashMap<String, usize>,
    domain_lifetime_days: HashMap<String, Vec<i64>>,
    default_lifetime_days: i64,
}

struct LocalAcmeCaServer {
    addr: SocketAddr,
    ca_cert_der: CertificateDer<'static>,
    target_http_port: Arc<AtomicU16>,
    nonce_counter: Arc<AtomicU64>,
    state: Arc<Mutex<MockCaState>>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl LocalAcmeCaServer {
    async fn spawn(domain_lifetimes: HashMap<String, Vec<i64>>, default_days: i64) -> Self {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name = DistinguishedName::new();
        let now = OffsetDateTime::now_utc();
        ca_params.not_before = now - TimeDuration::days(1);
        ca_params.not_after = now + TimeDuration::days(3650);

        let ca_key = KeyPair::generate().expect("CA key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("CA cert");
        let ca_cert_der = ca_cert.der().clone();
        let ca_cert_pem = ca_cert.pem();
        let ca_issuer = Arc::new(Issuer::new(ca_params, ca_key));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock ACME CA");
        let addr = listener.local_addr().expect("local addr");

        let target_http_port = Arc::new(AtomicU16::new(0));
        let nonce_counter = Arc::new(AtomicU64::new(1));
        let state = Arc::new(Mutex::new(MockCaState {
            next_id: 1,
            accounts: HashMap::new(),
            account_contacts: Vec::new(),
            orders: HashMap::new(),
            domain_order_counts: HashMap::new(),
            domain_lifetime_days: domain_lifetimes,
            default_lifetime_days: default_days,
        }));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let state_ref = Arc::clone(&state);
        let nonce_ref = Arc::clone(&nonce_counter);
        let http_port_ref = Arc::clone(&target_http_port);

        let task = tokio::spawn(async move {
            let base_url = format!("http://{addr}");
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue };
                        let base = base_url.clone();
                        let st = Arc::clone(&state_ref);
                        let nonces = Arc::clone(&nonce_ref);
                        let issuer = Arc::clone(&ca_issuer);
                        let root_pem = ca_cert_pem.clone();
                        let chall_port = Arc::clone(&http_port_ref);

                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let base = base.clone();
                                let st = Arc::clone(&st);
                                let nonces = Arc::clone(&nonces);
                                let issuer = Arc::clone(&issuer);
                                let root_pem = root_pem.clone();
                                let chall_port = Arc::clone(&chall_port);
                                async move {
                                    let resp = handle_mock_acme_request(
                                        req,
                                        &base,
                                        &st,
                                        &nonces,
                                        &issuer,
                                        &root_pem,
                                        &chall_port,
                                    )
                                    .await;
                                    Ok::<_, Infallible>(resp)
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            ca_cert_der,
            target_http_port,
            nonce_counter,
            state,
            shutdown_tx,
            task,
        }
    }

    fn directory_url(&self) -> String {
        format!("http://{}/directory", self.addr)
    }

    fn set_target_http_port(&self, port: u16) {
        self.target_http_port.store(port, Ordering::Release);
    }

    fn root_cert_der(&self) -> CertificateDer<'static> {
        self.ca_cert_der.clone()
    }

    fn accounts_created(&self) -> usize {
        self.state.lock().expect("lock").accounts.len()
    }

    fn recorded_contacts(&self) -> Vec<Vec<String>> {
        self.state.lock().expect("lock").account_contacts.clone()
    }

    fn order_count(&self, domain: &str) -> usize {
        self.state
            .lock()
            .expect("lock")
            .domain_order_counts
            .get(domain)
            .copied()
            .unwrap_or(0)
    }

    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
        let _ = self.nonce_counter.load(Ordering::Relaxed);
    }
}

fn json_acme_response(
    status: StatusCode,
    nonce: u64,
    location: Option<&str>,
    body: serde_json::Value,
) -> Response<RespBody> {
    let bytes = serde_json::to_vec(&body).expect("serialize acme json");
    let mut resp = Response::new(full_response_body(Bytes::from(bytes)));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    resp.headers_mut().insert(
        "Replay-Nonce",
        http::HeaderValue::from_str(&format!("nonce-{nonce}")).expect("nonce header"),
    );
    if let Some(loc) = location {
        resp.headers_mut()
            .insert(LOCATION, http::HeaderValue::from_str(loc).expect("loc"));
    }
    resp
}

fn decode_jws(body_bytes: &[u8]) -> (JwsProtectedHeader, Vec<u8>) {
    let env: JwsEnvelope = serde_json::from_slice(body_bytes).expect("parse JWS envelope");
    let protected_bytes = BASE64_URL_SAFE_NO_PAD
        .decode(env.protected)
        .expect("decode protected");
    let header: JwsProtectedHeader =
        serde_json::from_slice(&protected_bytes).expect("parse JWS protected header");
    let payload_bytes = if env.payload.is_empty() {
        Vec::new()
    } else {
        BASE64_URL_SAFE_NO_PAD
            .decode(env.payload)
            .expect("decode payload")
    };
    (header, payload_bytes)
}

async fn handle_mock_acme_request(
    req: Request<Incoming>,
    base_url: &str,
    state: &Arc<Mutex<MockCaState>>,
    nonces: &AtomicU64,
    issuer: &Issuer<'static, KeyPair>,
    ca_cert_pem: &str,
    target_http_port: &AtomicU16,
) -> Response<RespBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let body_bytes = req
        .into_body()
        .collect()
        .await
        .expect("acme req body")
        .to_bytes();
    let nonce = nonces.fetch_add(1, Ordering::Relaxed);

    if method == Method::GET && path == "/directory" {
        return json_acme_response(
            StatusCode::OK,
            nonce,
            None,
            serde_json::json!({
                "newNonce": format!("{base_url}/new-nonce"),
                "newAccount": format!("{base_url}/new-acct"),
                "newOrder": format!("{base_url}/new-order"),
                "revokeCert": format!("{base_url}/revoke-cert"),
            }),
        );
    }

    if method == Method::HEAD && path == "/new-nonce" {
        let mut resp = Response::new(empty_response_body());
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            "Replay-Nonce",
            http::HeaderValue::from_str(&format!("nonce-{nonce}")).expect("nonce"),
        );
        return resp;
    }

    if method == Method::POST && path == "/new-acct" {
        let (hdr, payload) = decode_jws(&body_bytes);
        let jwk = hdr.jwk.expect("newAccount must include JWK");
        let thumbprint = jwk.thumbprint();
        let acct_req: NewAccountBody = serde_json::from_slice(&payload).expect("NewAccount JSON");

        let acct_url = {
            let mut guard = state.lock().expect("lock");
            let id = guard.next_id;
            guard.next_id += 1;
            let url = format!("{base_url}/acct/{id}");
            guard.accounts.insert(url.clone(), thumbprint);
            guard.account_contacts.push(acct_req.contact);
            url
        };

        return json_acme_response(
            StatusCode::CREATED,
            nonce,
            Some(&acct_url),
            serde_json::json!({ "status": "valid" }),
        );
    }

    if method == Method::POST && path == "/new-order" {
        let (hdr, payload) = decode_jws(&body_bytes);
        let kid = hdr.kid.expect("newOrder must include kid");
        let order_req: NewOrderBody = serde_json::from_slice(&payload).expect("NewOrder JSON");
        assert_eq!(order_req.identifiers.len(), 1);
        assert_eq!(order_req.identifiers[0].r#type, "dns");
        let domain = order_req.identifiers[0].value.clone();

        let (order_id, order_url, authz_url) = {
            let mut guard = state.lock().expect("lock");
            let id = guard.next_id;
            guard.next_id += 1;
            let token = format!("tok_{id}_acmeVerificationToken");
            *guard.domain_order_counts.entry(domain.clone()).or_insert(0) += 1;
            guard.orders.insert(
                id,
                MockOrderRecord {
                    domain: domain.clone(),
                    account_url: kid,
                    token,
                    authz_status: "pending",
                    chall_status: "pending",
                    order_status: "pending",
                    cert_pem: None,
                },
            );
            (
                id,
                format!("{base_url}/order/{id}"),
                format!("{base_url}/authz/{id}"),
            )
        };

        return json_acme_response(
            StatusCode::CREATED,
            nonce,
            Some(&order_url),
            serde_json::json!({
                "status": "pending",
                "identifiers": [{ "type": "dns", "value": domain }],
                "authorizations": [authz_url],
                "finalize": format!("{base_url}/finalize/{order_id}"),
            }),
        );
    }

    if let Some(id_str) = path.strip_prefix("/authz/") {
        let order_id: u64 = id_str.parse().expect("authz id");
        let (domain, authz_status, chall_status, token) = {
            let guard = state.lock().expect("lock");
            let rec = guard.orders.get(&order_id).expect("order exists");
            (
                rec.domain.clone(),
                rec.authz_status,
                rec.chall_status,
                rec.token.clone(),
            )
        };

        return json_acme_response(
            StatusCode::OK,
            nonce,
            None,
            serde_json::json!({
                "status": authz_status,
                "identifier": { "type": "dns", "value": domain },
                "challenges": [{
                    "type": "http-01",
                    "url": format!("{base_url}/chall/{order_id}"),
                    "status": chall_status,
                    "token": token,
                }],
            }),
        );
    }

    if let Some(id_str) = path.strip_prefix("/chall/") {
        let order_id: u64 = id_str.parse().expect("chall id");
        let (domain, token, expected_key_auth) = {
            let guard = state.lock().expect("lock");
            let rec = guard.orders.get(&order_id).expect("order exists");
            let thumb = guard
                .accounts
                .get(&rec.account_url)
                .expect("registered account thumbprint");
            (
                rec.domain.clone(),
                rec.token.clone(),
                format!("{}.{thumb}", rec.token),
            )
        };

        let port = loop {
            let p = target_http_port.load(Ordering::Acquire);
            if p != 0 {
                break p;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        };
        let target_addr = SocketAddr::from(([127, 0, 0, 1], port));
        let (http01_status, _, http01_body) = send_plain_http_request(
            target_addr,
            Method::GET,
            &format!("{ACME_CHALLENGE_PREFIX}{token}"),
            &domain,
        )
        .await;
        assert_eq!(http01_status, StatusCode::OK);
        assert_eq!(http01_body.as_ref(), expected_key_auth.as_bytes());

        {
            let mut guard = state.lock().expect("lock");
            let rec = guard.orders.get_mut(&order_id).expect("order exists");
            rec.chall_status = "valid";
            rec.authz_status = "valid";
            rec.order_status = "ready";
        }

        return json_acme_response(
            StatusCode::OK,
            nonce,
            None,
            serde_json::json!({
                "type": "http-01",
                "url": format!("{base_url}/chall/{order_id}"),
                "status": "valid",
                "token": token,
            }),
        );
    }

    if let Some(id_str) = path.strip_prefix("/finalize/") {
        let order_id: u64 = id_str.parse().expect("finalize id");
        let (_, payload) = decode_jws(&body_bytes);
        let fin_req: FinalizeBody = serde_json::from_slice(&payload).expect("FinalizeBody");
        let csr_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(fin_req.csr)
            .expect("decode CSR DER");
        let csr_der = CertificateSigningRequestDer::from(csr_bytes);
        let mut csr_params =
            CertificateSigningRequestParams::from_der(&csr_der).expect("verify CSR signature");

        let (domain, lifetime_days) = {
            let mut guard = state.lock().expect("lock");
            let default_days = guard.default_lifetime_days;
            let domain = guard.orders.get(&order_id).expect("order").domain.clone();
            let days = guard
                .domain_lifetime_days
                .get_mut(&domain)
                .and_then(|queue| {
                    if queue.is_empty() {
                        None
                    } else {
                        Some(queue.remove(0))
                    }
                })
                .unwrap_or(default_days);
            (domain, days)
        };

        let now = OffsetDateTime::now_utc();
        csr_params.params.not_before = now - TimeDuration::hours(1);
        csr_params.params.not_after = now + TimeDuration::days(lifetime_days);
        let issued_leaf = csr_params.signed_by(issuer).expect("sign CSR with CA");
        let fullchain_pem = format!("{}{}", issued_leaf.pem(), ca_cert_pem);

        {
            let mut guard = state.lock().expect("lock");
            let rec = guard.orders.get_mut(&order_id).expect("order");
            rec.cert_pem = Some(fullchain_pem);
            rec.order_status = "valid";
        }

        return json_acme_response(
            StatusCode::OK,
            nonce,
            Some(&format!("{base_url}/order/{order_id}")),
            serde_json::json!({
                "status": "valid",
                "identifiers": [{ "type": "dns", "value": domain }],
                "authorizations": [format!("{base_url}/authz/{order_id}")],
                "finalize": format!("{base_url}/finalize/{order_id}"),
                "certificate": format!("{base_url}/cert/{order_id}"),
            }),
        );
    }

    if let Some(id_str) = path.strip_prefix("/order/") {
        let order_id: u64 = id_str.parse().expect("order id");
        let (domain, order_status, has_cert) = {
            let guard = state.lock().expect("lock");
            let rec = guard.orders.get(&order_id).expect("order");
            (rec.domain.clone(), rec.order_status, rec.cert_pem.is_some())
        };
        let mut obj = serde_json::json!({
            "status": order_status,
            "identifiers": [{ "type": "dns", "value": domain }],
            "authorizations": [format!("{base_url}/authz/{order_id}")],
            "finalize": format!("{base_url}/finalize/{order_id}"),
        });
        if has_cert {
            obj["certificate"] = serde_json::Value::String(format!("{base_url}/cert/{order_id}"));
        }
        return json_acme_response(StatusCode::OK, nonce, None, obj);
    }

    if let Some(id_str) = path.strip_prefix("/cert/") {
        let order_id: u64 = id_str.parse().expect("cert id");
        let cert_pem = {
            let guard = state.lock().expect("lock");
            guard
                .orders
                .get(&order_id)
                .and_then(|r| r.cert_pem.clone())
                .expect("issued cert")
        };
        let mut resp = Response::new(full_response_body(Bytes::from(cert_pem)));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            CONTENT_TYPE,
            http::HeaderValue::from_static("application/pem-certificate-chain"),
        );
        resp.headers_mut().insert(
            "Replay-Nonce",
            http::HeaderValue::from_str(&format!("nonce-{nonce}")).expect("nonce"),
        );
        return resp;
    }

    json_acme_response(
        StatusCode::NOT_FOUND,
        nonce,
        None,
        serde_json::json!({ "type": "urn:ietf:params:acme:error:malformed", "detail": "unknown route" }),
    )
}

#[tokio::test]
async fn automated_acme_provisions_renews_before_30_days_and_hot_swaps_without_dropping_connections()
 {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");

    let mut lifetime_queues = HashMap::new();
    // Order #1 for auto.example.com expires in 20 days (<= 30-day threshold); order #2 renews to 90 days.
    lifetime_queues.insert("auto.example.com".to_string(), vec![20, 90]);
    lifetime_queues.insert("longlived.example.com".to_string(), vec![85]);

    let ca = LocalAcmeCaServer::spawn(lifetime_queues, 90).await;

    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut cfg = DitchConfig::default();
    cfg.listeners.acme_contact_email = Some("ssl-admin@example.com".to_string());
    cfg.domains
        .push(make_domain_config("auto.example.com", TlsCertConfig::Acme));
    cfg.domains.push(make_domain_config(
        "longlived.example.com",
        TlsCertConfig::Acme,
    ));
    config_engine.save_local(cfg).expect("save config");

    let registry =
        Arc::new(CertRegistry::from_config_and_layout(&config_engine.load(), &layout).expect("ok"));
    let challenges = Arc::new(AcmeChallengeStore::new());
    let fast_retry = RetryPolicy::new()
        .initial_delay(Duration::from_millis(10))
        .backoff(1.2)
        .timeout(Duration::from_secs(5));

    let acme_manager = Arc::new(
        AcmeManager::builder(
            config_engine.clone(),
            layout.clone(),
            Arc::clone(&registry),
            Arc::clone(&challenges),
        )
        .directory_url(ca.directory_url())
        .allow_plain_http_client()
        .retry_policy(fast_retry)
        // Hold scheduled cron to 1h initially so we inspect the 20-day cert and open a live TLS stream first.
        .check_interval(Duration::from_secs(3600))
        .renew_before(Duration::from_secs(30 * 24 * 60 * 60))
        .build(),
    );

    let app_handler = FnRequestHandler::new(|req: Request<ReqBody>, _ctx: RequestContext| {
        let path = req.uri().path().to_string();
        async move {
            if path.starts_with(ACME_CHALLENGE_PREFIX) {
                let mut forbidden = Response::new(full_response_body("should never reach handler"));
                *forbidden.status_mut() = StatusCode::FORBIDDEN;
                return forbidden;
            }
            let mut ok = Response::new(full_response_body("ok"));
            *ok.status_mut() = StatusCode::OK;
            ok
        }
    });

    let server = L7Server::builder(config_engine.clone())
        .acme_manager(Arc::clone(&acme_manager))
        .handler(app_handler)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind server");
    ca.set_target_http_port(server.http_addr().port());

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if registry.get_exact("auto.example.com").is_some()
                && registry.get_exact("longlived.example.com").is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("initial ACME provisioning completes");

    assert_eq!(ca.accounts_created(), 1);
    assert_eq!(
        ca.recorded_contacts(),
        vec![vec!["mailto:ssl-admin@example.com".to_string()]]
    );
    assert_eq!(ca.order_count("auto.example.com"), 1);
    assert_eq!(ca.order_count("longlived.example.com"), 1);
    assert!(
        challenges.is_empty(),
        "RAM challenge tokens must be cleaned up"
    );
    assert!(
        layout
            .certs_acme_dir()
            .join("auto.example.com.pem")
            .is_file()
    );
    assert!(
        layout
            .certs_acme_dir()
            .join("auto.example.com.key")
            .is_file()
    );

    let initial_auto_entry = registry
        .get_exact("auto.example.com")
        .expect("auto cert present");

    let client_cfg = build_tls_client_config(&[ca.root_cert_der()]);
    let connector = TlsConnector::from(client_cfg);
    let sni = ServerName::try_from("auto.example.com").expect("sni");

    let tcp_initial = TcpStream::connect(server.https_tcp_addr())
        .await
        .expect("connect HTTPS");
    let tls_initial = connector
        .connect(sni.clone(), tcp_initial)
        .await
        .expect("TLS handshake with initial ACME cert");
    let initial_peer_leaf = tls_initial
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .expect("leaf cert")
        .clone();

    let (mut active_sender, active_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tls_initial))
            .await
            .expect("http1 handshake");
    tokio::spawn(active_conn);

    let req_before = Request::builder()
        .uri("/health")
        .header(HOST, "auto.example.com")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let resp_before = active_sender
        .send_request(req_before)
        .await
        .expect("send before renewal");
    assert_eq!(resp_before.status(), StatusCode::OK);

    // Run the renewal check: auto.example.com (20d <= 30d) must renew to 90d; longlived.example.com (85d > 30d) must stay untouched.
    let renewal_report = acme_manager.reconcile_once().await;
    assert_eq!(renewal_report.provisioned_or_renewed, 1);
    assert_eq!(renewal_report.valid_unchanged, 1);
    assert_eq!(renewal_report.failed, 0);

    assert_eq!(
        ca.accounts_created(),
        1,
        "renewal must reuse existing ACME account"
    );
    assert_eq!(ca.order_count("auto.example.com"), 2);
    assert_eq!(ca.order_count("longlived.example.com"), 1);

    let renewed_auto_entry = registry
        .get_exact("auto.example.com")
        .expect("renewed cert present");
    assert!(
        renewed_auto_entry.not_after_unix_secs()
            > initial_auto_entry.not_after_unix_secs() + 60 * 86_400
    );

    let req_during = Request::builder()
        .uri("/still-alive")
        .header(HOST, "auto.example.com")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let resp_during = active_sender
        .send_request(req_during)
        .await
        .expect("active TLS connection must not drop during ACME hot-swap");
    assert_eq!(resp_during.status(), StatusCode::OK);

    let tcp_after = TcpStream::connect(server.https_tcp_addr())
        .await
        .expect("connect after renewal");
    let tls_after = connector
        .connect(sni, tcp_after)
        .await
        .expect("TLS handshake after renewal");
    let renewed_peer_leaf = tls_after
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .expect("renewed leaf")
        .clone();
    assert_ne!(
        renewed_peer_leaf.as_ref(),
        initial_peer_leaf.as_ref(),
        "new TLS handshakes must immediately serve the hot-swapped renewed certificate"
    );

    // Verify persisted AccountCredentials on disk are restored by a fresh AcmeManager instance without registering a second account.
    let mut cfg_with_third = (**config_engine.load()).clone();
    cfg_with_third.domains.push(make_domain_config(
        "restarted.example.com",
        TlsCertConfig::Acme,
    ));
    config_engine
        .save_local(cfg_with_third)
        .expect("save third domain");

    let cold_manager = AcmeManager::builder(
        config_engine.clone(),
        layout.clone(),
        Arc::clone(&registry),
        Arc::clone(&challenges),
    )
    .directory_url(ca.directory_url())
    .allow_plain_http_client()
    .retry_policy(fast_retry)
    .build();

    let restart_report = cold_manager.reconcile_once().await;
    assert_eq!(restart_report.provisioned_or_renewed, 1);
    assert_eq!(restart_report.valid_unchanged, 2);
    assert_eq!(
        ca.accounts_created(),
        1,
        "persisted AccountCredentials on disk must be reused across process restarts"
    );

    server.shutdown().await;
    ca.shutdown().await;
}
