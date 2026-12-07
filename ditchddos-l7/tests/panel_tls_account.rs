use bytes::Bytes;
use ditchddos_l7::bans::ManualBans;
use ditchddos_l7::cluster::ClusterManager;
use ditchddos_l7::config::{
    CertPairConfig, ConfigCheck, ConfigEngine, DitchConfig, PanelTlsConfig,
};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::{OperatingMode, PanelContext, PanelError, PanelServer};
use http::header::{COOKIE, HOST, SET_COOKIE};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use ring::hmac;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Accepts any certificate and keeps the last one it saw.
#[derive(Debug, Default)]
struct Capture(Mutex<Option<Vec<u8>>>);

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.0.lock().expect("lock") = Some(end_entity.to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn served_certificate(addr: SocketAddr) -> Vec<u8> {
    let capture = Arc::new(Capture::default());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .dangerous()
    .with_custom_certificate_verifier(Arc::clone(&capture) as Arc<dyn ServerCertVerifier>)
    .with_no_client_auth();
    let stream = TcpStream::connect(("127.0.0.1", addr.port()))
        .await
        .expect("connect");
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").expect("name"), stream)
        .await
        .expect("handshake");
    capture
        .0
        .lock()
        .expect("lock")
        .clone()
        .expect("certificate")
}

fn pem_der(path: &std::path::Path) -> Vec<u8> {
    let pem = fs::read(path).expect("pem");
    <rustls::pki_types::CertificateDer as rustls::pki_types::pem::PemObject>::pem_slice_iter(&pem)
        .next()
        .expect("one certificate")
        .expect("valid")
        .to_vec()
}

struct Node {
    tmp: TempDir,
    engine: ConfigEngine,
    server: PanelServer,
}

async fn start(change: impl FnOnce(&mut DitchConfig)) -> Result<Node, PanelError> {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut config = DitchConfig::default();
    config.listeners.panel_bind = "127.0.0.1:0".to_string();
    change(&mut config);
    engine.save_local(config).expect("save");
    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
    let server = PanelServer::start(PanelContext {
        threats: ditchddos_l7::threats::ThreatStore::load(layout.threats_file()),
        manager: ClusterManager::new(engine.clone(), layout.clone()),
        engine: engine.clone(),
        layout,
        ip_sets,
        mode: OperatingMode::PanelOnly,
        local: None,
        manual_bans: ManualBans::in_memory(),
        certificates: Default::default(),
        feeds: None,
        under_attack: Default::default(),
    })
    .await?;
    Ok(Node {
        tmp,
        engine,
        server,
    })
}

#[tokio::test]
async fn a_public_panel_without_tls_serves_a_kept_self_signed_certificate() {
    let node = start(|config| {
        config.listeners.panel_bind = "0.0.0.0:0".to_string();
        config.panel.host = Some("panel.example.test".to_string());
    })
    .await
    .expect("start");
    let kept = node.tmp.path().join("state/panel-tls/self-signed.crt");

    assert_eq!(
        served_certificate(node.server.local_addr()).await,
        pem_der(&kept)
    );
    let der = pem_der(&kept);
    let (_, parsed) = x509_parser::parse_x509_certificate(&der).expect("parse certificate");
    let names: Vec<String> = parsed
        .subject_alternative_name()
        .expect("extension")
        .expect("names")
        .value
        .general_names
        .iter()
        .map(|name| format!("{name:?}"))
        .collect();
    assert!(
        names.iter().any(|name| name.contains("panel.example.test")),
        "{names:?}"
    );

    node.server.shutdown().await;
}

fn write_pair(dir: &std::path::Path, name: &str) {
    let issued = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("cert");
    fs::write(dir.join("panel.pem"), issued.cert.pem()).expect("cert");
    fs::write(dir.join("panel.key"), issued.signing_key.serialize_pem()).expect("key");
}

#[tokio::test]
async fn a_replaced_custom_certificate_is_served_without_a_restart() {
    let node = start(|config| {
        config.panel.tls = Some(PanelTlsConfig::Custom(CertPairConfig {
            cert_path: "panel.pem".into(),
            key_path: "panel.key".into(),
        }));
    });
    assert!(
        matches!(node.await, Err(PanelError::Tls(_))),
        "a missing pair is fatal"
    );

    let tmp = TempDir::new().expect("tempdir");
    write_pair(tmp.path(), "first.test");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut config = DitchConfig::default();
    config.listeners.panel_bind = "127.0.0.1:0".to_string();
    config.panel.tls = Some(PanelTlsConfig::Custom(CertPairConfig {
        cert_path: "panel.pem".into(),
        key_path: "panel.key".into(),
    }));
    engine.save_local(config.clone()).expect("save");
    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
    let server = PanelServer::start(PanelContext {
        threats: ditchddos_l7::threats::ThreatStore::load(layout.threats_file()),
        manager: ClusterManager::new(engine.clone(), layout.clone()),
        engine: engine.clone(),
        layout,
        ip_sets,
        mode: OperatingMode::PanelOnly,
        local: None,
        manual_bans: ManualBans::in_memory(),
        certificates: Default::default(),
        feeds: None,
        under_attack: Default::default(),
    })
    .await
    .expect("start");
    let first = served_certificate(server.local_addr()).await;
    assert_eq!(first, pem_der(&tmp.path().join("panel.pem")));

    write_pair(tmp.path(), "second.test");
    engine.save_local(config).expect("touch the configuration");
    let replaced = pem_der(&tmp.path().join("panel.pem"));
    let deadline = Instant::now() + Duration::from_secs(10);
    while served_certificate(server.local_addr()).await != replaced {
        assert!(
            Instant::now() < deadline,
            "the new certificate was never served"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    server.shutdown().await;
}

#[tokio::test]
async fn the_panel_refuses_a_port_another_listener_of_the_node_holds() {
    let refused = start(|config| {
        config.listeners.panel_bind = "0.0.0.0:9443".to_string();
        config.cluster.api_bind = "127.0.0.1:9443".to_string();
    })
    .await;

    assert!(
        matches!(
            refused,
            Err(PanelError::ListenerClash {
                name: "cluster.api_bind",
                ..
            })
        ),
        "{:?}",
        refused.err()
    );
}

struct Client {
    addr: SocketAddr,
    cookie: Option<String>,
}

impl Client {
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: &Value,
    ) -> (StatusCode, Value, Option<String>) {
        let stream = TcpStream::connect(self.addr).await.expect("connect");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("handshake");
        tokio::spawn(connection);
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, format!("panel.test:{}", self.addr.port()))
            .header("x-ditch-panel", "1");
        if let Some(cookie) = &self.cookie {
            req = req.header(COOKIE, cookie);
        }
        let req = req
            .body(Full::new(Bytes::from(body.to_string())))
            .expect("request");
        let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
        let cookie = parts
            .headers
            .get(SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::to_string);
        let bytes = body.collect().await.expect("body").to_bytes();
        (
            parts.status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            cookie,
        )
    }

    async fn login(&mut self, body: Value) -> (StatusCode, Value) {
        let (status, reply, cookie) = self.send(Method::POST, "/api/login", &body).await;
        if status == StatusCode::OK {
            self.cookie = cookie;
        }
        (status, reply)
    }
}

fn base32_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut buffer, mut bits) = (Vec::new(), 0u32, 0u32);
    for ch in text.bytes() {
        let value = ALPHABET
            .iter()
            .position(|known| *known == ch)
            .expect("base32") as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}

/// The code a phone would show `steps_ahead` steps from now.
fn totp(secret: &str, steps_ahead: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &base32_decode(secret));
    let tag = hmac::sign(&key, &(now / 30 + steps_ahead).to_be_bytes());
    let mac = tag.as_ref();
    let offset = (mac[19] & 0x0F) as usize;
    let value = u32::from_be_bytes([
        mac[offset] & 0x7F,
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]) % 1_000_000;
    let mut code = String::new();
    let _ = write!(code, "{value:06}");
    code
}

/// Keeps the test inside one 30-second step, or a code could move to the next one midway.
async fn wait_for_a_fresh_step() {
    let into_step = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
        % 30;
    if into_step >= 20 {
        tokio::time::sleep(Duration::from_secs(31 - into_step)).await;
    }
}

#[tokio::test]
async fn sign_in_takes_the_username_and_a_second_factor_once_set_up() {
    let node = start(|_| {}).await.expect("start");
    wait_for_a_fresh_step().await;
    let password = fs::read_to_string(node.tmp.path().join("panel-initial-password"))
        .expect("password")
        .trim()
        .to_string();
    let mut client = Client {
        addr: node.server.local_addr(),
        cookie: None,
    };

    let (status, reply) = client
        .login(json!({ "username": "root", "password": password }))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply["error"], "wrong username or password");
    let (status, _) = client
        .login(json!({ "username": "admin", "password": password }))
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, setup, _) = client
        .send(
            Method::POST,
            "/api/account/totp/setup",
            &json!({ "password": password }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{setup}");
    let secret = setup["secret"].as_str().expect("secret").to_string();
    assert!(
        setup["uri"]
            .as_str()
            .expect("uri")
            .contains(&format!("secret={secret}"))
    );
    assert!(setup["qr_path"].as_str().expect("qr").starts_with('M'));

    let (status, _, _) = client
        .send(
            Method::POST,
            "/api/account/totp/enable",
            &json!({ "code": "000000" }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a wrong first code changes nothing"
    );
    let (status, enabled, _) = client
        .send(
            Method::POST,
            "/api/account/totp/enable",
            &json!({ "code": totp(&secret, 0) }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{enabled}");
    let codes: Vec<String> = enabled["recovery_codes"]
        .as_array()
        .expect("codes")
        .iter()
        .map(|code| code.as_str().expect("code").to_string())
        .collect();
    assert_eq!(codes.len(), 10);
    let stored = fs::read_to_string(node.tmp.path().join("config.json")).expect("config");
    assert!(!stored.contains(&codes[0]), "only digests are stored");

    client.cookie = None;
    let (status, reply) = client
        .login(json!({ "username": "admin", "password": password }))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply["totp_required"], true);
    let (status, _) = client
        .login(json!({ "username": "admin", "password": password, "code": totp(&secret, 0) }))
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the code that enabled it was spent"
    );
    let (status, _) = client
        .login(json!({ "username": "admin", "password": password, "code": totp(&secret, 1) }))
        .await;
    assert_eq!(status, StatusCode::OK);

    client.cookie = None;
    let recovery = json!({ "username": "admin", "password": password, "code": codes[3] });
    assert_eq!(client.login(recovery.clone()).await.0, StatusCode::OK);
    client.cookie = None;
    assert_eq!(
        client.login(recovery).await.0,
        StatusCode::UNAUTHORIZED,
        "a recovery code works once"
    );
    assert_eq!(node.engine.load().panel.totp_recovery_codes.len(), 9);

    let (status, account, _) = client.send(Method::GET, "/api/account", &Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = client
        .login(json!({ "username": "admin", "password": password, "code": codes[4] }))
        .await;
    assert_eq!(status, StatusCode::OK, "{account}");
    let (_, account, _) = client.send(Method::GET, "/api/account", &Value::Null).await;
    assert_eq!(account["totp_enabled"], true);
    assert_eq!(account["recovery_codes_left"], 8);

    let (status, _, _) = client
        .send(
            Method::POST,
            "/api/account/totp/recovery-codes",
            &json!({ "password": password, "code": "00000000" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, renewed, _) = client
        .send(
            Method::POST,
            "/api/account/totp/recovery-codes",
            &json!({ "password": password, "code": codes[5] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    let renewed: Vec<String> = renewed["recovery_codes"]
        .as_array()
        .expect("codes")
        .iter()
        .map(|code| code.as_str().expect("code").to_string())
        .collect();
    assert_eq!(renewed.len(), 10);
    assert!(renewed.iter().all(|code| !codes.contains(code)));
    client.cookie = None;
    assert_eq!(
        client
            .login(json!({ "username": "admin", "password": password, "code": codes[6] }))
            .await
            .0,
        StatusCode::UNAUTHORIZED,
        "the old sheet is void"
    );
    let (status, _) = client
        .login(json!({ "username": "admin", "password": password, "code": renewed[0] }))
        .await;
    assert_eq!(status, StatusCode::OK);

    let signed_in = client.cookie.take();
    for _ in 0..5 {
        let (status, _) = client
            .login(json!({ "username": "admin", "password": password }))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, reply) = client
        .login(json!({ "username": "admin", "password": password }))
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the password alone is counted: {reply}"
    );
    client.cookie = signed_in;

    let (status, _, _) = client
        .send(
            Method::POST,
            "/api/account/totp/disable",
            &json!({ "password": password, "code": renewed[1] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(node.engine.load().panel.totp_secret.is_none());

    node.server.shutdown().await;
}

#[tokio::test]
async fn a_console_reset_ends_every_session_once_the_node_reloads() {
    let node = start(|_| {}).await.expect("start");
    let password = fs::read_to_string(node.tmp.path().join("panel-initial-password"))
        .expect("password")
        .trim()
        .to_string();
    let mut client = Client {
        addr: node.server.local_addr(),
        cookie: None,
    };
    assert_eq!(
        client
            .login(json!({ "username": "admin", "password": password }))
            .await
            .0,
        StatusCode::OK
    );

    let (status, _, _) = client
        .send(
            Method::PUT,
            "/api/account/username",
            &json!({ "username": "ops", "password": password }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        client
            .send(Method::GET, "/api/account", &Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .login(json!({ "username": "ops", "password": password }))
            .await
            .0,
        StatusCode::OK
    );

    let config_path = node.tmp.path().join("config.json");
    let username =
        ditchddos_l7::panel::recovery::reset_password(&config_path, "reset from the console")
            .await
            .expect("reset");
    assert_eq!(username, "ops");
    let pass: Arc<ConfigCheck> = Arc::new(|_: &DitchConfig| Ok(()));
    node.engine.reload(&pass).await.expect("reload");

    assert_eq!(
        client
            .send(Method::GET, "/api/account", &Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .login(json!({ "username": "ops", "password": "reset from the console" }))
            .await
            .0,
        StatusCode::OK
    );

    node.server.shutdown().await;
}

#[tokio::test]
async fn a_sign_in_running_across_a_password_change_holds_no_session() {
    let node = start(|_| {}).await.expect("start");
    let password = fs::read_to_string(node.tmp.path().join("panel-initial-password"))
        .expect("password")
        .trim()
        .to_string();
    let addr = node.server.local_addr();
    let racing = tokio::spawn(async move {
        let mut client = Client { addr, cookie: None };
        let (status, _) = client
            .login(json!({ "username": "admin", "password": password }))
            .await;
        (status, client)
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut config = (*node.engine.snapshot()).clone();
    config.panel.password_hash = Some("rotated-while-hashing".to_string());
    node.engine.save_local(config).expect("save");

    let (status, client) = racing.await.expect("sign-in");
    if status == StatusCode::OK {
        assert_eq!(
            client
                .send(Method::GET, "/api/account", &Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
}
