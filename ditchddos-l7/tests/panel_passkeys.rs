use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use bytes::Bytes;
use ditchddos_l7::bans::ManualBans;
use ditchddos_l7::cluster::ClusterManager;
use ditchddos_l7::config::{ConfigEngine, DitchConfig};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::{OperatingMode, PanelContext, PanelServer};
use http::header::{COOKIE, HOST, SET_COOKIE};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use std::fs;
use std::net::SocketAddr;
use tempfile::TempDir;
use tokio::net::TcpStream;

/// What a platform authenticator does, with an ES256 key and a counter.
struct Authenticator {
    key: EcdsaKeyPair,
    id: Vec<u8>,
    count: u32,
    verifies_user: bool,
}

impl Authenticator {
    fn new(verifies_user: bool) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("key");
        Self {
            key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .expect("key"),
            id: (0..16).map(|byte| byte * 7).collect(),
            count: 0,
            verifies_user,
        }
    }

    fn flags(&self, attested: bool) -> u8 {
        0x01 | if self.verifies_user { 0x04 } else { 0 } | if attested { 0x40 } else { 0 }
    }

    fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({ "type": kind, "challenge": challenge, "origin": origin }))
            .expect("json")
    }

    fn create(&mut self, options: &Value, origin: &str) -> Value {
        let rp_id = options["rp"]["id"].as_str().expect("rp id");
        let point = self.key.public_key().as_ref();
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose.extend_from_slice(&point[1..33]);
        cose.extend_from_slice(&[0x22, 0x58, 0x20]);
        cose.extend_from_slice(&point[33..]);
        let mut auth = digest(&SHA256, rp_id.as_bytes()).as_ref().to_vec();
        auth.push(self.flags(true));
        auth.extend_from_slice(&self.count.to_be_bytes());
        auth.extend_from_slice(&[0; 16]);
        auth.extend_from_slice(&u16::try_from(self.id.len()).expect("id").to_be_bytes());
        auth.extend_from_slice(&self.id);
        auth.extend_from_slice(&cose);
        let mut attestation = vec![0xa3, 0x63];
        attestation.extend_from_slice(b"fmt");
        attestation.extend_from_slice(&[0x64]);
        attestation.extend_from_slice(b"none");
        attestation.extend_from_slice(&[0x67]);
        attestation.extend_from_slice(b"attStmt");
        attestation.extend_from_slice(&[0xa0, 0x68]);
        attestation.extend_from_slice(b"authData");
        attestation.extend_from_slice(&[0x59]);
        attestation.extend_from_slice(&u16::try_from(auth.len()).expect("len").to_be_bytes());
        attestation.extend_from_slice(&auth);
        let challenge = options["challenge"].as_str().expect("challenge");
        json!({
            "name": "Laptop",
            "client_data": B64URL.encode(Self::client_data("webauthn.create", challenge, origin)),
            "attestation_object": B64URL.encode(attestation),
        })
    }

    fn get(&mut self, options: &Value, origin: &str) -> Value {
        self.count += 1;
        let rp_id = options["rpId"].as_str().expect("rp id");
        let client = Self::client_data(
            "webauthn.get",
            options["challenge"].as_str().expect("challenge"),
            origin,
        );
        let mut auth = digest(&SHA256, rp_id.as_bytes()).as_ref().to_vec();
        auth.push(self.flags(false));
        auth.extend_from_slice(&self.count.to_be_bytes());
        let mut signed = auth.clone();
        signed.extend_from_slice(digest(&SHA256, &client).as_ref());
        let signature = self.key.sign(&SystemRandom::new(), &signed).expect("sign");
        json!({
            "id": B64URL.encode(&self.id),
            "client_data": B64URL.encode(client),
            "authenticator_data": B64URL.encode(auth),
            "signature": B64URL.encode(signature.as_ref()),
        })
    }
}

struct Client {
    addr: SocketAddr,
    host: String,
    cookie: Option<String>,
}

impl Client {
    fn origin(&self) -> String {
        format!("http://{}", self.host)
    }

    async fn send(&mut self, method: Method, path: &str, body: &Value) -> (StatusCode, Value) {
        let stream = TcpStream::connect(self.addr).await.expect("connect");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("handshake");
        tokio::spawn(connection);
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, &self.host)
            .header("x-ditch-panel", "1");
        if let Some(cookie) = &self.cookie {
            req = req.header(COOKIE, cookie);
        }
        let req = req
            .body(Full::new(Bytes::from(body.to_string())))
            .expect("request");
        let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
        if let Some(cookie) = parts
            .headers
            .get(SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
        {
            self.cookie = Some(cookie.to_string());
        }
        let bytes = body.collect().await.expect("body").to_bytes();
        (
            parts.status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

async fn start() -> (TempDir, PanelServer, String) {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut config = DitchConfig::default();
    config.listeners.panel_bind = "127.0.0.1:0".to_string();
    engine.save_local(config).expect("save");
    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
    let server = PanelServer::start(PanelContext {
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
    })
    .await
    .expect("panel");
    let password = fs::read_to_string(tmp.path().join("panel-initial-password"))
        .expect("password")
        .trim()
        .to_string();
    (tmp, server, password)
}

#[tokio::test]
async fn a_passkey_registers_signs_in_alone_and_becomes_a_second_factor() {
    let (tmp, server, password) = start().await;
    let addr = server.local_addr();
    let mut admin = Client {
        addr,
        host: format!("localhost:{}", addr.port()),
        cookie: None,
    };
    let (status, _) = admin
        .send(
            Method::POST,
            "/api/login",
            &json!({ "username": "admin", "password": password }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = admin
        .send(
            Method::POST,
            "/api/account/passkeys/options",
            &json!({ "password": "wrong" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, options) = admin
        .send(
            Method::POST,
            "/api/account/passkeys/options",
            &json!({ "password": password }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    assert_eq!(options["rp"]["id"], "localhost");
    assert_eq!(options["attestation"], "none");

    let mut phone = Authenticator::new(true);
    let origin = admin.origin();
    let registration = phone.create(&options, &origin);
    let (status, registered) = admin
        .send(Method::POST, "/api/account/passkeys", &registration)
        .await;
    assert_eq!(status, StatusCode::OK, "{registered}");
    assert_eq!(registered["passkeys"][0]["name"], "Laptop");
    assert_eq!(registered["passkeys"][0]["user_verified"], true);
    let (status, _) = admin
        .send(Method::POST, "/api/account/passkeys", &registration)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "a challenge works once");

    let mut stranger = Client {
        addr,
        host: admin.host.clone(),
        cookie: None,
    };
    let (status, needed) = stranger
        .send(
            Method::POST,
            "/api/login",
            &json!({ "username": "admin", "password": password }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a passkey now makes the password not enough"
    );
    assert_eq!(
        (needed["passkey"].clone(), needed["totp"].clone()),
        (json!(true), json!(false))
    );
    let (status, _) = stranger
        .send(
            Method::POST,
            "/api/login",
            &json!({ "username": "admin", "password": password, "code": "123456" }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a code is no second factor without TOTP"
    );

    let (status, request) = stranger
        .send(Method::POST, "/api/login/passkey/options", &json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{request}");
    let assertion = phone.get(&request, &origin);
    let (status, reply) = stranger
        .send(
            Method::POST,
            "/api/login",
            &json!({ "username": "admin", "password": password, "passkey": assertion }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    let mut passwordless = Client {
        addr,
        host: admin.host.clone(),
        cookie: None,
    };
    let (_, request) = passwordless
        .send(Method::POST, "/api/login/passkey/options", &json!({}))
        .await;
    let assertion = phone.get(&request, &origin);
    let (status, reply) = passwordless
        .send(Method::POST, "/api/login/passkey", &assertion)
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let (status, account) = passwordless
        .send(Method::GET, "/api/account", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(account["passkeys"][0]["last_used"].is_u64());
    let (status, _) = passwordless
        .send(Method::POST, "/api/login/passkey", &assertion)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a replayed assertion");

    let mut cloned = Client {
        addr,
        host: admin.host.clone(),
        cookie: None,
    };
    let (_, request) = cloned
        .send(Method::POST, "/api/login/passkey/options", &json!({}))
        .await;
    phone.count -= 1;
    let stale = phone.get(&request, &origin);
    let (status, _) = cloned
        .send(Method::POST, "/api/login/passkey", &stale)
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a counter that did not move"
    );

    let mut elsewhere = Client {
        addr,
        host: format!("127.0.0.1:{}", addr.port()),
        cookie: None,
    };
    let (status, _) = elsewhere
        .send(Method::POST, "/api/login/passkey/options", &json!({}))
        .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "an IP address is no relying party"
    );

    let id = B64URL.encode(&phone.id);
    let (status, removed) = admin
        .send(
            Method::POST,
            &format!("/api/account/passkeys/{id}/remove"),
            &json!({ "password": password }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    let mut after = Client {
        addr,
        host: admin.host.clone(),
        cookie: None,
    };
    let (status, _) = after
        .send(
            Method::POST,
            "/api/login",
            &json!({ "username": "admin", "password": password }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    drop(tmp);
    server.shutdown().await;
}

#[tokio::test]
async fn a_passkey_without_user_verification_needs_the_password() {
    let (_tmp, server, password) = start().await;
    let addr = server.local_addr();
    let mut admin = Client {
        addr,
        host: format!("localhost:{}", addr.port()),
        cookie: None,
    };
    admin
        .send(
            Method::POST,
            "/api/login",
            &json!({ "username": "admin", "password": password }),
        )
        .await;
    let (_, options) = admin
        .send(
            Method::POST,
            "/api/account/passkeys/options",
            &json!({ "password": password }),
        )
        .await;
    let mut key = Authenticator::new(false);
    let origin = admin.origin();
    let (status, registered) = admin
        .send(
            Method::POST,
            "/api/account/passkeys",
            &key.create(&options, &origin),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(registered["passkeys"][0]["user_verified"], false);

    let mut alone = Client {
        addr,
        host: admin.host.clone(),
        cookie: None,
    };
    let (_, request) = alone
        .send(Method::POST, "/api/login/passkey/options", &json!({}))
        .await;
    let (status, reply) = alone
        .send(
            Method::POST,
            "/api/login/passkey",
            &key.get(&request, &origin),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        reply["error"]
            .as_str()
            .is_some_and(|error| error.contains("password")),
        "{reply}"
    );

    server.shutdown().await;
}
