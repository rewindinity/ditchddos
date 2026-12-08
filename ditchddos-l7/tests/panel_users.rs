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
use serde_json::{Value, json};
use std::fs;
use std::net::SocketAddr;
use tempfile::TempDir;
use tokio::net::TcpStream;

struct Client {
    addr: SocketAddr,
    cookie: Option<String>,
}

impl Client {
    async fn send(&mut self, method: Method, path: &str, body: &Value) -> (StatusCode, String) {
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
        if let Some(cookie) = parts
            .headers
            .get(SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
        {
            self.cookie = Some(cookie.to_string());
        }
        let bytes = body.collect().await.expect("body").to_bytes();
        (parts.status, String::from_utf8_lossy(&bytes).into_owned())
    }
}

async fn start(tmp: &TempDir) -> (PanelServer, String) {
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut config = DitchConfig::default();
    config.listeners.panel_bind = "127.0.0.1:0".to_string();
    config.domains = serde_json::from_value(json!([
        { "domain": "a.example", "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:9" },
          "tls": { "mode": "none" } },
        { "domain": "b.example", "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:9" },
          "tls": { "mode": "none" } }
    ]))
    .expect("domains");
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
    (server, password)
}

async fn signed_in(addr: SocketAddr, username: &str, password: &str) -> (Client, StatusCode) {
    let mut client = Client { addr, cookie: None };
    let (status, _) = client
        .send(
            Method::POST,
            "/api/login",
            &json!({ "username": username, "password": password }),
        )
        .await;
    (client, status)
}

#[tokio::test]
async fn a_user_reaches_only_the_areas_and_domains_given_to_them() {
    let tmp = TempDir::new().expect("tempdir");
    let (server, admin_password) = start(&tmp).await;
    let (mut admin, status) = signed_in(server.local_addr(), "admin", &admin_password).await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = admin
        .send(
            Method::POST,
            "/api/account/users",
            &json!({
                "username": "alice", "password": "alice-pass-1234",
                "permissions": { "domains": "write", "stats": "read" },
                "domains": ["a.example"], "admin_password": admin_password,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = serde_json::from_str::<Value>(&body).expect("json")["id"]
        .as_str()
        .expect("id")
        .to_string();
    assert!(!body.contains("password_hash"));

    let (status, body) = admin
        .send(
            Method::POST,
            "/api/account/users",
            &json!({
                "username": "Admin", "password": "another-pass-123",
                "permissions": { "stats": "read" }, "admin_password": admin_password,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let (_, status) = signed_in(server.local_addr(), "alice", "wrong-password").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (mut alice, status) = signed_in(server.local_addr(), "alice", "alice-pass-1234").await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = alice.send(Method::GET, "/api/session", &Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let session: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(session["username"], "alice");
    assert_eq!(session["user"]["permissions"]["domains"], "write");

    let (status, body) = alice
        .send(Method::GET, "/api/domains/a.example", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = alice
        .send(Method::GET, "/api/domains/b.example", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = alice.send(Method::GET, "/api/bans", &Value::Null).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no bans access");
    for (method, path) in [
        (Method::GET, "/api/account/users"),
        (Method::GET, "/api/account/tokens"),
        (Method::GET, "/api/account/sessions"),
        (Method::PUT, "/api/account/username"),
    ] {
        let (status, body) = alice.send(method, path, &json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
    }
    let (status, body) = alice.send(Method::GET, "/api/account", &Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).expect("json")["username"],
        "alice"
    );

    // Narrowing takes hold on the next request, without signing in again.
    let (status, body) = admin
        .send(
            Method::PUT,
            &format!("/api/account/users/{id}"),
            &json!({ "username": "alice", "permissions": { "stats": "read" },
                     "domains": ["a.example"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = alice
        .send(Method::GET, "/api/domains/a.example", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = admin
        .send(
            Method::PUT,
            &format!("/api/account/users/{id}"),
            &json!({ "username": "alice", "permissions": { "stats": "read" }, "disabled": true }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = alice.send(Method::GET, "/api/session", &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = alice.send(Method::GET, "/api/overview", &Value::Null).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a disabled user is signed out"
    );
    let (_, status) = signed_in(server.local_addr(), "alice", "alice-pass-1234").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = admin
        .send(Method::GET, "/api/account/users", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "the admin keeps every route");
    server.shutdown().await;
}

#[tokio::test]
async fn a_user_changes_their_own_password_and_signs_in_again() {
    let tmp = TempDir::new().expect("tempdir");
    let (server, admin_password) = start(&tmp).await;
    let (mut admin, _) = signed_in(server.local_addr(), "admin", &admin_password).await;
    let (status, body) = admin
        .send(
            Method::POST,
            "/api/account/users",
            &json!({
                "username": "bob", "password": "bob-pass-12345",
                "permissions": { "stats": "read" }, "admin_password": admin_password,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (mut bob, _) = signed_in(server.local_addr(), "bob", "bob-pass-12345").await;

    let (status, _) = bob
        .send(
            Method::POST,
            "/api/password",
            &json!({ "current": "wrong-one-12345", "new": "bob-newpass-123" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = bob
        .send(
            Method::POST,
            "/api/password",
            &json!({ "current": "bob-pass-12345", "new": "bob-newpass-123" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = bob.send(Method::GET, "/api/overview", &Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, status) = signed_in(server.local_addr(), "bob", "bob-pass-12345").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, status) = signed_in(server.local_addr(), "bob", "bob-newpass-123").await;
    assert_eq!(status, StatusCode::OK);

    // The admin's own password still works, and the admin's session was untouched.
    let (status, _) = admin.send(Method::GET, "/api/account", &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    server.shutdown().await;
}
