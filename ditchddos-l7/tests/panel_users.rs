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

mod common;
use common::seed_panel_password;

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
    seed_panel_password(&layout, &mut config);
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

#[tokio::test]
async fn a_restore_checks_what_an_edit_of_the_domain_checks() {
    let tmp = TempDir::new().expect("tempdir");
    let (server, admin_password) = start(&tmp).await;
    let addr = server.local_addr();
    let (mut admin, _) = signed_in(addr, "admin", &admin_password).await;
    let (status, body) = admin
        .send(
            Method::POST,
            "/api/account/users",
            &json!({
                "username": "carol", "password": "carol-pass-1234",
                "permissions": { "domains": "write" }, "domains": ["a.example"],
                "admin_password": admin_password,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (mut carol, _) = signed_in(addr, "carol", "carol-pass-1234").await;

    let export = |domain: Value| json!({ "ditchddos_domain": 1, "domain": domain });
    let restore = "/api/domains/a.example/restore/apply";

    // An address-checked monitor lets the Uptime sets pass XDP on the whole node.
    let (status, body) = carol
        .send(
            Method::POST,
            restore,
            &export(json!({
                "domain": "a.example",
                "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:9" },
                "tls": { "mode": "none" },
                "uptime_monitor": { "enabled": true, "verify_mode": "ip_only" },
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // The node's own metrics listener is no backend.
    let metrics_port = DitchConfig::default()
        .metrics
        .bind
        .parse::<SocketAddr>()
        .expect("metrics bind")
        .port();
    let (status, body) = carol
        .send(
            Method::POST,
            restore,
            &export(json!({
                "domain": "a.example",
                "mode": { "type": "proxy", "backend_url": format!("http://127.0.0.1:{metrics_port}") },
                "tls": { "mode": "none" },
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    // Without the certificates area, and for anyone with another domain's files, the
    // certificate setting stays.
    let other_pair = json!({ "mode": "custom", "cert_path": "b.example.pem",
                             "key_path": "b.example.key" });
    let (mut reader, _) = signed_in(addr, "admin", &admin_password).await;
    for client in [&mut carol, &mut admin] {
        let (status, body) = client
            .send(
                Method::POST,
                restore,
                &export(json!({
                    "domain": "a.example",
                    "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:9" },
                    "tls": other_pair,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let warnings = serde_json::from_str::<Value>(&body).expect("json")["warnings"].clone();
        assert_eq!(warnings.as_array().map(Vec::len), Some(1), "{body}");
        let (_, exported) = reader
            .send(Method::GET, "/api/domains/a.example/export", &Value::Null)
            .await;
        let exported: Value = serde_json::from_str(&exported).expect("json");
        assert_eq!(exported["domain"]["tls"]["mode"], "none", "{exported}");
    }
    server.shutdown().await;
}

#[tokio::test]
async fn names_stay_apart_and_networks_do_not_reveal_a_password() {
    let tmp = TempDir::new().expect("tempdir");
    let (server, admin_password) = start(&tmp).await;
    let addr = server.local_addr();
    let (mut admin, _) = signed_in(addr, "admin", &admin_password).await;
    let (status, body) = admin
        .send(
            Method::POST,
            "/api/account/users",
            &json!({
                "username": "dave", "password": "dave-pass-12345",
                "permissions": { "stats": "read" }, "networks": ["203.0.113.0/24"],
                "admin_password": admin_password,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The right password from outside their networks is answered as a wrong one.
    let (_, right) = signed_in(addr, "dave", "dave-pass-12345").await;
    let (_, wrong) = signed_in(addr, "dave", "not-the-password").await;
    assert_eq!(right, StatusCode::UNAUTHORIZED);
    assert_eq!(right, wrong);

    let (status, body) = admin
        .send(
            Method::PUT,
            "/api/account/username",
            &json!({ "username": "DAVE", "password": admin_password }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    server.shutdown().await;
}

/// A static domain serves whatever its directory holds, so the choice of it is a way to read the
/// node's files, `config.json` with its password hashes first.
#[tokio::test]
async fn a_files_directory_never_opens_the_nodes_own_files() {
    let tmp = TempDir::new().expect("tempdir");
    let (server, admin_password) = start(&tmp).await;
    let addr = server.local_addr();
    let (mut admin, _) = signed_in(addr, "admin", &admin_password).await;
    let (status, body) = admin
        .send(
            Method::POST,
            "/api/account/users",
            &json!({
                "username": "dave", "password": "dave-pass-12345",
                "permissions": { "domains": "write" }, "domains": ["a.example"],
                "admin_password": admin_password,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (mut dave, _) = signed_in(addr, "dave", "dave-pass-12345").await;

    let site = tmp.path().join("www");
    fs::create_dir(&site).expect("mkdir");
    let restore = "/api/domains/a.example/restore/apply";
    let serving = |root: &std::path::Path| {
        json!({ "ditchddos_domain": 1, "domain": {
            "domain": "a.example", "mode": { "type": "static", "root_dir": root },
            "tls": { "mode": "none" },
        }})
    };
    for root in [
        tmp.path().to_path_buf(),
        tmp.path().join("state"),
        "/".into(),
    ] {
        let (status, body) = admin.send(Method::POST, restore, &serving(&root)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let (status, body) = dave.send(Method::POST, restore, &serving(&root)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    let (status, body) = dave.send(Method::POST, restore, &serving(&site)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = admin.send(Method::POST, restore, &serving(&site)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The user still edits everything else about the domain an administrator set up.
    let (_, current) = dave
        .send(Method::GET, "/api/domains/a.example", &Value::Null)
        .await;
    let current: Value = serde_json::from_str(&current).expect("json");
    let update = async |client: &mut Client, change: &dyn Fn(&mut Value)| {
        let mut domain = current["domain"].clone();
        change(&mut domain);
        let body = json!({ "domain": domain, "revision": current["revision"] });
        client
            .send(Method::PUT, "/api/domains/a.example", &body)
            .await
    };
    let (status, body) = update(&mut dave, &|domain| {
        domain["mode"]["root_dir"] = json!(tmp.path());
    })
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = update(&mut dave, &|domain| domain["waf"]["paused"] = json!(true)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    server.shutdown().await;
}

async fn add_user(admin: &mut Client, admin_password: &str, user: Value) {
    let mut user = user;
    user["admin_password"] = json!(admin_password);
    let (status, body) = admin.send(Method::POST, "/api/account/users", &user).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn writes_on_one_domain_do_not_answer_with_the_others() {
    let tmp = TempDir::new().expect("tempdir");
    let (server, admin_password) = start(&tmp).await;
    let (mut admin, _) = signed_in(server.local_addr(), "admin", &admin_password).await;
    add_user(
        &mut admin,
        &admin_password,
        json!({
            "username": "alice", "password": "alice-pass-1234",
            "permissions": { "under_attack": "write", "certificates": "write" },
            "domains": ["a.example"],
        }),
    )
    .await;
    let (mut alice, _) = signed_in(server.local_addr(), "alice", "alice-pass-1234").await;

    let mode = json!({ "mode": "auto" });
    for (method, path, body) in [
        (Method::POST, "/api/domains/a.example/under-attack", &mode),
        (Method::PUT, "/api/domains/a.example/tls", &json!({})),
    ] {
        let (status, reply) = alice.send(method.clone(), path, body).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert!(!reply.contains("b.example"), "{path}: {reply}");
        let reply: Value = serde_json::from_str(&reply).expect("json");
        assert_eq!(reply["domains"][0]["domain"], "a.example");
        for hidden in ["panel", "workers", "settings", "history"] {
            assert!(reply.get(hidden).is_none(), "{path}: {hidden}");
        }

        let (status, reply) = admin.send(method, path, body).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert!(reply.contains("b.example"), "{path}: {reply}");
    }
    server.shutdown().await;
}

#[tokio::test]
async fn certificates_are_out_of_reach_of_the_ip_set_routes() {
    let tmp = TempDir::new().expect("tempdir");
    let (server, admin_password) = start(&tmp).await;
    let (mut admin, _) = signed_in(server.local_addr(), "admin", &admin_password).await;
    add_user(
        &mut admin,
        &admin_password,
        json!({
            "username": "sets", "password": "sets-pass-12345",
            "permissions": { "datasets": "write" },
        }),
    )
    .await;
    let (mut sets, _) = signed_in(server.local_addr(), "sets", "sets-pass-12345").await;
    let key = tmp.path().join("certs/acme/a.example.key");
    fs::write(&key, "kept").expect("key");

    let path = "/api/ipsets/acme_certificate/a.example.key";
    for (method, body) in [
        (Method::PUT, json!("-----BEGIN PRIVATE KEY-----")),
        (Method::DELETE, Value::Null),
    ] {
        let (status, reply) = sets.send(method, path, &body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{reply}");
    }
    assert_eq!(fs::read_to_string(&key).expect("key"), "kept");
    server.shutdown().await;
}

#[tokio::test]
async fn a_user_cannot_reset_the_count_of_wrong_admin_passwords() {
    let tmp = TempDir::new().expect("tempdir");
    let (server, admin_password) = start(&tmp).await;
    let (mut admin, _) = signed_in(server.local_addr(), "admin", &admin_password).await;
    add_user(
        &mut admin,
        &admin_password,
        json!({
            "username": "eve", "password": "eve-pass-12345", "permissions": { "stats": "read" },
        }),
    )
    .await;

    for _ in 0..4 {
        let (_, status) = signed_in(server.local_addr(), "admin", "a-wrong-guess").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (mut eve, status) = signed_in(server.local_addr(), "eve", "eve-pass-12345").await;
    assert_eq!(status, StatusCode::OK);
    let (_, status) = signed_in(server.local_addr(), "admin", "a-wrong-guess").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, status) = signed_in(server.local_addr(), "admin", "a-wrong-guess").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // Their own current password is not theirs to guess either.
    let change = json!({ "current": "a-wrong-guess", "new": "eve-newpass-123" });
    for _ in 0..5 {
        let (status, body) = eve.send(Method::POST, "/api/password", &change).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    let (status, _) = eve.send(Method::POST, "/api/password", &change).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, body) = admin
        .send(
            Method::POST,
            "/api/account/users",
            &json!({
                "username": "zoe", "password": "zoe-pass-123456",
                "permissions": { "stats": "read" }, "admin_password": admin_password,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the admin still confirms: {body}");
    server.shutdown().await;
}
