use bytes::Bytes;
use ditchddos_l7::bans::ManualBans;
use ditchddos_l7::cluster::ClusterManager;
use ditchddos_l7::config::{ConfigEngine, DitchConfig};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::{OperatingMode, PanelContext, PanelOptions, PanelServer};
use http::header::{COOKIE, HOST, SET_COOKIE};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::fs;
use std::net::SocketAddr;
use std::time::Duration;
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

async fn signed_in() -> (TempDir, PanelServer, Client) {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut config = DitchConfig::default();
    config.listeners.panel_bind = "127.0.0.1:0".to_string();
    engine.save_local(config).expect("save");
    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
    let server = PanelServer::start_with_options(
        PanelContext {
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
        },
        PanelOptions::default(),
    )
    .await
    .expect("panel");
    let password = fs::read_to_string(tmp.path().join("panel-initial-password"))
        .expect("password")
        .trim()
        .to_string();
    let mut client = Client {
        addr: server.local_addr(),
        cookie: None,
    };
    let (status, _) = client
        .send(
            Method::POST,
            "/api/login",
            &json!({ "username": "admin", "password": password }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    (tmp, server, client)
}

fn strict(confirm_secs: u64) -> Value {
    json!({ "firewall": {
        "mode": "allow_selected",
        "ssh_port": 22,
        "confirm_secs": confirm_secs,
        "rules": [{ "proto": "tcp", "ports": 8080, "comment": "web" }],
    }})
}

async fn view(client: &mut Client) -> Value {
    let (status, body) = client
        .send(Method::GET, "/api/xdp/firewall", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_str(&body).expect("json")
}

#[tokio::test]
async fn an_unconfirmed_stricter_firewall_comes_back_out() {
    let (_tmp, server, mut client) = signed_in().await;
    let (status, body) = client
        .send(Method::PUT, "/api/xdp/firewall", &strict(1))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let saved: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(saved["firewall"]["mode"], "allow_selected");
    assert!(saved["pending"]["deadline"].is_u64(), "{saved}");

    let mut restored = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let current = view(&mut client).await;
        if current["firewall"].is_null() && current["pending"].is_null() {
            restored = true;
            break;
        }
    }
    assert!(restored, "the change was not undone");
    server.shutdown().await;
}

#[tokio::test]
async fn a_confirmed_change_stays_and_a_looser_one_needs_none() {
    let (_tmp, server, mut client) = signed_in().await;
    let (status, _) = client
        .send(Method::PUT, "/api/xdp/firewall", &strict(30))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = client
        .send(Method::POST, "/api/xdp/firewall/confirm", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let confirmed: Value = serde_json::from_str(&body).expect("json");
    assert!(confirmed["pending"].is_null());
    assert_eq!(confirmed["firewall"]["rules"][0]["ports"], 8080);
    assert_eq!(confirmed["always_open"]["tcp"], json!([]));

    let mut looser = strict(30);
    looser["firewall"]["rules"]
        .as_array_mut()
        .expect("rules")
        .push(json!({ "proto": "udp", "ports": "51820-51821" }));
    let (status, body) = client.send(Method::PUT, "/api/xdp/firewall", &looser).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let saved: Value = serde_json::from_str(&body).expect("json");
    assert!(
        saved["pending"].is_null(),
        "opening a port is no stricter: {saved}"
    );
    let (status, _) = client
        .send(Method::POST, "/api/xdp/firewall/confirm", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    server.shutdown().await;
}

#[tokio::test]
async fn the_ssh_port_cannot_be_closed_and_bad_keys_are_refused() {
    let (_tmp, server, mut client) = signed_in().await;
    let closing = json!({ "firewall": {
        "mode": "deny_selected",
        "ssh_port": 2222,
        "rules": [{ "proto": "tcp_udp", "ports": "2000-3000" }],
    }});
    let (status, body) = client
        .send(Method::PUT, "/api/xdp/firewall", &closing)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("2222"), "{body}");

    let typo = json!({ "firewall": { "mode": "allow_selected", "ssh": 22 } });
    let (status, _) = client.send(Method::PUT, "/api/xdp/firewall", &typo).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let services = json!({ "protocols": {
        "wireguard": [{ "port": 51820, "peers": ["198.51.100.0/24"] }],
        "ssh": { "port": 2222 },
    }});
    let (status, body) = client
        .send(Method::PUT, "/api/xdp/protocols", &services)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let saved: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(saved["protocols"]["ssh"]["new_per_min"], 12);
    assert_eq!(saved["always_open"]["udp"], json!([51820]));
    server.shutdown().await;
}
