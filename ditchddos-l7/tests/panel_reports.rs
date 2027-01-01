use bytes::Bytes;
use ditchddos_l7::bans::ManualBans;
use ditchddos_l7::cluster::ClusterManager;
use ditchddos_l7::config::{ConfigEngine, DitchConfig};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::notify::{
    AttackReport, ClientTally, ClusterIncident, IncidentKind, Mitigation, Rates, ReportStore,
    Second, TopLists, Totals, Trigger,
};
use ditchddos_l7::{OperatingMode, PanelContext, PanelOptions, PanelServer};
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, SET_COOKIE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};

/// Answers like ipinfo.io Lite and records each path asked with its credential.
async fn mock_ipinfo() -> (SocketAddr, Arc<Mutex<Vec<(String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let asked: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let log = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let log = Arc::clone(&log);
                    async move {
                        let auth = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        log.lock()
                            .expect("log")
                            .push((req.uri().path().to_string(), auth));
                        let body = json!({
                            "ip": "8.8.8.8", "asn": "AS15169", "as_name": "Google LLC",
                            "as_domain": "google.com", "country_code": "US",
                            "country": "United States", "continent_code": "NA",
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(body.to_string())))
                                .expect("reply"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, asked)
}

fn report() -> AttackReport {
    let client = |ip: &str, country: Option<&str>, requests, passed, state| ClientTally {
        ip: ip.to_string(),
        requests,
        passed,
        blocked: requests - passed,
        country: country.map(str::to_owned),
        state: Some(state),
        ..ClientTally::default()
    };
    AttackReport {
        id: "1762858800-0a1b2c3d".to_string(),
        incident: ClusterIncident {
            id: 1,
            kind: IncidentKind::L7,
            domain: Some("shop.example".to_string()),
            nodes: vec!["edge-1".to_string()],
            layer: "rate limiting".to_string(),
            started_at: 1_762_858_800,
            ended_at: Some(1_762_858_860),
            threshold: 200,
            trigger: Trigger::Requests,
            stopped_pct: 0,
            strained: false,
            networks: Vec::new(),
            current: Rates::default(),
            peak: Rates {
                rps: 900,
                ..Rates::default()
            },
            totals: Totals {
                requests: 50_000,
                blocked: 40_000,
                ..Totals::default()
            },
            top: TopLists::default(),
        },
        resolution_secs: 1,
        timeline: (0..60)
            .map(|offset| Second {
                at: 1_762_858_800 + offset,
                passed: 100,
                blocked: 700,
                ..Second::default()
            })
            .collect(),
        clients: vec![
            client("8.8.8.8", None, 30_000, 0, Mitigation::BannedXdp),
            client("1.1.1.1", Some("AU"), 15_000, 5_000, Mitigation::Blocked),
            client("203.0.113.5", None, 5_000, 5_000, Mitigation::Passed),
        ],
        enriched: false,
        interrupted: false,
    }
}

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

#[tokio::test]
async fn reports_are_listed_enriched_once_from_ipinfo_and_deleted() {
    let (ipinfo, asked) = mock_ipinfo().await;
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    ReportStore::load(layout.reports_dir())
        .save(&report())
        .expect("seed");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut config = DitchConfig::default();
    config.listeners.panel_bind = "127.0.0.1:0".to_string();
    config.reports.retention_days = 3650;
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
        PanelOptions {
            ipinfo_origin: Some(format!("http://{ipinfo}")),
            ..PanelOptions::default()
        },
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

    let (status, body) = client
        .send(
            Method::PUT,
            "/api/reports/settings",
            &json!({ "retention_days": 3650, "ipinfo_token": "ipinfo_test_token" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.contains("ipinfo_test_token"));
    let view: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(view["ipinfo_token_set"], true);
    assert_eq!(view["reports"][0]["id"], "1762858800-0a1b2c3d");
    assert_eq!(view["reports"][0]["peak"]["rps"], 900);

    let (status, body) = client
        .send(
            Method::GET,
            "/api/reports/1762858800-0a1b2c3d",
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let detail: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(detail["live"], false);
    assert_eq!(
        detail["report"]["timeline"].as_array().map(Vec::len),
        Some(60)
    );
    assert_eq!(detail["report"]["clients"][0]["country"], "US");
    assert_eq!(detail["report"]["clients"][0]["as_name"], "Google LLC");
    assert_eq!(detail["report"]["clients"][0]["state"], "banned_xdp");
    assert_eq!(
        detail["report"]["clients"][2]["country"],
        Value::Null,
        "a documentation address is never asked about"
    );
    assert_eq!(
        detail["countries"][0],
        json!({ "key": "US", "label": null, "count": 30000, "stopped": 30000 })
    );
    assert_eq!(detail["networks"][0]["label"], "Google LLC");
    let mut paths: Vec<(String, String)> = asked.lock().expect("log").clone();
    paths.sort();
    let bearer = || "Bearer ipinfo_test_token".to_string();
    assert_eq!(
        paths,
        [
            ("/lite/1.1.1.1".to_string(), bearer()),
            ("/lite/8.8.8.8".to_string(), bearer())
        ],
        "the one with a country is still asked for its network"
    );
    assert_eq!(
        detail["report"]["clients"][1]["country"], "AU",
        "local data wins"
    );

    let (status, _) = client
        .send(
            Method::GET,
            "/api/reports/1762858800-0a1b2c3d",
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        asked.lock().expect("log").len(),
        2,
        "enriched once and kept"
    );
    let (status, _) = client
        .send(Method::GET, "/api/reports/..%2Fconfig", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = client
        .send(
            Method::DELETE,
            "/api/reports/1762858800-0a1b2c3d",
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = client
        .send(
            Method::GET,
            "/api/reports/1762858800-0a1b2c3d",
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let stored = fs::read_to_string(tmp.path().join("config.json")).expect("config");
    assert!(stored.contains("ipinfo_test_token"));

    server.shutdown().await;
}
