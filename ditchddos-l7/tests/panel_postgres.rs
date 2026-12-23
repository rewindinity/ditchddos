// Runs against a real server: `DITCHDDOS_TEST_POSTGRES_URL=postgres://... cargo test --test
// panel_postgres -- --ignored`. Every test works in its own schema, which it then drops.

use bytes::Bytes;
use ditchddos_l7::cluster::ClusterManager;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, TelemetryConfig, TelemetryMode, WafAction};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::telemetry::{
    Counters, LogRecord, OverallRow, PostgresTelemetryStore, TelemetryStore,
};
use ditchddos_l7::{OperatingMode, PanelContext, PanelServer};
use http::header::{COOKIE, HOST, SET_COOKIE};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio_postgres::Client;

mod common;
use common::connect;

static NEXT_SCHEMA: AtomicU64 = AtomicU64::new(0);

struct Rig {
    _tmp: TempDir,
    server: PanelServer,
    addr: SocketAddr,
    url: String,
    schema: String,
    admin: Client,
    cookie: String,
}

async fn call(
    addr: SocketAddr,
    method: Method,
    path: &str,
    cookie: &str,
    body: Vec<u8>,
) -> (StatusCode, Option<String>, Bytes) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection);

    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, "panel")
        .header("x-ditch-panel", "1")
        .header(COOKIE, cookie)
        .body(Full::new(Bytes::from(body)))
        .expect("request");
    let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
    let cookie = parts
        .headers
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::to_string);
    (
        parts.status,
        cookie,
        body.collect().await.expect("body").to_bytes(),
    )
}

impl Rig {
    async fn start() -> Self {
        let server_url =
            std::env::var("DITCHDDOS_TEST_POSTGRES_URL").expect("set DITCHDDOS_TEST_POSTGRES_URL");
        let schema = format!(
            "panel_test_{}_{}",
            std::process::id(),
            NEXT_SCHEMA.fetch_add(1, Ordering::SeqCst)
        );
        let admin = connect(&server_url).await;
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .expect("schema");
        let url = format!("{server_url}?options=-csearch_path%3D{schema}");

        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        let mut config = DitchConfig {
            telemetry: TelemetryConfig {
                mode: TelemetryMode::Full,
                postgres_url: Some(url.clone()),
                ..TelemetryConfig::default()
            },
            ..DitchConfig::default()
        };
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
            manual_bans: ditchddos_l7::bans::ManualBans::in_memory(),
            certificates: Default::default(),
            feeds: None,
            under_attack: Default::default(),
        })
        .await
        .expect("panel");
        let addr = server.local_addr();

        let password =
            fs::read_to_string(tmp.path().join("panel-initial-password")).expect("password");
        let login = json!({ "username": "admin", "password": password.trim() })
            .to_string()
            .into_bytes();
        let (status, cookie, _) = call(addr, Method::POST, "/api/login", "", login).await;
        assert_eq!(status, StatusCode::OK);

        Self {
            _tmp: tmp,
            server,
            addr,
            url,
            schema,
            admin,
            cookie: cookie.expect("session cookie"),
        }
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let (status, _, body) = call(self.addr, Method::GET, path, &self.cookie, Vec::new()).await;
        (status, serde_json::from_slice(&body).expect("json"))
    }

    async fn logs(&self, query: &str) -> Vec<Value> {
        let (status, body) = self.get(&format!("/api/logs?{query}")).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        body["rows"].as_array().expect("rows").clone()
    }

    async fn finish(self) {
        self.server.shutdown().await;
        self.admin
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.schema))
            .await
            .expect("drop schema");
    }

    fn store(&self) -> PostgresTelemetryStore {
        PostgresTelemetryStore::open(&self.url, "edge-1").expect("store")
    }
}

fn record(
    ip: &str,
    path: &str,
    country: Option<&str>,
    action: WafAction,
    rule: Option<&str>,
) -> LogRecord {
    LogRecord {
        timestamp: SystemTime::now(),
        domain: "a.example.com".to_string(),
        client_ip: ip.parse().expect("ip"),
        proxy_ip: None,
        country_code: country.map(str::to_string),
        asn: country.map(|_| "AS3333".to_string()),
        method: "GET".to_string(),
        url_path: path.to_string(),
        user_agent: Some("agent".to_string()),
        ja4_hash: None,
        action_taken: action,
        matched_rule_id: rule.map(str::to_string),
        status_code: 200,
        key_exchange: None,
    }
}

fn encoded(raw: &str) -> String {
    utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string()
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn the_overview_reads_totals_and_rates_from_what_telemetry_stored() {
    let rig = Rig::start().await;
    let now = SystemTime::now();
    let row = |domain: &str, age: u64, counters: Counters| OverallRow {
        domain: domain.to_string(),
        window_start: now - Duration::from_secs(age + 10),
        window_end: now - Duration::from_secs(age),
        counters,
    };
    let mut store = rig.store();
    store
        .save_overall(&[
            row(
                "a.example.com",
                30,
                Counters {
                    total_requests: 100,
                    pass_count: 70,
                    drop_count: 10,
                    fulldrop_count: 5,
                    challenge_count: 15,
                    bytes_transferred: 4096,
                    tls_requests: 80,
                    pq_requests: 60,
                },
            ),
            row(
                "b.example.com",
                30,
                Counters {
                    total_requests: 10,
                    pass_count: 10,
                    ..Counters::default()
                },
            ),
            row(
                "a.example.com",
                5 * 3600,
                Counters {
                    total_requests: 1000,
                    pass_count: 1000,
                    ..Counters::default()
                },
            ),
        ])
        .await
        .expect("seed");

    let (status, day) = rig.get("/api/overview?hours=24").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(day["telemetry"]["store"]["state"], "connected");
    assert_eq!(day["summary"]["total"], 1110);
    assert_eq!(day["summary"]["pass"], 1080);

    let (_, hour) = rig.get("/api/overview?hours=1").await;
    assert_eq!(hour["summary"]["total"], 110);
    assert_eq!(hour["summary"]["drop"], 10);
    assert_eq!(hour["summary"]["fulldrop"], 5);
    assert_eq!(hour["summary"]["challenge"], 15);
    assert_eq!(hour["summary"]["bytes"], 4096);

    let series = hour["series"].as_array().expect("series");
    let allowed: f64 = series
        .iter()
        .map(|point| point["allowed"].as_f64().expect("rate"))
        .sum();
    let blocked: f64 = series
        .iter()
        .map(|point| point["blocked"].as_f64().expect("rate"))
        .sum();
    assert!((allowed - 8.0).abs() < 1e-9, "{allowed}");
    assert!((blocked - 3.0).abs() < 1e-9, "{blocked}");
    rig.finish().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn a_database_that_never_received_telemetry_reads_as_empty() {
    let rig = Rig::start().await;

    let (status, overview) = rig.get("/api/overview").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview["summary"]["total"], 0);
    assert!(rig.logs("").await.is_empty());
    rig.finish().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn each_log_filter_narrows_the_results() {
    let rig = Rig::start().await;
    rig.store()
        .save_logs(&[
            record(
                "192.0.2.1",
                "/index.html",
                Some("PL"),
                WafAction::Pass,
                None,
            ),
            record(
                "192.0.2.2",
                "/Admin/users",
                Some("DE"),
                WafAction::Drop,
                Some("ip-blacklist"),
            ),
            record(
                "198.51.100.3",
                "/admin",
                None,
                WafAction::FullDrop,
                Some("bot:scanner"),
            ),
            record(
                "2001:db8::9",
                "/ipv6",
                None,
                WafAction::Challenge,
                Some("geoip:CN"),
            ),
        ])
        .await
        .expect("seed");

    for (query, expected) in [
        ("", 4),
        ("domain=a.example.com", 4),
        ("domain=other.example.com", 0),
        ("ip=192.0.2.1", 1),
        ("ip=192.0.2.0%2F24", 2),
        ("ip=2001%3Adb8%3A%3A%2F32", 1),
        ("path=admin", 2),
        ("path=ADMIN", 2),
        ("country=pl", 1),
        ("action=full-drop", 1),
        ("action=pass", 1),
        ("rule=bot%3Ascanner", 1),
        ("path=admin&action=drop", 1),
        ("path=admin&country=PL", 0),
        ("asn=AS3333", 2),
        ("asn=3333", 2),
        ("asn=as64500", 0),
        ("asn=AS3333&country=DE", 1),
    ] {
        assert_eq!(rig.logs(query).await.len(), expected, "{query}");
    }
    let named = rig.logs("country=DE").await;
    assert_eq!(named[0]["asn"], "AS3333");
    rig.finish().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn long_ranges_read_hourly_totals_with_the_post_quantum_share_and_the_range_before() {
    let rig = Rig::start().await;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let hour = now - now % 3600;
    let row = |domain: &str, start: u64, total: u64, tls: u64, pq: u64| OverallRow {
        domain: domain.to_string(),
        window_start: SystemTime::UNIX_EPOCH + Duration::from_secs(start),
        window_end: SystemTime::UNIX_EPOCH + Duration::from_secs(start + 10),
        counters: Counters {
            total_requests: total,
            pass_count: total,
            tls_requests: tls,
            pq_requests: pq,
            ..Counters::default()
        },
    };
    let mut store = rig.store();
    store
        .save_overall(&[
            // Hour-aligned, as the oldest hour counts only when it is whole.
            row("a.example.com", hour - 10 * 24 * 3600, 40, 40, 0),
            row("a.example.com", hour - 3 * 24 * 3600, 50, 50, 10),
            row("b.example.com", hour - 3 * 24 * 3600 + 600, 20, 0, 0),
            row("a.example.com", now - 60, 100, 80, 60),
        ])
        .await
        .expect("seed");
    store.maintain().await.expect("roll up");

    let (status, week) = rig.get("/api/analytics?hours=168").await;
    assert_eq!(status, StatusCode::OK, "{week}");
    let analytics = &week["analytics"];
    assert_eq!(analytics["source"], "hourly");
    assert_eq!(analytics["bucket_secs"], 3600);
    assert_eq!(analytics["summary"]["total"], 170);
    assert_eq!(analytics["summary"]["tls"], 130);
    assert_eq!(analytics["summary"]["pq"], 70);
    assert_eq!(analytics["previous"]["total"], 40);
    let domains: Vec<(&str, i64)> = analytics["domains"]
        .as_array()
        .expect("domains")
        .iter()
        .map(|row| {
            (
                row["domain"].as_str().expect("name"),
                row["total"].as_i64().expect("total"),
            )
        })
        .collect();
    assert_eq!(domains, [("a.example.com", 150), ("b.example.com", 20)]);
    assert_eq!(analytics["nodes"][0]["node_id"], "edge-1");
    assert_eq!(analytics["nodes"][0]["pq"], 70);

    let (_, overview) = rig
        .get("/api/overview?hours=168&domain=a.example.com")
        .await;
    assert_eq!(overview["source"], "hourly");
    assert_eq!(overview["summary"]["total"], 150);
    assert_eq!(overview["summary"]["pq"], 70);

    let (_, day) = rig.get("/api/analytics?hours=24").await;
    assert_eq!(day["analytics"]["source"], "windows");
    assert_eq!(day["analytics"]["summary"]["total"], 100);
    assert_eq!(day["analytics"]["summary"]["pq"], 60);
    rig.finish().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn analytics_lists_the_top_of_every_column_from_one_scan() {
    let rig = Rig::start().await;
    let mut rows = vec![
        record("192.0.2.1", "/a", Some("PL"), WafAction::Pass, None),
        record(
            "192.0.2.2",
            "/b",
            Some("DE"),
            WafAction::Drop,
            Some("bot:scanner"),
        ),
        record(
            "192.0.2.2",
            "/b",
            Some("DE"),
            WafAction::Drop,
            Some("bot:scanner"),
        ),
        record(
            "192.0.2.3",
            "/c",
            None,
            WafAction::Challenge,
            Some("geoip:CN"),
        ),
    ];
    for n in 0..12 {
        rows.push(record(
            &format!("198.51.100.{n}"),
            "/a",
            Some("PL"),
            WafAction::Pass,
            None,
        ));
    }
    rows[0].key_exchange = Some("x25519mlkem768");
    rows[1].key_exchange = Some("x25519");
    rig.store().save_logs(&rows).await.expect("seed");

    let (status, body) = rig.get("/api/analytics?hours=1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let top = &body["analytics"]["top"];
    let keys = |list: &str| -> Vec<(String, i64, i64)> {
        top[list]
            .as_array()
            .unwrap_or_else(|| panic!("{list}: {top}"))
            .iter()
            .map(|entry| {
                (
                    entry["key"].as_str().expect("key").to_string(),
                    entry["count"].as_i64().expect("count"),
                    entry["stopped"].as_i64().expect("stopped"),
                )
            })
            .collect()
    };
    assert_eq!(
        keys("countries"),
        vec![("DE".to_string(), 2, 2), ("PL".to_string(), 13, 0)]
    );
    assert_eq!(
        body["analytics"]["unlocated"],
        json!({ "count": 1, "stopped": 1 })
    );
    assert_eq!(keys("clients")[0], ("192.0.2.2".to_string(), 2, 2));
    assert_eq!(keys("clients").len(), 10);
    assert_eq!(keys("paths")[0], ("/b".to_string(), 2, 2));
    assert_eq!(keys("rules").len(), 2);
    assert_eq!(keys("statuses"), vec![("200".to_string(), 16, 3)]);
    assert_eq!(keys("actions").len(), 3);
    assert_eq!(keys("asns"), vec![("AS3333".to_string(), 15, 2)]);
    assert_eq!(
        keys("key_exchanges"),
        vec![
            ("x25519".to_string(), 1, 1),
            ("x25519mlkem768".to_string(), 1, 0)
        ]
    );

    let built: i64 = rig
        .admin
        .query_one(
            "SELECT count(*) FROM pg_index WHERE indisvalid AND indexrelid IN
             (to_regclass($1 || '.stats_full_logs_domain_id_idx'),
              to_regclass($1 || '.stats_full_logs_client_ip_idx'))",
            &[&rig.schema],
        )
        .await
        .expect("indexes")
        .get(0);
    assert_eq!(
        built, 2,
        "a small log table gets its search indexes at once"
    );
    rig.finish().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn filters_cannot_change_the_query() {
    let rig = Rig::start().await;
    rig.store()
        .save_logs(&[record(
            "192.0.2.1",
            "/index.html",
            None,
            WafAction::Pass,
            None,
        )])
        .await
        .expect("seed");

    for attempt in [
        "' OR '1'='1",
        "'; DROP TABLE stats_full_logs; --",
        "%",
        "_",
        "\\",
    ] {
        let value = encoded(attempt);
        for key in ["domain", "path", "country", "action", "rule"] {
            assert!(
                rig.logs(&format!("{key}={value}")).await.is_empty(),
                "{key}={attempt}"
            );
        }
    }

    assert_eq!(rig.logs("").await.len(), 1, "the table is still there");
    rig.finish().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn logs_page_backwards_from_the_newest() {
    let rig = Rig::start().await;
    let rows: Vec<LogRecord> = (0..5)
        .map(|index| {
            record(
                "192.0.2.1",
                &format!("/{index}"),
                None,
                WafAction::Pass,
                None,
            )
        })
        .collect();
    rig.store().save_logs(&rows).await.expect("seed");

    let first = rig.logs("limit=2").await;
    let paths: Vec<_> = first
        .iter()
        .map(|row| row["url_path"].as_str().expect("path"))
        .collect();
    assert_eq!(paths, ["/4", "/3"]);

    let before = first[1]["id"].as_i64().expect("id");
    let second = rig.logs(&format!("limit=2&before={before}")).await;
    let paths: Vec<_> = second
        .iter()
        .map(|row| row["url_path"].as_str().expect("path"))
        .collect();
    assert_eq!(paths, ["/2", "/1"]);
    rig.finish().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn stopped_logs_leave_out_what_passed() {
    let rig = Rig::start().await;
    let rows: Vec<LogRecord> = [
        WafAction::Pass,
        WafAction::Drop,
        WafAction::Pass,
        WafAction::FullDrop,
        WafAction::Challenge,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, action)| record("192.0.2.1", &format!("/{index}"), None, action, None))
    .collect();
    rig.store().save_logs(&rows).await.expect("seed");

    let found = rig.logs("action=stopped&hours=1").await;
    let paths: Vec<_> = found
        .iter()
        .map(|row| row["url_path"].as_str().expect("path"))
        .collect();
    assert_eq!(paths, ["/4", "/3", "/1"]);
    rig.finish().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn a_huge_page_size_is_capped() {
    let rig = Rig::start().await;
    let rows: Vec<LogRecord> = (0..250)
        .map(|index| {
            record(
                "192.0.2.1",
                &format!("/{index}"),
                None,
                WafAction::Pass,
                None,
            )
        })
        .collect();
    rig.store().save_logs(&rows).await.expect("seed");

    assert_eq!(rig.logs("limit=100000").await.len(), 200);
    rig.finish().await;
}
