// Runs against a real server: `DITCHDDOS_TEST_POSTGRES_URL=postgres://... cargo test --test
// telemetry_postgres -- --ignored`. Every test works in its own schema, which it then drops.

use bytes::Bytes;
use ditchddos_l7::config::{
    ChallengeConfig, ConfigEngine, CorsConfig, DitchConfig, DomainConfig, DomainLimits, DomainMode,
    DomainWafConfig, ErrorPageConfig, HeadersConfig, OptimizationConfig, ProtocolConfig,
    TelemetryConfig, TelemetryMode, TlsCertConfig, UptimeMonitorConfig, WafAction,
};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::telemetry::{
    Counters, LogRecord, OverallRow, PostgresTelemetryStore, RetentionCutoffs, Telemetry,
    TelemetryStore,
};
use ditchddos_l7::waf::WafEngine;
use http::header::{HOST, USER_AGENT};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio_postgres::Client;

mod common;
use common::{connect, eventually};

const NEEDS_POSTGRES: &str = "set DITCHDDOS_TEST_POSTGRES_URL";
const HOST_NAME: &str = "protected.example.com";
const PAGE: &str = "<html>backend page</html>";
const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0";

static NEXT_SCHEMA: AtomicU64 = AtomicU64::new(0);

fn server_url() -> String {
    std::env::var("DITCHDDOS_TEST_POSTGRES_URL").expect(NEEDS_POSTGRES)
}

fn with_search_path(url: &str, schema: &str) -> String {
    let separator = if url.contains('?') { '&' } else { '?' };
    format!("{url}{separator}options=-csearch_path%3D{schema}&application_name={schema}")
}

struct Database {
    url: String,
    schema: String,
    client: Client,
}

impl Database {
    async fn new() -> Self {
        let schema = format!(
            "telemetry_test_{}_{}",
            std::process::id(),
            NEXT_SCHEMA.fetch_add(1, Ordering::SeqCst)
        );
        let admin = connect(&server_url()).await;
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .expect("create schema");

        let url = with_search_path(&server_url(), &schema);
        let client = connect(&url).await;
        Self {
            url,
            schema,
            client,
        }
    }

    fn store(&self, node_id: &str) -> PostgresTelemetryStore {
        PostgresTelemetryStore::open(&self.url, node_id).expect("open store")
    }

    async fn count(&self, table: &str) -> i64 {
        self.client
            .query_one(&format!("SELECT count(*) FROM {table}"), &[])
            .await
            .expect("count")
            .get(0)
    }

    /// `None` until the edge has created the table.
    async fn try_count(&self, table: &str) -> Option<i64> {
        let sql = format!("SELECT count(*) FROM {table}");
        self.client
            .query_one(&sql, &[])
            .await
            .ok()
            .map(|row| row.get(0))
    }

    async fn drop_schema(self) {
        self.client
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.schema))
            .await
            .expect("drop schema");
    }
}

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

const fn counters(total_requests: u64) -> Counters {
    Counters {
        total_requests,
        pass_count: 1,
        drop_count: 2,
        fulldrop_count: 3,
        challenge_count: 4,
        bytes_transferred: 5_000_000_000,
        tls_requests: 6,
        pq_requests: 5,
    }
}

fn overall(domain: &str, start: u64, end: u64, total_requests: u64) -> OverallRow {
    OverallRow {
        domain: domain.to_string(),
        window_start: at(start),
        window_end: at(end),
        counters: counters(total_requests),
    }
}

fn log(timestamp: SystemTime, client_ip: &str) -> LogRecord {
    LogRecord {
        timestamp,
        domain: HOST_NAME.to_string(),
        client_ip: client_ip.parse().expect("ip"),
        proxy_ip: None,
        country_code: Some("PL".to_string()),
        asn: Some("AS3333".to_string()),
        method: "GET".to_string(),
        url_path: "/index.html".to_string(),
        user_agent: Some(BROWSER.to_string()),
        ja4_hash: Some("t13d1516h2_8daaf6152771_e5627efa2ab1".to_string()),
        action_taken: WafAction::FullDrop,
        matched_rule_id: Some("malicious:spamhaus".to_string()),
        status_code: 403,
        key_exchange: Some("x25519mlkem768"),
    }
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn the_schema_can_be_created_by_any_number_of_connections() {
    let database = Database::new().await;

    for node in ["a", "b", "c"] {
        let mut store = database.store(node);
        store
            .save_overall(&[overall(HOST_NAME, 0, 10, 1)])
            .await
            .expect("save");
    }

    assert_eq!(database.count("stats_overall").await, 3);
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn overall_rows_keep_every_column() {
    let database = Database::new().await;
    let mut store = database.store("edge-1");

    store
        .save_overall(&[overall(HOST_NAME, 100, 110, 10)])
        .await
        .expect("save");

    let row = database
        .client
        .query_one(
            "SELECT node_id, domain, window_start, window_end, total_requests, pass_count, \
             drop_count, fulldrop_count, challenge_count, bytes_transferred FROM stats_overall",
            &[],
        )
        .await
        .expect("row");
    assert_eq!(row.get::<_, &str>(0), "edge-1");
    assert_eq!(row.get::<_, &str>(1), HOST_NAME);
    assert_eq!(row.get::<_, SystemTime>(2), at(100));
    assert_eq!(row.get::<_, SystemTime>(3), at(110));
    assert_eq!(row.get::<_, i64>(4), 10);
    assert_eq!(row.get::<_, i64>(5), 1);
    assert_eq!(row.get::<_, i64>(6), 2);
    assert_eq!(row.get::<_, i64>(7), 3);
    assert_eq!(row.get::<_, i64>(8), 4);
    assert_eq!(row.get::<_, i64>(9), 5_000_000_000);
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn retrying_a_window_replaces_its_row_instead_of_counting_it_twice() {
    let database = Database::new().await;
    let mut store = database.store("edge-1");

    store
        .save_overall(&[overall(HOST_NAME, 100, 110, 10)])
        .await
        .expect("first attempt");
    store
        .save_overall(&[overall(HOST_NAME, 100, 120, 25)])
        .await
        .expect("retry with more counted");

    let row = database
        .client
        .query_one("SELECT window_end, total_requests FROM stats_overall", &[])
        .await
        .expect("single row");
    assert_eq!(row.get::<_, SystemTime>(0), at(120));
    assert_eq!(row.get::<_, i64>(1), 25);
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn nodes_do_not_overwrite_each_other() {
    let database = Database::new().await;
    let rows = [overall(HOST_NAME, 100, 110, 10)];

    database
        .store("edge-1")
        .save_overall(&rows)
        .await
        .expect("1");
    database
        .store("edge-2")
        .save_overall(&rows)
        .await
        .expect("2");

    assert_eq!(database.count("stats_overall").await, 2);
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn logs_are_copied_with_every_column_type() {
    let database = Database::new().await;
    let mut store = database.store("edge-1");
    let timestamp = at(1_700_000_000);

    let sparse = LogRecord {
        country_code: None,
        asn: None,
        user_agent: None,
        ja4_hash: None,
        matched_rule_id: None,
        action_taken: WafAction::Pass,
        status_code: 200,
        ..log(timestamp, "2001:db8::1")
    };
    let hostile = LogRecord {
        url_path: "/\u{17c}\u{f3}\u{142}\u{107}'; DROP TABLE stats_full_logs; --".to_string(),
        user_agent: Some("agent \u{fffd} \"quoted\"\ttabbed".to_string()),
        status_code: 499,
        proxy_ip: Some("10.0.0.2".parse().expect("ip")),
        ..log(timestamp, "192.0.2.1")
    };
    store
        .save_logs(&[log(timestamp, "203.0.113.9"), sparse, hostile.clone()])
        .await
        .expect("copy");

    let rows = database
        .client
        .query(
            "SELECT \"timestamp\", node_id, domain, client_ip, country_code, method, url_path, \
             user_agent, ja4_hash, action_taken, matched_rule_id, status_code, proxy_ip, asn \
             FROM stats_full_logs ORDER BY id",
            &[],
        )
        .await
        .expect("rows");
    assert_eq!(rows.len(), 3);

    assert_eq!(rows[0].get::<_, SystemTime>(0), timestamp);
    assert_eq!(rows[0].get::<_, &str>(1), "edge-1");
    assert_eq!(rows[0].get::<_, &str>(2), HOST_NAME);
    assert_eq!(
        rows[0].get::<_, IpAddr>(3),
        "203.0.113.9".parse::<IpAddr>().expect("ip")
    );
    assert_eq!(rows[0].get::<_, Option<&str>>(4), Some("PL"));
    assert_eq!(rows[0].get::<_, &str>(5), "GET");
    assert_eq!(rows[0].get::<_, &str>(6), "/index.html");
    assert_eq!(rows[0].get::<_, Option<&str>>(7), Some(BROWSER));
    assert_eq!(
        rows[0].get::<_, Option<&str>>(8),
        Some("t13d1516h2_8daaf6152771_e5627efa2ab1")
    );
    assert_eq!(rows[0].get::<_, &str>(9), "full-drop");
    assert_eq!(
        rows[0].get::<_, Option<&str>>(10),
        Some("malicious:spamhaus")
    );
    assert_eq!(rows[0].get::<_, i16>(11), 403);

    assert_eq!(
        rows[1].get::<_, IpAddr>(3),
        "2001:db8::1".parse::<IpAddr>().expect("ip")
    );
    for nullable in [4, 7, 8, 10] {
        assert_eq!(rows[1].get::<_, Option<&str>>(nullable), None);
    }
    assert_eq!(rows[1].get::<_, &str>(9), "pass");

    assert_eq!(rows[2].get::<_, &str>(6), hostile.url_path);
    assert_eq!(
        rows[2].get::<_, Option<&str>>(7),
        hostile.user_agent.as_deref()
    );
    assert_eq!(rows[2].get::<_, i16>(11), 499);
    assert_eq!(rows[0].get::<_, Option<IpAddr>>(12), None);
    assert_eq!(rows[2].get::<_, Option<IpAddr>>(12), hostile.proxy_ip);
    assert_eq!(rows[0].get::<_, Option<&str>>(13), Some("AS3333"));
    assert_eq!(rows[1].get::<_, Option<&str>>(13), None);
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn a_log_table_from_before_the_asn_column_gains_it() {
    let database = Database::new().await;
    database
        .client
        .batch_execute(
            "CREATE TABLE stats_full_logs (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                \"timestamp\" TIMESTAMPTZ NOT NULL, node_id TEXT NOT NULL, domain TEXT NOT NULL,
                client_ip INET NOT NULL, country_code TEXT, method TEXT NOT NULL,
                url_path TEXT NOT NULL, user_agent TEXT, ja4_hash TEXT,
                action_taken TEXT NOT NULL, matched_rule_id TEXT, status_code SMALLINT NOT NULL
            );
            INSERT INTO stats_full_logs (\"timestamp\", node_id, domain, client_ip, method,
                url_path, action_taken, status_code)
            VALUES (to_timestamp(100), 'n', 'd', '192.0.2.1', 'GET', '/', 'pass', 200);",
        )
        .await
        .expect("old table");
    let mut store = database.store("edge-1");
    store
        .save_logs(&[log(at(200), "192.0.2.2")])
        .await
        .expect("copy into the old table");
    let rows = database
        .client
        .query("SELECT asn FROM stats_full_logs ORDER BY id", &[])
        .await
        .expect("rows");
    let asns: Vec<Option<&str>> = rows.iter().map(|row| row.get(0)).collect();
    assert_eq!(asns, [None, Some("AS3333")]);
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn a_totals_table_from_before_the_encryption_columns_gains_them() {
    let database = Database::new().await;
    database
        .client
        .batch_execute(
            "CREATE TABLE stats_overall (
                node_id TEXT NOT NULL, domain TEXT NOT NULL,
                window_start TIMESTAMPTZ NOT NULL, window_end TIMESTAMPTZ NOT NULL,
                total_requests BIGINT NOT NULL, pass_count BIGINT NOT NULL,
                drop_count BIGINT NOT NULL, fulldrop_count BIGINT NOT NULL,
                challenge_count BIGINT NOT NULL, bytes_transferred BIGINT NOT NULL,
                PRIMARY KEY (node_id, domain, window_start)
            );
            INSERT INTO stats_overall VALUES ('old', 'd', to_timestamp(0), to_timestamp(10),
                1, 1, 0, 0, 0, 0);",
        )
        .await
        .expect("old table");
    let mut store = database.store("edge-1");
    store
        .save_overall(&[overall(HOST_NAME, 100, 110, 10)])
        .await
        .expect("upsert into the old table");
    let rows = database
        .client
        .query(
            "SELECT tls_requests, pq_requests FROM stats_overall ORDER BY window_start",
            &[],
        )
        .await
        .expect("rows");
    let values: Vec<(i64, i64)> = rows.iter().map(|row| (row.get(0), row.get(1))).collect();
    assert_eq!(values, [(0, 0), (6, 5)]);
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn hourly_totals_sum_whole_hours_once_and_take_rows_saved_later() {
    let database = Database::new().await;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    // Two whole hours ago and the hour after it, both finished.
    let first = now - now % 3600 - 2 * 3600;
    let second = first + 3600;
    let mut edge_1 = database.store("edge-1");
    let mut edge_2 = database.store("edge-2");
    edge_1
        .save_overall(&[
            overall(HOST_NAME, first, first + 10, 10),
            overall(HOST_NAME, first + 600, first + 610, 20),
            overall(HOST_NAME, second + 10, second + 20, 40),
        ])
        .await
        .expect("edge-1 rows");
    edge_2
        .save_overall(&[overall(HOST_NAME, first + 30, first + 40, 7)])
        .await
        .expect("edge-2 rows");

    let hourly = || async {
        let rows = database
            .client
            .query(
                "SELECT node_id, extract(epoch FROM hour)::BIGINT, total_requests, pq_requests
                 FROM stats_hourly ORDER BY 1, 2",
                &[],
            )
            .await
            .expect("hourly rows");
        rows.iter()
            .map(|row| {
                let node: String = row.get(0);
                let hour: i64 = row.get(1);
                let total: i64 = row.get(2);
                let pq: i64 = row.get(3);
                (node, u64::try_from(hour).expect("hour"), total, pq)
            })
            .collect::<Vec<_>>()
    };

    let expected = vec![
        ("edge-1".to_string(), first, 30, 10),
        ("edge-1".to_string(), second, 40, 5),
        ("edge-2".to_string(), first, 7, 5),
    ];
    // The advisory lock is one per database, so a test with a schema of its own may hold it.
    for _ in 0..100 {
        assert!(!edge_1.maintain().await.expect("roll up"));
        if hourly().await == expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(hourly().await, expected);

    // Another node's run adds nothing more: the watermark is shared.
    assert!(!edge_2.maintain().await.expect("second run"));
    assert_eq!(hourly().await, expected);

    // A row that arrives late for a finished hour, as after an outage, is summed into it.
    edge_2
        .save_overall(&[OverallRow {
            domain: HOST_NAME.to_string(),
            window_start: at(second + 100),
            window_end: SystemTime::now(),
            counters: counters(3),
        }])
        .await
        .expect("late row");
    for _ in 0..100 {
        edge_1.maintain().await.expect("third run");
        if hourly().await.len() == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let after = hourly().await;
    assert!(
        after.contains(&("edge-2".to_string(), second, 3, 5)),
        "{after:?}"
    );
    assert_eq!(after.len(), 4);

    edge_1
        .delete_expired(RetentionCutoffs {
            overall_before: None,
            logs_before: None,
            hourly_before: Some(at(second)),
        })
        .await
        .expect("hourly retention");
    let kept = hourly().await;
    assert!(kept.iter().all(|row| row.1 == second), "{kept:?}");
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn logs_live_in_daily_partitions_and_an_older_table_moves_over_in_chunks() {
    let database = Database::new().await;
    let mut store = database.store("edge-1");
    let now = SystemTime::now();
    store
        .save_logs(&[log(now, "192.0.2.1")])
        .await
        .expect("create tables");

    let partitions: Vec<String> = database
        .client
        .query(
            "SELECT c.relname::TEXT FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid \
             WHERE i.inhparent = 'stats_full_logs'::regclass ORDER BY 1",
            &[],
        )
        .await
        .expect("partitions")
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(partitions.len(), 6, "{partitions:?}");
    assert!(partitions.contains(&"stats_full_logs_default".to_string()));
    let in_default = database.count("stats_full_logs_default").await;
    assert_eq!(in_default, 0, "today's row went to today's partition");

    database
        .client
        .batch_execute(
            "CREATE TABLE stats_full_logs_legacy (LIKE stats_full_logs INCLUDING DEFAULTS);
             INSERT INTO stats_full_logs_legacy (id, \"timestamp\", node_id, domain, client_ip,
                 method, url_path, action_taken, status_code)
             SELECT -n, now() - (n % 10) * interval '1 day', 'n', 'd', '192.0.2.9', 'GET', '/',
                 'pass', 200
             FROM generate_series(1, 120000) AS n;
             CREATE INDEX ON stats_full_logs_legacy (\"timestamp\")",
        )
        .await
        .expect("legacy rows");
    let mut passes = 0;
    while store.maintain().await.expect("maintain") {
        passes += 1;
        assert!(passes < 10, "never drained");
    }
    assert_eq!(passes, 2, "50 000 rows a pass");
    assert_eq!(database.count("stats_full_logs").await, 120_001);
    let legacy: Option<String> = database
        .client
        .query_one("SELECT to_regclass('stats_full_logs_legacy')::TEXT", &[])
        .await
        .expect("legacy")
        .get(0);
    assert_eq!(legacy, None, "dropped once empty");
    assert_eq!(
        database.count("stats_full_logs_default").await,
        0,
        "older legacy days got partitions of their own"
    );

    let tomorrow = now + Duration::from_secs(2 * 86_400);
    store
        .delete_expired(RetentionCutoffs {
            overall_before: None,
            logs_before: Some(tomorrow),
            hourly_before: None,
        })
        .await
        .expect("retention");
    let left: i64 = database
        .client
        .query_one(
            "SELECT count(*) FROM pg_inherits WHERE inhparent = 'stats_full_logs'::regclass",
            &[],
        )
        .await
        .expect("partitions")
        .get(0);
    assert!(left < 6, "whole expired days were dropped");

    let trigram = database
        .client
        .query_opt("SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm'", &[])
        .await
        .expect("extension")
        .is_some();
    let indexed = database
        .client
        .query_opt(
            "SELECT 1 FROM pg_class WHERE oid = to_regclass('stats_full_logs_url_path_trgm_idx')",
            &[],
        )
        .await
        .expect("index")
        .is_some();
    assert_eq!(trigram, indexed);
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn retention_deletes_each_table_by_its_own_cutoff() {
    let database = Database::new().await;
    let mut store = database.store("edge-1");
    store
        .save_overall(&[
            overall("old.example", 100, 110, 1),
            overall("new.example", 500, 510, 1),
        ])
        .await
        .expect("overall");
    store
        .save_logs(&[log(at(110), "192.0.2.1"), log(at(510), "192.0.2.2")])
        .await
        .expect("logs");

    let more = store
        .delete_expired(RetentionCutoffs {
            overall_before: Some(at(300)),
            logs_before: None,
            hourly_before: None,
        })
        .await
        .expect("delete overall");
    assert!(!more);
    assert_eq!(database.count("stats_overall").await, 1);
    assert_eq!(database.count("stats_full_logs").await, 2);

    store
        .delete_expired(RetentionCutoffs {
            overall_before: None,
            logs_before: Some(at(300)),
            hourly_before: None,
        })
        .await
        .expect("delete logs");
    assert_eq!(database.count("stats_overall").await, 1);
    assert_eq!(database.count("stats_full_logs").await, 1);

    let kept: String = database
        .client
        .query_one("SELECT domain FROM stats_overall", &[])
        .await
        .expect("row")
        .get(0);
    assert_eq!(kept, "new.example");
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn a_large_backlog_is_deleted_in_bounded_chunks() {
    let database = Database::new().await;
    let mut store = database.store("edge-1");
    store
        .save_logs(&[log(at(1_000), "192.0.2.1")])
        .await
        .expect("create tables");
    database
        .client
        .batch_execute(
            "INSERT INTO stats_full_logs (\"timestamp\", node_id, domain, client_ip, method, \
             url_path, action_taken, status_code) \
             SELECT to_timestamp(100), 'n', 'd', '192.0.2.1', 'GET', '/', 'pass', 200 \
             FROM generate_series(1, 120000)",
        )
        .await
        .expect("seed backlog");

    let cutoffs = RetentionCutoffs {
        overall_before: None,
        logs_before: Some(at(500)),
        hourly_before: None,
    };
    let mut remaining = database.count("stats_full_logs").await;
    assert_eq!(remaining, 120_001);

    assert!(store.delete_expired(cutoffs).await.expect("first chunk"));
    let after_first = database.count("stats_full_logs").await;
    assert!(after_first < remaining, "made progress");
    assert!(after_first > 1, "stopped at the chunk size");
    remaining = after_first;

    let mut passes = 1;
    while store.delete_expired(cutoffs).await.expect("next chunk") {
        passes += 1;
        assert!(passes < 10, "backlog never drained");
    }

    assert!(database.count("stats_full_logs").await < remaining);
    assert_eq!(database.count("stats_full_logs").await, 1, "newer row kept");
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn the_store_reconnects_after_losing_its_connection() {
    let database = Database::new().await;
    let mut store = database.store("edge-1");
    store
        .save_logs(&[log(at(100), "192.0.2.1")])
        .await
        .expect("first write");

    let killed: i64 = database
        .client
        .query_one(
            "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity \
             WHERE pid <> pg_backend_pid() AND application_name = $1",
            &[&database.schema],
        )
        .await
        .expect("terminate")
        .get(0);
    assert_eq!(killed, 1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    store
        .save_logs(&[log(at(200), "192.0.2.2")])
        .await
        .expect("write after the connection died");

    assert_eq!(database.count("stats_full_logs").await, 2);
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn a_failed_batch_leaves_the_store_usable() {
    let database = Database::new().await;
    let mut store = database.store("edge-1");
    store
        .save_logs(&[log(at(100), "192.0.2.1")])
        .await
        .expect("first write");

    let poisoned = LogRecord {
        url_path: "/nul\0byte".to_string(),
        ..log(at(150), "192.0.2.2")
    };
    store
        .save_logs(&[log(at(150), "192.0.2.3"), poisoned])
        .await
        .expect_err("postgres text cannot hold NUL");
    assert_eq!(database.count("stats_full_logs").await, 1, "COPY is atomic");

    store
        .save_logs(&[log(at(200), "192.0.2.4")])
        .await
        .expect("write after a failed batch");

    assert_eq!(database.count("stats_full_logs").await, 2);
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn an_unreachable_server_is_an_error_and_not_a_hang() {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket
        .bind("127.0.0.1:0".parse().expect("addr"))
        .expect("bind");
    let port = socket.local_addr().expect("addr").port();
    let url = format!("postgres://ditch@127.0.0.1:{port}/postgres");
    let mut store = PostgresTelemetryStore::open(&url, "edge-1").expect("open is lazy");

    let outcome = tokio::time::timeout(
        Duration::from_secs(6),
        store.save_overall(&[overall(HOST_NAME, 0, 10, 1)]),
    )
    .await
    .expect("bounded by the connect timeout");

    assert!(outcome.is_err());
}

async fn spawn_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|_: Request<Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                        PAGE.as_bytes(),
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    addr
}

/// Stands in front of Postgres, so that a test can cut the network without stopping the server
/// that the other tests share.
#[derive(Clone)]
struct Tunnel {
    addr: SocketAddr,
    open: Arc<AtomicBool>,
    cut: Arc<tokio::sync::Notify>,
}

impl Tunnel {
    async fn spawn(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tunnel");
        let tunnel = Self {
            addr: listener.local_addr().expect("tunnel addr"),
            open: Arc::new(AtomicBool::new(true)),
            cut: Arc::new(tokio::sync::Notify::new()),
        };

        let state = tunnel.clone();
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                if !state.open.load(Ordering::SeqCst) {
                    continue;
                }
                let cut = Arc::clone(&state.cut);
                tokio::spawn(async move {
                    let Ok(mut outbound) = TcpStream::connect(target).await else {
                        return;
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                        () = cut.notified() => {}
                    }
                });
            }
        });

        tunnel
    }

    fn cut(&self) {
        self.open.store(false, Ordering::SeqCst);
        self.cut.notify_waiters();
    }

    fn restore(&self) {
        self.open.store(true, Ordering::SeqCst);
    }
}

fn postgres_addr(url: &str) -> SocketAddr {
    let config: tokio_postgres::Config = url.parse().expect("url");
    let port = config.get_ports().first().copied().unwrap_or(5432);
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// The same URL with its host and port replaced, whether or not it named a port.
fn through(url: &str, addr: SocketAddr) -> String {
    let (user, rest) = url.split_once('@').expect("a postgres:// URL with a user");
    let tail = rest.find(['/', '?']).map_or("", |at| &rest[at..]);
    format!("{user}@{addr}{tail}")
}

struct Edge {
    _tmp: TempDir,
    server: L7Server,
    telemetry: Telemetry,
}

fn proxied(backend: SocketAddr) -> DomainConfig {
    let mut waf = DomainWafConfig::default();
    waf.rate_limit.enabled = false;
    DomainConfig {
        access: Default::default(),
        domain: HOST_NAME.to_string(),
        mode: DomainMode::proxy(format!("http://{backend}")),
        protocols: ProtocolConfig::default(),
        tls: TlsCertConfig::default(),
        limits: DomainLimits::default(),
        optimization: OptimizationConfig::default(),
        uptime_monitor: UptimeMonitorConfig::default(),
        waf,
        error_pages: ErrorPageConfig::EmptyBody,
        challenge: ChallengeConfig::default(),
        cors: CorsConfig::default(),
        headers: HeadersConfig::default(),
        redirects: Vec::new(),
        waiting_room: Default::default(),
        grpc: Default::default(),
        rule_tests: Vec::new(),
    }
}

async fn start_edge(postgres_url: &str, backend: SocketAddr) -> Edge {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");

    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    engine
        .save_local(DitchConfig {
            node_id: "edge-test".to_string(),
            telemetry: TelemetryConfig {
                mode: TelemetryMode::Full,
                postgres_url: Some(postgres_url.to_string()),
                ..TelemetryConfig::default()
            },
            domains: vec![proxied(backend)],
            ..DitchConfig::default()
        })
        .expect("save config");

    let telemetry = Telemetry::postgres();
    let server = L7Server::builder(engine)
        .waf_engine(WafEngine::new())
        .telemetry(telemetry.clone())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");

    tokio::time::timeout(Duration::from_secs(5), async {
        while !telemetry.is_running() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("pipeline started");

    Edge {
        _tmp: tmp,
        server,
        telemetry,
    }
}

async fn get(edge: &Edge, path: &str) -> StatusCode {
    let stream = TcpStream::connect(edge.server.http_addr())
        .await
        .expect("connect");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection);

    let req = Request::builder()
        .uri(path)
        .header(HOST, HOST_NAME)
        .header(USER_AGENT, BROWSER)
        .body(Empty::<Bytes>::new())
        .expect("request");
    let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
    body.collect().await.expect("body");
    parts.status
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn real_traffic_ends_up_in_both_tables() {
    let database = Database::new().await;
    let backend = spawn_backend().await;
    let edge = start_edge(&database.url, backend).await;

    for index in 0..5 {
        assert_eq!(get(&edge, &format!("/page/{index}")).await, StatusCode::OK);
    }
    edge.server.shutdown().await;

    let row = database
        .client
        .query_one(
            "SELECT node_id, sum(total_requests)::BIGINT, sum(pass_count)::BIGINT, \
             sum(bytes_transferred)::BIGINT FROM stats_overall GROUP BY node_id",
            &[],
        )
        .await
        .expect("overall row");
    assert_eq!(row.get::<_, &str>(0), "edge-test");
    assert_eq!(row.get::<_, i64>(1), 5);
    assert_eq!(row.get::<_, i64>(2), 5);
    assert_eq!(row.get::<_, i64>(3), 5 * PAGE.len() as i64);

    assert_eq!(database.count("stats_full_logs").await, 5);
    let client_ip: IpAddr = database
        .client
        .query_one("SELECT DISTINCT client_ip FROM stats_full_logs", &[])
        .await
        .expect("log row")
        .get(0);
    assert!(client_ip.is_loopback());
    database.drop_schema().await;
}

#[tokio::test]
#[ignore = "needs DITCHDDOS_TEST_POSTGRES_URL"]
async fn a_database_outage_costs_logs_but_neither_requests_nor_counters() {
    let database = Database::new().await;
    let backend = spawn_backend().await;
    let tunnel = Tunnel::spawn(postgres_addr(&server_url())).await;
    let through_tunnel = through(&database.url, tunnel.addr);
    assert_ne!(through_tunnel, database.url);
    let edge = start_edge(&through_tunnel, backend).await;

    assert_eq!(get(&edge, "/before").await, StatusCode::OK);
    eventually("the first log row", async || {
        database.try_count("stats_full_logs").await == Some(1)
    })
    .await;

    tunnel.cut();
    for _ in 0..50 {
        assert_eq!(get(&edge, "/during").await, StatusCode::OK);
    }
    eventually("the logs to be dropped", async || {
        edge.telemetry.lost_events() >= 50
    })
    .await;

    tunnel.restore();
    assert_eq!(get(&edge, "/after").await, StatusCode::OK);
    eventually("the log row after the outage", async || {
        database.try_count("stats_full_logs").await == Some(2)
    })
    .await;
    edge.server.shutdown().await;

    let paths: Vec<String> = database
        .client
        .query("SELECT url_path FROM stats_full_logs ORDER BY id", &[])
        .await
        .expect("logs")
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(paths, ["/before", "/after"]);

    let total: i64 = database
        .client
        .query_one("SELECT sum(total_requests)::BIGINT FROM stats_overall", &[])
        .await
        .expect("total")
        .get(0);
    assert_eq!(total, 52, "the counters missed nothing");
    database.drop_schema().await;
}
