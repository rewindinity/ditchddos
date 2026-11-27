//! The exporter is process-wide, so one test drives every sink in turn.

use bytes::Bytes;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, ExportEventKind, ExportSeverity};
use ditchddos_l7::export::{ExportService, counters, emit};
use ditchddos_l7::layout::DirectoryLayout;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Map, Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket};

type Log = Arc<Mutex<Vec<(String, Value)>>>;

/// Records path and JSON body; answers after `delay`.
async fn http_receiver(delay: Duration) -> (SocketAddr, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        let path = req.uri().path().to_string();
                        let body = req.into_body().collect().await.expect("body").to_bytes();
                        tokio::time::sleep(delay).await;
                        seen.lock()
                            .expect("log")
                            .push((path, serde_json::from_slice(&body).unwrap_or(Value::Null)));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"{}"))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, log)
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn fields(status: u16) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert("status".into(), Value::from(status));
    fields
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_sink_receives_events_and_a_slow_one_never_blocks() {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let (loki, loki_log) = http_receiver(Duration::ZERO).await;
    let (otlp, otlp_log) = http_receiver(Duration::ZERO).await;
    let (slow, _) = http_receiver(Duration::from_secs(5)).await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("udp");
    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("tcp");
    let tcp_addr = tcp.local_addr().expect("addr");

    let mut config: DitchConfig = serde_json::from_value(json!({
        "node_id": "edge-pl",
        "allow_private_outbound": true,
        "event_export": { "sinks": [
            { "name": "loki", "target": { "type": "loki", "url": format!("http://{loki}"), "labels": { "env": "test" } } },
            { "name": "otlp", "target": { "type": "otlp", "url": format!("http://{otlp}") } },
            { "name": "file", "target": { "type": "file", "path": "logs/events.jsonl" }, "events": ["ban", "incident"] },
            { "name": "udp", "target": { "type": "syslog", "address": udp.local_addr().unwrap().to_string() } },
            { "name": "tcp", "target": { "type": "syslog", "address": tcp_addr.to_string(), "transport": "tcp" }, "min_severity": "warning" },
            { "name": "slow", "target": { "type": "loki", "url": format!("http://{slow}") }, "queue": 4 },
        ] },
    }))
    .expect("config");
    config.listeners.panel_bind = "127.0.0.1:0".into();
    ditchddos_l7::config_check::validate_config(&config).expect("valid");
    ditchddos_l7::net::apply(&config);
    ConfigEngine::write_file(layout.config_file(), &config).expect("write");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("engine");
    let service = ExportService::start(engine, layout.clone());
    eventually("the sinks to start", || counters().len() == 6).await;

    let started = Instant::now();
    for index in 0..2_000u16 {
        emit(
            ExportEventKind::Ban,
            if index == 0 {
                ExportSeverity::Warning
            } else {
                ExportSeverity::Notice
            },
            Some("shop.example"),
            format!("ban {index}"),
            fields(index),
        );
    }
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "emitting must not wait on a sink: {:?}",
        started.elapsed()
    );

    eventually("Loki to receive", || {
        loki_log.lock().expect("log").iter().any(|(path, body)| {
            path == "/loki/api/v1/push" && body["streams"][0]["stream"]["env"] == "test"
        })
    })
    .await;
    eventually("OTLP to receive", || {
        otlp_log.lock().expect("log").iter().any(|(path, body)| {
            path == "/v1/logs"
                && body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"]["stringValue"]
                    .as_str()
                    .is_some_and(|text| text.starts_with("ban "))
        })
    })
    .await;

    let mut datagram = [0u8; 8192];
    let (size, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut datagram))
        .await
        .expect("a datagram")
        .expect("udp");
    let line = String::from_utf8_lossy(&datagram[..size]).into_owned();
    assert!(
        line.starts_with("<132>1 ") && line.contains(" edge-pl ditchddos "),
        "{line}"
    );

    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), tcp.accept())
        .await
        .expect("a connection")
        .expect("tcp");
    let mut framed = vec![0u8; 4096];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut framed))
        .await
        .expect("bytes")
        .expect("read");
    let text = String::from_utf8_lossy(&framed[..read]).into_owned();
    let (length, rest) = text.split_once(' ').expect("octet count");
    assert!(rest.starts_with("<132>1 "), "{text}");
    assert!(length.parse::<usize>().expect("length") >= 20);
    assert!(
        !text.contains("ban 1\""),
        "only warnings reach this sink: {text}"
    );

    let file = tmp.path().join("logs/events.jsonl");
    eventually("the file sink", || {
        std::fs::read_to_string(&file).is_ok_and(|text| text.lines().count() == 2_000)
    })
    .await;
    let first: Value = serde_json::from_str(
        std::fs::read_to_string(&file)
            .expect("file")
            .lines()
            .next()
            .expect("line"),
    )
    .expect("json");
    assert_eq!(first["kind"], "ban");
    assert_eq!(first["node"], "edge-pl");
    assert_eq!(first["domain"], "shop.example");

    let slow_counts = counters()
        .into_iter()
        .find(|(name, _, _)| name == "slow")
        .expect("slow sink");
    assert!(
        slow_counts.2 > 1_900,
        "the slow sink drops what it cannot hold: {slow_counts:?}"
    );
    service.shutdown().await;
}
