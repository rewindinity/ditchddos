#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const TIMEOUT: Duration = Duration::from_secs(20);
const TOKEN: &str = "metrics-token-for-the-test";
const SITE: &str = "site.example.test";
const DEAD: &str = "dead.example.test";

struct RunningNode {
    child: Child,
    logs: Receiver<String>,
    seen: Vec<String>,
}

impl RunningNode {
    fn spawn(base_dir: &TempDir) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ditchddos"))
            .args(["--waf-only", "--no-xdp", "--base-dir"])
            .arg(base_dir.path())
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ditchddos");

        let stdout = child.stdout.take().expect("piped stdout");
        let (sender, logs) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });

        Self {
            child,
            logs,
            seen: Vec::new(),
        }
    }

    fn wait_for(&mut self, message: &str) -> Value {
        let deadline = Instant::now() + TIMEOUT;
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            let line = self
                .logs
                .recv_timeout(remaining)
                .unwrap_or_else(|err| panic!("no `{message}` log: {err}"));
            let event: Value = serde_json::from_str(&line)
                .unwrap_or_else(|err| panic!("not a JSON log line ({err}): {line}"));
            self.seen.push(line);
            if event["message"]
                .as_str()
                .is_some_and(|m| m.contains(message))
            {
                return event;
            }
        }
        panic!("timed out waiting for `{message}`");
    }
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut stream = stream;
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => return,
                        Ok(_) if line == "\r\n" => break,
                        Ok(_) => {}
                    }
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    addr
}

fn write_config(base_dir: &TempDir, backend: SocketAddr) {
    let domain = |name: &str, backend: String| {
        serde_json::json!({
            "domain": name,
            "mode": { "type": "proxy", "backend_url": backend },
            "protocols": { "http3": false },
            "waf": {
                "anti_bot": { "cli_tools_action": "pass" },
                "path_filter": { "custom_rules": [{
                    "id": "no-admin", "match_type": "exact", "pattern": "/admin", "action": "drop"
                }] },
            },
            "uptime_monitor": { "enabled": false },
        })
    };
    let config = serde_json::json!({
        "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" },
        "metrics": { "bind": "127.0.0.1:0", "bearer_token": TOKEN },
        "logging": { "format": "json" },
        "domains": [
            domain(SITE, format!("http://{backend}")),
            domain(DEAD, "http://127.0.0.1:9".to_string()),
        ],
    });
    fs::write(
        base_dir.path().join("config.json"),
        serde_json::to_vec(&config).expect("serialize config"),
    )
    .expect("write config");
}

fn address(event: &Value, field: &str) -> SocketAddr {
    event[field]
        .as_str()
        .unwrap_or_else(|| panic!("no `{field}` in {event}"))
        .parse()
        .expect("socket address")
}

fn exchange(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.set_read_timeout(Some(TIMEOUT)).expect("timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    response
}

fn get(addr: SocketAddr, host: &str, path: &str) -> String {
    exchange(
        addr,
        &format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
        ),
    )
}

fn scrape(addr: SocketAddr, token: Option<&str>) -> String {
    let auth = token.map_or(String::new(), |token| {
        format!("Authorization: Bearer {token}\r\n")
    });
    exchange(
        addr,
        &format!("GET /metrics HTTP/1.1\r\nHost: metrics\r\n{auth}Connection: close\r\n\r\n"),
    )
}

fn sample(body: &str, series: &str) -> Option<f64> {
    body.lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .and_then(|value| value.parse().ok())
}

#[test]
fn a_node_serves_bounded_prometheus_metrics_and_logs_json() {
    let base_dir = TempDir::new().expect("tempdir");
    write_config(&base_dir, spawn_backend());

    let mut node = RunningNode::spawn(&base_dir);
    let http = address(&node.wait_for("listeners active"), "http_addr");
    let metrics = address(&node.wait_for("Metrics endpoint listening"), "addr");

    for _ in 0..3 {
        assert!(get(http, SITE, "/").starts_with("HTTP/1.1 200"));
    }
    assert!(get(http, SITE, "/admin").starts_with("HTTP/1.1 403"));
    assert!(get(http, DEAD, "/").starts_with("HTTP/1.1 502"));
    assert!(get(http, "unknown.example.test", "/?x=1").starts_with("HTTP/1.1 404"));

    let refused = scrape(metrics, None);
    assert!(refused.starts_with("HTTP/1.1 401"), "{refused}");
    assert!(scrape(metrics, Some("metrics-token-but-wrong")).starts_with("HTTP/1.1 401"));

    let scraped = scrape(metrics, Some(TOKEN));
    assert!(scraped.starts_with("HTTP/1.1 200"), "{scraped}");
    assert!(scraped.contains("text/plain; version=0.0.4"), "{scraped}");
    let body = scraped.split_once("\r\n\r\n").expect("body").1;

    let site = |rest: &str| format!("{{domain=\"{SITE}\"{rest}}}");
    assert_eq!(
        sample(
            body,
            &format!(
                "ditchddos_requests_total{}",
                site(",action=\"pass\",rule=\"none\"")
            )
        ),
        Some(3.0),
        "{body}"
    );
    assert_eq!(
        sample(
            body,
            &format!(
                "ditchddos_requests_total{}",
                site(",action=\"drop\",rule=\"path:no-admin\"")
            )
        ),
        Some(1.0),
        "{body}"
    );
    assert_eq!(
        sample(
            body,
            &format!("ditchddos_request_duration_seconds_count{}", site(""))
        ),
        Some(4.0)
    );
    assert_eq!(
        sample(
            body,
            &format!("ditchddos_backend_duration_seconds_count{}", site(""))
        ),
        Some(3.0)
    );
    assert_eq!(
        sample(
            body,
            &format!("ditchddos_backend_errors_total{{domain=\"{DEAD}\",kind=\"connect\"}}")
        ),
        Some(1.0),
        "{body}"
    );
    assert!(sample(body, "ditchddos_active_connections{protocol=\"http1\"}").is_some());
    assert_eq!(sample(body, "ditchddos_xdp_enforced"), Some(0.0));
    assert_eq!(
        sample(body, "ditchddos_bans_active{preset=\"ditchddos\"}"),
        Some(0.0)
    );
    assert_eq!(
        sample(body, "ditchddos_telemetry_events_dropped_total"),
        Some(0.0)
    );

    assert!(!body.contains("unknown.example.test"), "{body}");
    assert!(!body.contains("127.0.0.1"), "{body}");
    assert!(!body.contains("Mozilla"), "{body}");

    let not_found = exchange(
        metrics,
        &format!(
            "GET / HTTP/1.1\r\nHost: m\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(not_found.starts_with("HTTP/1.1 404"), "{not_found}");

    for line in &node.seen {
        let event: Value = serde_json::from_str(line).expect("JSON log line");
        assert!(event["level"].is_string(), "{line}");
        assert!(event["timestamp"].is_string(), "{line}");
    }
}

#[test]
fn a_taken_metrics_port_does_not_stop_the_node() {
    let taken = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base_dir = TempDir::new().expect("tempdir");
    let config = serde_json::json!({
        "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" },
        "metrics": { "bind": taken.local_addr().expect("addr").to_string() },
        "logging": { "format": "json" },
    });
    fs::write(
        base_dir.path().join("config.json"),
        serde_json::to_vec(&config).expect("serialize config"),
    )
    .expect("write config");

    let mut node = RunningNode::spawn(&base_dir);
    node.wait_for("listeners active");
    let refused = node.wait_for("Running without the metrics endpoint");
    assert_eq!(refused["level"], "ERROR");
    assert!(node.child.try_wait().expect("poll").is_none());
}

#[test]
fn check_config_refuses_a_public_metrics_bind_without_tls() {
    let base_dir = TempDir::new().expect("tempdir");
    let config = serde_json::json!({
        "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" },
        "metrics": { "bind": "0.0.0.0:0" },
    });
    fs::write(
        base_dir.path().join("config.json"),
        serde_json::to_vec(&config).expect("serialize config"),
    )
    .expect("write config");

    let output = Command::new(env!("CARGO_BIN_EXE_ditchddos"))
        .args(["check-config", "--base-dir"])
        .arg(base_dir.path())
        .output()
        .expect("run check-config");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("metrics.tls"), "{stderr}");
}
