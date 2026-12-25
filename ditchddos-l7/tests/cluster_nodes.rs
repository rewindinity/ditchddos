#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const LOG_TIMEOUT: Duration = Duration::from_secs(20);
const API_KEY: &str = "cluster-test-api-key-0123456789abcdef";

struct Node {
    child: Child,
    logs: Receiver<String>,
}

impl Node {
    fn spawn(mode: &str, base_dir: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ditchddos"))
            .args([mode, "--no-xdp", "--base-dir"])
            .arg(base_dir)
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

        Self { child, logs }
    }

    fn wait_for_log(&self, needle: &str) -> String {
        let deadline = Instant::now() + LOG_TIMEOUT;
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            match self.logs.recv_timeout(remaining) {
                Ok(line) if line.contains(needle) => return line,
                Ok(_) => {}
                Err(err) => panic!("no log containing `{needle}`: {err}"),
            }
        }
        panic!("timed out waiting for a log containing `{needle}`");
    }

    /// A node serves, and logs so, a moment before it listens for SIGTERM; one sent in between
    /// kills it.
    fn terminate(&self) {
        let status = format!("/proc/{}/status", self.child.id());
        wait_until("the SIGTERM handler", || {
            fs::read_to_string(&status)
                .expect("status")
                .lines()
                .find_map(|line| line.strip_prefix("SigCgt:"))
                .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
                .is_some_and(|caught| caught >> (15 - 1) & 1 == 1)
        });
        self.signal("TERM");
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([format!("-{name}"), self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -{name} failed");
    }

    fn wait_for_clean_exit(&mut self) {
        let deadline = Instant::now() + LOG_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("poll child") {
                assert!(status.success(), "{status}");
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the node did not exit");
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("free port")
        .port()
}

fn panel_config(worker_port: u16, retention_hours: u32) -> String {
    serde_json::json!({
        "node_id": "panel",
        "server_secret_key": "shared-server-secret-0123456789abcdef",
        "listeners": { "panel_bind": "127.0.0.1:0" },
        "telemetry": { "overall_retention_hours": retention_hours },
        "cluster": {
            "api_key": API_KEY,
            "worker_nodes": [format!("http://127.0.0.1:{worker_port}")],
            "sync_interval_secs": 3600,
        },
        "domains": [{
            "domain": "site.example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:9" },
        }],
    })
    .to_string()
}

fn worker_config(api_port: u16) -> String {
    serde_json::json!({
        "node_id": "edge-1",
        "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" },
        "cluster": { "api_key": API_KEY, "api_bind": format!("127.0.0.1:{api_port}") },
    })
    .to_string()
}

fn saved_config(base_dir: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(base_dir.join("config.json")).expect("read")).expect("json")
}

fn wait_until(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + LOG_TIMEOUT;
    while Instant::now() < deadline {
        if check() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting until {what}");
}

#[test]
fn a_panel_process_keeps_a_worker_process_in_step() {
    let (panel_dir, worker_dir) = (
        TempDir::new().expect("tempdir"),
        TempDir::new().expect("tempdir"),
    );
    let api_port = free_port();

    fs::write(
        worker_dir.path().join("config.json"),
        worker_config(api_port),
    )
    .expect("write");
    let mut worker = Node::spawn("--waf-only", worker_dir.path());
    worker.wait_for_log("Cluster API listening");

    fs::write(
        panel_dir.path().join("config.json"),
        panel_config(api_port, 24),
    )
    .expect("write");
    fs::create_dir_all(panel_dir.path().join("ipsets/geoip")).expect("mkdir");
    fs::write(
        panel_dir.path().join("ipsets/geoip/PL.cidr"),
        "192.0.2.0/24\n",
    )
    .expect("write set");
    let mut panel = Node::spawn("--panel-only", panel_dir.path());
    panel.wait_for_log("Management panel listening");

    worker.wait_for_log("Applied configuration pushed by the panel");
    let saved = saved_config(worker_dir.path());
    assert_eq!(saved["node_id"], "edge-1", "the node keeps its identity");
    assert_eq!(saved["domains"][0]["domain"], "site.example.com");
    assert_eq!(
        fs::read_to_string(worker_dir.path().join("ipsets/geoip/PL.cidr")).expect("read"),
        "192.0.2.0/24\n"
    );

    fs::write(
        panel_dir.path().join("config.json"),
        panel_config(api_port, 48),
    )
    .expect("write");
    fs::write(
        panel_dir.path().join("ipsets/geoip/DE.cidr"),
        "198.51.100.0/24\n",
    )
    .expect("write set");
    panel.signal("HUP");

    wait_until("the edit reached the worker", || {
        saved_config(worker_dir.path())["telemetry"]["overall_retention_hours"] == 48
            && worker_dir.path().join("ipsets/geoip/DE.cidr").exists()
    });

    panel.terminate();
    panel.wait_for_clean_exit();
    worker.terminate();
    worker.wait_for_clean_exit();
}

#[test]
fn a_panel_process_serves_the_panel_and_stays_up() {
    let base_dir = TempDir::new().expect("tempdir");
    let panel_port = free_port();
    fs::write(
        base_dir.path().join("config.json"),
        serde_json::json!({
            "listeners": { "panel_bind": format!("127.0.0.1:{panel_port}") },
        })
        .to_string(),
    )
    .expect("write");

    let mut panel = Node::spawn("--panel-only", base_dir.path());
    panel.wait_for_log("Management panel listening");

    let mut stream = TcpStream::connect(("127.0.0.1", panel_port)).expect("connect");
    stream
        .write_all(b"GET /api/session HTTP/1.1\r\nHost: panel\r\nConnection: close\r\n\r\n")
        .expect("write");
    let mut reply = String::new();
    stream.read_to_string(&mut reply).expect("read");

    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(reply.contains("\"signed_in\":false"), "{reply}");
    assert!(base_dir.path().join("panel-initial-password").is_file());

    panel.terminate();
    panel.wait_for_clean_exit();
}

#[test]
fn a_public_panel_without_tls_starts_with_a_self_signed_certificate() {
    let base_dir = TempDir::new().expect("tempdir");
    fs::write(
        base_dir.path().join("config.json"),
        r#"{ "listeners": { "panel_bind": "0.0.0.0:0" }, "metrics": { "enabled": false } }"#,
    )
    .expect("write");

    let mut panel = Node::spawn("--panel-only", base_dir.path());

    panel.wait_for_log("serving a self-signed certificate");
    panel.wait_for_log("Panel certificate SHA-256 fingerprint");
    panel.wait_for_log("Management panel listening");
    assert!(
        base_dir
            .path()
            .join("state/panel-tls/self-signed.key")
            .is_file()
    );
    panel.terminate();
    panel.wait_for_clean_exit();
}

#[test]
fn a_worker_without_a_key_serves_traffic_and_opens_no_api() {
    let base_dir = TempDir::new().expect("tempdir");
    fs::write(
        base_dir.path().join("config.json"),
        r#"{ "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" } }"#,
    )
    .expect("write");

    let mut worker = Node::spawn("--waf-only", base_dir.path());

    worker.wait_for_log("listeners active");
    worker.wait_for_log("Cluster API disabled");
    worker.terminate();
    worker.wait_for_clean_exit();
}

#[test]
fn a_worker_with_an_insecure_api_does_not_start() {
    let base_dir = TempDir::new().expect("tempdir");
    fs::write(
        base_dir.path().join("config.json"),
        serde_json::json!({
            "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" },
            "cluster": { "api_key": API_KEY, "api_bind": "0.0.0.0:0" },
        })
        .to_string(),
    )
    .expect("write");

    let mut worker = Node::spawn("--waf-only", base_dir.path());

    let status = worker.child.wait().expect("exit");
    assert!(!status.success());
}
