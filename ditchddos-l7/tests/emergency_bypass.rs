#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const LOG_TIMEOUT: Duration = Duration::from_secs(20);
const HOST: &str = "blocked.example.test";

struct RunningNode {
    child: Child,
    logs: Receiver<String>,
}

impl RunningNode {
    fn spawn(base_dir: &Path, extra: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ditchddos"))
            .arg("--waf-only")
            .args(extra)
            .arg("--base-dir")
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
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Every loopback client is blacklisted, so a request passes only while nothing filters.
fn write_config(base_dir: &Path, bpf_pin_dir: Option<&Path>) {
    let mut config = serde_json::json!({
        "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" },
        "domains": [{
            "domain": HOST,
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:9" },
            "waf": { "ip_blacklist": ["127.0.0.0/8"] },
        }],
    });
    if let Some(pin_dir) = bpf_pin_dir {
        config["xdp"] = serde_json::json!({ "bpf_pin_dir": pin_dir });
    }
    fs::write(
        base_dir.join("config.json"),
        serde_json::to_vec(&config).expect("serialize config"),
    )
    .expect("write config");
}

fn http_addr(listeners_line: &str) -> SocketAddr {
    let (_, rest) = listeners_line
        .split_once("http_addr=")
        .expect("http_addr field");
    rest.split_whitespace()
        .next()
        .expect("address")
        .parse()
        .expect("socket address")
}

fn status_of(addr: SocketAddr) -> u16 {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(LOG_TIMEOUT))
        .expect("read timeout");
    write!(
        stream,
        "GET / HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: emergency-test/1.0\r\nConnection: close\r\n\r\n"
    )
    .expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    response
        .split_whitespace()
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or_else(|| panic!("no status line: {response}"))
}

#[test]
fn the_marker_turns_filtering_off_and_removing_it_turns_it_back_on() {
    let base_dir = TempDir::new().expect("tempdir");
    write_config(base_dir.path(), None);
    let node = RunningNode::spawn(base_dir.path(), &["--no-xdp"]);
    let addr = http_addr(&node.wait_for_log("listeners active"));
    assert_eq!(status_of(addr), 403);

    let marker = base_dir.path().join("emergency-off");
    fs::write(&marker, "test\n").expect("write marker");
    node.wait_for_log("Emergency bypass is on");
    let bypassed = status_of(addr);
    assert_ne!(bypassed, 403, "the blacklist still applied");
    assert_eq!(bypassed, 502, "the request should reach the absent backend");

    fs::remove_file(&marker).expect("remove marker");
    node.wait_for_log("Emergency bypass is off");
    assert_eq!(status_of(addr), 403);
}

#[test]
fn a_node_started_during_the_bypass_filters_nothing_from_the_first_request() {
    let base_dir = TempDir::new().expect("tempdir");
    write_config(base_dir.path(), None);
    fs::write(base_dir.path().join("emergency-off"), "test\n").expect("write marker");
    let node = RunningNode::spawn(base_dir.path(), &["--no-xdp"]);
    node.wait_for_log("Emergency bypass is on");
    let addr = http_addr(&node.wait_for_log("listeners active"));
    assert_eq!(status_of(addr), 502);
}

#[test]
fn a_node_whose_xdp_maps_are_missing_still_serves() {
    let base_dir = TempDir::new().expect("tempdir");
    write_config(
        base_dir.path(),
        Some(&base_dir.path().join("no-such-bpf-dir")),
    );
    let node = RunningNode::spawn(base_dir.path(), &[]);
    node.wait_for_log("XDP is not available, so L7 starts without it");
    let addr = http_addr(&node.wait_for_log("listeners active"));
    assert_eq!(status_of(addr), 403, "L7 still filters on its own");
}
