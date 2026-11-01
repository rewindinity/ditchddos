#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const LOG_TIMEOUT: Duration = Duration::from_secs(20);

struct RunningNode {
    child: Child,
    logs: Receiver<String>,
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

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([format!("-{name}"), self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -{name} failed");
    }

    fn is_running(&mut self) -> bool {
        self.child.try_wait().expect("poll child").is_none()
    }
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn write_config(base_dir: &TempDir) {
    fs::write(
        base_dir.path().join("config.json"),
        r#"{ "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" } }"#,
    )
    .expect("write config");
}

#[test]
fn sighup_reloads_ip_sets_and_failure_keeps_the_node_running() {
    let base_dir = TempDir::new().expect("tempdir");
    write_config(&base_dir);
    let geoip_dir = base_dir.path().join("ipsets/geoip");
    fs::create_dir_all(&geoip_dir).expect("mkdir");
    fs::write(geoip_dir.join("PL.cidr"), "192.0.2.0/24\n").expect("write set");

    let mut node = RunningNode::spawn(&base_dir);
    let initial = node.wait_for_log("Loaded IP sets into the LPM table");
    assert!(initial.contains("generation=1"), "{initial}");
    assert!(initial.contains("ipv4_prefixes=1"), "{initial}");
    node.wait_for_log("listeners active");

    fs::write(
        geoip_dir.join("DE.cidr"),
        "198.51.100.0/24\n2001:db8::/32\n",
    )
    .expect("write set");
    node.signal("HUP");
    let reloaded = node.wait_for_log("Reloaded IP sets on SIGHUP");
    assert!(reloaded.contains("generation: 2"), "{reloaded}");
    assert!(reloaded.contains("ipv4_prefixes: 2"), "{reloaded}");
    assert!(reloaded.contains("ipv6_prefixes: 1"), "{reloaded}");

    fs::write(geoip_dir.join("FR.cidr"), "<html>not a list</html>\n").expect("write set");
    node.signal("HUP");
    let failed = node.wait_for_log("IP set reload failed");
    assert!(failed.contains("FR.cidr"), "{failed}");
    assert!(node.is_running(), "a failed reload must not stop the node");

    fs::remove_file(geoip_dir.join("FR.cidr")).expect("remove set");
    node.signal("HUP");
    let recovered = node.wait_for_log("Reloaded IP sets on SIGHUP");
    assert!(recovered.contains("generation: 3"), "{recovered}");

    node.signal("TERM");
    node.wait_for_log("draining DitchDDoS L7 listeners");
    let status = node.child.wait().expect("wait for exit");
    assert!(status.success(), "unclean exit: {status}");
}

const BLOCKED_HOST: &str = "blocked.example.test";

fn write_blocking_config(base_dir: &TempDir) {
    let certified = rcgen::generate_simple_self_signed(vec![BLOCKED_HOST.to_string()])
        .expect("self-signed cert");
    let (cert_path, key_path) = (
        base_dir.path().join("cert.pem"),
        base_dir.path().join("key.pem"),
    );
    fs::write(&cert_path, certified.cert.pem()).expect("write cert");
    fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write key");

    let config = serde_json::json!({
        "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" },
        "domains": [{
            "domain": BLOCKED_HOST,
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:9" },
            "tls": { "mode": "custom", "cert_path": cert_path, "key_path": key_path },
            "waf": { "ip_blacklist": ["127.0.0.0/8"] },
            "error_pages": { "mode": "custom_html", "templates": { "403": "blocked.html" } },
        }],
    });
    fs::write(
        base_dir.path().join("config.json"),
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

fn fetch_rejection(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(LOG_TIMEOUT))
        .expect("read timeout");
    write!(
        stream,
        "GET / HTTP/1.1\r\nHost: {BLOCKED_HOST}\r\nConnection: close\r\n\r\n"
    )
    .expect("write request");

    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{response}");
    response
}

#[test]
fn sighup_reloads_custom_error_pages_configured_in_config_json() {
    let base_dir = TempDir::new().expect("tempdir");
    write_blocking_config(&base_dir);
    let templates_dir = base_dir.path().join("templates/errors");
    fs::create_dir_all(&templates_dir).expect("mkdir");
    let page = templates_dir.join("blocked.html");
    fs::write(&page, "version one, status {{status}}").expect("write page");

    let mut node = RunningNode::spawn(&base_dir);
    let addr = http_addr(&node.wait_for_log("listeners active"));

    assert!(fetch_rejection(addr).ends_with("version one, status 403"));

    fs::write(&page, "version two, status {{status}}").expect("write page");
    assert!(fetch_rejection(addr).ends_with("version one, status 403"));

    node.signal("HUP");
    let reloaded = node.wait_for_log("Reloaded custom error pages on SIGHUP");
    assert!(reloaded.contains("loaded: 1, failed: 0"), "{reloaded}");
    assert!(fetch_rejection(addr).ends_with("version two, status 403"));

    fs::remove_file(&page).expect("remove page");
    node.signal("HUP");
    let reloaded = node.wait_for_log("Reloaded custom error pages on SIGHUP");
    assert!(reloaded.contains("loaded: 0, failed: 1"), "{reloaded}");
    assert!(fetch_rejection(addr).contains("Ray ID: "));
    assert!(node.is_running(), "a lost page must not stop the node");
}
