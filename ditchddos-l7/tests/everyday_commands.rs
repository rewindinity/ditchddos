#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;
use tempfile::TempDir;

mod common;
use common::http_addr;

const TIMEOUT: Duration = Duration::from_secs(20);
const SITE: &str = "wiki.example.test";

struct Node(Child);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ditchddos(base_dir: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ditchddos"))
        .arg("--base-dir")
        .arg(base_dir)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .expect("run ditchddos")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn succeeds(base_dir: &Path, arguments: &[&str]) -> String {
    let output = ditchddos(base_dir, arguments);
    assert!(output.status.success(), "{arguments:?}: {}", text(&output));
    text(&output)
}

fn fails(base_dir: &Path, arguments: &[&str]) -> String {
    let output = ditchddos(base_dir, arguments);
    assert!(!output.status.success(), "{arguments:?}: {}", text(&output));
    text(&output)
}

fn start(base_dir: &Path) -> (Node, SocketAddr) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ditchddos"))
        .args(["--waf-only", "--no-xdp", "--base-dir"])
        .arg(base_dir)
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ditchddos");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let node = Node(child);
    let active = lines
        .by_ref()
        .map_while(Result::ok)
        .find(|line| line.contains("listeners active"))
        .expect("the node starts");
    let address = http_addr(&active);
    // Keeps reading, so that the node never blocks on a full pipe.
    std::thread::spawn(move || lines.map_while(Result::ok).for_each(drop));
    let socket = base_dir.join("state/control.sock");
    let deadline = std::time::Instant::now() + TIMEOUT;
    while !socket.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    (node, address)
}

fn get(address: SocketAddr) -> String {
    let mut stream = TcpStream::connect(address).expect("connect");
    stream.set_read_timeout(Some(TIMEOUT)).expect("timeout");
    write!(
        stream,
        "GET /page.txt HTTP/1.1\r\nHost: {SITE}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    )
    .expect("request");
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

#[test]
fn a_domain_is_added_served_banned_from_and_removed_without_a_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let base = tmp.path();
    let files = base.join("site");
    fs::create_dir_all(&files).expect("mkdir");
    fs::write(files.join("page.txt"), "it works").expect("page");
    fs::write(
        base.join("config.json"),
        r#"{ "setup_completed": true,
             "role": { "mode": "waf-only", "xdp": false },
             "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" } }"#,
    )
    .expect("config");

    let stopped = succeeds(base, &["status"]);
    assert!(stopped.contains("not running"), "{stopped}");

    let (_node, address) = start(base);
    let empty = succeeds(base, &["status"]);
    assert!(empty.contains("No domain is protected yet"), "{empty}");

    let site = files.to_str().expect("path");
    let added = succeeds(base, &["domain", "add", SITE, site, "--no-certificate"]);
    assert!(!added.contains("not applied"), "{added}");
    let served = get(address);
    assert!(served.contains("it works"), "{served}");
    assert!(
        fails(base, &["domain", "add", SITE, site]).contains("already protected"),
        "a second add must not replace the domain's settings"
    );
    assert!(succeeds(base, &["domain", "list"]).contains(SITE));

    assert!(fails(base, &["ban", "127.0.0.1"]).contains("--force"));
    succeeds(base, &["ban", "127.0.0.1", "--for", "1h", "--force"]);
    let refused = get(address);
    assert!(!refused.contains("it works"), "{refused}");
    assert!(succeeds(base, &["bans"]).contains("127.0.0.1"));
    succeeds(base, &["unban", "127.0.0.1"]);
    let served = get(address);
    assert!(served.contains("it works"), "{served}");
    assert!(fails(base, &["unban", "127.0.0.1"]).contains("was not banned"));

    assert!(fails(base, &["domain", "remove", SITE]).contains("--yes"));
    succeeds(base, &["domain", "remove", SITE, "--yes"]);
    assert!(!get(address).contains("it works"));
}

#[test]
fn a_broken_file_is_named_and_the_node_keeps_what_it_had() {
    let tmp = TempDir::new().expect("tempdir");
    let base = tmp.path();
    let config = base.join("config.json");
    fs::write(
        &config,
        r#"{ "setup_completed": true,
             "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" } }"#,
    )
    .expect("config");
    let (_node, _) = start(base);
    assert!(succeeds(base, &["reload"]).contains("Reloaded"));

    fs::write(&config, "{ not json").expect("config");
    assert!(fails(base, &["reload"]).contains("configuration:"));
    assert!(fails(base, &["doctor"]).contains("check-config"));
}

#[test]
fn a_server_without_a_setup_says_how_to_finish_it() {
    let tmp = TempDir::new().expect("tempdir");
    let shown = fails(tmp.path(), &["status"]);
    assert!(shown.contains("setup-token"), "{shown}");
    assert!(
        !tmp.path().join("config.json").exists(),
        "asking for the status writes nothing"
    );
}

#[test]
fn a_drained_node_says_so_and_stays_drained_after_a_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let base = tmp.path();
    fs::write(
        base.join("config.json"),
        r#"{ "setup_completed": true,
             "role": { "mode": "waf-only", "xdp": false },
             "listeners": { "http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0" },
             "ha": { "vrrp": { "addresses": ["127.0.0.1/8", "203.0.113.10/24"],
                 "interface": "eth0", "router_id": 51, "priority": 150,
                 "peers": ["10.0.0.2"], "source": "10.0.0.1" } } }"#,
    )
    .expect("config");
    assert!(
        succeeds(base, &["ha", "keepalived"]).contains("203.0.113.10/24"),
        "without a running node"
    );
    fails(base, &["ha", "check"]);

    let (node, _) = start(base);
    succeeds(base, &["ha", "check"]);
    let status = succeeds(base, &["ha", "status"]);
    assert!(
        status.contains("127.0.0.1  held here") && status.contains("203.0.113.10  elsewhere"),
        "{status}"
    );
    succeeds(base, &["ha", "drain"]);
    assert!(fails(base, &["ha", "check"]).contains("drained"));

    drop(node);
    let (_node, _) = start(base);
    assert!(fails(base, &["ha", "check"]).contains("drained"));
    succeeds(base, &["ha", "resume"]);
    succeeds(base, &["ha", "check"]);
}
