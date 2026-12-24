#![cfg(unix)]

use bytes::Bytes;
use http::header::{CONTENT_TYPE, COOKIE, HOST, SET_COOKIE};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const WAIT: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct AnyCertificate;

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct Node {
    child: Child,
    logs: Receiver<String>,
}

impl Node {
    fn spawn(base_dir: &TempDir, args: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ditchddos"))
            .args(args)
            .arg("--base-dir")
            .arg(base_dir.path())
            .args(["--setup-bind", "127.0.0.1:0"])
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ditchddos");
        let stdout = child.stdout.take().expect("stdout");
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

    fn wait_for(&self, needle: &str) -> String {
        let deadline = Instant::now() + WAIT;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.logs.recv_timeout(left) {
                Ok(line) if line.contains(needle) => return line,
                Ok(_) => {}
                Err(err) => panic!("no `{needle}` in the log: {err}"),
            }
        }
        panic!("timed out waiting for `{needle}`");
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn field<'a>(line: &'a str, name: &str) -> &'a str {
    let start = line
        .find(&format!("{name}="))
        .unwrap_or_else(|| panic!("no {name} in {line}"))
        + name.len()
        + 1;
    line[start..].split_whitespace().next().expect("value")
}

async fn send(
    addr: SocketAddr,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<String>, Value) {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyCertificate))
    .with_no_client_auth();
    let stream = TcpStream::connect(addr).await.expect("connect");
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").expect("name"), stream)
        .await
        .expect("handshake");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("http");
    tokio::spawn(connection);
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, addr.to_string())
        .header("x-ditch-setup", "1")
        .header(CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        req = req.header(COOKIE, cookie);
    }
    let body = body.map_or_else(Bytes::new, |body| Bytes::from(body.to_string()));
    let (parts, body) = sender
        .send_request(req.body(Full::new(body)).expect("request"))
        .await
        .expect("send")
        .into_parts();
    let cookie = parts
        .headers
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::to_string);
    let bytes = body.collect().await.expect("body").to_bytes();
    (
        parts.status,
        cookie,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn without_a_terminal_the_first_start_waits_for_the_browser_and_then_boots() {
    let base_dir = TempDir::new().expect("tempdir");
    let node = Node::spawn(&base_dir, &["--panel-only"]);

    let line = node.wait_for("Setup is waiting in the browser");
    let url = field(line.as_str(), "url").to_string();
    let fingerprint = field(line.as_str(), "fingerprint");
    assert_eq!(fingerprint.len(), 95, "{line}");
    let origin = url
        .strip_prefix("https://")
        .and_then(|rest| rest.strip_suffix('/'))
        .expect("url");
    let addr: SocketAddr = origin.parse().expect("addr");
    let token_file = base_dir.path().join("setup-token");
    let token = std::fs::read_to_string(&token_file).expect("token");
    let token = token.trim();
    assert_eq!(token.len(), 32);
    assert!(
        !line.contains(token),
        "the token stays out of the log: {line}"
    );
    assert_eq!(
        std::fs::metadata(&token_file)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(
        !base_dir.path().join("config.json").exists(),
        "nothing written yet"
    );

    let (status, _, _) = send(addr, Method::GET, "/api/setup/state", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Wrong tokens slow down whoever sends them, never the right one.
    let mut refused = Vec::new();
    for _ in 0..6 {
        let wrong = Some(json!({ "token": "0".repeat(32) }));
        refused.push(
            send(addr, Method::POST, "/api/setup/session", None, wrong)
                .await
                .0,
        );
    }
    assert_eq!(
        refused[4..],
        [StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS]
    );
    let (status, cookie, _) = send(
        addr,
        Method::POST,
        "/api/setup/session",
        None,
        Some(json!({ "token": token })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cookie = cookie.expect("session cookie");
    let (status, _, _) = send(
        addr,
        Method::POST,
        "/api/setup/session",
        None,
        Some(json!({ "token": token })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the link works once, and is counted like any wrong token"
    );

    let (status, _, state) = send(addr, Method::GET, "/api/setup/state", Some(&cookie), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state["answers"]["role"], "panel-only",
        "the role flag is the default"
    );
    let mut answers = state["answers"].clone();
    answers["panel"]["bind"] = json!("127.0.0.1:0");
    answers["panel"]["host"] = json!("127.0.0.1");
    answers["admin"]["username"] = json!("ops");
    answers["admin"]["password"] = json!("a long enough passphrase");

    let mut short = answers.clone();
    short["admin"]["password"] = json!("short");
    let (status, _, refused) = send(
        addr,
        Method::POST,
        "/api/setup/apply",
        Some(&cookie),
        Some(short),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(refused["error"].as_str().expect("error").contains("12"));

    let (status, _, done) = send(
        addr,
        Method::POST,
        "/api/setup/apply",
        Some(&cookie),
        Some(answers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{done}");

    node.wait_for("Setup finished; starting");
    node.wait_for("Management panel listening");
    let config_path = base_dir.path().join("config.json");
    let config: Value =
        serde_json::from_slice(&std::fs::read(&config_path).expect("config")).expect("json");
    assert_eq!(config["setup_completed"], true);
    assert_eq!(config["role"]["mode"], "panel-only");
    assert_eq!(config["panel"]["admin_username"], "ops");
    assert_eq!(
        std::fs::metadata(&config_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(!token_file.exists());
    assert!(
        !base_dir.path().join("panel-initial-password").exists(),
        "the password came from the setup"
    );
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "the setup endpoints are gone"
    );
}

#[test]
fn a_finished_setup_is_never_offered_again() {
    let base_dir = TempDir::new().expect("tempdir");
    std::fs::write(
        base_dir.path().join("config.json"),
        r#"{ "listeners": { "panel_bind": "127.0.0.1:0" }, "metrics": { "enabled": false } }"#,
    )
    .expect("config");
    let node = Node::spawn(&base_dir, &["--panel-only"]);

    node.wait_for("Management panel listening");
    assert!(!base_dir.path().join("setup-token").exists());
}
