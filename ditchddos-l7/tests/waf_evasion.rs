//! Requests written so that the WAF and the backend could read them differently.

use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::waf::WafEngine;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

mod common;
use common::backend;

const SITE: &str = "evasion.example.test";
const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0";
const FORM: &str = "application/x-www-form-urlencoded";

struct Edge {
    _tmp: TempDir,
    server: L7Server,
    seen: Arc<AtomicUsize>,
}

async fn edge(waf: Value) -> Edge {
    let (origin, seen) = backend().await;
    let mut settings = json!({
        "rate_limit": { "enabled": false },
        "anti_bot": { "cli_tools_action": "pass" },
    });
    settings
        .as_object_mut()
        .expect("object")
        .extend(waf.as_object().expect("object").clone());
    let domain: DomainConfig = serde_json::from_value(json!({
        "domain": SITE,
        "mode": { "type": "proxy", "backend_url": format!("http://{origin}") },
        "protocols": { "http3": false },
        "uptime_monitor": { "enabled": false },
        "limits": { "read_timeout_ms": 700 },
        "waf": settings,
    }))
    .expect("domain");
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("layout");
    let mut config = DitchConfig {
        domains: vec![domain],
        ..DitchConfig::default()
    };
    ditchddos_l7::config_check::validate_config(&config).expect("valid");
    config.allow_private_outbound = true;
    ConfigEngine::write_file(layout.config_file(), &config).expect("write");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("engine");
    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
    let server = L7Server::builder(engine)
        .ip_sets(ip_sets.clone())
        .waf_engine(WafEngine::standard(ip_sets))
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind");
    Edge {
        _tmp: tmp,
        server,
        seen,
    }
}

impl Edge {
    /// The status of a request with these header lines, whose body is sent in `parts` with
    /// `pause` between them.
    async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[&[u8]],
        parts: &[&str],
        pause: Duration,
    ) -> u16 {
        let mut stream = TcpStream::connect(self.server.http_addr())
            .await
            .expect("connect");
        let length: usize = parts.iter().map(|part| part.len()).sum();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {SITE}\r\nUser-Agent: {BROWSER}\r\nConnection: close\r\nContent-Length: {length}\r\n"
        )
        .into_bytes();
        for header in headers {
            head.extend_from_slice(header);
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        stream.write_all(&head).await.expect("head");
        for (index, part) in parts.iter().enumerate() {
            if index > 0 {
                tokio::time::sleep(pause).await;
            }
            // A refusal may close the connection before the rest is sent.
            let _ = stream.write_all(part.as_bytes()).await;
        }
        let mut answer = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut answer)).await;
        String::from_utf8_lossy(&answer)
            .split(' ')
            .nth(1)
            .and_then(|status| status.parse().ok())
            .expect("a status")
    }

    async fn post(&self, kind: &[u8], body: &str) -> u16 {
        let kind = [b"Content-Type: ", kind].concat();
        self.send("POST", "/x", &[&kind], &[body], Duration::ZERO)
            .await
    }

    fn reached(&self) -> usize {
        self.seen.load(Ordering::SeqCst)
    }
}

#[tokio::test]
async fn another_spelling_of_an_api_path_needs_the_key_too() {
    let edge = edge(json!({ "api": {
        "mode": "enforce", "paths": ["/api/"],
        "auth": { "type": "api_key", "keys": [{ "name": "a", "sha256": "a6c1eaef9d5f23f4e13d9b574cbbe07ae877227d92be87d077005dc6776bcdcc" }] },
        "endpoints": [{ "path": "/api/orders", "methods": ["GET", "POST"],
            "body": { "type": "object", "required": ["sku"] } }],
    } }))
    .await;
    for path in [
        "/api/orders",
        "/%61pi/orders",
        "//api/orders",
        "/./api/orders",
        "/api;x/orders",
    ] {
        let status = edge.send("GET", path, &[], &[], Duration::ZERO).await;
        assert_eq!(status, 401, "{path}");
    }
    let upper = edge
        .send("GET", "/API/orders", &[], &[], Duration::ZERO)
        .await;
    assert!([401, 404].contains(&upper), "{upper}");
    let key: &[u8] = b"X-Api-Key: secret-key-1";
    let json: &[u8] = b"Content-Type: application/json";
    for path in ["/api/orders", "/%61pi/orders"] {
        let status = edge
            .send("POST", path, &[key, json], &["{}"], Duration::ZERO)
            .await;
        assert_eq!(status, 400, "{path}: the schema");
    }
    assert_eq!(edge.reached(), 0);
    let sku = &[r#"{"sku":"A"}"#];
    let status = edge
        .send("POST", "/%61pi/orders", &[key, json], sku, Duration::ZERO)
        .await;
    assert_eq!(status, 200);
    let status = edge.send("GET", "/apis", &[], &[], Duration::ZERO).await;
    assert_eq!(status, 200, "not an API path");
}

#[tokio::test]
async fn a_paused_waf_and_a_whitelisted_client_skip_the_schema() {
    let api = json!({ "mode": "enforce", "paths": ["/api/"], "endpoints": [
        { "path": "/api/orders", "methods": ["POST"], "body": { "type": "object", "required": ["sku"] } },
    ] });
    let headers: &[&[u8]] = &[b"Content-Type: application/json"];
    let large = format!(r#"{{"pad":"{}"}}"#, "a".repeat(100_000));
    for (more, expected) in [
        (json!({}), 400),
        (json!({ "paused": true }), 200),
        (json!({ "ip_whitelist": ["127.0.0.0/8"] }), 200),
    ] {
        let mut waf = json!({ "api": api });
        let settings = waf.as_object_mut().expect("object");
        settings.extend(more.as_object().expect("object").clone());
        let edge = edge(waf).await;
        for body in ["{}", &large] {
            let status = edge
                .send("POST", "/api/orders", headers, &[body], Duration::ZERO)
                .await;
            assert_eq!(status, expected, "{more}");
        }
    }
}

fn lfi() -> Value {
    json!({ "path_filter": { "lfi": {
        "action": { "action": "drop" }, "inspect_form_body_bytes": 65536,
    } } })
}

#[tokio::test]
async fn a_loosely_written_content_type_is_inspected_like_a_clean_one() {
    let edge = edge(lfi()).await;
    let attack = "file=../../../../etc/passwd";
    for kind in [
        FORM.as_bytes(),
        b"application/x-www-form-urlencoded; x=\xe9",
        b"application/x-www-form-urlencoded, x",
        b"application/x-www-form-urlencoded x",
        b"Application/X-WWW-Form-Urlencoded;charset=utf-8",
    ] {
        let status = edge.post(kind, attack).await;
        assert_eq!(status, 403, "{}", String::from_utf8_lossy(kind));
        assert_eq!(edge.post(kind, "file=report.pdf").await, 200);
    }
    let reached = edge.reached();
    let kind = [b"Content-Type: ", FORM.as_bytes()].concat();
    let gzip: &[u8] = b"Content-Encoding: gzip";
    let status = edge
        .send("POST", "/x", &[&kind, gzip], &["zzzz"], Duration::ZERO)
        .await;
    assert_eq!(status, 415);
    assert_eq!(edge.reached(), reached);
    let plain: &[u8] = b"Content-Encoding: identity";
    let status = edge
        .send("POST", "/x", &[&kind, plain], &["a=1"], Duration::ZERO)
        .await;
    assert_eq!(status, 200);
    let other: &[u8] = b"Content-Type: application/octet-stream";
    let status = edge
        .send("POST", "/x", &[other, gzip], &["zzzz"], Duration::ZERO)
        .await;
    assert_eq!(status, 200, "a body no filter reads may be compressed");
}

#[tokio::test]
async fn a_body_held_back_past_the_timeout_is_not_forwarded_unseen() {
    let edge = edge(lfi()).await;
    let kind = [b"Content-Type: ", FORM.as_bytes()].concat();
    let parts = &["a=1&", "file=../../../../etc/passwd"];
    let pause = Duration::from_millis(1_500);
    let status = edge.send("POST", "/x", &[&kind], parts, pause).await;
    assert_eq!(status, 408);
    assert_eq!(edge.reached(), 0);
    let honest = &["a=1&", "b=2&", "c=3"];
    let status = edge
        .send("POST", "/x", &[&kind], honest, Duration::from_millis(100))
        .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn crs_refuses_what_it_cannot_read_only_in_enforce_mode() {
    let json: &[u8] = b"Content-Type: application/json";
    let gzip: &[u8] = b"Content-Encoding: gzip";
    for (mode, encoded, broken, attack) in [("enforce", 415, 403, 403), ("log", 200, 200, 200)] {
        let edge = edge(json!({ "crs": { "mode": mode } })).await;
        let status = edge
            .send("POST", "/x", &[json, gzip], &["zz"], Duration::ZERO)
            .await;
        assert_eq!(status, encoded, "{mode}");
        assert_eq!(
            edge.post(b"application/json", "q=1").await,
            broken,
            "{mode}"
        );
        let nested = r#"{"n":1e999,"q":"' or 1=1-- -"}"#;
        assert_eq!(
            edge.post(b"application/json", nested).await,
            attack,
            "{mode}"
        );
        let part =
            "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' or 1=1-- -\r\n--b--\r\n";
        assert_eq!(
            edge.post(b"multipart/form-data; boundary=b", part).await,
            attack,
            "{mode}"
        );
        assert_eq!(
            edge.post(b"application/json", r#"{"q":"tea"}"#).await,
            200,
            "{mode}"
        );
        let upload = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.sql\"\r\n\r\n' or 1=1-- -\r\n--b--\r\n";
        assert_eq!(
            edge.post(b"multipart/form-data; boundary=b", upload).await,
            200,
            "{mode}"
        );
    }
}

#[tokio::test]
async fn bait_files_do_not_hide_the_hard_rate_limit() {
    let edge = edge(json!({
        "decoys": { "bait_files": true },
        "rate_limit": { "enabled": true, "window_secs": 60, "soft_limit_requests": 1000, "hard_limit_requests": 3 },
    }))
    .await;
    let mut statuses = Vec::new();
    for _ in 0..5 {
        statuses.push(edge.send("GET", "/.env", &[], &[], Duration::ZERO).await);
    }
    assert_eq!(statuses[..3], [200, 200, 200], "bait");
    assert_ne!(statuses[4], 200, "{statuses:?}");
}

#[tokio::test]
async fn a_second_value_of_the_same_cookie_is_counted_too() {
    let edge = edge(json!({ "rate_limit": { "enabled": true, "path_rules": [{
        "id": "code", "match_type": "prefix", "pattern": "/x", "key": "cookie:sid",
        "window_secs": 60, "soft_limit_requests": 2, "soft_limit_action": "drop", "hard_limit_requests": 1000, "hard_limit_ban_secs": 60,
    }] } }))
    .await;
    let mut statuses = Vec::new();
    for n in 0..4 {
        let cookie = format!("Cookie: sid=junk{n}; sid=real");
        let headers: &[&[u8]] = &[cookie.as_bytes()];
        statuses.push(edge.send("GET", "/x", headers, &[], Duration::ZERO).await);
    }
    assert_eq!(statuses[..2], [200, 200]);
    assert_ne!(statuses[3], 200, "{statuses:?}");
}
