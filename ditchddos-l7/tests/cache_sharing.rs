//! What one client's request may leave in the cache for the next one.

use bytes::Bytes;
use ditchddos_l7::config::{ConfigEngine, DitchConfig};
use ditchddos_l7::server::L7Server;
use http::{HeaderMap, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const HOST: &str = "site.example.com";

type Seen = Arc<Mutex<Vec<(String, HeaderMap)>>>;

struct Site {
    server: L7Server,
    seen: Seen,
    _base: TempDir,
}

impl Site {
    fn addr(&self) -> SocketAddr {
        self.server.http_addr()
    }

    fn origin_requests(&self) -> usize {
        self.seen.lock().expect("lock").len()
    }

    async fn get(&self, path: &str, headers: &[&[u8]]) -> Answer {
        exchange(self.addr(), path, headers, b"").await
    }
}

/// A node in front of `origin`, which also gets the number of requests before this one.
async fn site<F, A>(domain: Value, origin: F) -> Site
where
    F: Fn(Request<Bytes>, usize) -> A + Clone + Send + Sync + 'static,
    A: Future<Output = Response<Vec<u8>>> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream = listener.local_addr().expect("addr");
    let seen = Seen::default();
    let count = Arc::new(AtomicUsize::new(0));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (origin, log, count) = (origin.clone(), Arc::clone(&log), Arc::clone(&count));
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (origin, log, count) =
                        (origin.clone(), Arc::clone(&log), Arc::clone(&count));
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body.collect().await.expect("request body").to_bytes();
                        log.lock()
                            .expect("lock")
                            .push((parts.uri.to_string(), parts.headers.clone()));
                        let before = count.fetch_add(1, Ordering::SeqCst);
                        let answer = origin(Request::from_parts(parts, body), before).await;
                        Ok::<_, Infallible>(answer.map(|body| Full::new(Bytes::from(body))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mut config = json!({
        "domain": HOST,
        "mode": { "type": "proxy", "backend_url": format!("http://{upstream}") },
        "waf": { "anti_bot": { "cli_tools_action": "pass" } },
        "uptime_monitor": { "enabled": false },
    });
    for (name, value) in domain.as_object().expect("an object") {
        config[name] = value.clone();
    }
    let base = TempDir::new().expect("tempdir");
    let engine = ConfigEngine::load_or_init_local(base.path().join("config.json")).expect("engine");
    let config: DitchConfig =
        serde_json::from_value(json!({ "domains": [config] })).expect("config");
    engine.save_local(config).expect("save");
    let server = L7Server::builder(engine)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("spawn");
    Site {
        server,
        seen,
        _base: base,
    }
}

/// Caches every path for `secs`, with `rule` and `cache` merged over that.
fn caching(secs: u64, rule: Value, cache: Value) -> Value {
    let mut merged = json!({
        "id": "all",
        "action": "cache",
        "edge_ttl": { "mode": "override", "secs": secs },
    });
    for (name, value) in rule.as_object().expect("an object") {
        merged[name] = value.clone();
    }
    let mut settings = json!({ "rules": [merged] });
    for (name, value) in cache.as_object().expect("an object") {
        settings[name] = value.clone();
    }
    json!({ "cache_enabled": true, "cache": settings })
}

#[derive(Debug)]
struct Answer {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (found, value) = line.split_once(':')?;
            found.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    fn cache(&self) -> &str {
        self.header("x-cache").unwrap_or_default()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Written by hand, so that a request can hold bytes and framing a client library refuses.
async fn exchange(addr: SocketAddr, path: &str, headers: &[&[u8]], body: &[u8]) -> Answer {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let nominates = headers
        .iter()
        .any(|line| line.to_ascii_lowercase().starts_with(b"connection:"));
    let mut request =
        format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: Mozilla/5.0\r\n").into_bytes();
    if !nominates {
        request.extend_from_slice(b"Connection: close\r\n");
    }
    for line in headers {
        request.extend_from_slice(line);
        request.extend_from_slice(b"\r\n");
    }
    if !body.is_empty() {
        request.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(body);
    stream.write_all(&request).await.expect("write");

    let mut raw = Vec::new();
    let head_end = loop {
        if let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break at;
        }
        assert_ne!(stream.read_buf(&mut raw).await.expect("read"), 0, "no head");
    };
    let head = String::from_utf8(raw[..head_end].to_vec()).expect("text");
    let mut answer = Answer {
        status: head[9..12].parse().expect("status"),
        head,
        body: raw.split_off(head_end + 4),
    };
    let length: usize = answer
        .header("content-length")
        .expect("a declared length")
        .parse()
        .expect("a number");
    while answer.body.len() < length {
        assert_ne!(stream.read_buf(&mut answer.body).await.expect("read"), 0);
    }
    answer
}

fn text(headers: &HeaderMap, name: &str) -> String {
    headers
        .get_all(name)
        .iter()
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .collect::<Vec<_>>()
        .join(",")
}

fn echo(
    name: &'static str,
) -> impl Fn(Request<Bytes>, usize) -> std::future::Ready<Response<Vec<u8>>> + Clone {
    move |req, _| {
        let body = format!("[{}]", text(req.headers(), name));
        std::future::ready(Response::new(body.into_bytes()))
    }
}

#[tokio::test]
async fn a_cookie_field_with_a_byte_outside_ascii_still_bypasses_and_keys() {
    let rule = json!({ "bypass_on_cookies": ["session"], "key": { "headers": ["X-Lang"] } });
    let site = site(
        json!({ "optimization": caching(60, rule, json!({})) }),
        |req, _| {
            let body = format!(
                "[{}|{}]",
                text(req.headers(), "cookie"),
                text(req.headers(), "x-lang")
            );
            std::future::ready(Response::new(body.into_bytes()))
        },
    )
    .await;

    let member = site
        .get("/page", &[b"Cookie: session=1; name=Zo\xc3\xab"])
        .await;
    assert_eq!(member.cache(), "BYPASS");
    let visitor = site.get("/page", &[]).await;
    assert_eq!(visitor.text(), "[|]");

    site.get("/lang", &[b"X-Lang: junk\xff"]).await;
    assert_eq!(site.get("/lang", &[]).await.text(), "[|]");
}

#[tokio::test]
async fn a_get_with_a_body_neither_fills_nor_reads_the_cache() {
    let site = site(
        json!({ "optimization": caching(60, json!({}), json!({})) }),
        |req, _| std::future::ready(Response::new(req.into_body().to_vec())),
    )
    .await;

    let fat = exchange(site.addr(), "/x", &[], b"p=evil").await;
    assert_eq!((fat.text().as_str(), fat.cache()), ("p=evil", "BYPASS"));
    let clean = site.get("/x", &[]).await;
    assert_eq!((clean.text().as_str(), clean.cache()), ("", "MISS"));
    assert_eq!(site.get("/x", &[]).await.cache(), "HIT");
    let fat = exchange(site.addr(), "/x", &[], b"p=evil").await;
    assert_eq!(fat.text(), "p=evil");
}

#[tokio::test]
async fn a_trickled_get_body_holds_up_no_other_visitor() {
    let site = site(
        json!({ "optimization": caching(60, json!({}), json!({})) }),
        |_, _| {
            std::future::ready(
                Response::builder()
                    .header("set-cookie", "a=1")
                    .body(b"page".to_vec())
                    .expect("response"),
            )
        },
    )
    .await;

    let mut slow = TcpStream::connect(site.addr()).await.expect("connect");
    slow.write_all(
        format!(
            "GET /page HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: Mozilla/5.0\r\nContent-Length: 1000\r\n\r\nx"
        )
        .as_bytes(),
    )
    .await
    .expect("write");
    tokio::time::sleep(Duration::from_millis(300)).await;

    let started = Instant::now();
    assert_eq!(site.get("/page", &[]).await.text(), "page");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "waited {:?} for another client's body",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_background_refresh_applies_the_request_header_rules() {
    let site = site(
        json!({
            "optimization": caching(1, json!({}), json!({
                "serve_stale": { "while_revalidate_secs": 60, "if_error_secs": 0 }
            })),
            "headers": { "request": [
                { "op": "remove", "name": "X-Debug" },
                { "op": "set", "name": "X-Edge", "value": "ditch" }
            ] }
        }),
        echo("x-debug"),
    )
    .await;

    site.get("/page", &[]).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(site.get("/page", &[b"X-Debug: 1"]).await.cache(), "STALE");
    for _ in 0..200 {
        if site.origin_requests() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let seen = site.seen.lock().expect("lock");
    assert_eq!(seen.len(), 2);
    for (_, headers) in seen.iter() {
        assert!(!headers.contains_key("x-debug"));
        assert_eq!(headers["x-edge"], "ditch");
    }
}

#[tokio::test]
async fn headers_that_move_links_or_methods_stay_out_of_cacheable_requests() {
    let site = site(
        json!({ "optimization": caching(60, json!({}), json!({})) }),
        |_, _| std::future::ready(Response::new(b"page".to_vec())),
    )
    .await;
    let names = [
        "x-forwarded-prefix",
        "x-forwarded-path",
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
    ];
    let lines: Vec<Vec<u8>> = names
        .iter()
        .map(|name| format!("{name}: evil").into_bytes())
        .collect();
    let lines: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
    site.get("/page", &lines).await;
    let seen = site.seen.lock().expect("lock");
    for name in names {
        assert!(!seen[0].1.contains_key(name), "{name}");
    }
}

#[tokio::test]
async fn answers_to_an_api_key_are_shared_only_when_the_rule_keys_it() {
    let digest = |key: &str| {
        ring::digest::digest(&ring::digest::SHA256, key.as_bytes())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let api = json!({ "auth": { "type": "api_key", "keys": [
        { "name": "a", "sha256": digest("key-a") },
        { "name": "b", "sha256": digest("key-b") },
    ] } });
    let config = |rule: Value| {
        json!({
            "waf": { "anti_bot": { "cli_tools_action": "pass" }, "api": api },
            "optimization": caching(60, rule, json!({})),
        })
    };

    let plain = site(config(json!({})), echo("x-api-key")).await;
    for _ in 0..2 {
        assert_eq!(
            plain.get("/me", &[b"X-Api-Key: key-a"]).await.text(),
            "[key-a]"
        );
        assert_eq!(
            plain.get("/me", &[b"X-Api-Key: key-b"]).await.text(),
            "[key-b]"
        );
    }

    let keyed = site(
        config(json!({ "key": { "headers": ["x-api-key"] } })),
        echo("x-api-key"),
    )
    .await;
    for key in ["key-a", "key-b"] {
        let line = format!("X-Api-Key: {key}");
        for expected in ["MISS", "HIT"] {
            let answer = keyed.get("/me", &[line.as_bytes()]).await;
            assert_eq!(
                (answer.text(), answer.cache()),
                (format!("[{key}]"), expected)
            );
        }
    }
}

#[tokio::test]
async fn a_304_that_turned_private_withdraws_the_entry() {
    let rule = json!({ "edge_ttl": { "mode": "respect_origin", "default_secs": 0 } });
    let site = site(
        json!({ "optimization": caching(60, rule, json!({})) }),
        |req, before| {
            let conditional = req.headers().contains_key("if-none-match");
            let builder = Response::builder().header("etag", "\"v1\"");
            std::future::ready(if conditional {
                builder
                    .status(304)
                    .header("cache-control", "private")
                    .body(Vec::new())
                    .expect("response")
            } else {
                builder
                    .header("cache-control", "max-age=1")
                    .body(format!("page {before}").into_bytes())
                    .expect("response")
            })
        },
    )
    .await;

    site.get("/page", &[]).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let member = site.get("/page", &[b"Cookie: session=1"]).await;
    assert_eq!(
        (member.text().as_str(), member.cache()),
        ("page 0", "REVALIDATED")
    );
    let next = site.get("/page", &[]).await;
    assert_eq!((next.text().as_str(), next.cache()), ("page 2", "MISS"));
}

#[tokio::test]
async fn a_304_without_new_directives_keeps_an_entry_with_a_browser_override() {
    let rule = json!({
        "edge_ttl": { "mode": "respect_origin", "default_secs": 0 },
        "browser_ttl": { "mode": "override", "secs": 0 }
    });
    let site = site(
        json!({ "optimization": caching(60, rule, json!({})) }),
        |req, _| {
            let builder = Response::builder()
                .header("etag", "\"v1\"")
                .header("vary", "Accept-Encoding");
            std::future::ready(if req.headers().contains_key("if-none-match") {
                builder.status(304).body(Vec::new()).expect("response")
            } else {
                builder
                    .header("cache-control", "max-age=1")
                    .body(b"page".to_vec())
                    .expect("response")
            })
        },
    )
    .await;
    site.get("/page", &[]).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(site.get("/page", &[]).await.cache(), "REVALIDATED");
    assert_eq!(site.get("/page", &[]).await.cache(), "HIT");
}

#[tokio::test]
async fn collapsed_requests_get_only_a_coding_they_accept() {
    let site = site(
        json!({ "optimization": caching(60, json!({}), json!({})) }),
        |_, _| async {
            tokio::time::sleep(Duration::from_millis(400)).await;
            Response::builder()
                .header("content-encoding", "br")
                .header("content-type", "text/plain")
                .body(b"brotli bytes".to_vec())
                .expect("response")
        },
    )
    .await;
    let (_, follower) = tokio::join!(site.get("/page", &[b"Accept-Encoding: br, gzip"]), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        site.get("/page", &[]).await
    });
    assert_ne!(follower.cache(), "HIT", "{follower:?}");
}

#[tokio::test]
async fn an_entry_is_keyed_by_what_the_backend_sees() {
    let rule = json!({ "key": { "headers": ["X-Lang"], "cookies": ["lang"] } });
    let site = site(
        json!({ "optimization": caching(60, rule, json!({})) }),
        |req, _| {
            let body = format!(
                "[{}|{}]",
                text(req.headers(), "x-lang"),
                text(req.headers(), "cookie")
            );
            std::future::ready(Response::new(body.into_bytes()))
        },
    )
    .await;

    let nominated = site
        .get("/h", &[b"X-Lang: pl", b"Connection: close, x-lang"])
        .await;
    assert_eq!(nominated.text(), "[|]");
    assert_eq!(site.get("/h", &[b"X-Lang: pl"]).await.text(), "[pl|]");

    site.get("/c", &[b"Cookie: lang=en; lang=xx"]).await;
    let single = site.get("/c", &[b"Cookie: lang=en"]).await;
    assert_eq!(single.text(), "[|lang=en]");
}

#[tokio::test]
async fn a_withdrawn_page_does_not_come_back_through_stale_if_error() {
    let site = site(
        json!({ "optimization": caching(1, json!({}), json!({
            "serve_stale": { "while_revalidate_secs": 0, "if_error_secs": 600 }
        })) }),
        |_, before| {
            let status = [200, 404, 500][before.min(2)];
            std::future::ready(
                Response::builder()
                    .status(status)
                    .body(format!("answer {status}").into_bytes())
                    .expect("response"),
            )
        },
    )
    .await;
    assert_eq!(site.get("/page", &[]).await.status, 200);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(site.get("/page", &[]).await.status, 404);
    assert_eq!(site.get("/page", &[]).await.status, 500);
}

#[tokio::test]
async fn a_backend_that_offers_denser_codings_is_cached() {
    let origin = |req: Request<Bytes>, _| {
        let offered = text(req.headers(), "accept-encoding");
        let coding = if offered.contains("br") {
            Some("br")
        } else if offered.contains("gzip") {
            Some("gzip")
        } else {
            None
        };
        let mut response = Response::builder()
            .header("content-type", "text/plain")
            .header("vary", "Accept-Encoding");
        if let Some(coding) = coding {
            response = response.header("content-encoding", coding);
        }
        std::future::ready(
            response
                .body(coding.unwrap_or("identity").as_bytes().to_vec())
                .expect("response"),
        )
    };
    for gzip_enabled in [true, false] {
        let mut optimization = caching(60, json!({}), json!({}));
        optimization["gzip_enabled"] = json!(gzip_enabled);
        let site = site(json!({ "optimization": optimization }), origin).await;
        for expected in ["MISS", "HIT"] {
            let answer = site
                .get("/page", &[b"Accept-Encoding: gzip, deflate, br, zstd"])
                .await;
            assert_eq!(answer.cache(), expected, "gzip_enabled {gzip_enabled}");
            assert_eq!(answer.header("content-encoding"), Some("gzip"));
            assert_eq!(answer.text(), "gzip");
        }
        for expected in ["MISS", "HIT"] {
            let answer = site.get("/page", &[]).await;
            assert_eq!(answer.cache(), expected);
            assert_eq!(answer.header("content-encoding"), None);
            assert_eq!(answer.text(), "identity");
        }
    }
}

#[tokio::test]
async fn an_expired_entry_is_renewed_by_one_request() {
    let site = site(
        json!({ "optimization": caching(1, json!({}), json!({})) }),
        |_, _| async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            Response::builder()
                .header("etag", "\"v1\"")
                .body(b"page".to_vec())
                .expect("response")
        },
    )
    .await;
    site.get("/page", &[]).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let all = (0..10).map(|_| site.get("/page", &[]));
    for answer in futures_util::future::join_all(all).await {
        assert_eq!(answer.text(), "page");
    }
    assert_eq!(site.origin_requests(), 2);
}

#[tokio::test]
async fn a_purge_stops_what_was_already_being_fetched() {
    let site = site(
        json!({ "optimization": caching(60, json!({}), json!({})) }),
        |_, before| async move {
            tokio::time::sleep(Duration::from_millis(400)).await;
            Response::new(format!("version {before}").into_bytes())
        },
    )
    .await;
    let purge = async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let request = serde_json::from_value(json!({ "urls": ["/page"] })).expect("request");
        site.server.response_cache().purge(HOST, &request);
    };
    let (first, ()) = tokio::join!(site.get("/page", &[]), purge);
    assert_eq!(first.text(), "version 0");
    let next = site.get("/page", &[]).await;
    assert_eq!((next.text().as_str(), next.cache()), ("version 1", "MISS"));
}
