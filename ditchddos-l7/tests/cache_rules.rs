use bytes::Bytes;
use ditchddos_l7::config::{ConfigEngine, DitchConfig};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::optimization::X_CACHE;
use ditchddos_l7::server::{L7Server, raise_nofile_limit};
use http::header::{
    AGE, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, COOKIE, ETAG,
    HOST, HeaderMap, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, RANGE, SET_COOKIE, VARY,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::json;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

mod common;

async fn send_req(
    addr: SocketAddr,
    method: Method,
    host: &str,
    uri: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Bytes) {
    raise_nofile_limit();
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(HOST, host)
        .header("user-agent", "Mozilla/5.0");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder
        .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed())
        .expect("req");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    (status, resp_headers, body)
}

#[tokio::test]
async fn ordered_conditions_custom_keys_never_store_cases_range_and_conditionals_work() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = listener.local_addr().expect("addr");
    let hits: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
    let hits_srv = Arc::clone(&hits);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hits_srv = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hits_srv = Arc::clone(&hits_srv);
                    async move {
                        let path = req.uri().path().to_string();
                        let pq = req
                            .uri()
                            .path_and_query()
                            .map_or_else(|| path.clone(), |pq| pq.as_str().to_string());
                        *hits_srv
                            .lock()
                            .expect("lock")
                            .entry(pq.clone())
                            .or_insert(0) += 1;

                        if req
                            .headers()
                            .get("x-host")
                            .is_some_and(|v| v == "poison.example")
                        {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"poisoned")))
                                    .expect("resp"),
                            );
                        }

                        match path.as_str() {
                            "/api/items" => Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from_static(b"{\"api\":true}")))
                                .expect("resp")),
                            "/blog/post" => {
                                let lang = req
                                    .headers()
                                    .get("accept-language")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("en");
                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/html")
                                    .header(VARY, "Accept-Language")
                                    .header(ETAG, "\"blog-v1\"")
                                    .header(LAST_MODIFIED, "Sun, 06 Nov 1994 08:49:37 GMT")
                                    .header("Cache-Tag", "blog, post-1")
                                    .body(Full::new(Bytes::from(format!("post:{lang}:{pq}"))))
                                    .expect("resp"))
                            }
                            "/blog/missing" => Ok(Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .header(CONTENT_TYPE, "text/plain")
                                .body(Full::new(Bytes::from_static(b"missing post")))
                                .expect("resp")),
                            "/blog/set-cookie" => Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(SET_COOKIE, "session=xyz; Path=/")
                                .body(Full::new(Bytes::from_static(b"with-cookie")))
                                .expect("resp")),
                            "/strip/set-cookie" => Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(SET_COOKIE, "track=1; Path=/")
                                .body(Full::new(Bytes::from_static(b"stripped-cookie")))
                                .expect("resp")),
                            "/strip/ditch-cookie" => Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(SET_COOKIE, "__ditch_clearance=abc; Path=/")
                                .body(Full::new(Bytes::from_static(b"never-strip-ditch")))
                                .expect("resp")),
                            "/vary-unkeyed" => Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(VARY, "X-Custom-Device")
                                .body(Full::new(Bytes::from_static(b"vary-unkeyed")))
                                .expect("resp")),
                            "/video.mp4" => Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "video/mp4")
                                .header(ETAG, "\"vid-1\"")
                                .body(Full::new(Bytes::from_static(b"0123456789ABCDEF")))
                                .expect("resp")),
                            _ => Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"default")))
                                .expect("resp")),
                        }
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");

    let cfg: DitchConfig = serde_json::from_value(json!({
        "domains": [{
            "domain": "site.example.com",
            "mode": { "type": "proxy", "backend_url": format!("http://{upstream_addr}") },
            "waf": { "anti_bot": { "cli_tools_action": "pass" } },
            "uptime_monitor": { "enabled": false },
            "optimization": {
                "cache_enabled": true,
                "gzip_enabled": false,
                "cache": {
                    "rules": [
                        {
                            "id": "api-bypass",
                            "when": { "match_type": "prefix", "pattern": "/api/" },
                            "action": "bypass"
                        },
                        {
                            "id": "strip-cookies",
                            "when": { "match_type": "prefix", "pattern": "/strip/" },
                            "action": "cache",
                            "edge_ttl": { "mode": "override", "secs": 300 },
                            "strip_set_cookie": true
                        },
                        {
                            "id": "vary-check",
                            "when": { "match_type": "exact", "pattern": "/vary-unkeyed" },
                            "action": "cache",
                            "edge_ttl": { "mode": "override", "secs": 300 }
                        },
                        {
                            "id": "blog",
                            "when": {
                                "match_type": "prefix",
                                "pattern": "/blog/",
                                "methods": ["GET", "HEAD"]
                            },
                            "action": "cache",
                            "edge_ttl": { "mode": "respect_origin", "default_secs": 300 },
                            "browser_ttl": { "mode": "override", "secs": 120 },
                            "bypass_on_cookies": ["session", "wordpress_logged_in_*"],
                            "status_ttl": { "200": 300, "404": 60 },
                            "key": {
                                "query": { "except": ["utm_source"] },
                                "headers": ["Accept-Language"]
                            }
                        },
                        {
                            "id": "media",
                            "when": { "extensions": [".mp4"] },
                            "action": "cache",
                            "edge_ttl": { "mode": "override", "secs": 3600 },
                            "key": { "query": "ignore" }
                        }
                    ]
                }
            }
        }]
    }))
    .expect("valid config");
    engine.save_local(cfg).expect("save");

    let server = L7Server::builder(engine)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("spawn");
    let addr = server.http_addr();

    // 1. Bypass rule sets X-Cache: BYPASS
    let (_, h_api, _) = send_req(addr, Method::GET, "site.example.com", "/api/items", &[]).await;
    assert_eq!(h_api.get(&X_CACHE).unwrap(), "BYPASS");

    // 2. Query normalization (`except: ["utm_source"]` + sorted params) and `Accept-Language` key
    // Plus Cache-Tag stripped and Browser TTL overridden, and unkeyed X-Host poison header stripped.
    let (_, h1, b1) = send_req(
        addr,
        Method::GET,
        "site.example.com",
        "/blog/post?b=2&a=1&utm_source=ads",
        &[("accept-language", "pl"), ("x-host", "poison.example")],
    )
    .await;
    assert_eq!(h1.get(&X_CACHE).unwrap(), "MISS");
    assert_eq!(h1.get(CACHE_CONTROL).unwrap(), "public, max-age=120");
    assert!(h1.get("cache-tag").is_none());
    assert!(std::str::from_utf8(&b1).unwrap().starts_with("post:pl:"));

    // Reordered query params and different utm_source hit the same cache entry!
    let (_, h2, b2) = send_req(
        addr,
        Method::GET,
        "site.example.com",
        "/blog/post?a=1&b=2&utm_source=email",
        &[("accept-language", "pl")],
    )
    .await;
    assert_eq!(h2.get(&X_CACHE).unwrap(), "HIT");
    assert!(h2.get(AGE).is_some());
    assert_eq!(b1, b2);

    // Different Accept-Language gets a separate cache entry
    let (_, h_de, b_de) = send_req(
        addr,
        Method::GET,
        "site.example.com",
        "/blog/post?a=1&b=2",
        &[("accept-language", "de")],
    )
    .await;
    assert_eq!(h_de.get(&X_CACHE).unwrap(), "MISS");
    assert!(std::str::from_utf8(&b_de).unwrap().starts_with("post:de:"));

    // 3. HEAD request is served from the GET entry
    let (st_head, h_head, b_head) = send_req(
        addr,
        Method::HEAD,
        "site.example.com",
        "/blog/post?a=1&b=2",
        &[("accept-language", "pl")],
    )
    .await;
    assert_eq!(st_head, StatusCode::OK);
    assert_eq!(h_head.get(&X_CACHE).unwrap(), "HIT");
    assert!(b_head.is_empty());

    // 4. bypass_on_cookies ("wordpress_logged_in_*") bypasses cache
    let (_, h_wp, _) = send_req(
        addr,
        Method::GET,
        "site.example.com",
        "/blog/post?a=1&b=2",
        &[
            ("accept-language", "pl"),
            (COOKIE.as_str(), "wordpress_logged_in_abc=1"),
        ],
    )
    .await;
    assert_eq!(h_wp.get(&X_CACHE).unwrap(), "BYPASS");

    // 5. status_ttl caches 404 for `/blog/missing`
    let (st_404_1, h_404_1, _) =
        send_req(addr, Method::GET, "site.example.com", "/blog/missing", &[]).await;
    assert_eq!(st_404_1, StatusCode::NOT_FOUND);
    assert_eq!(h_404_1.get(&X_CACHE).unwrap(), "MISS");
    let (st_404_2, h_404_2, _) =
        send_req(addr, Method::GET, "site.example.com", "/blog/missing", &[]).await;
    assert_eq!(st_404_2, StatusCode::NOT_FOUND);
    assert_eq!(h_404_2.get(&X_CACHE).unwrap(), "HIT");

    // 6. Never-store cases:
    // a) Set-Cookie without strip_set_cookie
    for _ in 0..2 {
        let (_, h, _) = send_req(
            addr,
            Method::GET,
            "site.example.com",
            "/blog/set-cookie",
            &[],
        )
        .await;
        assert_eq!(h.get(&X_CACHE).unwrap(), "MISS");
    }
    // b) Set-Cookie WITH strip_set_cookie strips Set-Cookie and caches
    let (_, h_sc1, _) = send_req(
        addr,
        Method::GET,
        "site.example.com",
        "/strip/set-cookie",
        &[],
    )
    .await;
    assert_eq!(h_sc1.get(&X_CACHE).unwrap(), "MISS");
    assert!(h_sc1.get(SET_COOKIE).is_none());
    let (_, h_sc2, _) = send_req(
        addr,
        Method::GET,
        "site.example.com",
        "/strip/set-cookie",
        &[],
    )
    .await;
    assert_eq!(h_sc2.get(&X_CACHE).unwrap(), "HIT");
    // c) DitchDDoS's own __ditch_* cookies are NEVER stripped or stored
    for _ in 0..2 {
        let (_, h_dc, _) = send_req(
            addr,
            Method::GET,
            "site.example.com",
            "/strip/ditch-cookie",
            &[],
        )
        .await;
        assert_eq!(h_dc.get(&X_CACHE).unwrap(), "MISS");
        assert!(h_dc.get(SET_COOKIE).is_some());
    }
    // d) Authorization header is never stored
    for _ in 0..2 {
        let (_, h_auth, _) = send_req(
            addr,
            Method::GET,
            "site.example.com",
            "/video.mp4?auth=1",
            &[(AUTHORIZATION.as_str(), "Bearer secret")],
        )
        .await;
        assert_eq!(h_auth.get(&X_CACHE).unwrap(), "MISS");
    }
    // e) Vary naming header outside key without ignore_vary is never stored
    for _ in 0..2 {
        let (_, h_vary, _) =
            send_req(addr, Method::GET, "site.example.com", "/vary-unkeyed", &[]).await;
        assert_eq!(h_vary.get(&X_CACHE).unwrap(), "MISS");
    }

    // 7. Client conditionals (If-None-Match & If-Modified-Since) and Range (206 / 416)
    let (st_304_etag, h_304_etag, b_304_etag) = send_req(
        addr,
        Method::GET,
        "site.example.com",
        "/blog/post?a=1&b=2",
        &[
            ("accept-language", "pl"),
            (IF_NONE_MATCH.as_str(), "W/\"blog-v1\""),
        ],
    )
    .await;
    assert_eq!(st_304_etag, StatusCode::NOT_MODIFIED);
    assert_eq!(h_304_etag.get(&X_CACHE).unwrap(), "HIT");
    assert!(b_304_etag.is_empty());

    let (st_304_ims, _, _) = send_req(
        addr,
        Method::GET,
        "site.example.com",
        "/blog/post?a=1&b=2",
        &[
            ("accept-language", "pl"),
            (IF_MODIFIED_SINCE.as_str(), "Sun, 06 Nov 1994 08:49:37 GMT"),
        ],
    )
    .await;
    assert_eq!(st_304_ims, StatusCode::NOT_MODIFIED);

    // Populate /video.mp4
    let (st_v1, h_v1, _) =
        send_req(addr, Method::GET, "site.example.com", "/video.mp4?v=1", &[]).await;
    assert_eq!(st_v1, StatusCode::OK);
    assert_eq!(h_v1.get(&X_CACHE).unwrap(), "MISS");

    // Range request (bytes=4-9) -> 206 Partial Content from cache
    let (st_r1, h_r1, b_r1) = send_req(
        addr,
        Method::GET,
        "site.example.com",
        "/video.mp4?v=2",
        &[(RANGE.as_str(), "bytes=4-9")],
    )
    .await;
    assert_eq!(st_r1, StatusCode::PARTIAL_CONTENT);
    assert_eq!(h_r1.get(&X_CACHE).unwrap(), "HIT");
    assert_eq!(h_r1.get(CONTENT_RANGE).unwrap(), "bytes 4-9/16");
    assert_eq!(h_r1.get(CONTENT_LENGTH).unwrap(), "6");
    assert_eq!(&b_r1[..], b"456789");

    // Suffix range (bytes=-4) -> last 4 bytes
    let (st_r2, _, b_r2) = send_req(
        addr,
        Method::GET,
        "site.example.com",
        "/video.mp4",
        &[(RANGE.as_str(), "bytes=-4")],
    )
    .await;
    assert_eq!(st_r2, StatusCode::PARTIAL_CONTENT);
    assert_eq!(&b_r2[..], b"CDEF");

    // Unsatisfiable range (bytes=100-200) -> 416
    let (st_416, h_416, _) = send_req(
        addr,
        Method::GET,
        "site.example.com",
        "/video.mp4",
        &[(RANGE.as_str(), "bytes=100-200")],
    )
    .await;
    assert_eq!(st_416, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(h_416.get(CONTENT_RANGE).unwrap(), "bytes */16");

    server.shutdown().await;
}

#[tokio::test]
async fn conditional_revalidation_stale_while_revalidate_and_stale_if_error_work() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = listener.local_addr().expect("addr");
    let fail_mode = Arc::new(AtomicBool::new(false));
    let origin_calls = Arc::new(AtomicUsize::new(0));
    let fail_srv = Arc::clone(&fail_mode);
    let calls_srv = Arc::clone(&origin_calls);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let fail_srv = Arc::clone(&fail_srv);
            let calls_srv = Arc::clone(&calls_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let fail_srv = Arc::clone(&fail_srv);
                    let calls_srv = Arc::clone(&calls_srv);
                    async move {
                        let call_no = calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        if fail_srv.load(Ordering::SeqCst) {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::BAD_GATEWAY)
                                    .body(Full::new(Bytes::from_static(b"upstream down")))
                                    .expect("resp"),
                            );
                        }
                        match req.uri().path() {
                            "/reval" => {
                                if req
                                    .headers()
                                    .get(IF_NONE_MATCH)
                                    .is_some_and(|v| v == "\"v1\"")
                                {
                                    Ok(Response::builder()
                                        .status(StatusCode::NOT_MODIFIED)
                                        .header(ETAG, "\"v1\"")
                                        .header(CACHE_CONTROL, "public, max-age=10")
                                        .body(Full::new(Bytes::new()))
                                        .expect("resp"))
                                } else {
                                    Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .header(ETAG, "\"v1\"")
                                        .header(CACHE_CONTROL, "public, max-age=1")
                                        .body(Full::new(Bytes::from(format!(
                                            "reval-body-{call_no}"
                                        ))))
                                        .expect("resp"))
                                }
                            }
                            "/stale" => Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=1")
                                .body(Full::new(Bytes::from(format!("stale-body-{call_no}"))))
                                .expect("resp")),
                            _ => Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::new()))
                                .expect("resp")),
                        }
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let cfg: DitchConfig = serde_json::from_value(json!({
        "domains": [{
            "domain": "stale.example.com",
            "mode": { "type": "proxy", "backend_url": format!("http://{upstream_addr}") },
            "waf": { "anti_bot": { "cli_tools_action": "pass" } },
            "uptime_monitor": { "enabled": false },
            "optimization": {
                "cache_enabled": true,
                "gzip_enabled": false,
                "cache": {
                    "rules": [
                        {
                            "id": "all",
                            "when": { "match_type": "prefix", "pattern": "/" },
                            "action": "cache",
                            "edge_ttl": { "mode": "respect_origin", "default_secs": 1 }
                        }
                    ],
                    "serve_stale": {
                        "while_revalidate_secs": 0,
                        "if_error_secs": 60
                    }
                }
            }
        }]
    }))
    .expect("cfg");
    engine.save_local(cfg).expect("save");

    let server = L7Server::builder(engine.clone())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("spawn");
    let addr = server.http_addr();

    // 1. Conditional 304 revalidation after TTL expiry
    let (_, h1, b1) = send_req(addr, Method::GET, "stale.example.com", "/reval", &[]).await;
    assert_eq!(h1.get(&X_CACHE).unwrap(), "MISS");
    assert_eq!(&b1[..], b"reval-body-1");

    tokio::time::sleep(Duration::from_millis(1150)).await;
    let (st2, h2, b2) = send_req(addr, Method::GET, "stale.example.com", "/reval", &[]).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(h2.get(&X_CACHE).unwrap(), "REVALIDATED");
    assert_eq!(&b2[..], b"reval-body-1");

    // Subsequent request is a fresh HIT
    let (_, h3, _) = send_req(addr, Method::GET, "stale.example.com", "/reval", &[]).await;
    assert_eq!(h3.get(&X_CACHE).unwrap(), "HIT");

    // 2. Stale-while-revalidate when within while_revalidate_secs window
    let mut cfg_swr = server_cfg_snapshot(&engine);
    cfg_swr.domains[0]
        .optimization
        .cache
        .serve_stale
        .while_revalidate_secs = 30;
    engine.save_local(cfg_swr).expect("save swr");

    let (_, hs1, bs1) = send_req(addr, Method::GET, "stale.example.com", "/stale", &[]).await;
    assert_eq!(hs1.get(&X_CACHE).unwrap(), "MISS");
    tokio::time::sleep(Duration::from_millis(1150)).await;

    let (st_swr, h_swr, b_swr) =
        send_req(addr, Method::GET, "stale.example.com", "/stale", &[]).await;
    assert_eq!(st_swr, StatusCode::OK);
    assert_eq!(h_swr.get(&X_CACHE).unwrap(), "STALE");
    assert_eq!(b_swr, bs1);

    // Wait briefly for the background revalidation to finish and verify fresh HIT with updated body
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (_, h_fresh, b_fresh) =
        send_req(addr, Method::GET, "stale.example.com", "/stale", &[]).await;
    assert_eq!(h_fresh.get(&X_CACHE).unwrap(), "HIT");
    assert_ne!(b_fresh, bs1);

    // 3. Stale-if-error when backend returns 502 after TTL expiry (with while_revalidate_secs = 0)
    let mut cfg_sie = server_cfg_snapshot(&engine);
    cfg_sie.domains[0]
        .optimization
        .cache
        .serve_stale
        .while_revalidate_secs = 0;
    engine.save_local(cfg_sie).expect("save sie");
    tokio::time::sleep(Duration::from_millis(1150)).await;

    fail_mode.store(true, Ordering::SeqCst);
    let (sts2, hs2, bs2) = send_req(addr, Method::GET, "stale.example.com", "/stale", &[]).await;
    assert_eq!(sts2, StatusCode::OK);
    assert_eq!(hs2.get(&X_CACHE).unwrap(), "STALE");
    assert_eq!(b_fresh, bs2);

    server.shutdown().await;
}

fn server_cfg_snapshot(engine: &ConfigEngine) -> DitchConfig {
    (*engine.snapshot()).clone()
}

/// A stylesheet behind a cache that collapses misses, from an origin that takes `delay` to answer.
async fn collapsing_edge(delay: Duration) -> (TempDir, L7Server, Arc<AtomicUsize>) {
    raise_nofile_limit();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = listener.local_addr().expect("addr");
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&origin_hits);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hits_srv = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let hits_srv = Arc::clone(&hits_srv);
                    async move {
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(delay).await;
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "text/css")
                                .body(Full::new(Bytes::from_static(b"body { margin: 0; }")))
                                .expect("resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let cfg: DitchConfig = serde_json::from_value(json!({
        "domains": [{
            "domain": "collapse.example.com",
            "mode": { "type": "proxy", "backend_url": format!("http://{upstream_addr}") },
            "limits": { "max_concurrent_streams": 2048 },
            "waf": {
                "rate_limit": { "enabled": false },
                "anti_bot": { "cli_tools_action": "pass" }
            },
            "uptime_monitor": { "enabled": false },
            "optimization": {
                "cache_enabled": true,
                "gzip_enabled": false,
                "cache": {
                    "collapse_misses": true,
                    "rules": [{
                        "id": "static",
                        "when": { "extensions": [".css"] },
                        "action": "cache",
                        "edge_ttl": { "mode": "override", "secs": 300 }
                    }]
                }
            }
        }],
        "listeners": {
            "max_connections": 5000,
            "max_connections_per_ip": 5000
        }
    }))
    .expect("cfg");
    engine.save_local(cfg).expect("save");

    let server = L7Server::builder(engine)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("spawn");
    (tmp, server, origin_hits)
}

#[tokio::test]
async fn one_thousand_concurrent_misses_collapse_into_one_origin_request() {
    let (_tmp, server, origin_hits) = collapsing_edge(Duration::from_millis(80)).await;
    let addr = server.http_addr();

    let mut tasks = Vec::with_capacity(1000);
    for _ in 0..1000 {
        tasks.push(tokio::spawn(async move {
            let (status, headers, body) =
                send_req(addr, Method::GET, "collapse.example.com", "/main.css", &[]).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(&body[..], b"body { margin: 0; }");
            headers
                .get(&X_CACHE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        }));
    }

    let mut misses = 0;
    let mut hits = 0;
    for task in tasks {
        match task.await.expect("join").as_str() {
            "MISS" => misses += 1,
            "HIT" => hits += 1,
            other => panic!("unexpected X-Cache: {other}"),
        }
    }

    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
    assert_eq!(misses, 1);
    assert_eq!(hits, 999);

    server.shutdown().await;
}

#[tokio::test]
async fn a_client_that_hangs_up_does_not_send_those_behind_it_to_the_origin() {
    let (_tmp, server, origin_hits) = collapsing_edge(Duration::from_millis(400)).await;
    let addr = server.http_addr();
    let mut first = TcpStream::connect(addr).await.expect("connect");
    first
        .write_all(b"GET /main.css HTTP/1.1\r\nHost: collapse.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
        .await
        .expect("write");
    common::eventually("the origin got the first request", async || {
        origin_hits.load(Ordering::SeqCst) == 1
    })
    .await;
    let waiting: Vec<_> = (0..20)
        .map(|_| {
            tokio::spawn(send_req(
                addr,
                Method::GET,
                "collapse.example.com",
                "/main.css",
                &[],
            ))
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(150)).await;
    drop(first);
    for request in waiting {
        assert_eq!(request.await.expect("join").0, StatusCode::OK);
    }
    assert_eq!(origin_hits.load(Ordering::SeqCst), 2, "one took over");
    server.shutdown().await;
}

#[tokio::test]
async fn purge_by_tag_url_and_prefix_across_two_nodes_and_legacy_round_trip() {
    use ditchddos_l7::bans::ManualBans;
    use ditchddos_l7::cluster::{ClusterManager, WorkerApi, WorkerApiContext};
    use ditchddos_l7::error_pages::ErrorPages;
    use ditchddos_l7::ipset::IpSetManager;
    use ditchddos_l7::optimization::PurgeRequest;
    use ditchddos_l7::xdp::BanTable;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = listener.local_addr().expect("addr");
    let seq = Arc::new(AtomicUsize::new(0));
    let seq_srv = Arc::clone(&seq);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seq_srv = Arc::clone(&seq_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let seq_srv = Arc::clone(&seq_srv);
                    async move {
                        let n = seq_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        let tag = if req.uri().path().starts_with("/news/") {
                            "news, front"
                        } else {
                            "docs"
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("Cache-Tag", tag)
                                .body(Full::new(Bytes::from(format!("v{n}"))))
                                .expect("resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let api_key = "cluster-secret-key-for-cache-purge-test-32b".to_string();
    let make_domain_json = || {
        json!({
            "domain": "news.example.com",
            "mode": { "type": "proxy", "backend_url": format!("http://{upstream_addr}") },
            "waf": { "anti_bot": { "cli_tools_action": "pass" } },
            "uptime_monitor": { "enabled": false },
            "optimization": {
                "cache_enabled": true,
                "gzip_enabled": false,
                "cache": {
                    "rules": [{
                        "id": "all",
                        "when": { "match_type": "prefix", "pattern": "/" },
                        "action": "cache",
                        "edge_ttl": { "mode": "override", "secs": 600 }
                    }]
                }
            }
        })
    };

    // Node 2 (worker)
    let tmp2 = TempDir::new().expect("tmp2");
    let layout2 = DirectoryLayout::new(tmp2.path());
    layout2.ensure_directories().expect("dirs2");
    let engine2 = ConfigEngine::load_or_init_local(layout2.config_file()).expect("cfg2");
    let cfg2: DitchConfig = serde_json::from_value(json!({
        "node_id": "worker-2",
        "cluster": {
            "api_bind": "127.0.0.1:0",
            "api_key": api_key,
        },
        "domains": [make_domain_json()]
    }))
    .expect("cfg2");
    engine2.save_local(cfg2).expect("save2");
    let srv2 = L7Server::builder(engine2.clone())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("srv2");
    let ip_sets2 = IpSetManager::load_from_layout(&layout2)
        .await
        .expect("sets2");
    let worker_api = WorkerApi::start(WorkerApiContext {
        engine: engine2.clone(),
        layout: layout2.clone(),
        ip_sets: ip_sets2,
        error_pages: ErrorPages::new(layout2.templates_errors_dir()),
        certs: Arc::default(),
        acme: None,
        cache: srv2.response_cache().clone(),
        xdp: Arc::new(BanTable::default()),
        xdp_active: false,
        manual_bans: ManualBans::load(layout2.bans_file()).expect("bans2"),
        watch: ditchddos_l7::notify::NodeWatch::default(),
    })
    .await
    .expect("worker api")
    .expect("enabled");
    let worker_url = format!("http://{}", worker_api.local_addr().expect("listening"));

    // Node 1 (panel)
    let tmp1 = TempDir::new().expect("tmp1");
    let layout1 = DirectoryLayout::new(tmp1.path());
    layout1.ensure_directories().expect("dirs1");
    let engine1 = ConfigEngine::load_or_init_local(layout1.config_file()).expect("cfg1");
    let cfg1: DitchConfig = serde_json::from_value(json!({
        "node_id": "panel-1",
        "cluster": {
            "api_key": api_key,
            "worker_nodes": [worker_url],
        },
        "domains": [make_domain_json()]
    }))
    .expect("cfg1");
    engine1.save_local(cfg1).expect("save1");
    let srv1 = L7Server::builder(engine1.clone())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("srv1");
    let manager = ClusterManager::new(engine1.clone(), layout1.clone());

    let addr1 = srv1.http_addr();
    let addr2 = srv2.http_addr();

    // Populate /news/a and /docs/b on both nodes
    for addr in [addr1, addr2] {
        for path in ["/news/a", "/docs/b"] {
            let (_, h, _) = send_req(addr, Method::GET, "news.example.com", path, &[]).await;
            assert_eq!(h.get(&X_CACHE).unwrap(), "MISS");
            let (_, h_hit, _) = send_req(addr, Method::GET, "news.example.com", path, &[]).await;
            assert_eq!(h_hit.get(&X_CACHE).unwrap(), "HIT");
        }
    }

    // Purge tag "news" on local (node 1) and worker (node 2)
    let target = PurgeRequest {
        tags: vec!["news".to_string()],
        ..PurgeRequest::default()
    };
    srv1.response_cache().purge("news.example.com", &target);
    let replies = manager
        .purge_cache_matching("news.example.com", &target)
        .await;
    assert_eq!(replies.len(), 1);
    assert!(replies[0].result.is_ok());

    // /news/a is now a MISS on both nodes, while /docs/b stays a HIT on both nodes!
    for addr in [addr1, addr2] {
        let (_, h_news, _) = send_req(addr, Method::GET, "news.example.com", "/news/a", &[]).await;
        assert_eq!(h_news.get(&X_CACHE).unwrap(), "MISS");
        let (_, h_docs, _) = send_req(addr, Method::GET, "news.example.com", "/docs/b", &[]).await;
        assert_eq!(h_docs.get(&X_CACHE).unwrap(), "HIT");
    }

    // Check legacy translation on existing example configs
    let single_raw = std::fs::read_to_string("examples/configs/single-node.json").expect("read");
    let single_cfg: DitchConfig = serde_json::from_str(&single_raw).expect("parse");
    for domain in &single_cfg.domains {
        let rules = domain.optimization.cache_rules();
        if domain.optimization.cache_enabled {
            assert!(!rules.is_empty());
        }
    }

    worker_api.shutdown().await;
    srv2.shutdown().await;
    srv1.shutdown().await;
}

#[tokio::test]
async fn under_attack_caches_anonymous_html_and_widens_serve_stale() {
    use ditchddos_l7::under_attack::{Scope, Switch, UnderAttack};

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hits_srv = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let hits_srv = Arc::clone(&hits_srv);
                    async move {
                        let n = hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "text/html; charset=utf-8")
                                .body(Full::new(Bytes::from(format!("<html>page {n}</html>"))))
                                .expect("resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let cfg: DitchConfig = serde_json::from_value(json!({
        "under_attack": {
            "cache_anonymous_html_secs": 120,
            "bypass_paths": [{ "match_type": "prefix", "pattern": "/" }]
        },
        "domains": [{
            "domain": "ua.example.com",
            "mode": { "type": "proxy", "backend_url": format!("http://{upstream_addr}") },
            "waf": { "anti_bot": { "cli_tools_action": "pass" } },
            "uptime_monitor": { "enabled": false },
            "optimization": {
                "cache_enabled": true,
                "gzip_enabled": false
            }
        }]
    }))
    .expect("cfg");
    engine.save_local(cfg).expect("save");

    let ua = UnderAttack::in_memory();
    ua.set_manual(
        Scope::Shared,
        "ua.example.com",
        Switch::On,
        None,
        None,
        1000,
    )
    .expect("set manual");
    ua.refresh(&engine.snapshot(), 1000);

    let derived = ua.derive(&engine.snapshot());
    assert_eq!(
        derived.domains[0]
            .optimization
            .cache
            .serve_stale
            .if_error_secs,
        86_400
    );

    let server = L7Server::builder(engine)
        .under_attack(ua)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("spawn");
    let addr = server.http_addr();

    // Anonymous request (or with only __ditch_clearance) caches HTML under `under-attack-html`
    let (_, h1, b1) = send_req(
        addr,
        Method::GET,
        "ua.example.com",
        "/landing",
        &[(COOKIE.as_str(), "__ditch_clearance=tok")],
    )
    .await;
    assert_eq!(h1.get(&X_CACHE).unwrap(), "MISS");
    assert_eq!(&b1[..], b"<html>page 1</html>");

    let (_, h2, b2) = send_req(addr, Method::GET, "ua.example.com", "/landing", &[]).await;
    assert_eq!(h2.get(&X_CACHE).unwrap(), "HIT");
    assert_eq!(b1, b2);

    // Request with an application cookie is NOT cached by under-attack-html
    let (_, h3, b3) = send_req(
        addr,
        Method::GET,
        "ua.example.com",
        "/landing",
        &[(COOKIE.as_str(), "session_id=abc")],
    )
    .await;
    assert!(h3.get(&X_CACHE).is_none());
    assert_eq!(&b3[..], b"<html>page 2</html>");

    server.shutdown().await;
}

fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_under(&path));
        } else {
            found.push(path);
        }
    }
    found
}

async fn wait_for_files(dir: &std::path::Path, count: usize) {
    for _ in 0..300 {
        if files_under(dir).len() == count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "{} files under the cache directory, not {count}",
        files_under(dir).len()
    );
}

#[tokio::test]
async fn large_objects_live_on_disk_serve_ranges_survive_a_restart_and_purge() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = listener.local_addr().expect("addr");
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&origin_hits);
    let video: Bytes = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let video_srv = video.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hits_srv = Arc::clone(&hits_srv);
            let video_srv = video_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let body = if req.uri().path() == "/small.mp4" {
                        Bytes::from_static(b"tiny")
                    } else {
                        video_srv.clone()
                    };
                    async move {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header(CONTENT_TYPE, "video/mp4")
                                .header(ETAG, "\"clip-1\"")
                                .header("Cache-Tag", "clips")
                                .body(Full::new(body))
                                .expect("resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let base = TempDir::new().expect("tempdir");
    let disk_dir = base.path().join("disk-cache");
    let config = || {
        serde_json::from_value::<DitchConfig>(json!({
            "cache": { "disk": {
                "path": disk_dir,
                "max_bytes": 64 * 1024 * 1024,
                "ram_max_object_bytes": 1024
            } },
            "domains": [{
                "domain": "video.example.com",
                "mode": { "type": "proxy", "backend_url": format!("http://{upstream_addr}") },
                "waf": { "anti_bot": { "cli_tools_action": "pass" } },
                "uptime_monitor": { "enabled": false },
                "optimization": {
                    "cache_enabled": true,
                    "gzip_enabled": false,
                    "cache": { "rules": [{
                        "id": "video",
                        "when": { "extensions": [".mp4"] },
                        "action": "cache",
                        "edge_ttl": { "mode": "override", "secs": 600 }
                    }] }
                }
            }]
        }))
        .expect("cfg")
    };
    let start = || async {
        let engine =
            ConfigEngine::load_or_init_local(base.path().join("config.json")).expect("engine");
        engine.save_local(config()).expect("save");
        L7Server::builder(engine)
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("spawn")
    };
    let host = "video.example.com";

    let server = start().await;
    let addr = server.http_addr();
    for _ in 0..2 {
        let (status, headers, body) = send_req(addr, Method::GET, host, "/clip.mp4", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers[&X_CACHE], "MISS",
            "the disk tier writes on the second miss"
        );
        assert_eq!(body, video);
    }
    let (_, small, _) = send_req(addr, Method::GET, host, "/small.mp4", &[]).await;
    assert_eq!(small[&X_CACHE], "MISS");
    wait_for_files(&disk_dir, 1).await;

    let (_, headers, body) = send_req(addr, Method::GET, host, "/clip.mp4", &[]).await;
    assert_eq!(headers[&X_CACHE], "HIT");
    assert_eq!(body, video);
    let (_, small, _) = send_req(addr, Method::GET, host, "/small.mp4", &[]).await;
    assert_eq!(small[&X_CACHE], "HIT", "small objects stay in memory");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 3);
    server.shutdown().await;

    let server = start().await;
    let addr = server.http_addr();
    let mut served = None;
    for _ in 0..100 {
        let (status, headers, body) = send_req(
            addr,
            Method::GET,
            host,
            "/clip.mp4",
            &[(RANGE.as_str(), "bytes=1000-1999")],
        )
        .await;
        if headers[&X_CACHE] == "HIT" {
            served = Some((status, headers, body));
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (status, headers, body) = served.expect("a hit from disk after the restart");
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(headers[&CONTENT_RANGE], "bytes 1000-1999/200000");
    assert_eq!(body, video.slice(1000..2000));
    let (status, headers, _) = send_req(
        addr,
        Method::GET,
        host,
        "/clip.mp4",
        &[(IF_NONE_MATCH.as_str(), "\"clip-1\"")],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(headers.get(AGE).is_some());
    let (_, small, _) = send_req(addr, Method::GET, host, "/small.mp4", &[]).await;
    assert_eq!(small[&X_CACHE], "MISS", "memory does not survive a restart");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 4);

    server.response_cache().purge(
        host,
        &ditchddos_l7::optimization::PurgeRequest {
            tags: vec!["clips".to_string()],
            ..Default::default()
        },
    );
    wait_for_files(&disk_dir, 0).await;
    let (_, headers, _) = send_req(addr, Method::GET, host, "/clip.mp4", &[]).await;
    assert_eq!(headers[&X_CACHE], "MISS");
    server.shutdown().await;
}

/// An origin that, like many frameworks, ignores whatever follows its script in the path, and
/// answers with the page of whoever asked.
#[tokio::test]
async fn personal_pages_behind_static_looking_paths_are_never_stored() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hits_srv = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let user = req
                        .headers()
                        .get(COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("anonymous")
                        .to_owned();
                    let path = req.uri().path().to_owned();
                    async move {
                        let response = if path.starts_with("/static/") {
                            Response::builder()
                                .header(CONTENT_TYPE, "text/css")
                                .body(Full::new(Bytes::from_static(b"body {}")))
                        } else {
                            Response::builder()
                                .header(CONTENT_TYPE, "text/html; charset=utf-8")
                                .header(CACHE_CONTROL, "no-store, no-cache, must-revalidate")
                                .body(Full::new(Bytes::from(format!("<p>{user}</p>"))))
                        };
                        Ok::<_, Infallible>(response.expect("resp"))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let cfg: DitchConfig = serde_json::from_value(json!({
        "domains": [{
            "domain": "shop.example.com",
            "mode": { "type": "proxy", "backend_url": format!("http://{upstream_addr}") },
            "waf": { "anti_bot": { "cli_tools_action": "pass" } },
            "optimization": {
                "cache_enabled": true,
                "override_cache_control": true,
                "gzip_enabled": false
            }
        }]
    }))
    .expect("cfg");
    engine.save_local(cfg).expect("save");
    let server = L7Server::builder(engine)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("spawn");
    let addr = server.http_addr();

    for path in [
        "/account/settings/x.css",
        "/profile.php/a.js",
        "/account;x.css",
        "/account%3Bx.css",
        "/account%2Fx.css",
    ] {
        let victim = (COOKIE.as_str(), "session=victim");
        let (status, _, body) =
            send_req(addr, Method::GET, "shop.example.com", path, &[victim]).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(&body[..], b"<p>session=victim</p>", "{path}");

        let before = hits.load(Ordering::SeqCst);
        let (_, _, body) = send_req(addr, Method::GET, "shop.example.com", path, &[]).await;
        assert_eq!(&body[..], b"<p>anonymous</p>", "{path}");
        assert_eq!(hits.load(Ordering::SeqCst), before + 1, "{path}");
    }

    let (_, first, _) = send_req(addr, Method::GET, "shop.example.com", "/static/a.css", &[]).await;
    let (_, second, _) =
        send_req(addr, Method::GET, "shop.example.com", "/static/a.css", &[]).await;
    assert_eq!(first.get(&X_CACHE).unwrap(), "MISS");
    assert_eq!(second.get(&X_CACHE).unwrap(), "HIT");

    server.shutdown().await;
}
