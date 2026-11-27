use async_compression::tokio::write::GzipDecoder;
use bytes::{Buf, Bytes};
use ditchddos_l7::config::{
    ChallengeConfig, ConfigEngine, CorsConfig, DitchConfig, DomainConfig, DomainLimits, DomainMode,
    DomainWafConfig, ErrorPageConfig, HeadersConfig, OptimizationConfig, ProtocolConfig,
    TlsCertConfig, UptimeMonitorConfig,
};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::optimization::X_CACHE;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes, ring_crypto_provider};
use futures_util::stream;
use http::header::{
    ACCEPT_ENCODING, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG,
    HOST, VARY,
};
use http::{Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

fn generate_test_cert(san_names: &[&str]) -> (String, String, CertificateDer<'static>) {
    let certified = rcgen::generate_simple_self_signed(
        san_names
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<_>>(),
    )
    .expect("rcgen cert");
    let der = certified.cert.der().clone();
    (
        certified.cert.pem(),
        certified.signing_key.serialize_pem(),
        der,
    )
}

fn build_rustls_client_config(
    roots: &[CertificateDer<'static>],
    alpn: &[&[u8]],
) -> Arc<rustls::ClientConfig> {
    let mut store = RootCertStore::empty();
    for cert in roots {
        store.add(cert.clone()).expect("add root");
    }
    static VERSIONS: &[&rustls::SupportedProtocolVersion] =
        &[&rustls::version::TLS13, &rustls::version::TLS12];
    let mut cfg = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(VERSIONS)
        .expect("versions")
        .with_root_certificates(store)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

async fn gunzip_bytes(compressed: &[u8]) -> Vec<u8> {
    let mut decoder = GzipDecoder::new(Vec::new());
    decoder
        .write_all(compressed)
        .await
        .expect("valid gzip stream");
    decoder.shutdown().await.expect("gzip trailer valid");
    decoder.into_inner()
}

fn make_domain(domain: &str, mode: DomainMode, optimization: OptimizationConfig) -> DomainConfig {
    DomainConfig {
        domain: domain.to_string(),
        mode,
        protocols: ProtocolConfig::default(),
        tls: TlsCertConfig::default(),
        limits: DomainLimits::default(),
        optimization,
        uptime_monitor: UptimeMonitorConfig::default(),
        waf: DomainWafConfig::default(),
        error_pages: ErrorPageConfig::default(),
        challenge: ChallengeConfig::default(),
        cors: CorsConfig::default(),
        headers: HeadersConfig::default(),
    }
}

async fn send_h1_request(
    addr: SocketAddr,
    method: Method,
    host: &str,
    uri: &str,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, http::HeaderMap, Bytes) {
    let tcp = TcpStream::connect(addr).await.expect("connect h1");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1 handshake");
    tokio::spawn(conn);

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(HOST, host);
    for &(k, v) in extra_headers {
        builder = builder.header(k, v);
    }
    let req = builder.body(Empty::<Bytes>::new()).expect("build req");
    let resp = sender.send_request(req).await.expect("send req");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, headers, body)
}

#[tokio::test]
async fn static_hosting_serves_index_mimes_streams_and_blocks_all_traversal_vectors() {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path().join("etc_ditch"));
    layout.ensure_directories().expect("dirs");

    let outside_secret = tmp.path().join("outside_secret.txt");
    std::fs::write(&outside_secret, b"TOP_SECRET_HOST_FILE").expect("write secret");

    let web_root = tmp.path().join("www_static");
    std::fs::create_dir_all(web_root.join("docs")).expect("docs dir");
    std::fs::create_dir_all(web_root.join("empty_dir")).expect("empty_dir");
    std::fs::create_dir_all(web_root.join("assets")).expect("assets dir");

    let root_html = format!(
        "<!DOCTYPE html><html><body>{}</body></html>",
        "Welcome to DitchDDoS Static Hosting! ".repeat(50)
    );
    std::fs::write(web_root.join("index.html"), root_html.as_bytes()).expect("root index");
    std::fs::write(web_root.join("docs/index.html"), b"<h1>Docs Home</h1>").expect("docs index");

    let css_payload = "body { background: #0b0e14; color: #e2e8f0; }\n".repeat(40);
    std::fs::write(web_root.join("assets/main.css"), css_payload.as_bytes()).expect("css");
    std::fs::write(web_root.join("assets/logo.webp"), vec![0x52u8; 512]).expect("webp");
    std::fs::write(web_root.join("assets/font.woff2"), vec![0x77u8; 256]).expect("woff2");

    let large_bin: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
    std::fs::write(web_root.join("assets/archive.bin"), &large_bin).expect("large bin");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_secret, web_root.join("escape_link.txt")).expect("symlink outside");
        std::fs::create_dir_all(web_root.join("bad_index_dir")).expect("bad_index_dir");
        symlink(&outside_secret, web_root.join("bad_index_dir/index.html"))
            .expect("symlink index outside");
        symlink(
            web_root.join("assets/main.css"),
            web_root.join("valid_internal_link.css"),
        )
        .expect("internal symlink");
    }

    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let mut cfg = DitchConfig::default();
    cfg.domains.push(make_domain(
        "static.example.com",
        DomainMode::Static {
            root_dir: PathBuf::from(&web_root),
        },
        OptimizationConfig::default(),
    ));
    config_engine.save_local(cfg).expect("save");

    let server = L7Server::builder(config_engine)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("spawn server");
    let addr = server.http_addr();

    // 1. Root `/` resolves `index.html` and compresses > 1KB HTML when client accepts gzip.
    let (status, headers, body) = send_h1_request(
        addr,
        Method::GET,
        "static.example.com",
        "/",
        &[("accept-encoding", "gzip")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        headers.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let decompressed = gunzip_bytes(&body).await;
    assert_eq!(decompressed, root_html.as_bytes());

    // 1b. Files carry validators, and a matching conditional request is answered with 304.
    let (status, headers, _) =
        send_h1_request(addr, Method::GET, "static.example.com", "/docs/", &[]).await;
    assert_eq!(status, StatusCode::OK);
    let etag = headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("etag")
        .to_owned();
    let modified = headers
        .get(http::header::LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .expect("last-modified")
        .to_owned();
    for condition in [
        ("if-none-match", etag.as_str()),
        ("if-modified-since", modified.as_str()),
    ] {
        let (status, headers, body) = send_h1_request(
            addr,
            Method::GET,
            "static.example.com",
            "/docs/",
            &[condition],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED, "{condition:?}");
        assert!(body.is_empty());
        assert_eq!(
            headers.get(ETAG).and_then(|v| v.to_str().ok()),
            Some(etag.as_str())
        );
        assert!(headers.get(CONTENT_LENGTH).is_none());
    }
    let (status, _, body) = send_h1_request(
        addr,
        Method::GET,
        "static.example.com",
        "/docs/",
        &[("if-none-match", "\"stale\"")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"<h1>Docs Home</h1>");

    // 2. Subdirectory `index.html` resolution with and without trailing slash.
    for path in ["/docs/", "/docs"] {
        let (st, hdrs, b) =
            send_h1_request(addr, Method::GET, "static.example.com", path, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hdrs.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(&b[..], b"<h1>Docs Home</h1>");
    }

    // 3. Directory without index.html returns 404 (no directory listing), trailing slash on file returns 404.
    let (st_empty, _, _) =
        send_h1_request(addr, Method::GET, "static.example.com", "/empty_dir/", &[]).await;
    assert_eq!(st_empty, StatusCode::NOT_FOUND);

    let (st_file_slash, _, _) = send_h1_request(
        addr,
        Method::GET,
        "static.example.com",
        "/assets/main.css/",
        &[],
    )
    .await;
    assert_eq!(st_file_slash, StatusCode::NOT_FOUND);

    // 4. MIME detection, HEAD support, and 405 Method Not Allowed.
    let (st_webp, hdrs_webp, body_webp) = send_h1_request(
        addr,
        Method::HEAD,
        "static.example.com",
        "/assets/logo.webp",
        &[],
    )
    .await;
    assert_eq!(st_webp, StatusCode::OK);
    assert_eq!(
        hdrs_webp.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("image/webp")
    );
    assert_eq!(
        hdrs_webp.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
        Some("512")
    );
    assert!(body_webp.is_empty());

    let (st_woff, hdrs_woff, _) = send_h1_request(
        addr,
        Method::GET,
        "static.example.com",
        "/assets/font.woff2",
        &[],
    )
    .await;
    assert_eq!(st_woff, StatusCode::OK);
    assert_eq!(
        hdrs_woff.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("font/woff2")
    );

    let (st_post, hdrs_post, _) =
        send_h1_request(addr, Method::POST, "static.example.com", "/", &[]).await;
    assert_eq!(st_post, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        hdrs_post.get(ALLOW).and_then(|v| v.to_str().ok()),
        Some("GET, HEAD")
    );

    // 5. Multi-chunk streaming of 300 KB binary file.
    let (st_bin, hdrs_bin, body_bin) = send_h1_request(
        addr,
        Method::GET,
        "static.example.com",
        "/assets/archive.bin",
        &[("accept-encoding", "gzip")],
    )
    .await;
    assert_eq!(st_bin, StatusCode::OK);
    assert_eq!(
        hdrs_bin.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    assert!(hdrs_bin.get(CONTENT_ENCODING).is_none());
    assert_eq!(&body_bin[..], &large_bin[..]);

    // 6. Strict path traversal and symlink escape rejections (including raw unnormalized HTTP/1.1 URI).
    let mut raw_sock = TcpStream::connect(addr).await.expect("raw tcp");
    raw_sock
        .write_all(
            b"GET /../outside_secret.txt HTTP/1.1\r\nHost: static.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write raw traversal");
    let mut raw_resp = Vec::new();
    raw_sock.read_to_end(&mut raw_resp).await.expect("read raw");
    let raw_text = String::from_utf8_lossy(&raw_resp);
    assert!(
        raw_text.starts_with("HTTP/1.1 403 Forbidden"),
        "unexpected raw traversal response: {raw_text}"
    );
    assert!(!raw_text.contains("TOP_SECRET_HOST_FILE"));

    for attack_uri in [
        "/%2e%2e/outside_secret.txt",
        "/assets/..%2f..%2foutside_secret.txt",
        "/assets/%2e%2e%5coutside_secret.txt",
        "/index.html%00.css",
    ] {
        let (st, _, b) =
            send_h1_request(addr, Method::GET, "static.example.com", attack_uri, &[]).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "URI `{attack_uri}` must be 403");
        assert!(!String::from_utf8_lossy(&b).contains("TOP_SECRET_HOST_FILE"));
    }

    #[cfg(unix)]
    {
        for symlink_escape in ["/escape_link.txt", "/bad_index_dir/"] {
            let (st, _, b) =
                send_h1_request(addr, Method::GET, "static.example.com", symlink_escape, &[]).await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "symlink escape `{symlink_escape}` must be 403"
            );
            assert!(!String::from_utf8_lossy(&b).contains("TOP_SECRET_HOST_FILE"));
        }

        let (st_ok_link, _, b_ok_link) = send_h1_request(
            addr,
            Method::GET,
            "static.example.com",
            "/valid_internal_link.css",
            &[],
        )
        .await;
        assert_eq!(st_ok_link, StatusCode::OK);
        assert_eq!(&b_ok_link[..], css_payload.as_bytes());
    }

    server.shutdown().await;
}

#[tokio::test]
async fn moka_ram_cache_enforces_extensions_ttl_cache_control_override_and_memory_budget() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let hit_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let counts_bg = Arc::clone(&hit_counts);

    tokio::spawn(async move {
        while let Ok((stream, _)) = upstream_listener.accept().await {
            let counts = Arc::clone(&counts_bg);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let counts = Arc::clone(&counts);
                    async move {
                        let path = req.uri().path().to_string();
                        {
                            let mut map = counts.lock().expect("lock");
                            *map.entry(path.clone()).or_insert(0) += 1;
                        }

                        match path.as_str() {
                            "/app.js" => {
                                let js = "console.log('ditchddos cached js module');\n".repeat(60);
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/javascript")
                                        .header(ETAG, "\"strong-v1\"")
                                        .body(Full::new(Bytes::from(js)))
                                        .expect("resp"),
                                )
                            }
                            "/logo.png" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "image/png")
                                    .body(Full::new(Bytes::from(vec![0x89u8; 2048])))
                                    .expect("resp"),
                            ),
                            "/no-store.css" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/css")
                                    .header(CACHE_CONTROL, "no-store, max-age=0")
                                    .body(Full::new(Bytes::from("h1 { color: red; }")))
                                    .expect("resp"),
                            ),
                            "/private.css" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/css")
                                    .header(CACHE_CONTROL, "private, max-age=60")
                                    .body(Full::new(Bytes::from("h1 { color: blue; }")))
                                    .expect("resp"),
                            ),
                            "/short-max-age.css" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/css")
                                    .header(CACHE_CONTROL, "public, max-age=1")
                                    .body(Full::new(Bytes::from("h2 { color: blue; }")))
                                    .expect("resp"),
                            ),
                            "/missing.css" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .header(CONTENT_TYPE, "text/plain")
                                    .body(Full::new(Bytes::from_static(b"missing")))
                                    .expect("resp"),
                            ),
                            "/dynamic/data.json" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                                    .expect("resp"),
                            ),
                            other if other.starts_with("/evict-") && other.ends_with(".ico") => {
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "image/x-icon")
                                        .body(Full::new(Bytes::from(vec![0xAAu8; 4096])))
                                        .expect("resp"),
                                )
                            }
                            _ => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::new()))
                                    .expect("resp"),
                            ),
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
    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");

    let mut cfg = DitchConfig {
        global_cache_max_bytes: 16 * 1024, // 16 KiB global RAM limit to test eviction deterministically
        ..DitchConfig::default()
    };

    cfg.domains.push(make_domain(
        "respect.example.com",
        DomainMode::proxy(format!("http://{upstream_addr}")),
        OptimizationConfig {
            cache_enabled: true,
            cache_ttl_secs: 60,
            override_cache_control: false,
            ..OptimizationConfig::default()
        },
    ));

    cfg.domains.push(make_domain(
        "override.example.com",
        DomainMode::proxy(format!("http://{upstream_addr}")),
        OptimizationConfig {
            cache_enabled: true,
            cache_ttl_secs: 120,
            override_cache_control: true,
            ..OptimizationConfig::default()
        },
    ));

    config_engine.save_local(cfg).expect("save");

    let server = L7Server::builder(config_engine)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("spawn server");
    let addr = server.http_addr();

    let count_for = |path: &str| -> usize {
        hit_counts
            .lock()
            .expect("lock")
            .get(path)
            .copied()
            .unwrap_or(0)
    };

    // 1. Compressible `.js` compressed on the fly BEFORE storing in cache; served from RAM on repeat hits.
    let (st1, h1, b1) = send_h1_request(
        addr,
        Method::GET,
        "respect.example.com",
        "/app.js",
        &[("accept-encoding", "gzip")],
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(h1.get(&X_CACHE).and_then(|v| v.to_str().ok()), Some("MISS"));
    assert_eq!(
        h1.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(
        h1.get(ETAG).and_then(|v| v.to_str().ok()),
        Some("W/\"strong-v1\"")
    );
    let unzipped = gunzip_bytes(&b1).await;
    assert!(unzipped.starts_with(b"console.log('ditchddos cached js module');"));
    assert_eq!(count_for("/app.js"), 1);

    // Client sending `Cache-Control: no-cache` must NOT bypass edge cache during DDoS.
    let (st2, h2, b2) = send_h1_request(
        addr,
        Method::GET,
        "respect.example.com",
        "/app.js",
        &[("accept-encoding", "gzip"), ("cache-control", "no-cache")],
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(h2.get(&X_CACHE).and_then(|v| v.to_str().ok()), Some("HIT"));
    assert_eq!(b1, b2);
    assert_eq!(count_for("/app.js"), 1);

    // Client WITHOUT `Accept-Encoding: gzip` must NOT receive gzipped bytes; the miss stored
    // the identity body it is served from.
    let (st3, h3, b3) =
        send_h1_request(addr, Method::GET, "respect.example.com", "/app.js", &[]).await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(h3.get(&X_CACHE).and_then(|v| v.to_str().ok()), Some("HIT"));
    assert!(h3.get(CONTENT_ENCODING).is_none());
    assert_eq!(&b3[..], &unzipped[..]);
    assert_eq!(count_for("/app.js"), 1);

    // 2. Binary `.png` shares single Identity cache entry across gzip and non-gzip clients.
    let (_, h_png1, _) = send_h1_request(
        addr,
        Method::GET,
        "respect.example.com",
        "/logo.png",
        &[("accept-encoding", "gzip")],
    )
    .await;
    assert_eq!(
        h_png1.get(&X_CACHE).and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let (_, h_png2, _) =
        send_h1_request(addr, Method::GET, "respect.example.com", "/logo.png", &[]).await;
    assert_eq!(
        h_png2.get(&X_CACHE).and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(count_for("/logo.png"), 1);

    // 3. Non-200 responses (`404`) and non-listed extensions (`.json`) are NOT cached.
    for _ in 0..2 {
        let (st_404, _, _) = send_h1_request(
            addr,
            Method::GET,
            "respect.example.com",
            "/missing.css",
            &[],
        )
        .await;
        assert_eq!(st_404, StatusCode::NOT_FOUND);

        let (st_json, h_json, _) = send_h1_request(
            addr,
            Method::GET,
            "respect.example.com",
            "/dynamic/data.json",
            &[],
        )
        .await;
        assert_eq!(st_json, StatusCode::OK);
        assert!(h_json.get(&X_CACHE).is_none());
    }
    assert_eq!(count_for("/missing.css"), 2);
    assert_eq!(count_for("/dynamic/data.json"), 2);

    // 4. Respecting `Cache-Control: no-store` vs overriding `Cache-Control` per domain.
    for _ in 0..2 {
        let (_, h_ns, _) = send_h1_request(
            addr,
            Method::GET,
            "respect.example.com",
            "/no-store.css",
            &[],
        )
        .await;
        assert_eq!(
            h_ns.get(&X_CACHE).and_then(|v| v.to_str().ok()),
            Some("MISS")
        );
    }
    assert_eq!(count_for("/no-store.css"), 2);

    let (_, h_ov1, _) = send_h1_request(
        addr,
        Method::GET,
        "override.example.com",
        "/no-store.css",
        &[],
    )
    .await;
    assert_eq!(
        h_ov1.get(&X_CACHE).and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(
        h_ov1.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("public, max-age=120")
    );
    let (_, h_ov2, _) = send_h1_request(
        addr,
        Method::GET,
        "override.example.com",
        "/no-store.css",
        &[],
    )
    .await;
    assert_eq!(
        h_ov2.get(&X_CACHE).and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(count_for("/no-store.css"), 3);

    // `private` stays binding under the override.
    for _ in 0..2 {
        let (_, h_private, _) = send_h1_request(
            addr,
            Method::GET,
            "override.example.com",
            "/private.css",
            &[],
        )
        .await;
        assert_eq!(
            h_private.get(&X_CACHE).and_then(|v| v.to_str().ok()),
            Some("MISS")
        );
    }
    assert_eq!(count_for("/private.css"), 2);

    // 5. Domain-selective cache purge (`invalidate_domain`).
    server
        .response_cache()
        .invalidate_domain("override.example.com");
    let (_, h_ov3, _) = send_h1_request(
        addr,
        Method::GET,
        "override.example.com",
        "/no-store.css",
        &[],
    )
    .await;
    assert_eq!(
        h_ov3.get(&X_CACHE).and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let (_, h_still_hit, _) =
        send_h1_request(addr, Method::GET, "respect.example.com", "/logo.png", &[]).await;
    assert_eq!(
        h_still_hit.get(&X_CACHE).and_then(|v| v.to_str().ok()),
        Some("HIT")
    );

    // 6. TTL expiration (`max-age=1`).
    let (_, h_ttl1, _) = send_h1_request(
        addr,
        Method::GET,
        "respect.example.com",
        "/short-max-age.css",
        &[],
    )
    .await;
    assert_eq!(
        h_ttl1.get(&X_CACHE).and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let (_, h_ttl2, _) = send_h1_request(
        addr,
        Method::GET,
        "respect.example.com",
        "/short-max-age.css",
        &[],
    )
    .await;
    assert_eq!(
        h_ttl2.get(&X_CACHE).and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let (_, h_ttl3, _) = send_h1_request(
        addr,
        Method::GET,
        "respect.example.com",
        "/short-max-age.css",
        &[],
    )
    .await;
    assert_eq!(
        h_ttl3.get(&X_CACHE).and_then(|v| v.to_str().ok()),
        Some("MISS")
    );

    // 7. Global RAM limit (`16 KiB`) evicts excess entries via W-TinyLFU.
    for idx in 0..8 {
        let uri = format!("/evict-{idx}.ico");
        let (st, _, _) = send_h1_request(addr, Method::GET, "respect.example.com", &uri, &[]).await;
        assert_eq!(st, StatusCode::OK);
    }
    server.response_cache().run_pending_tasks();
    assert!(
        server.response_cache().weighted_size() <= 16 * 1024,
        "weighted_size ({}) must stay within 16 KiB global limit",
        server.response_cache().weighted_size()
    );
    assert!(server.response_cache().entry_count() < 8);

    server.shutdown().await;
}

#[tokio::test]
async fn streaming_gzip_compresses_text_above_1kb_across_h1_h2_and_h3_without_double_compression() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = upstream_listener.local_addr().expect("addr");

    let expected_json = {
        let mut s = String::from("{\"items\":[");
        for i in 0..120 {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("{{\"id\":{i},\"label\":\"ditchddos-item-{i}\"}}"));
        }
        s.push_str("]}");
        s
    };
    let expected_json_shared = Arc::new(expected_json);
    let json_bg = Arc::clone(&expected_json_shared);

    tokio::spawn(async move {
        while let Ok((stream, _)) = upstream_listener.accept().await {
            let json_payload = Arc::clone(&json_bg);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let json_payload = Arc::clone(&json_payload);
                    async move {
                        match req.uri().path() {
                            "/exact-1024.html" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/html; charset=utf-8")
                                    .body(
                                        Full::new(Bytes::from(vec![b'a'; 1024]))
                                            .map_err(|e| match e {})
                                            .boxed(),
                                    )
                                    .expect("resp"),
                            ),
                            "/above-1024.xml" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/xml")
                                    .body(
                                        Full::new(Bytes::from(vec![b'x'; 1025]))
                                            .map_err(|e| match e {})
                                            .boxed(),
                                    )
                                    .expect("resp"),
                            ),
                            "/already-encoded.html" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/html")
                                    .header(CONTENT_ENCODING, "br")
                                    .body(
                                        Full::new(Bytes::from(vec![0x1bu8; 2048]))
                                            .map_err(|e| match e {})
                                            .boxed(),
                                    )
                                    .expect("resp"),
                            ),
                            "/streamed.json" => {
                                let bytes = Bytes::from((*json_payload).clone().into_bytes());
                                let chunks: Vec<Result<Frame<Bytes>, Infallible>> = bytes
                                    .chunks(350)
                                    .map(|slice| Ok(Frame::data(Bytes::copy_from_slice(slice))))
                                    .collect();
                                let stream_body = StreamBody::new(stream::iter(chunks)).boxed();
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/json")
                                        .body(stream_body)
                                        .expect("resp"),
                                )
                            }
                            _ => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed())
                                    .expect("resp"),
                            ),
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
    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");

    let (pem, key, cert_der) = generate_test_cert(&["gzip.example.com"]);
    let registry = Arc::new(CertRegistry::new());
    let ck = load_certified_key_from_pem_bytes(pem.as_bytes(), key.as_bytes(), "gzip.example.com")
        .expect("ck");
    registry.upsert("gzip.example.com", ck);

    let mut cfg = DitchConfig::default();
    cfg.domains.push(make_domain(
        "gzip.example.com",
        DomainMode::proxy(format!("http://{upstream_addr}")),
        OptimizationConfig::default(),
    ));
    config_engine.save_local(cfg).expect("save");

    let server = L7Server::builder(config_engine)
        .cert_registry(registry)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("spawn server");

    // 1. Exact 1024-byte text response is NOT > 1KB -> stays uncompressed, but attaches `Vary: Accept-Encoding`.
    let (st_1024, h_1024, b_1024) = send_h1_request(
        server.http_addr(),
        Method::GET,
        "gzip.example.com",
        "/exact-1024.html",
        &[("accept-encoding", "gzip")],
    )
    .await;
    assert_eq!(st_1024, StatusCode::OK);
    assert!(h_1024.get(CONTENT_ENCODING).is_none());
    assert_eq!(
        h_1024.get(VARY).and_then(|v| v.to_str().ok()),
        Some("Accept-Encoding")
    );
    assert_eq!(b_1024.len(), 1024);

    // 2. 1025-byte XML response IS > 1KB -> compressed on the fly.
    let (st_1025, h_1025, b_1025) = send_h1_request(
        server.http_addr(),
        Method::GET,
        "gzip.example.com",
        "/above-1024.xml",
        &[("accept-encoding", "gzip")],
    )
    .await;
    assert_eq!(st_1025, StatusCode::OK);
    assert_eq!(
        h_1025.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(gunzip_bytes(&b_1025).await, vec![b'x'; 1025]);

    // 3. `Accept-Encoding: gzip;q=0` explicitly opts out of gzip.
    let (_, h_q0, b_q0) = send_h1_request(
        server.http_addr(),
        Method::GET,
        "gzip.example.com",
        "/above-1024.xml",
        &[("accept-encoding", "gzip;q=0")],
    )
    .await;
    assert!(h_q0.get(CONTENT_ENCODING).is_none());
    assert_eq!(b_q0.len(), 1025);

    // 4. Already-encoded (`br`) backend response is never double-compressed.
    let (_, h_br, b_br) = send_h1_request(
        server.http_addr(),
        Method::GET,
        "gzip.example.com",
        "/already-encoded.html",
        &[("accept-encoding", "gzip, br")],
    )
    .await;
    assert_eq!(
        h_br.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
        Some("br")
    );
    assert_eq!(b_br.len(), 2048);

    // 5. Multi-chunk chunked JSON stream compressed on the fly over HTTP/1.1, HTTP/2, and HTTP/3.
    let (_, h_s1, b_s1) = send_h1_request(
        server.http_addr(),
        Method::GET,
        "gzip.example.com",
        "/streamed.json",
        &[("accept-encoding", "gzip")],
    )
    .await;
    assert_eq!(
        h_s1.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert!(b_s1.len() < expected_json_shared.len());
    assert_eq!(gunzip_bytes(&b_s1).await, expected_json_shared.as_bytes());

    // HTTP/2 over TLS
    {
        let tls_cfg = build_rustls_client_config(std::slice::from_ref(&cert_der), &[b"h2"]);
        let connector = TlsConnector::from(tls_cfg);
        let tcp = TcpStream::connect(server.https_tcp_addr())
            .await
            .expect("tcp h2");
        let sni = ServerName::try_from("gzip.example.com").expect("sni");
        let tls = connector.connect(sni, tcp).await.expect("tls h2");
        let (mut h2_sender, h2_conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .expect("h2 handshake");
        tokio::spawn(h2_conn);

        let req = Request::builder()
            .method(Method::GET)
            .uri("https://gzip.example.com/streamed.json")
            .header(ACCEPT_ENCODING, "gzip")
            .body(Empty::<Bytes>::new())
            .expect("req");
        let resp = h2_sender.send_request(req).await.expect("h2 resp");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        let compressed = resp
            .into_body()
            .collect()
            .await
            .expect("h2 body")
            .to_bytes();
        assert_eq!(
            gunzip_bytes(&compressed).await,
            expected_json_shared.as_bytes()
        );
    }

    // HTTP/3 over QUIC
    {
        let quic_tls = build_rustls_client_config(&[cert_der], &[b"h3"]);
        let quic_client_cfg = QuicClientConfig::try_from((*quic_tls).clone()).expect("quic cfg");
        let mut endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("quic client");
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client_cfg)));

        let quic_conn = endpoint
            .connect(server.https_udp_addr(), "gzip.example.com")
            .expect("connect")
            .await
            .expect("quic established");
        let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(quic_conn))
            .await
            .expect("h3 client");
        tokio::spawn(async move {
            let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let req = Request::builder()
            .method(Method::GET)
            .uri("https://gzip.example.com/streamed.json")
            .header(ACCEPT_ENCODING, "gzip")
            .body(())
            .expect("h3 req");
        let mut stream = send_req.send_request(req).await.expect("send h3");
        stream.finish().await.expect("finish h3");
        let resp = stream.recv_response().await.expect("recv h3");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );

        let mut compressed = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.expect("recv data") {
            let bytes = chunk.copy_to_bytes(chunk.remaining());
            compressed.extend_from_slice(&bytes);
        }
        assert_eq!(
            gunzip_bytes(&compressed).await,
            expected_json_shared.as_bytes()
        );
        endpoint.close(0u32.into(), b"done");
    }

    server.shutdown().await;
}

#[tokio::test]
async fn cached_text_is_kept_once_per_coding_and_served_in_the_densest_one_accepted() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let origin_hits = Arc::new(Mutex::new(0usize));
    let hits_bg = Arc::clone(&origin_hits);
    let page: Bytes = "<p>The quick brown fox jumps over the lazy dog.</p>\n"
        .repeat(400)
        .into();
    let page_bg = page.clone();

    tokio::spawn(async move {
        while let Ok((stream, _)) = upstream_listener.accept().await {
            let hits = Arc::clone(&hits_bg);
            let page = page_bg.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    let page = page.clone();
                    async move {
                        *hits.lock().expect("lock") += 1;
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header(CONTENT_TYPE, "text/css")
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .body(Full::new(page))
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

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let mut cfg = DitchConfig::default();
    cfg.domains.push(make_domain(
        "dense.example.com",
        DomainMode::proxy(format!("http://{upstream_addr}")),
        OptimizationConfig::default(),
    ));
    cfg.domains.push(make_domain(
        "gzip-only.example.com",
        DomainMode::proxy(format!("http://{upstream_addr}")),
        OptimizationConfig {
            brotli_enabled: false,
            zstd_enabled: false,
            ..OptimizationConfig::default()
        },
    ));
    config_engine.save_local(cfg).expect("save");

    let server = L7Server::builder(config_engine)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("spawn server");
    let addr = server.http_addr();

    let get = |host: &'static str, accept: &'static str| async move {
        let headers: &[(&str, &str)] = if accept.is_empty() {
            &[]
        } else {
            &[("accept-encoding", accept)]
        };
        let (status, headers, body) =
            send_h1_request(addr, Method::GET, host, "/site.css", headers).await;
        assert_eq!(status, StatusCode::OK);
        let coding = headers
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("identity")
            .to_owned();
        let cache = headers
            .get(&X_CACHE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        assert_eq!(
            headers.get(VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        (coding, cache, body)
    };
    let unbrotli = |body: &[u8]| {
        let mut out = Vec::new();
        brotli::BrotliDecompress(&mut &body[..], &mut out).expect("valid brotli");
        out
    };

    // A miss answers with the cheap dynamic gzip and stores identity only; the first hit
    // derives the stored coding.
    let (coding, cache, body) = get("dense.example.com", "gzip, deflate, br, zstd").await;
    assert_eq!((coding.as_str(), cache.as_str()), ("gzip", "MISS"));
    assert_eq!(gunzip_bytes(&body).await, page);

    let (coding, cache, body) = get("dense.example.com", "gzip, deflate, br, zstd").await;
    assert_eq!((coding.as_str(), cache.as_str()), ("zstd", "HIT"));
    assert_eq!(zstd::decode_all(&body[..]).expect("valid zstd"), page);
    assert!(body.len() < page.len() / 4);

    let (coding, cache, again) = get("dense.example.com", "zstd").await;
    assert_eq!((coding.as_str(), cache.as_str()), ("zstd", "HIT"));
    assert_eq!(again, body, "the stored variant is served, not a new one");

    let (coding, cache, body) = get("dense.example.com", "gzip, br").await;
    assert_eq!((coding.as_str(), cache.as_str()), ("br", "HIT"));
    assert_eq!(unbrotli(&body), page);

    let (coding, cache, body) = get("dense.example.com", "gzip, zstd;q=0").await;
    assert_eq!((coding.as_str(), cache.as_str()), ("gzip", "HIT"));
    assert_eq!(gunzip_bytes(&body).await, page);

    let (coding, cache, body) = get("dense.example.com", "").await;
    assert_eq!((coding.as_str(), cache.as_str()), ("identity", "HIT"));
    assert_eq!(body, page);

    let (status, headers, body) = send_h1_request(
        addr,
        Method::GET,
        "dense.example.com",
        "/site.css",
        &[("accept-encoding", "zstd"), ("range", "bytes=3-9")],
    )
    .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert!(headers.get(CONTENT_ENCODING).is_none());
    assert_eq!(body, page.slice(3..=9));
    assert_eq!(*origin_hits.lock().expect("lock"), 1);

    let (coding, cache, body) = get("gzip-only.example.com", "gzip, br, zstd").await;
    assert_eq!((coding.as_str(), cache.as_str()), ("gzip", "MISS"));
    assert_eq!(gunzip_bytes(&body).await, page);
    let (coding, _, body) = get("gzip-only.example.com", "br").await;
    assert_eq!(coding, "identity");
    assert_eq!(body, page);

    server.shutdown().await;
}
