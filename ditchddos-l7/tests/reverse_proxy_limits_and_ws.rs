use base64::prelude::{BASE64_STANDARD, Engine};
use bytes::{Buf, Bytes};
use ditchddos_l7::config::{
    ChallengeConfig, ConfigEngine, CorsConfig, DitchConfig, DomainConfig, DomainLimits, DomainMode,
    DomainWafConfig, ErrorPageConfig, HeadersConfig, OptimizationConfig, ProtocolConfig,
    TlsCertConfig, UptimeMonitorConfig,
};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::proxy::{
    ReverseProxy, X_FORWARDED_FOR, X_FORWARDED_HOST, X_FORWARDED_PROTO, X_REAL_IP,
};
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{CertRegistry, crypto_provider, load_certified_key_from_pem_bytes};
use futures_util::stream;
use http::header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING, UPGRADE};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

mod common;
use common::{build_rustls_client_config, generate_test_cert};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UpstreamEcho {
    method: String,
    uri: String,
    host: Option<String>,
    x_forwarded_for: Option<String>,
    x_real_ip: Option<String>,
    x_forwarded_proto: Option<String>,
    x_forwarded_host: Option<String>,
    connection_header: Option<String>,
    body_len: usize,
    body_utf8: String,
}

fn make_proxy_domain(domain: &str, backend_url: String, limits: DomainLimits) -> DomainConfig {
    DomainConfig {
        access: Default::default(),
        domain: domain.to_string(),
        mode: DomainMode::proxy(backend_url),
        protocols: ProtocolConfig::default(),
        tls: TlsCertConfig::default(),
        limits,
        optimization: OptimizationConfig::default(),
        uptime_monitor: UptimeMonitorConfig::default(),
        waf: DomainWafConfig::default(),
        error_pages: ErrorPageConfig::default(),
        challenge: ChallengeConfig::default(),
        cors: CorsConfig::default(),
        headers: HeadersConfig::default(),
        redirects: Vec::new(),
        waiting_room: Default::default(),
        grpc: Default::default(),
        rule_tests: Vec::new(),
    }
}

async fn spawn_echo_upstream() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let req_count = Arc::new(AtomicUsize::new(0));

    let accepts_ref = Arc::clone(&tcp_accepts);
    let reqs_ref = Arc::clone(&req_count);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accepts_ref.fetch_add(1, Ordering::AcqRel);
            let reqs = Arc::clone(&reqs_ref);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let reqs = Arc::clone(&reqs);
                    async move {
                        reqs.fetch_add(1, Ordering::AcqRel);
                        let method = req.method().to_string();
                        let uri = req.uri().to_string();
                        let headers = req.headers().clone();
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();

                        let echo = UpstreamEcho {
                            method,
                            uri,
                            host: headers
                                .get(HOST)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned),
                            x_forwarded_for: headers
                                .get(&X_FORWARDED_FOR)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned),
                            x_real_ip: headers
                                .get(&X_REAL_IP)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned),
                            x_forwarded_proto: headers
                                .get(&X_FORWARDED_PROTO)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned),
                            x_forwarded_host: headers
                                .get(&X_FORWARDED_HOST)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned),
                            connection_header: headers
                                .get(CONNECTION)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned),
                            body_len: body.len(),
                            body_utf8: if body.len() <= 256 {
                                String::from_utf8_lossy(&body).into_owned()
                            } else {
                                format!("<{} bytes>", body.len())
                            },
                        };

                        let json = serde_json::to_vec(&echo).expect("json");
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .header("x-upstream-custom", "preserved")
                            .body(Full::new(Bytes::from(json)))
                            .expect("resp");
                        Ok::<_, Infallible>(resp)
                    }
                });

                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    (addr, tcp_accepts, req_count)
}

#[tokio::test]
async fn keepalive_pool_and_forwarding_headers_across_h1_h2_h3_and_https_upstream() {
    let (upstream_addr, upstream_accepts, upstream_reqs) = spawn_echo_upstream().await;

    let (https_up_pem, https_up_key, https_up_der) = generate_test_cert(&["localhost"]);
    let https_up_key_parsed =
        load_certified_key_from_pem_bytes(https_up_pem.as_bytes(), https_up_key.as_bytes(), "up")
            .expect("up key");
    let mut https_up_server_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertResolver(https_up_key_parsed)));
    https_up_server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_acceptor = TlsAcceptor::from(Arc::new(https_up_server_cfg));

    let https_up_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind https upstream");
    let https_up_port = https_up_listener.local_addr().expect("addr").port();
    let https_up_accepts = Arc::new(AtomicUsize::new(0));
    let https_up_accepts_bg = Arc::clone(&https_up_accepts);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = https_up_listener.accept().await {
            let acceptor = tls_acceptor.clone();
            let counter = Arc::clone(&https_up_accepts_bg);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                counter.fetch_add(1, Ordering::AcqRel);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let uri = req.uri().to_string();
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(format!("tls-upstream:{uri}"))))
                            .expect("resp"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");

    let (edge_pem, edge_key, edge_der) =
        generate_test_cert(&["proxy.example.com", "secure-origin.example.com"]);
    let registry = Arc::new(CertRegistry::new());
    let edge_ck = load_certified_key_from_pem_bytes(
        edge_pem.as_bytes(),
        edge_key.as_bytes(),
        "proxy.example.com",
    )
    .expect("edge ck");
    registry.upsert("proxy.example.com", Arc::clone(&edge_ck));
    registry.upsert("secure-origin.example.com", edge_ck);

    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let mut cfg = DitchConfig::default();
    cfg.domains.push(make_proxy_domain(
        "proxy.example.com",
        format!("http://{upstream_addr}/base"),
        DomainLimits::default(),
    ));
    cfg.domains.push(make_proxy_domain(
        "secure-origin.example.com",
        format!("https://localhost:{https_up_port}"),
        DomainLimits::default(),
    ));
    config_engine.save_local(cfg).expect("save");

    let upstream_tls_client = build_rustls_client_config(&[https_up_der], &[b"http/1.1"]);
    let proxy = ReverseProxy::builder()
        .upstream_tls_config(upstream_tls_client)
        .build();
    let proxy_inspect = proxy.clone();

    let server = L7Server::builder(config_engine)
        .cert_registry(registry)
        .reverse_proxy(proxy)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind L7Server");

    // 1. Plaintext HTTP/1.1: verify X-Forwarded-* headers, spoofed X-Forwarded-For and X-Real-IP
    //    overwrite (no trusted proxies are configured), and base path joining.
    {
        let tcp = TcpStream::connect(server.http_addr())
            .await
            .expect("connect h1");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1 handshake");
        tokio::spawn(conn);

        let req1 = Request::builder()
            .method(Method::POST)
            .uri("/items?limit=10")
            .header(HOST, "proxy.example.com:8080")
            .header(&X_FORWARDED_FOR, "203.0.113.5")
            .header(&X_REAL_IP, "192.0.2.99")
            .body(Full::new(Bytes::from_static(b"payload-1")))
            .expect("req1");
        let resp1 = sender.send_request(req1).await.expect("resp1");
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(
            resp1
                .headers()
                .get("x-upstream-custom")
                .and_then(|v| v.to_str().ok()),
            Some("preserved")
        );
        let body1 = resp1.into_body().collect().await.expect("body1").to_bytes();
        let echo1: UpstreamEcho = serde_json::from_slice(&body1).expect("json1");
        assert_eq!(echo1.method, "POST");
        assert_eq!(echo1.uri, "/base/items?limit=10");
        assert_eq!(echo1.x_forwarded_for.as_deref(), Some("127.0.0.1"));
        assert_eq!(echo1.x_real_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(echo1.x_forwarded_proto.as_deref(), Some("http"));
        assert_eq!(
            echo1.x_forwarded_host.as_deref(),
            Some("proxy.example.com:8080")
        );
        assert!(echo1.connection_header.is_none());
        assert_eq!(echo1.body_utf8, "payload-1");

        // Second HTTP/1.1 request must reuse the pooled Keep-Alive backend connection.
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("/health")
            .header(HOST, "proxy.example.com")
            .body(Full::new(Bytes::new()))
            .expect("req2");
        let resp2 = sender.send_request(req2).await.expect("resp2");
        assert_eq!(resp2.status(), StatusCode::OK);
        let _ = resp2.into_body().collect().await.expect("body2");
    }

    // 2. HTTPS TLS 1.3 + HTTP/2 -> same Keep-Alive HTTP/1.1 backend connection!
    {
        let tls_cfg = build_rustls_client_config(std::slice::from_ref(&edge_der), &[b"h2"]);
        let connector = TlsConnector::from(tls_cfg);
        let tcp = TcpStream::connect(server.https_tcp_addr())
            .await
            .expect("https");
        let tls = connector
            .connect(ServerName::try_from("proxy.example.com").expect("sni"), tcp)
            .await
            .expect("tls");
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .expect("h2");
        tokio::spawn(conn);

        let req = Request::builder()
            .method(Method::POST)
            .uri("https://proxy.example.com/h2-route")
            .version(Version::HTTP_2)
            .body(Full::new(Bytes::from_static(b"from-h2")))
            .expect("h2 req");
        let resp = sender.send_request(req).await.expect("h2 resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp
            .into_body()
            .collect()
            .await
            .expect("h2 body")
            .to_bytes();
        let echo: UpstreamEcho = serde_json::from_slice(&body).expect("h2 json");
        assert_eq!(echo.uri, "/base/h2-route");
        assert_eq!(echo.x_forwarded_proto.as_deref(), Some("https"));
        assert_eq!(echo.x_forwarded_host.as_deref(), Some("proxy.example.com"));
        assert_eq!(echo.host.as_deref(), Some("proxy.example.com"));
        assert_eq!(echo.body_utf8, "from-h2");
    }

    // 3. QUIC HTTP/3 -> same Keep-Alive HTTP/1.1 backend connection!
    {
        let quic_tls = build_rustls_client_config(std::slice::from_ref(&edge_der), &[b"h3"]);
        let quic_crypto = QuicClientConfig::try_from((*quic_tls).clone()).expect("quic cfg");
        let mut endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("endpoint");
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));

        let quic_conn = endpoint
            .connect(server.https_udp_addr(), "proxy.example.com")
            .expect("connect")
            .await
            .expect("quic handshake");
        let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(quic_conn))
            .await
            .expect("h3 client");
        let drv = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri("https://proxy.example.com/h3-route")
            .body(())
            .expect("h3 req");
        let mut stream = send_req.send_request(req).await.expect("send h3");
        stream
            .send_data(Bytes::from_static(b"from-h3"))
            .await
            .expect("h3 data");
        stream.finish().await.expect("h3 finish");

        let resp = stream.recv_response().await.expect("h3 resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let mut out = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.expect("recv") {
            out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        let echo: UpstreamEcho = serde_json::from_slice(&out).expect("h3 json");
        assert_eq!(echo.uri, "/base/h3-route");
        assert_eq!(echo.x_forwarded_proto.as_deref(), Some("https"));
        assert_eq!(echo.x_forwarded_host.as_deref(), Some("proxy.example.com"));
        assert_eq!(echo.body_utf8, "from-h3");

        drop(send_req);
        drv.abort();
        endpoint.wait_idle().await;
    }

    assert_eq!(upstream_reqs.load(Ordering::Acquire), 4);
    assert_eq!(
        upstream_accepts.load(Ordering::Acquire),
        1,
        "all 4 sequential H1/H2/H3 requests must reuse 1 Keep-Alive TCP connection to the backend"
    );

    // 4. HTTPS upstream backend Keep-Alive verification (2 requests -> 1 upstream TLS handshake).
    {
        let tcp = TcpStream::connect(server.http_addr())
            .await
            .expect("connect h1");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        tokio::spawn(conn);

        for path in ["/one", "/two"] {
            let req = Request::builder()
                .uri(path)
                .header(HOST, "secure-origin.example.com")
                .body(Empty::<Bytes>::new())
                .expect("req");
            let resp = sender.send_request(req).await.expect("https upstream resp");
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.expect("body").to_bytes();
            assert_eq!(body.as_ref(), format!("tls-upstream:{path}").as_bytes());
        }
    }

    assert_eq!(
        https_up_accepts.load(Ordering::Acquire),
        1,
        "HTTPS upstream requests must also reuse Keep-Alive TLS session"
    );
    assert_eq!(proxy_inspect.pool().connections_created(), 2);

    server.shutdown().await;
}

#[tokio::test]
async fn max_request_body_size_rejects_declared_and_streaming_overflow_with_413() {
    let (upstream_addr, upstream_accepts, upstream_reqs) = spawn_echo_upstream().await;

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");

    let mut cfg = DitchConfig::default();
    cfg.domains.push(make_proxy_domain(
        "small.example.com",
        format!("http://{upstream_addr}"),
        DomainLimits {
            max_request_body_size: 1024,
            ..DomainLimits::default()
        },
    ));
    // Larger than the 64 KiB inline prefetch cap to exercise mid-flight streaming abort!
    cfg.domains.push(make_proxy_domain(
        "stream.example.com",
        format!("http://{upstream_addr}"),
        DomainLimits {
            max_request_body_size: 128 * 1024,
            ..DomainLimits::default()
        },
    ));
    config_engine.save_local(cfg).expect("save");

    let server = L7Server::builder(config_engine)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind");

    // 1. Oversized Content-Length (5 GiB declared against 1 KiB limit) -> immediate 413 without reading stream or dialing backend.
    {
        let mut raw_tcp = TcpStream::connect(server.http_addr())
            .await
            .expect("raw tcp");
        raw_tcp
            .write_all(
                b"POST /upload HTTP/1.1\r\nHost: small.example.com\r\nContent-Length: 5368709120\r\n\r\n",
            )
            .await
            .expect("write headers");

        let mut resp_buf = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), raw_tcp.read(&mut resp_buf))
            .await
            .expect("immediate 413 without waiting for body bytes")
            .expect("read");
        let head = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(
            head.starts_with("HTTP/1.1 413 "),
            "expected 413 Payload Too Large, got: {head}"
        );
        assert_eq!(
            upstream_accepts.load(Ordering::Acquire),
            0,
            "oversized Content-Length must never open a backend connection"
        );
    }

    // 2. Chunked stream (no Content-Length) exceeding 1 KiB limit -> 413 and 0 backend requests.
    {
        let tcp = TcpStream::connect(server.http_addr())
            .await
            .expect("connect");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        tokio::spawn(conn);

        let chunks = vec![
            Ok::<_, Infallible>(Frame::data(Bytes::from(vec![b'a'; 600]))),
            Ok(Frame::data(Bytes::from(vec![b'b'; 600]))),
        ];
        let req = Request::builder()
            .method(Method::POST)
            .uri("/chunked-small")
            .header(HOST, "small.example.com")
            .header(TRANSFER_ENCODING, "chunked")
            .body(StreamBody::new(stream::iter(chunks)))
            .expect("req");
        let resp = sender.send_request(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(upstream_reqs.load(Ordering::Acquire), 0);
    }

    // 3. Large streaming upload within 128 KiB limit (100 KiB chunked) -> 200 OK.
    {
        let tcp = TcpStream::connect(server.http_addr())
            .await
            .expect("connect");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        tokio::spawn(conn);

        let chunks: Vec<_> = (0..10)
            .map(|_| Ok::<_, Infallible>(Frame::data(Bytes::from(vec![b'x'; 10 * 1024]))))
            .collect();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/large-ok")
            .header(HOST, "stream.example.com")
            .header(TRANSFER_ENCODING, "chunked")
            .body(StreamBody::new(stream::iter(chunks)))
            .expect("req");
        let resp = sender.send_request(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        let echo: UpstreamEcho = serde_json::from_slice(&body).expect("json");
        assert_eq!(echo.body_len, 100 * 1024);
    }

    // 4. Large streaming upload exceeding 128 KiB limit (200 KiB chunked, past 64 KiB prefetch cap) -> immediate mid-stream 413!
    {
        let tcp = TcpStream::connect(server.http_addr())
            .await
            .expect("connect");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        tokio::spawn(conn);

        let chunks: Vec<_> = (0..20)
            .map(|_| Ok::<_, Infallible>(Frame::data(Bytes::from(vec![b'z'; 10 * 1024]))))
            .collect();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/large-overflow")
            .header(HOST, "stream.example.com")
            .header(TRANSFER_ENCODING, "chunked")
            .body(StreamBody::new(stream::iter(chunks)))
            .expect("req");
        let resp = sender.send_request(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    server.shutdown().await;
}

#[tokio::test]
async fn per_domain_connect_read_and_write_timeouts_enforce_strict_boundaries() {
    // Backend 1: Stalled TLS handshake listener -> exercises connect_timeout deterministically on loopback.
    let stalled_connect_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let stalled_connect_addr = stalled_connect_listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = stalled_connect_listener.accept().await {
            held.push(sock);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    // Backend 2: Hanging HTTP server (never sends headers, or stalls mid-body) -> exercises read_timeout.
    let hanging_read_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let hanging_read_addr = hanging_read_listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = hanging_read_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let _ = req.into_body().collect().await;
                    if path == "/hang-mid-body" {
                        let s = stream::unfold(0u8, |step| async move {
                            if step == 0 {
                                Some((
                                    Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"part1"))),
                                    1,
                                ))
                            } else {
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                Some((Ok(Frame::data(Bytes::from_static(b"part2"))), 2))
                            }
                        });
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(StreamBody::new(s).boxed())
                                .expect("resp"),
                        );
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Empty::<Bytes>::new().boxed())
                            .expect("resp"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Backend 3: Tiny TCP recv buffer that never reads from socket -> exercises upstream write_timeout.
    let stalled_write_socket = TcpSocket::new_v4().expect("socket");
    let _ = stalled_write_socket.set_recv_buffer_size(4096);
    stalled_write_socket
        .bind("127.0.0.1:0".parse().expect("addr"))
        .expect("bind");
    let stalled_write_listener = stalled_write_socket.listen(16).expect("listen");
    let stalled_write_addr = stalled_write_listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = stalled_write_listener.accept().await {
            held.push(sock);
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");

    let mut cfg = DitchConfig::default();
    cfg.domains.push(make_proxy_domain(
        "connect-timeout.example.com",
        format!("https://localhost:{}", stalled_connect_addr.port()),
        DomainLimits {
            connect_timeout_ms: 120,
            read_timeout_ms: 2_000,
            write_timeout_ms: 2_000,
            ..DomainLimits::default()
        },
    ));
    cfg.domains.push(make_proxy_domain(
        "read-timeout.example.com",
        format!("http://{hanging_read_addr}"),
        DomainLimits {
            connect_timeout_ms: 1_000,
            read_timeout_ms: 120,
            write_timeout_ms: 150,
            ..DomainLimits::default()
        },
    ));
    cfg.domains.push(make_proxy_domain(
        "write-timeout.example.com",
        format!("http://{stalled_write_addr}"),
        DomainLimits {
            max_request_body_size: 16 * 1024 * 1024,
            connect_timeout_ms: 1_000,
            read_timeout_ms: 5_000,
            write_timeout_ms: 120,
            ..DomainLimits::default()
        },
    ));
    config_engine.save_local(cfg).expect("save");

    let (_, _, dummy_der) = generate_test_cert(&["localhost"]);
    let proxy = ReverseProxy::builder()
        .upstream_tls_config(build_rustls_client_config(&[dummy_der], &[b"http/1.1"]))
        .build();

    let server = L7Server::builder(config_engine)
        .reverse_proxy(proxy)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind");

    // 1. connect_timeout -> 504 Gateway Timeout within ~120ms.
    {
        let start = Instant::now();
        let tcp = TcpStream::connect(server.http_addr()).await.expect("tcp");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        tokio::spawn(conn);

        let req = Request::builder()
            .uri("/")
            .header(HOST, "connect-timeout.example.com")
            .body(Empty::<Bytes>::new())
            .expect("req");
        let resp = sender.send_request(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    // 2. read_timeout (before headers) -> 504 Gateway Timeout within ~120ms.
    {
        let start = Instant::now();
        let tcp = TcpStream::connect(server.http_addr()).await.expect("tcp");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        tokio::spawn(conn);

        let req = Request::builder()
            .uri("/hang-headers")
            .header(HOST, "read-timeout.example.com")
            .body(Empty::<Bytes>::new())
            .expect("req");
        let resp = sender.send_request(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    // 3. read_timeout (mid-stream response body) -> aborts stream instead of hanging or returning clean EOF.
    {
        let start = Instant::now();
        let tcp = TcpStream::connect(server.http_addr()).await.expect("tcp");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        tokio::spawn(conn);

        let req = Request::builder()
            .uri("/hang-mid-body")
            .header(HOST, "read-timeout.example.com")
            .body(Empty::<Bytes>::new())
            .expect("req");
        let resp = sender.send_request(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let body_res = resp.into_body().collect().await;
        assert!(
            body_res.is_err(),
            "stalled chunked backend response must abort client stream on read_timeout"
        );
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    // 4. Slowloris client stalling mid-body upload -> 408 Request Timeout within ~150ms.
    {
        let start = Instant::now();
        let mut raw_tcp = TcpStream::connect(server.http_addr()).await.expect("tcp");
        raw_tcp
            .write_all(
                b"POST /slowloris HTTP/1.1\r\nHost: read-timeout.example.com\r\nContent-Length: 1024\r\n\r\na",
            )
            .await
            .expect("write partial body");

        let mut buf = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), raw_tcp.read(&mut buf))
            .await
            .expect("slowloris body timeout fires")
            .expect("read");
        let head = String::from_utf8_lossy(&buf[..n]);
        assert!(
            head.starts_with("HTTP/1.1 408 "),
            "expected 408 Request Timeout on stalled client upload, got: {head}"
        );
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    // 5. Upstream write_timeout (backend socket recv window full, never drains) -> 504 Gateway Timeout.
    {
        let start = Instant::now();
        let tcp = TcpStream::connect(server.http_addr()).await.expect("tcp");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        tokio::spawn(conn);

        let payload = Bytes::from(vec![b'W'; 8 * 1024 * 1024]);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/big-write")
            .header(HOST, "write-timeout.example.com")
            .header(CONTENT_LENGTH, payload.len())
            .body(Full::new(payload))
            .expect("req");
        let resp = sender.send_request(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    server.shutdown().await;
}

#[tokio::test]
async fn websocket_tunneling_per_ip_counter_and_frame_rate_and_size_protection() {
    let ws_backend_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws backend");
    let ws_backend_addr = ws_backend_listener.local_addr().expect("addr");
    let backend_frames_received = Arc::new(AtomicUsize::new(0));
    let frames_counter_bg = Arc::clone(&backend_frames_received);

    tokio::spawn(async move {
        while let Ok((stream, _)) = ws_backend_listener.accept().await {
            let frames_counter = Arc::clone(&frames_counter_bg);
            tokio::spawn(async move {
                let svc = service_fn(move |mut req: Request<Incoming>| {
                    let frames_counter = Arc::clone(&frames_counter);
                    async move {
                        let key = req
                            .headers()
                            .get("sec-websocket-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let xff = req
                            .headers()
                            .get(&X_FORWARDED_FOR)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let x_proto = req
                            .headers()
                            .get(&X_FORWARDED_PROTO)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();

                        let accept_hash = compute_ws_accept(&key);
                        let on_upgrade = hyper::upgrade::on(&mut req);

                        tokio::spawn(async move {
                            let Ok(upgraded) = on_upgrade.await else {
                                return;
                            };
                            let mut io = TokioIo::new(upgraded);
                            while let Ok(Some((opcode, payload))) = read_ws_frame(&mut io).await {
                                frames_counter.fetch_add(1, Ordering::AcqRel);
                                let reply = if payload == b"whoami" {
                                    format!("xff={xff};proto={x_proto}").into_bytes()
                                } else {
                                    payload
                                };
                                if write_unmasked_ws_frame(&mut io, opcode, &reply)
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        });

                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::SWITCHING_PROTOCOLS)
                                .header(CONNECTION, "Upgrade")
                                .header(UPGRADE, "websocket")
                                .header("Sec-WebSocket-Accept", accept_hash)
                                .body(Empty::<Bytes>::new())
                                .expect("101 resp"),
                        )
                    }
                });

                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");

    let (cert_pem, key_pem, cert_der) = generate_test_cert(&["ws.example.com"]);
    let registry = Arc::new(CertRegistry::new());
    registry.upsert(
        "ws.example.com",
        load_certified_key_from_pem_bytes(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            "ws.example.com",
        )
        .expect("cert"),
    );

    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let mut cfg = DitchConfig::default();
    cfg.domains.push(make_proxy_domain(
        "ws.example.com",
        format!("http://{ws_backend_addr}"),
        DomainLimits {
            max_ws_connections_per_ip: 2,
            max_ws_frames_per_sec: 4,
            max_ws_frame_size: 256,
            ..DomainLimits::default()
        },
    ));
    config_engine.save_local(cfg).expect("save");

    let proxy = ReverseProxy::new();
    let proxy_inspect = proxy.clone();

    let server = L7Server::builder(config_engine)
        .cert_registry(registry)
        .reverse_proxy(proxy)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind");

    let client_ip: std::net::IpAddr = "127.0.0.1".parse().expect("ip");

    // 1. Open WS connection #1 (plaintext) & WS connection #2 (TLS / wss://) -> both succeed!
    let mut ws1 = connect_plain_ws(server.http_addr(), "ws.example.com", "/realtime").await;
    write_masked_ws_frame(&mut ws1, 0x01, b"whoami")
        .await
        .expect("send whoami ws1");
    let (_, reply1) = read_ws_frame(&mut ws1)
        .await
        .expect("read ws1")
        .expect("frame1");
    assert_eq!(reply1, b"xff=127.0.0.1;proto=http");

    let mut ws2 = connect_tls_ws(
        server.https_tcp_addr(),
        "ws.example.com",
        "/realtime",
        &cert_der,
    )
    .await;
    write_masked_ws_frame(&mut ws2, 0x01, b"whoami")
        .await
        .expect("send whoami ws2");
    let (_, reply2) = read_ws_frame(&mut ws2)
        .await
        .expect("read ws2")
        .expect("frame2");
    assert_eq!(reply2, b"xff=127.0.0.1;proto=https");

    assert_eq!(
        proxy_inspect
            .ws_tracker()
            .active_for_ip("ws.example.com", client_ip),
        2
    );

    // 2. Third concurrent WS connection from same IP must be rejected with 429 Too Many Requests.
    {
        let tcp3 = TcpStream::connect(server.http_addr()).await.expect("tcp3");
        let (mut sender3, conn3) = hyper::client::conn::http1::handshake(TokioIo::new(tcp3))
            .await
            .expect("h1");
        tokio::spawn(conn3);

        let req3 = Request::builder()
            .method(Method::GET)
            .uri("/realtime")
            .header(HOST, "ws.example.com")
            .header(CONNECTION, "keep-alive, Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .body(Empty::<Bytes>::new())
            .expect("req3");
        let resp3 = sender3.send_request(req3).await.expect("resp3");
        assert_eq!(resp3.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    // Close ws2 and verify the per-IP counter decrements back to 1, allowing a new WS tunnel.
    drop(ws2);
    tokio::time::timeout(Duration::from_secs(2), async {
        while proxy_inspect
            .ws_tracker()
            .active_for_ip("ws.example.com", client_ip)
            != 1
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ws2 guard released");

    // 3. Test max_ws_frame_size = 256: 200-byte frame succeeds, 300-byte frame immediately closes socket!
    {
        let mut ws_size = connect_plain_ws(server.http_addr(), "ws.example.com", "/size").await;
        let ok_payload = vec![b'M'; 200];
        write_masked_ws_frame(&mut ws_size, 0x02, &ok_payload)
            .await
            .expect("write 200B");
        let (_, echoed) = read_ws_frame(&mut ws_size)
            .await
            .expect("read")
            .expect("200B echo");
        assert_eq!(echoed.len(), 200);

        let count_before = backend_frames_received.load(Ordering::Acquire);
        let too_big = vec![b'X'; 300];
        let _ = write_masked_ws_frame(&mut ws_size, 0x02, &too_big).await;

        let closed = tokio::time::timeout(Duration::from_secs(2), read_ws_frame(&mut ws_size))
            .await
            .expect("socket closes immediately on max_ws_frame_size violation");
        assert!(
            matches!(closed, Ok(None) | Err(_)),
            "oversized frame must immediately terminate client WS socket"
        );
        assert_eq!(
            backend_frames_received.load(Ordering::Acquire),
            count_before,
            "oversized frame must never reach the backend"
        );
    }

    tokio::time::timeout(Duration::from_secs(2), async {
        while proxy_inspect
            .ws_tracker()
            .active_for_ip("ws.example.com", client_ip)
            != 1
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ws_size guard released");

    // 4. Test max_ws_frames_per_sec = 4: 4 rapid frames succeed, 5th frame immediately closes socket!
    {
        let mut ws_rate = connect_plain_ws(server.http_addr(), "ws.example.com", "/rate").await;
        for i in 0..4u8 {
            let msg = [b'f', b'0' + i];
            write_masked_ws_frame(&mut ws_rate, 0x01, &msg)
                .await
                .expect("write allowed frame");
            let (_, echoed) = read_ws_frame(&mut ws_rate)
                .await
                .expect("read")
                .expect("echo");
            assert_eq!(echoed, msg);
        }

        let count_before_flood = backend_frames_received.load(Ordering::Acquire);
        let _ = write_masked_ws_frame(&mut ws_rate, 0x01, b"flood-5th").await;

        let closed = tokio::time::timeout(Duration::from_secs(2), read_ws_frame(&mut ws_rate))
            .await
            .expect("socket closes immediately on max_ws_frames_per_sec violation");
        assert!(
            matches!(closed, Ok(None) | Err(_)),
            "5th frame within 1s must immediately close WS tunnel"
        );
        assert_eq!(
            backend_frames_received.load(Ordering::Acquire),
            count_before_flood,
            "rate-exceeding frame must never reach the backend"
        );
    }

    drop(ws1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while proxy_inspect.ws_tracker().total_active() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("all WS guards cleaned up");

    server.shutdown().await;
}

#[derive(Debug)]
struct SingleCertResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for SingleCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

fn compute_ws_accept(client_key: &str) -> String {
    // Test handshake helper (SHA-256 over key + GUID for deterministic mock upgrade header).
    let mut hasher = sha2::Sha256::new();
    hasher.update(client_key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    BASE64_STANDARD.encode(&hasher.finalize()[..20])
}

async fn connect_plain_ws(
    addr: SocketAddr,
    host: &str,
    path: &str,
) -> TokioIo<hyper::upgrade::Upgraded> {
    let tcp = TcpStream::connect(addr).await.expect("connect ws");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1");
    tokio::spawn(conn.with_upgrades());

    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(HOST, host)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Empty::<Bytes>::new())
        .expect("ws req");

    let mut resp = sender.send_request(req).await.expect("ws resp");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let upgraded = hyper::upgrade::on(&mut resp).await.expect("client upgrade");
    TokioIo::new(upgraded)
}

async fn connect_tls_ws(
    addr: SocketAddr,
    host: &str,
    path: &str,
    root_cert: &CertificateDer<'static>,
) -> TokioIo<hyper::upgrade::Upgraded> {
    let tls_cfg = build_rustls_client_config(std::slice::from_ref(root_cert), &[b"http/1.1"]);
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect(addr).await.expect("connect wss");
    let sni = ServerName::try_from(host.to_string()).expect("sni");
    let tls = connector.connect(sni, tcp).await.expect("tls");

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("h1");
    tokio::spawn(conn.with_upgrades());

    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(HOST, host)
        .header(CONNECTION, "keep-alive, Upgrade")
        .header(UPGRADE, "WebSocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Empty::<Bytes>::new())
        .expect("wss req");

    let mut resp = sender.send_request(req).await.expect("wss resp");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let upgraded = hyper::upgrade::on(&mut resp).await.expect("wss upgrade");
    TokioIo::new(upgraded)
}

async fn write_masked_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mask = [0x12, 0x34, 0x56, 0x78];
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x80 | (opcode & 0x0F));
    if payload.len() <= 125 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (idx, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[idx % 4]);
    }
    writer.write_all(&frame).await?;
    writer.flush().await
}

async fn write_unmasked_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.push(0x80 | (opcode & 0x0F));
    if payload.len() <= 125 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await?;
    writer.flush().await
}

async fn read_ws_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0u8; 2];
    match reader.read_exact(&mut head).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }

    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    let len7 = head[1] & 0x7F;
    let payload_len = match len7 {
        0..=125 => usize::from(len7),
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await?;
            usize::from(u16::from_be_bytes(ext))
        }
        _ => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).await?;
            u64::from_be_bytes(ext) as usize
        }
    };

    let mut mask = [0u8; 4];
    if masked {
        reader.read_exact(&mut mask).await?;
    }

    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await?;
    if masked {
        for (idx, b) in payload.iter_mut().enumerate() {
            *b ^= mask[idx % 4];
        }
    }

    Ok(Some((opcode, payload)))
}

#[tokio::test]
async fn https_upstreams_that_pick_h2_share_one_multiplexed_connection() {
    let (up_pem, up_key, up_der) = generate_test_cert(&["localhost"]);
    let up_ck = load_certified_key_from_pem_bytes(up_pem.as_bytes(), up_key.as_bytes(), "up")
        .expect("up key");
    let mut up_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertResolver(up_ck)));
    up_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(up_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let up_port = listener.local_addr().expect("addr").port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let accepts = Arc::clone(&accepts_bg);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                accepts.fetch_add(1, Ordering::AcqRel);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let version = req.version();
                    let host = req
                        .uri()
                        .authority()
                        .map(ToString::to_string)
                        .or_else(|| {
                            req.headers()
                                .get(HOST)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned)
                        })
                        .unwrap_or_default();
                    let path = req.uri().path().to_owned();
                    let forwarded_host = req
                        .headers()
                        .get(&X_FORWARDED_HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    let body = req.into_body().collect().await.expect("body").to_bytes();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                        "{version:?}|{host}|{forwarded_host}|{path}|{}",
                        body.len()
                    )))))
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let mut cfg = DitchConfig::default();
    cfg.domains.push(make_proxy_domain(
        "multiplexed.example.com",
        format!("https://localhost:{up_port}"),
        DomainLimits::default(),
    ));
    let mut plain = make_proxy_domain(
        "one-by-one.example.com",
        format!("https://localhost:{up_port}"),
        DomainLimits::default(),
    );
    if let DomainMode::Proxy(proxy) = &mut plain.mode {
        proxy.http2 = false;
    }
    cfg.domains.push(plain);
    config_engine.save_local(cfg).expect("save");

    let proxy = ReverseProxy::builder()
        .upstream_tls_config(build_rustls_client_config(&[up_der], &[]))
        .build();
    let inspect = proxy.clone();
    let server = L7Server::builder(config_engine)
        .reverse_proxy(proxy)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind L7Server");

    let fetch = |host: &'static str, path: String, body: &'static [u8]| {
        let addr = server.http_addr();
        async move {
            let tcp = TcpStream::connect(addr).await.expect("connect");
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .expect("handshake");
            tokio::spawn(conn);
            let req = Request::builder()
                .method(if body.is_empty() {
                    Method::GET
                } else {
                    Method::POST
                })
                .uri(path)
                .header(HOST, host)
                .body(Full::new(Bytes::from_static(body)))
                .expect("req");
            let resp = sender.send_request(req).await.expect("resp");
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.expect("body").to_bytes();
            String::from_utf8(body.to_vec()).expect("utf8")
        }
    };

    let first = fetch("multiplexed.example.com", "/warm?x=1".to_owned(), b"").await;
    assert_eq!(
        first,
        "HTTP/2.0|multiplexed.example.com|multiplexed.example.com|/warm|0"
    );

    let burst: Vec<_> = (0..16)
        .map(|n| {
            tokio::spawn(fetch(
                "multiplexed.example.com",
                format!("/burst/{n}"),
                b"payload",
            ))
        })
        .collect();
    for (n, task) in burst.into_iter().enumerate() {
        assert_eq!(
            task.await.expect("join"),
            format!("HTTP/2.0|multiplexed.example.com|multiplexed.example.com|/burst/{n}|7")
        );
    }
    assert_eq!(
        accepts.load(Ordering::Acquire),
        1,
        "seventeen requests travel over one HTTP/2 connection"
    );
    assert_eq!(inspect.pool().connections_created(), 1);

    let plain = fetch("one-by-one.example.com", "/plain".to_owned(), b"").await;
    assert_eq!(
        plain,
        "HTTP/1.1|one-by-one.example.com|one-by-one.example.com|/plain|0"
    );
    assert_eq!(accepts.load(Ordering::Acquire), 2);

    server.shutdown().await;
}

/// Answers the first request on each connection and closes the connection after reading the
/// second, the way a backend does when its keep-alive timer fires as a request arrives.
async fn spawn_backend_closing_after_one_request()
-> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    async fn read_head_and_body(stream: &mut TcpStream) -> Option<String> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let body_len = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        while buf.len() < head_end + body_len {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Some(head)
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let Some(first) = read_head_and_body(&mut stream).await else {
                    return;
                };
                log.lock().unwrap().push(first);
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                    .await;
                if let Some(second) = read_head_and_body(&mut stream).await {
                    log.lock().unwrap().push(second);
                }
            });
        }
    });
    (addr, seen)
}

#[tokio::test]
async fn a_request_a_closing_keepalive_connection_dropped_is_replayed_only_when_idempotent() {
    let (backend, seen) = spawn_backend_closing_after_one_request().await;
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let mut cfg = DitchConfig::default();
    let mut domain = make_proxy_domain(
        "replay.example.com",
        format!("http://{backend}"),
        DomainLimits::default(),
    );
    if let DomainMode::Proxy(proxy) = &mut domain.mode {
        proxy.pass_client_headers = vec!["X-Forwarded-Port".to_string()];
    }
    cfg.domains.push(domain);
    config_engine.save_local(cfg).expect("save");
    let server = L7Server::builder(config_engine)
        .reverse_proxy(ReverseProxy::builder().build())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind L7Server");

    let tcp = TcpStream::connect(server.http_addr())
        .await
        .expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("handshake");
    tokio::spawn(conn);
    let mut send = async |method: Method, path: &str| {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "replay.example.com")
            .header("x-original-url", "/admin")
            .header("cf-connecting-ip", "192.0.2.1")
            .header("x-forwarded-port", "8443")
            .body(
                Full::new(Bytes::from_static(b"payload"))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .expect("request");
        sender.ready().await.expect("ready");
        let resp = sender.send_request(req).await.expect("response");
        let status = resp.status();
        let _ = resp.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        status
    };

    assert_eq!(send(Method::GET, "/warm").await, StatusCode::OK);
    assert_eq!(send(Method::POST, "/order").await, StatusCode::BAD_GATEWAY);
    assert_eq!(send(Method::GET, "/warm").await, StatusCode::OK);
    assert_eq!(send(Method::PUT, "/item").await, StatusCode::OK);

    let seen = seen.lock().unwrap().clone();
    let lines: Vec<&str> = seen
        .iter()
        .map(|head| head.lines().next().unwrap_or_default())
        .collect();
    assert_eq!(
        lines,
        [
            "GET /warm HTTP/1.1",
            "POST /order HTTP/1.1",
            "GET /warm HTTP/1.1",
            "PUT /item HTTP/1.1",
            "PUT /item HTTP/1.1",
        ],
        "a POST the backend may have acted on is never sent twice"
    );
    for head in &seen {
        let head = head.to_ascii_lowercase();
        assert!(!head.contains("x-original-url"), "{head}");
        assert!(!head.contains("cf-connecting-ip"), "{head}");
        assert!(head.contains("x-forwarded-port: 8443"), "{head}");
    }
}

/// Answers every WebSocket upgrade and echoes each frame back.
async fn spawn_ws_echo_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    let key = req
                        .headers()
                        .get("sec-websocket-key")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let on_upgrade = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        let Ok(upgraded) = on_upgrade.await else {
                            return;
                        };
                        let mut io = TokioIo::new(upgraded);
                        while let Ok(Some((opcode, payload))) = read_ws_frame(&mut io).await {
                            if write_unmasked_ws_frame(&mut io, opcode, &payload)
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header(CONNECTION, "Upgrade")
                            .header(UPGRADE, "websocket")
                            .header("Sec-WebSocket-Accept", compute_ws_accept(&key))
                            .body(Empty::<Bytes>::new())
                            .expect("101"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn an_open_websocket_tunnel_closes_once_its_domain_is_removed() {
    let backend = spawn_ws_echo_backend().await;
    let domain = make_proxy_domain(
        "ws.example.com",
        format!("http://{backend}"),
        DomainLimits::default(),
    );
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let mut cfg = DitchConfig::default();
    cfg.domains.push(domain);
    engine.save_local(cfg.clone()).expect("save");
    let server = L7Server::builder(engine.clone())
        .reverse_proxy(ReverseProxy::builder().build())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind L7Server");

    let mut ws = connect_plain_ws(server.http_addr(), "ws.example.com", "/socket").await;
    write_masked_ws_frame(&mut ws, 0x1, b"before")
        .await
        .expect("write");
    let echoed = read_ws_frame(&mut ws).await.expect("read").expect("frame");
    assert_eq!(echoed.1, b"before");

    cfg.domains.clear();
    engine.save_local(cfg).expect("remove the domain");
    let closed = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let _ = write_masked_ws_frame(&mut ws, 0x1, b"after").await;
            match read_ws_frame(&mut ws).await {
                Ok(Some(_)) => tokio::time::sleep(Duration::from_millis(500)).await,
                _ => return,
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "the tunnel stayed open after its domain was removed"
    );
}

async fn start_proxy(domain: DomainConfig) -> (L7Server, TempDir) {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let mut cfg = DitchConfig::default();
    cfg.domains.push(domain);
    config_engine.save_local(cfg).expect("save");
    let server = L7Server::builder(config_engine)
        .reverse_proxy(ReverseProxy::builder().build())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind L7Server");
    (server, tmp)
}

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct Open(Arc<AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Streams 64 KiB chunks until the proxy drops the response; `open` counts responses in progress.
async fn spawn_endless_backend(open: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let counter = Arc::clone(&open);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    counter.fetch_add(1, Ordering::AcqRel);
                    let guard = Open(Arc::clone(&counter));
                    let endless = stream::unfold(guard, |guard| async move {
                        let chunk = Bytes::from(vec![b'x'; 64 * 1024]);
                        Some((Ok::<_, Infallible>(Frame::data(chunk)), guard))
                    });
                    async move { Ok::<_, Infallible>(Response::new(StreamBody::new(endless).boxed())) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    backend
}

async fn start_stall_proxy(backend: SocketAddr) -> (L7Server, TempDir) {
    start_proxy(make_proxy_domain(
        "stall.example.com",
        format!("http://{backend}"),
        DomainLimits {
            write_timeout_ms: 300,
            ..DomainLimits::default()
        },
    ))
    .await
}

#[tokio::test]
async fn a_client_that_stops_reading_loses_its_connection_and_frees_the_backend() {
    let open = Arc::new(AtomicUsize::new(0));
    let backend = spawn_endless_backend(Arc::clone(&open)).await;
    let (server, _tmp) = start_stall_proxy(backend).await;

    let socket = TcpSocket::new_v4().expect("socket");
    let _ = socket.set_recv_buffer_size(4096);
    let mut client = socket.connect(server.http_addr()).await.expect("connect");
    client
        .write_all(b"GET /big HTTP/1.1\r\nhost: stall.example.com\r\n\r\n")
        .await
        .expect("request");

    wait_for("the backend to start", || open.load(Ordering::Acquire) == 1).await;
    let stalled = Instant::now();
    wait_for("the backend response to be dropped", || {
        open.load(Ordering::Acquire) == 0
    })
    .await;
    assert!(stalled.elapsed() < Duration::from_secs(5));

    let mut sink = vec![0; 1 << 16];
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match client.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "the stalled connection was closed");
}

#[tokio::test]
async fn backends_and_clients_hold_at_most_their_share_of_requests() {
    let (release, released) = tokio::sync::watch::channel(false);
    let arrived = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend = listener.local_addr().expect("addr");
    let seen = Arc::clone(&arrived);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            let released = released.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    seen.fetch_add(1, Ordering::AcqRel);
                    let mut released = released.clone();
                    async move {
                        let _ = released.wait_for(|open| *open).await;
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mut domain = make_proxy_domain(
        "caps.example.com",
        format!("http://{backend}"),
        DomainLimits {
            connect_timeout_ms: 300,
            ..DomainLimits::default()
        },
    );
    if let DomainMode::Proxy(proxy) = &mut domain.mode {
        proxy.max_requests_per_backend = 3;
        proxy.max_requests_per_client = 2;
    }
    let (server, _tmp) = start_proxy(domain).await;
    let edge = server.http_addr();

    let get = move |source: &'static str| async move {
        let socket = TcpSocket::new_v4().expect("socket");
        socket
            .bind(format!("{source}:0").parse().expect("source"))
            .expect("bind source");
        let tcp = socket.connect(edge).await.expect("connect");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("handshake");
        tokio::spawn(conn);
        let req = Request::builder()
            .uri("/slow")
            .header(HOST, "caps.example.com")
            .body(Empty::<Bytes>::new())
            .expect("request");
        let resp = sender.send_request(req).await.expect("response");
        let status = resp.status();
        let _ = resp.into_body().collect().await;
        status
    };

    let first = tokio::spawn(get("127.0.0.1"));
    let second = tokio::spawn(get("127.0.0.1"));
    wait_for("two requests", || arrived.load(Ordering::Acquire) == 2).await;
    assert_eq!(
        get("127.0.0.1").await,
        StatusCode::SERVICE_UNAVAILABLE,
        "a third request from the same client"
    );

    let other = tokio::spawn(get("127.0.0.2"));
    wait_for("a third backend request", || {
        arrived.load(Ordering::Acquire) == 3
    })
    .await;
    let waited = Instant::now();
    assert_eq!(get("127.0.0.3").await, StatusCode::SERVICE_UNAVAILABLE);
    assert!(waited.elapsed() >= Duration::from_millis(250));

    let queued = tokio::spawn(get("127.0.0.3"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    release.send(true).expect("release");
    for held in [first, second, other, queued] {
        assert_eq!(held.await.expect("join"), StatusCode::OK);
    }
    assert_eq!(get("127.0.0.1").await, StatusCode::OK);
    assert_eq!(arrived.load(Ordering::Acquire), 5);
}

#[tokio::test]
async fn an_http2_client_that_keeps_its_window_shut_loses_its_connection() {
    let open = Arc::new(AtomicUsize::new(0));
    let backend = spawn_endless_backend(Arc::clone(&open)).await;
    let (server, _tmp) = start_stall_proxy(backend).await;

    let tcp = TcpStream::connect(server.http_addr())
        .await
        .expect("connect");
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(16 * 1024)
        .initial_connection_window_size(16 * 1024)
        .adaptive_window(false)
        .handshake(TokioIo::new(tcp))
        .await
        .expect("handshake");
    let connection = tokio::spawn(conn);
    let req = Request::builder()
        .uri("http://stall.example.com/big")
        .body(Empty::<Bytes>::new())
        .expect("request");
    let resp = sender.send_request(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK);

    wait_for("the backend response to be dropped", || {
        open.load(Ordering::Acquire) == 0
    })
    .await;
    let closed = tokio::time::timeout(Duration::from_secs(5), connection).await;
    assert!(closed.is_ok(), "the stalled connection was closed");
    drop(resp);
}

#[tokio::test]
async fn an_http3_stream_its_client_stops_reading_is_reset_and_frees_the_backend() {
    let open = Arc::new(AtomicUsize::new(0));
    let backend = spawn_endless_backend(Arc::clone(&open)).await;

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let (pem, key, der) = generate_test_cert(&["stall.example.com"]);
    let registry = Arc::new(CertRegistry::new());
    registry.upsert(
        "stall.example.com",
        load_certified_key_from_pem_bytes(pem.as_bytes(), key.as_bytes(), "stall.example.com")
            .expect("key"),
    );
    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("cfg");
    let mut cfg = DitchConfig::default();
    cfg.domains.push(make_proxy_domain(
        "stall.example.com",
        format!("http://{backend}"),
        DomainLimits {
            write_timeout_ms: 300,
            ..DomainLimits::default()
        },
    ));
    config_engine.save_local(cfg).expect("save");
    let server = L7Server::builder(config_engine)
        .cert_registry(registry)
        .reverse_proxy(ReverseProxy::builder().build())
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind L7Server");

    let tls = build_rustls_client_config(std::slice::from_ref(&der), &[b"h3"]);
    let crypto = QuicClientConfig::try_from((*tls).clone()).expect("quic cfg");
    let mut endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("endpoint");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let quic = endpoint
        .connect(server.https_udp_addr(), "stall.example.com")
        .expect("connect")
        .await
        .expect("quic handshake");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(quic))
        .await
        .expect("h3 client");
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = Request::builder()
        .uri("https://stall.example.com/big")
        .body(())
        .expect("request");
    let mut stream = send_req.send_request(req).await.expect("send");
    stream.finish().await.expect("finish");
    let resp = stream.recv_response().await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK);

    wait_for("the backend response to be dropped", || {
        open.load(Ordering::Acquire) == 0
    })
    .await;
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(Some(_)) = stream.recv_data().await {}
    })
    .await;
    assert!(ended.is_ok(), "the stream was reset");
}

const UPGRADE_HEADERS: &str = "connection: Upgrade\r\nupgrade: websocket\r\n\
     sec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

/// Sends `request` and reads until the response head is complete.
async fn send_for_head(edge: SocketAddr, request: &[u8]) -> (TcpStream, String) {
    let mut client = TcpStream::connect(edge).await.expect("connect");
    client.write_all(request).await.expect("request");
    let mut head = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !head.windows(4).any(|end| end == b"\r\n\r\n") {
            let byte = client.read_u8().await.expect("response head");
            head.push(byte);
        }
    })
    .await
    .expect("a response head in time");
    (client, String::from_utf8(head).expect("ascii head"))
}

#[tokio::test]
async fn an_upgrade_the_backend_declines_is_streamed_like_any_response() {
    let open = Arc::new(AtomicUsize::new(0));
    let backend = spawn_endless_backend(Arc::clone(&open)).await;
    let (server, _tmp) = start_stall_proxy(backend).await;

    let request = format!("GET /big HTTP/1.1\r\nhost: stall.example.com\r\n{UPGRADE_HEADERS}\r\n");
    let (client, head) = send_for_head(server.http_addr(), request.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(open.load(Ordering::Acquire), 1);

    drop(client);
    wait_for("the backend response to be dropped", || {
        open.load(Ordering::Acquire) == 0
    })
    .await;
}

#[tokio::test]
async fn a_declined_upgrade_holds_a_backend_slot_and_a_tunnel_does_not() {
    let capped = |backend: SocketAddr| {
        let mut domain = make_proxy_domain(
            "caps.example.com",
            format!("http://{backend}"),
            DomainLimits {
                connect_timeout_ms: 300,
                ..DomainLimits::default()
            },
        );
        if let DomainMode::Proxy(proxy) = &mut domain.mode {
            proxy.max_requests_per_backend = 1;
        }
        domain
    };
    let request = format!("GET /big HTTP/1.1\r\nhost: caps.example.com\r\n{UPGRADE_HEADERS}\r\n");

    let open = Arc::new(AtomicUsize::new(0));
    let (server, _tmp) = start_proxy(capped(spawn_endless_backend(Arc::clone(&open)).await)).await;
    let (_first, head) = send_for_head(server.http_addr(), request.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let (_second, head) = send_for_head(server.http_addr(), request.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");
    assert_eq!(open.load(Ordering::Acquire), 1);

    let (server, _tmp) = start_proxy(capped(spawn_ws_echo_backend().await)).await;
    let mut tunnels = Vec::new();
    for _ in 0..3 {
        tunnels.push(connect_plain_ws(server.http_addr(), "caps.example.com", "/socket").await);
    }
    for ws in &mut tunnels {
        write_masked_ws_frame(ws, 0x1, b"hi").await.expect("write");
        let echoed = read_ws_frame(ws).await.expect("read").expect("frame");
        assert_eq!(echoed.1, b"hi");
    }
}

#[tokio::test]
async fn an_upgrade_request_with_a_body_is_refused() {
    let (server, _tmp) = start_proxy(make_proxy_domain(
        "ws.example.com",
        format!("http://{}", spawn_ws_echo_backend().await),
        DomainLimits::default(),
    ))
    .await;
    let request = format!(
        "GET /socket HTTP/1.1\r\nhost: ws.example.com\r\n{UPGRADE_HEADERS}content-length: 5\r\n\r\nhello"
    );
    let (_client, head) = send_for_head(server.http_addr(), request.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");
}

/// Answers each connection's first request as soon as its head has arrived, then reads on.
async fn spawn_hasty_backend(connections: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            connections.fetch_add(1, Ordering::AcqRel);
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.windows(4).any(|end| end == b"\r\n\r\n") {
                    let Ok(byte) = stream.read_u8().await else {
                        return;
                    };
                    head.push(byte);
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                    .await;
                let mut sink = vec![0; 1 << 16];
                while stream.read(&mut sink).await.is_ok_and(|n| n > 0) {}
            });
        }
    });
    backend
}

#[tokio::test]
async fn a_request_never_waits_behind_another_clients_unfinished_upload() {
    let connections = Arc::new(AtomicUsize::new(0));
    let backend = spawn_hasty_backend(Arc::clone(&connections)).await;
    let (server, _tmp) = start_proxy(make_proxy_domain(
        "early.example.com",
        format!("http://{backend}"),
        DomainLimits::default(),
    ))
    .await;

    let mut upload = b"POST /upload HTTP/1.1\r\nhost: early.example.com\r\n\
        content-type: application/octet-stream\r\ncontent-length: 1000000\r\n\r\n"
        .to_vec();
    upload.resize(upload.len() + 80 * 1024, b'x');
    let (mut uploading, head) = send_for_head(server.http_addr(), &upload).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut body = [0; 2];
    uploading.read_exact(&mut body).await.expect("body");

    let (_other, head) = send_for_head(
        server.http_addr(),
        b"GET / HTTP/1.1\r\nhost: early.example.com\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(connections.load(Ordering::Acquire), 2);
}
