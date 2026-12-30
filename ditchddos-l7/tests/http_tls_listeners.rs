use bytes::{Buf, Bytes};
use ditchddos_l7::config::{
    ChallengeConfig, ConfigEngine, CorsConfig, DitchConfig, DomainConfig, DomainLimits, DomainMode,
    DomainWafConfig, ErrorPageConfig, HeadersConfig, OptimizationConfig, ProtocolConfig,
    TlsCertConfig, UptimeMonitorConfig,
};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::{
    FnRequestHandler, L7Server, ReqBody, RequestContext, RespBody, full_response_body,
};
use ditchddos_l7::tls::{CertRegistry, crypto_provider, load_certified_key_from_pem_bytes};
use http::header::{ALT_SVC, HOST};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EchoTelemetry {
    host: String,
    http_version: String,
    is_encrypted: bool,
    is_quic: bool,
    tls_version: Option<String>,
    sni: Option<String>,
    alpn: Option<String>,
    ja4: Option<String>,
    body_utf8: String,
}

fn generate_test_cert(san_names: &[&str]) -> (String, String, CertificateDer<'static>) {
    let certified = rcgen::generate_simple_self_signed(
        san_names
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<_>>(),
    )
    .expect("rcgen self-signed cert");
    let cert_der = certified.cert.der().clone();
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    (cert_pem, key_pem, cert_der)
}

fn make_domain_config(domain: &str, protocols: ProtocolConfig, tls: TlsCertConfig) -> DomainConfig {
    DomainConfig {
        access: Default::default(),
        domain: domain.to_string(),
        mode: DomainMode::proxy("http://127.0.0.1:9999".to_string()),
        protocols,
        tls,
        limits: DomainLimits::default(),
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

async fn echo_metadata_handler(req: Request<ReqBody>, ctx: RequestContext) -> Response<RespBody> {
    let http_version = format!("{:?}", req.version());
    let collected = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();

    let conn = ctx.connection();
    let payload = EchoTelemetry {
        host: ctx.host().to_string(),
        http_version,
        is_encrypted: conn.is_encrypted(),
        is_quic: conn.is_quic(),
        tls_version: conn.tls_version().map(|v| v.as_str().to_string()),
        sni: conn.sni().map(str::to_owned),
        alpn: conn
            .alpn()
            .map(|a| String::from_utf8_lossy(a.as_bytes()).into_owned()),
        ja4: conn.ja4().map(|j| j.as_str().to_string()),
        body_utf8: String::from_utf8_lossy(&collected).into_owned(),
    };

    let json = serde_json::to_vec(&payload).expect("serialize EchoTelemetry");
    let mut resp = Response::new(full_response_body(Bytes::from(json)));
    *resp.status_mut() = StatusCode::OK;
    resp
}

fn build_rustls_client_config(
    roots: &[CertificateDer<'static>],
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> Arc<rustls::ClientConfig> {
    let mut root_store = RootCertStore::empty();
    for cert in roots {
        root_store.add(cert.clone()).expect("add root cert");
    }

    let mut cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(versions)
        .expect("valid client protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();

    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

#[tokio::test]
async fn end_to_end_http1_http2_http3_alt_svc_and_ja4_fingerprinting() {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");

    let (cert_pem, key_pem, cert_der) = generate_test_cert(&["app.example.com"]);
    let cert_file = layout.certs_custom_dir().join("app.pem");
    let key_file = layout.certs_custom_dir().join("app.key");
    fs::write(&cert_file, &cert_pem).expect("write cert");
    fs::write(&key_file, &key_pem).expect("write key");

    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut cfg = DitchConfig::default();
    cfg.domains.push(make_domain_config(
        "app.example.com",
        ProtocolConfig::default(),
        TlsCertConfig::Custom {
            cert_path: cert_file,
            key_path: key_file,
            sync_to_workers: false,
        },
    ));
    config_engine.save_local(cfg).expect("save config");

    let registry =
        CertRegistry::from_config_and_layout(&config_engine.load(), &layout).expect("load certs");
    let server = L7Server::builder(config_engine.clone())
        .cert_registry(Arc::new(registry))
        .handler(FnRequestHandler::new(echo_metadata_handler))
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind L7Server");

    assert_eq!(
        server.https_tcp_addr().port(),
        server.https_udp_addr().port()
    );
    let expected_alt_svc = format!("h3=\":{}\"; ma=86400", server.https_udp_addr().port());

    {
        let tcp = TcpStream::connect(server.http_addr())
            .await
            .expect("connect HTTP");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1 handshake");
        tokio::spawn(conn);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/ping")
            .header(HOST, "app.example.com")
            .body(Full::new(Bytes::from_static(b"hello-http1-plain")))
            .expect("req");
        let resp = sender.send_request(req).await.expect("send h1 plain");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(ALT_SVC).and_then(|v| v.to_str().ok()),
            Some(expected_alt_svc.as_str())
        );

        let body_bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let meta: EchoTelemetry = serde_json::from_slice(&body_bytes).expect("json");
        assert_eq!(meta.host, "app.example.com");
        assert!(!meta.is_encrypted);
        assert!(!meta.is_quic);
        assert!(meta.ja4.is_none());
        assert_eq!(meta.body_utf8, "hello-http1-plain");
    }

    {
        static VERSIONS_13_12: &[&rustls::SupportedProtocolVersion] =
            &[&rustls::version::TLS13, &rustls::version::TLS12];
        let tls_cfg = build_rustls_client_config(
            std::slice::from_ref(&cert_der),
            VERSIONS_13_12,
            &[b"h2", b"http/1.1"],
        );
        let connector = TlsConnector::from(tls_cfg);
        let tcp = TcpStream::connect(server.https_tcp_addr())
            .await
            .expect("connect HTTPS");
        let sni = ServerName::try_from("app.example.com").expect("sni");
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .expect("TLS 1.3 handshake");
        assert_eq!(
            tls_stream.get_ref().1.alpn_protocol(),
            Some(b"h2".as_slice())
        );

        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
                .await
                .expect("h2 handshake");
        tokio::spawn(conn);

        let req = Request::builder()
            .method(Method::POST)
            .uri("https://app.example.com/h2-check")
            .version(Version::HTTP_2)
            .body(Full::new(Bytes::from_static(b"hello-h2-tls13")))
            .expect("req");
        let resp = sender.send_request(req).await.expect("send h2");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(ALT_SVC).and_then(|v| v.to_str().ok()),
            Some(expected_alt_svc.as_str())
        );

        let body_bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let meta: EchoTelemetry = serde_json::from_slice(&body_bytes).expect("json");
        assert_eq!(meta.host, "app.example.com");
        assert_eq!(meta.http_version, "HTTP/2.0");
        assert!(meta.is_encrypted);
        assert!(!meta.is_quic);
        assert_eq!(meta.tls_version.as_deref(), Some("TLSv1.3"));
        assert_eq!(meta.sni.as_deref(), Some("app.example.com"));
        assert_eq!(meta.alpn.as_deref(), Some("h2"));
        assert_eq!(meta.body_utf8, "hello-h2-tls13");

        let ja4 = meta
            .ja4
            .expect("JA4 must be extracted from TCP ClientHello");
        assert_eq!(ja4.len(), 36, "JA4 format must be 36 chars: {ja4}");
        assert!(
            ja4.starts_with("t13d"),
            "unexpected TCP TLS 1.3 JA4 prefix: {ja4}"
        );
        assert!(
            &ja4[8..10] == "h2",
            "expected ALPN h2 in JA4 section a, got: {ja4}"
        );
    }

    {
        static VERSIONS_13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        let tls_cfg = build_rustls_client_config(
            std::slice::from_ref(&cert_der),
            VERSIONS_13_ONLY,
            &[b"http/1.1"],
        );
        let connector = TlsConnector::from(tls_cfg);
        let tcp = TcpStream::connect(server.https_tcp_addr())
            .await
            .expect("connect HTTPS");
        let sni = ServerName::try_from("app.example.com").expect("sni");
        let tls_stream = connector.connect(sni, tcp).await.expect("TLS handshake");
        assert_eq!(
            tls_stream.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .expect("h1 over tls");
        tokio::spawn(conn);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/h1-tls")
            .header(HOST, "app.example.com")
            .body(Empty::<Bytes>::new())
            .expect("req");
        let resp = sender.send_request(req).await.expect("send h1 tls");
        assert_eq!(resp.status(), StatusCode::OK);

        let body_bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let meta: EchoTelemetry = serde_json::from_slice(&body_bytes).expect("json");
        assert_eq!(meta.http_version, "HTTP/1.1");
        assert_eq!(meta.alpn.as_deref(), Some("http/1.1"));
        let ja4 = meta.ja4.expect("JA4 must be extracted");
        assert!(ja4.starts_with("t13d"), "unexpected JA4: {ja4}");
        assert_eq!(&ja4[8..10], "h1");
    }

    {
        static VERSIONS_13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        let quic_rustls_client =
            build_rustls_client_config(std::slice::from_ref(&cert_der), VERSIONS_13_ONLY, &[b"h3"]);
        let quic_crypto =
            QuicClientConfig::try_from((*quic_rustls_client).clone()).expect("QuicClientConfig");
        let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

        let mut endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse::<SocketAddr>().expect("addr"))
                .expect("quinn client endpoint");
        endpoint.set_default_client_config(client_cfg);

        let quic_conn = endpoint
            .connect(server.https_udp_addr(), "app.example.com")
            .expect("start connect")
            .await
            .expect("QUIC handshake succeeds");

        let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(quic_conn))
            .await
            .expect("h3 client init");

        let driver_handle = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri("https://app.example.com/h3-endpoint")
            .body(())
            .expect("h3 req");

        let mut stream = send_request.send_request(req).await.expect("send h3 req");
        stream
            .send_data(Bytes::from_static(b"hello-http3-quic"))
            .await
            .expect("send h3 body");
        stream.finish().await.expect("finish h3 request");

        let resp = stream.recv_response().await.expect("recv h3 response");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(ALT_SVC).and_then(|v| v.to_str().ok()),
            Some(expected_alt_svc.as_str())
        );

        let mut resp_bytes = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.expect("recv h3 data") {
            let chunk_bytes = chunk.copy_to_bytes(chunk.remaining());
            resp_bytes.extend_from_slice(&chunk_bytes);
        }

        let meta: EchoTelemetry = serde_json::from_slice(&resp_bytes).expect("parse h3 json");
        assert_eq!(meta.host, "app.example.com");
        assert_eq!(meta.http_version, "HTTP/3.0");
        assert!(meta.is_encrypted);
        assert!(meta.is_quic);
        assert_eq!(meta.tls_version.as_deref(), Some("TLSv1.3"));
        assert_eq!(meta.sni.as_deref(), Some("app.example.com"));
        assert_eq!(meta.alpn.as_deref(), Some("h3"));
        assert_eq!(meta.body_utf8, "hello-http3-quic");

        let quic_ja4 = meta
            .ja4
            .expect("QUIC JA4 must be extracted from CRYPTO frame");
        assert_eq!(quic_ja4.len(), 36);
        assert!(
            quic_ja4.starts_with("q13d"),
            "expected QUIC JA4 to start with q13d, got: {quic_ja4}"
        );
        assert_eq!(&quic_ja4[8..10], "h3");

        drop(send_request);
        driver_handle.abort();
        endpoint.wait_idle().await;
    }

    server.shutdown().await;
}

#[tokio::test]
async fn per_domain_tls_policy_sni_selection_domain_fronting_and_hot_reload() {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");

    let (cert13_pem, key13_pem, cert13_der) = generate_test_cert(&["tls13.example.com"]);
    let (cert12_pem, key12_pem, cert12_der) = generate_test_cert(&["tls12.example.com"]);
    let (cert_wild_pem, key_wild_pem, cert_wild_der) = generate_test_cert(&["*.wild.example.com"]);

    let registry = Arc::new(CertRegistry::new());
    registry.upsert(
        "tls13.example.com",
        load_certified_key_from_pem_bytes(
            cert13_pem.as_bytes(),
            key13_pem.as_bytes(),
            "tls13.example.com",
        )
        .expect("cert13"),
    );
    registry.upsert(
        "tls12.example.com",
        load_certified_key_from_pem_bytes(
            cert12_pem.as_bytes(),
            key12_pem.as_bytes(),
            "tls12.example.com",
        )
        .expect("cert12"),
    );
    registry.upsert(
        "*.wild.example.com",
        load_certified_key_from_pem_bytes(
            cert_wild_pem.as_bytes(),
            key_wild_pem.as_bytes(),
            "*.wild.example.com",
        )
        .expect("cert_wild"),
    );

    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut cfg = DitchConfig::default();

    cfg.domains.push(make_domain_config(
        "tls13.example.com",
        ProtocolConfig {
            http1: true,
            http2: true,
            http3: true,
            tls12: false,
            tls13: true,
        },
        TlsCertConfig::default(),
    ));

    cfg.domains.push(make_domain_config(
        "tls12.example.com",
        ProtocolConfig {
            http1: true,
            http2: true,
            http3: false,
            tls12: true,
            tls13: false,
        },
        TlsCertConfig::default(),
    ));

    cfg.domains.push(make_domain_config(
        "*.wild.example.com",
        ProtocolConfig {
            http1: true,
            http2: false,
            http3: false,
            tls12: true,
            tls13: true,
        },
        TlsCertConfig::default(),
    ));

    config_engine.save_local(cfg).expect("save config");

    let server = L7Server::builder(config_engine.clone())
        .cert_registry(Arc::clone(&registry))
        .handler(FnRequestHandler::new(echo_metadata_handler))
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind server");

    static ONLY_12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    static ONLY_13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    static BOTH_13_12: &[&rustls::SupportedProtocolVersion] =
        &[&rustls::version::TLS13, &rustls::version::TLS12];

    let all_roots = vec![
        cert13_der.clone(),
        cert12_der.clone(),
        cert_wild_der.clone(),
    ];

    {
        let client_12 = build_rustls_client_config(&all_roots, ONLY_12, &[b"http/1.1"]);
        let connector = TlsConnector::from(client_12);
        let tcp = TcpStream::connect(server.https_tcp_addr())
            .await
            .expect("tcp");
        let sni = ServerName::try_from("tls13.example.com").expect("sni");
        let res = connector.connect(sni, tcp).await;
        assert!(
            res.is_err(),
            "TLS 1.2 connection to TLS 1.3-only domain must fail"
        );
    }

    {
        let client_13 = build_rustls_client_config(&all_roots, ONLY_13, &[b"http/1.1"]);
        let connector = TlsConnector::from(client_13);
        let tcp = TcpStream::connect(server.https_tcp_addr())
            .await
            .expect("tcp");
        let sni = ServerName::try_from("tls12.example.com").expect("sni");
        let res = connector.connect(sni, tcp).await;
        assert!(
            res.is_err(),
            "TLS 1.3-only connection to TLS 1.2-only domain must fail"
        );
    }

    {
        let client_dual = build_rustls_client_config(
            std::slice::from_ref(&cert12_der),
            BOTH_13_12,
            &[b"http/1.1"],
        );
        let connector = TlsConnector::from(client_dual);
        let tcp = TcpStream::connect(server.https_tcp_addr())
            .await
            .expect("tcp");
        let sni = ServerName::try_from("tls12.example.com").expect("sni");
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .expect("dual client negotiates TLS 1.2");
        assert_eq!(
            tls_stream.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2)
        );

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .expect("h1");
        tokio::spawn(conn);

        let req = Request::builder()
            .uri("/")
            .header(HOST, "tls12.example.com")
            .body(Empty::<Bytes>::new())
            .expect("req");
        let resp = sender.send_request(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(ALT_SVC).is_none());

        let body_bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let meta: EchoTelemetry = serde_json::from_slice(&body_bytes).expect("json");
        assert_eq!(meta.tls_version.as_deref(), Some("TLSv1.2"));
        assert!(meta.ja4.is_some());

        // Domain fronting check: Host differs from negotiated SNI -> 421 Misdirected Request.
        let fronted_req = Request::builder()
            .uri("/")
            .header(HOST, "tls13.example.com")
            .body(Empty::<Bytes>::new())
            .expect("req");
        let fronted_resp = sender
            .send_request(fronted_req)
            .await
            .expect("fronted resp");
        assert_eq!(fronted_resp.status(), StatusCode::MISDIRECTED_REQUEST);
    }

    {
        let quic_rustls_client = build_rustls_client_config(&all_roots, ONLY_13, &[b"h3"]);
        let quic_crypto =
            QuicClientConfig::try_from((*quic_rustls_client).clone()).expect("QuicClientConfig");
        let mut endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse::<SocketAddr>().expect("addr"))
                .expect("endpoint");
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));

        let quic_attempt = endpoint
            .connect(server.https_udp_addr(), "tls12.example.com")
            .expect("start connect")
            .await;
        assert!(
            quic_attempt.is_err(),
            "QUIC handshake must be rejected when tls13/http3 are disabled for domain"
        );
        endpoint.wait_idle().await;
    }

    {
        let client_wild =
            build_rustls_client_config(&[cert_wild_der], BOTH_13_12, &[b"h2", b"http/1.1"]);
        let connector = TlsConnector::from(client_wild);
        let tcp = TcpStream::connect(server.https_tcp_addr())
            .await
            .expect("tcp");
        let sni = ServerName::try_from("edge.wild.example.com").expect("sni");
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .expect("wildcard SNI handshake succeeds");
        assert_eq!(
            tls_stream.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );
    }

    {
        let (hot_pem, hot_key, hot_der) = generate_test_cert(&["hot.example.com"]);
        let client_hot = build_rustls_client_config(&[hot_der], ONLY_13, &[b"h2", b"http/1.1"]);
        let connector = TlsConnector::from(client_hot);

        let tcp_before = TcpStream::connect(server.https_tcp_addr())
            .await
            .expect("tcp");
        let sni_before = ServerName::try_from("hot.example.com").expect("sni");
        assert!(
            connector.connect(sni_before, tcp_before).await.is_err(),
            "unconfigured domain must be rejected prior to hot-reload"
        );

        registry.upsert(
            "hot.example.com",
            load_certified_key_from_pem_bytes(
                hot_pem.as_bytes(),
                hot_key.as_bytes(),
                "hot.example.com",
            )
            .expect("hot cert"),
        );
        let mut updated_cfg = (**config_engine.load()).clone();
        updated_cfg.domains.push(make_domain_config(
            "hot.example.com",
            ProtocolConfig::default(),
            TlsCertConfig::default(),
        ));
        config_engine.save_local(updated_cfg).expect("hot save");

        let tcp_after = TcpStream::connect(server.https_tcp_addr())
            .await
            .expect("tcp");
        let sni_after = ServerName::try_from("hot.example.com").expect("sni");
        let tls_after = connector
            .connect(sni_after, tcp_after)
            .await
            .expect("hot-reloaded domain immediately succeeds without listener restart");
        assert_eq!(
            tls_after.get_ref().1.alpn_protocol(),
            Some(b"h2".as_slice())
        );
    }

    server.shutdown().await;
}

async fn raw_http1_status(addr: SocketAddr, request: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut tcp = TcpStream::connect(addr).await.expect("connect HTTP");
    tcp.write_all(request.as_bytes()).await.expect("write");
    let mut reply = Vec::new();
    tcp.read_to_end(&mut reply).await.expect("read");
    String::from_utf8_lossy(&reply)
        .split_whitespace()
        .nth(1)
        .and_then(|status| status.parse().ok())
        .expect("status line")
}

/// The policy follows the request target, and a backend may route on `Host`: one request must
/// not name a lenient domain in the first and a strict one in the second.
#[tokio::test]
async fn a_host_header_that_contradicts_the_request_target_is_refused() {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");

    let (cert_pem, key_pem, cert_der) = generate_test_cert(&["a.example.com", "b.example.com"]);
    let cert_file = layout.certs_custom_dir().join("ab.pem");
    let key_file = layout.certs_custom_dir().join("ab.key");
    fs::write(&cert_file, &cert_pem).expect("write cert");
    fs::write(&key_file, &key_pem).expect("write key");

    let config_engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut cfg = DitchConfig::default();
    for domain in ["a.example.com", "b.example.com"] {
        cfg.domains.push(make_domain_config(
            domain,
            ProtocolConfig::default(),
            TlsCertConfig::Custom {
                cert_path: cert_file.clone(),
                key_path: key_file.clone(),
                sync_to_workers: false,
            },
        ));
    }
    config_engine.save_local(cfg).expect("save config");

    let registry =
        CertRegistry::from_config_and_layout(&config_engine.load(), &layout).expect("load certs");
    let server = L7Server::builder(config_engine.clone())
        .cert_registry(Arc::new(registry))
        .handler(FnRequestHandler::new(echo_metadata_handler))
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind L7Server");

    let http = server.http_addr();
    for (request, status) in [
        (
            "GET http://a.example.com/x HTTP/1.1\r\nHost: b.example.com\r\nConnection: close\r\n\r\n",
            400,
        ),
        (
            "GET /x HTTP/1.1\r\nHost: a.example.com\r\nHost: b.example.com\r\nConnection: close\r\n\r\n",
            400,
        ),
        (
            "GET http://a.example.com/x HTTP/1.1\r\nHost: a.example.com:8080\r\nConnection: close\r\n\r\n",
            400,
        ),
        (
            "GET http://a.example.com/x HTTP/1.1\r\nHost: A.Example.com.:80\r\nConnection: close\r\n\r\n",
            200,
        ),
        (
            "GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            200,
        ),
    ] {
        assert_eq!(raw_http1_status(http, request).await, status, "{request}");
    }

    static VERSIONS_13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    {
        let tls_cfg =
            build_rustls_client_config(std::slice::from_ref(&cert_der), VERSIONS_13_ONLY, &[b"h2"]);
        let tcp = TcpStream::connect(server.https_tcp_addr())
            .await
            .expect("connect HTTPS");
        let sni = ServerName::try_from("a.example.com").expect("sni");
        let tls_stream = TlsConnector::from(tls_cfg)
            .connect(sni, tcp)
            .await
            .expect("TLS handshake");
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
                .await
                .expect("h2 handshake");
        tokio::spawn(conn);

        for (host, status) in [
            ("b.example.com", StatusCode::BAD_REQUEST),
            ("a.example.com", StatusCode::OK),
        ] {
            let req = Request::builder()
                .uri("https://a.example.com/x")
                .version(Version::HTTP_2)
                .header(HOST, host)
                .body(Empty::<Bytes>::new())
                .expect("req");
            let resp = sender.send_request(req).await.expect("send h2");
            assert_eq!(resp.status(), status, "h2 with host {host}");
        }
    }

    {
        let quic_rustls_client =
            build_rustls_client_config(std::slice::from_ref(&cert_der), VERSIONS_13_ONLY, &[b"h3"]);
        let quic_crypto =
            QuicClientConfig::try_from((*quic_rustls_client).clone()).expect("QuicClientConfig");
        let mut endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse::<SocketAddr>().expect("addr"))
                .expect("quinn client endpoint");
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));
        let quic_conn = endpoint
            .connect(server.https_udp_addr(), "a.example.com")
            .expect("start connect")
            .await
            .expect("QUIC handshake");
        let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(quic_conn))
            .await
            .expect("h3 client init");
        let driver_handle = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        // The h3 crate refuses a first `Host` that differs from `:authority` on both ends, and
        // looks no further.
        for (hosts, status) in [
            (
                &["a.example.com", "b.example.com"][..],
                StatusCode::BAD_REQUEST,
            ),
            (&["a.example.com"][..], StatusCode::OK),
        ] {
            let mut req = Request::builder()
                .uri("https://a.example.com/x")
                .body(())
                .expect("h3 req");
            for host in hosts {
                req.headers_mut()
                    .append(HOST, http::HeaderValue::from_static(host));
            }
            let mut stream = send_request.send_request(req).await.expect("send h3 req");
            stream.finish().await.expect("finish h3 request");
            let resp = stream.recv_response().await.expect("recv h3 response");
            assert_eq!(resp.status(), status, "h3 with hosts {hosts:?}");
        }

        drop(send_request);
        driver_handle.abort();
        endpoint.wait_idle().await;
    }

    server.shutdown().await;
}
