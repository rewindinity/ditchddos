use bytes::Bytes;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{CertRegistry, load_certified_key_from_pem_bytes, ring_crypto_provider};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::RootCertStore;
use std::sync::Arc;
use std::time::{Duration, Instant};

const HOST: &str = "h3.example.com";

async fn start() -> (L7Server, quinn::Endpoint, tempfile::TempDir) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let root = tmp.path().join("www");
    std::fs::create_dir_all(&root).expect("root");
    std::fs::write(root.join("index.html"), "<p>hi</p>").expect("index");

    let certified = rcgen::generate_simple_self_signed(vec![HOST.to_string()]).expect("cert");
    let registry = Arc::new(CertRegistry::new());
    registry.upsert(
        HOST,
        load_certified_key_from_pem_bytes(
            certified.cert.pem().as_bytes(),
            certified.signing_key.serialize_pem().as_bytes(),
            HOST,
        )
        .expect("key"),
    );
    let domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": HOST,
        "mode": { "type": "static", "root_dir": root },
    }))
    .expect("domain");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut config = DitchConfig::default();
    config.domains.push(domain);
    engine.save_local(config).expect("save");
    let server = L7Server::builder(engine)
        .cert_registry(registry)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("server");

    let mut roots = RootCertStore::empty();
    roots.add(certified.cert.der().clone()).expect("root");
    let mut tls = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("client");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).expect("quic tls"),
    )));
    (server, endpoint, tmp)
}

#[tokio::test]
async fn a_request_head_declared_past_the_limit_is_stopped_before_it_is_buffered() {
    let (server, endpoint, _tmp) = start().await;
    let conn = endpoint
        .connect(server.https_udp_addr(), HOST)
        .expect("connect")
        .await
        .expect("handshake");
    let mut control = conn.open_uni().await.expect("control");
    control
        .write_all(&[0x00, 0x04, 0x00])
        .await
        .expect("settings");

    let (mut send, _recv) = conn.open_bi().await.expect("bidi");
    // HEADERS declaring 1 GiB in an 8-byte varint.
    send.write_all(&[0x01, 0xc0, 0, 0, 0, 0x40, 0, 0, 0])
        .await
        .expect("frame head");
    let chunk = vec![0u8; 64 * 1024];
    let started = Instant::now();
    let mut written = 0usize;
    let stopped = loop {
        match tokio::time::timeout(Duration::from_secs(5), send.write_all(&chunk)).await {
            Ok(Ok(())) => written += chunk.len(),
            Ok(Err(_)) => break true,
            Err(_) => break false,
        }
        if written >= 64 * 1024 * 1024 {
            break false;
        }
    };
    assert!(stopped, "the server kept reading: {written} bytes accepted");
    assert!(written < 8 * 1024 * 1024, "{written} bytes accepted first");
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(control);
}

#[tokio::test]
async fn an_ordinary_request_still_gets_its_answer() {
    let (server, endpoint, _tmp) = start().await;
    let conn = endpoint
        .connect(server.https_udp_addr(), HOST)
        .expect("connect")
        .await
        .expect("handshake");
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .expect("h3");
    tokio::spawn(async move {
        let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let req = http::Request::get(format!("https://{HOST}/"))
        .header("user-agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0")
        .body(())
        .expect("request");
    let mut stream = sender.send_request(req).await.expect("send");
    stream.finish().await.expect("finish");
    let response = stream.recv_response().await.expect("response");
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("data") {
        use bytes::Buf;
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(Bytes::from(body), Bytes::from_static(b"<p>hi</p>"));
}
