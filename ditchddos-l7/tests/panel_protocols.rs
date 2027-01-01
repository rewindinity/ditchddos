use bytes::{Buf, Bytes};
use ditchddos_l7::bans::ManualBans;
use ditchddos_l7::cluster::ClusterManager;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, PanelTlsConfig};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::{OperatingMode, PanelContext, PanelServer};
use http::header::{ALT_SVC, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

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

fn client_tls(alpn: &[u8]) -> rustls::ClientConfig {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("versions")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyCertificate))
    .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    config
}

struct Node {
    tmp: TempDir,
    server: PanelServer,
}

impl Node {
    async fn start(http3: bool) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        let mut config = DitchConfig::default();
        config.listeners.panel_bind = "127.0.0.1:0".to_string();
        config.panel.tls = Some(PanelTlsConfig::SelfSigned);
        config.panel.http3 = http3;
        engine.save_local(config).expect("save");
        let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
        let server = PanelServer::start(PanelContext {
            threats: ditchddos_l7::threats::ThreatStore::load(layout.threats_file()),
            manager: ClusterManager::new(engine.clone(), layout.clone()),
            engine: engine.clone(),
            layout,
            ip_sets,
            mode: OperatingMode::PanelOnly,
            local: None,
            manual_bans: ManualBans::in_memory(),
            certificates: Default::default(),
            feeds: None,
            under_attack: Default::default(),
        })
        .await
        .expect("panel");
        Self { tmp, server }
    }

    fn password(&self) -> String {
        std::fs::read_to_string(self.tmp.path().join("panel-initial-password"))
            .expect("password")
            .trim()
            .to_string()
    }

    fn authority(&self) -> String {
        format!("localhost:{}", self.server.local_addr().port())
    }
}

struct Reply {
    status: StatusCode,
    version: Version,
    alt_svc: Option<String>,
    cookie: Option<String>,
    body: Value,
}

/// Requests in absolute form, as browsers send them over HTTP/2: no `Host`, only `:authority`.
fn request(
    node: &Node,
    method: Method,
    path: &str,
    cookie: Option<&str>,
) -> http::request::Builder {
    let authority = node.authority();
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("https://{authority}{path}"))
        .header("x-ditch-panel", "1")
        .header(ORIGIN, format!("https://{authority}"))
        .header(CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header(COOKIE, cookie);
    }
    builder
}

fn cookie_of(headers: &http::HeaderMap) -> Option<String> {
    headers
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::to_string)
}

async fn h2_send(
    node: &Node,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Value,
) -> Reply {
    let stream = TcpStream::connect(node.server.local_addr())
        .await
        .expect("connect");
    let tls = TlsConnector::from(Arc::new(client_tls(b"h2")))
        .connect(ServerName::try_from("localhost").expect("name"), stream)
        .await
        .expect("handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2 handshake");
    tokio::spawn(connection);
    let req = request(node, method, path, cookie)
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("request");
    let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
    let bytes = body.collect().await.expect("body").to_bytes();
    Reply {
        status: parts.status,
        version: parts.version,
        alt_svc: parts
            .headers
            .get(ALT_SVC)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
        cookie: cookie_of(&parts.headers),
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

async fn h3_send(
    node: &Node,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Value,
) -> Reply {
    let crypto = QuicClientConfig::try_from(client_tls(b"h3")).expect("quic config");
    let mut endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("endpoint");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let quic = endpoint
        .connect(node.server.local_addr(), "localhost")
        .expect("connect")
        .await
        .expect("quic handshake");
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(quic))
        .await
        .expect("h3 client");
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let req = request(node, method, path, cookie)
        .body(())
        .expect("request");
    let mut stream = sender.send_request(req).await.expect("send");
    stream
        .send_data(Bytes::from(body.to_string()))
        .await
        .expect("body");
    stream.finish().await.expect("finish");
    let response = stream.recv_response().await.expect("response");
    let mut bytes = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("data") {
        bytes.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    drop(sender);
    driver.abort();
    Reply {
        status: response.status(),
        version: response.version(),
        alt_svc: None,
        cookie: cookie_of(response.headers()),
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

#[tokio::test]
async fn the_panel_signs_in_over_http2_and_announces_no_http3_unless_asked() {
    let node = Node::start(false).await;
    let login = json!({ "username": "admin", "password": node.password() });

    let reply = h2_send(&node, Method::POST, "/api/login", None, login).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.version, Version::HTTP_2);
    assert_eq!(reply.alt_svc, None);
    let cookie = reply.cookie.expect("session cookie");

    let account = h2_send(
        &node,
        Method::GET,
        "/api/account",
        Some(&cookie),
        Value::Null,
    )
    .await;
    assert_eq!(account.status, StatusCode::OK, "{}", account.body);
    assert_eq!(account.body["username"], "admin");

    let forged = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{}/api/login", node.authority()))
        .header("x-ditch-panel", "1")
        .header(ORIGIN, "https://elsewhere.example")
        .body(Full::new(Bytes::from("{}")))
        .expect("request");
    let stream = TcpStream::connect(node.server.local_addr())
        .await
        .expect("connect");
    let tls = TlsConnector::from(Arc::new(client_tls(b"h2")))
        .connect(ServerName::try_from("localhost").expect("name"), stream)
        .await
        .expect("handshake");
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2 handshake");
    tokio::spawn(connection);
    let refused = sender.send_request(forged).await.expect("send");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);

    node.server.shutdown().await;
}

#[tokio::test]
async fn the_panel_serves_http3_on_its_port_when_asked() {
    let node = Node::start(true).await;
    let port = node.server.local_addr().port();
    let login = json!({ "username": "admin", "password": node.password() });

    let announced = h2_send(&node, Method::GET, "/api/account", None, Value::Null).await;
    assert_eq!(
        announced.alt_svc.as_deref(),
        Some(format!("h3=\":{port}\"; ma=86400").as_str())
    );

    let reply = h3_send(&node, Method::POST, "/api/login", None, login).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.version, Version::HTTP_3);
    let cookie = reply.cookie.expect("session cookie");

    let account = h3_send(
        &node,
        Method::GET,
        "/api/account",
        Some(&cookie),
        Value::Null,
    )
    .await;
    assert_eq!(account.status, StatusCode::OK, "{}", account.body);
    assert_eq!(account.body["username"], "admin");

    node.server.shutdown().await;
}

/// Sends up to 8 MiB after a frame that declares 1 GiB, and says whether the panel stopped it.
async fn is_stopped(stream: &mut quinn::SendStream, frame: u8) -> bool {
    let chunk = vec![0u8; 64 * 1024];
    if stream
        .write_all(&[frame, 0xc0, 0, 0, 0, 0x40, 0, 0, 0])
        .await
        .is_err()
    {
        return true;
    }
    for _ in 0..128 {
        match tokio::time::timeout(Duration::from_secs(3), stream.write_all(&chunk)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return true,
            Err(_) => return false,
        }
    }
    false
}

#[tokio::test]
async fn the_panel_stops_an_oversized_http3_frame_before_buffering_it() {
    let node = Node::start(true).await;
    let crypto = QuicClientConfig::try_from(client_tls(b"h3")).expect("quic config");
    let mut endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("endpoint");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let quic = endpoint
        .connect(node.server.local_addr(), "localhost")
        .expect("connect")
        .await
        .expect("quic handshake");
    let mut control = quic.open_uni().await.expect("control");
    control
        .write_all(&[0x00, 0x04, 0x00])
        .await
        .expect("settings");

    let (mut request, _recv) = quic.open_bi().await.expect("request stream");
    assert!(is_stopped(&mut request, 0x01).await, "HEADERS");
    assert!(is_stopped(&mut control, 0x21).await, "a control frame");

    node.server.shutdown().await;
}

#[tokio::test]
async fn a_panel_on_every_address_takes_ipv6_too() {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut config = DitchConfig::default();
    config.listeners.panel_bind = "0.0.0.0:0".to_string();
    engine.save_local(config).expect("save");
    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
    let server = PanelServer::start(PanelContext {
        threats: ditchddos_l7::threats::ThreatStore::load(layout.threats_file()),
        manager: ClusterManager::new(engine.clone(), layout.clone()),
        engine,
        layout,
        ip_sets,
        mode: OperatingMode::PanelOnly,
        local: None,
        manual_bans: ManualBans::in_memory(),
        certificates: Default::default(),
        feeds: None,
        under_attack: Default::default(),
    })
    .await
    .expect("panel");
    let port = server.local_addr().port();

    // Hosts without IPv6 fall back to an IPv4 socket, which is what the panel does there too.
    if let Ok(stream) =
        TcpStream::connect(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))).await
    {
        drop(stream);
    } else {
        assert!(server.local_addr().is_ipv4(), "{}", server.local_addr());
    }
    TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("IPv4 still reaches it");

    server.shutdown().await;
}
