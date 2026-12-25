//! Helpers shared by the integration tests. Each test file is its own crate and uses a subset.
#![allow(dead_code)]

use bytes::Bytes;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::tls::crypto_provider;
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_postgres::{Client, NoTls};

/// A TCP connection from `source_ip`, any `127.0.0.0/8` address, so each test can be its own client.
pub async fn connect_from(source_ip: &str, addr: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().expect("socket");
    let source: IpAddr = source_ip.parse().expect("source ip");
    socket
        .bind(SocketAddr::new(source, 0))
        .expect("bind source");
    socket.connect(addr).await.expect("connect")
}

pub fn client_tls_config(root: &CertificateDer<'static>, alpn: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).expect("add root");
    static VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let mut config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(VERSIONS)
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

pub fn tls_config(
    root: &CertificateDer<'static>,
    provider: CryptoProvider,
    alpn: &[u8],
) -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).expect("add root");
    static VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(VERSIONS)
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

pub fn browser_tls(root: &CertificateDer<'static>, alpn: &[u8]) -> Arc<rustls::ClientConfig> {
    tls_config(root, Arc::unwrap_or_clone(crypto_provider()), alpn)
}

pub fn generate_test_cert(san_names: &[&str]) -> (String, String, CertificateDer<'static>) {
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

pub fn build_rustls_client_config(
    roots: &[CertificateDer<'static>],
    alpn: &[&[u8]],
) -> Arc<rustls::ClientConfig> {
    let mut store = RootCertStore::empty();
    for cert in roots {
        store.add(cert.clone()).expect("add root");
    }
    static VERSIONS: &[&rustls::SupportedProtocolVersion] =
        &[&rustls::version::TLS13, &rustls::version::TLS12];
    let mut cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(VERSIONS)
        .expect("versions")
        .with_root_certificates(store)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

pub fn hex_zeros(salt: &str, nonce: &str) -> usize {
    let digest = Sha256::new()
        .chain_update(salt)
        .chain_update(nonce)
        .finalize();
    let mut zeros = 0;
    for byte in digest {
        for nibble in [byte >> 4, byte & 0x0f] {
            if nibble != 0 {
                return zeros;
            }
            zeros += 1;
        }
    }
    zeros
}

pub fn http_addr(listeners_line: &str) -> SocketAddr {
    let (_, rest) = listeners_line
        .split_once("http_addr=")
        .expect("http_addr field");
    rest.split_whitespace()
        .next()
        .expect("address")
        .parse()
        .expect("socket address")
}

pub fn save_config(layout: &DirectoryLayout, domains: Vec<DomainConfig>) -> ConfigEngine {
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let config = DitchConfig {
        domains,
        ..DitchConfig::default()
    };
    engine.save_local(config).expect("save config");
    engine
}

pub async fn backend() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let service = service_fn(move |_req: Request<Incoming>| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    async {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, seen)
}

/// Gives the panel a password as its first start would, but hashed with a single round. The panel's
/// own hash takes 600,000, which was nearly all the CPU time of tests that only want to sign in.
/// A panel started without this generates its password itself.
pub fn seed_panel_password(layout: &DirectoryLayout, config: &mut DitchConfig) {
    const PASSWORD: &str = "0123456789abcdef0123456789abcdef";
    const SALT: [u8; 16] = [7; 16];
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let mut hash = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::MIN,
        &SALT,
        PASSWORD.as_bytes(),
        &mut hash,
    );
    config.panel.password_hash = Some(format!("pbkdf2-sha256$1${}${}", hex(&SALT), hex(&hash)));
    std::fs::write(layout.base_dir().join("panel-initial-password"), PASSWORD).expect("password");
}

pub async fn connect(url: &str) -> Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await.expect("connect");
    tokio::spawn(connection);
    client
}

/// Polls `check` for up to 15 s; for effects of background work, which a fixed sleep makes flaky.
pub async fn eventually(what: &str, check: impl AsyncFn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !check().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
