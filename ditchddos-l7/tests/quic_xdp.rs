//! QUIC through the XDP connection ID checks: needs the KVM guest of
//! `ditchddos-l3/tests/vm-test.sh`, with `ditchddos-xdp` attached to `v0` and a `client` network
//! namespace behind it, so it is `#[ignore]`d.

use ditchddos_l7::tls::ring_crypto_provider;
use ditchddos_l7::xdp::quic::QuicCidKeys;
use ditchddos_l7::xdp::{PRESET_QUIC_ANOMALY, QuicCell, XdpMaps};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::fs::File;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const SERVER: &str = "10.99.0.1:4433";
const CLIENT_IP: &str = "10.99.0.2";
const DOWNLOAD: usize = 48 << 20;
const CHUNK: usize = 64 << 10;

fn pin_dir() -> PathBuf {
    std::env::var_os("DITCHDDOS_TEST_PIN_DIR").map_or_else(
        || PathBuf::from(ditchddos_l7::layout::DEFAULT_BPF_PIN_DIR),
        PathBuf::from,
    )
}

/// A socket keeps the namespace it was created in, so only this thread switches.
fn client_socket() -> UdpSocket {
    std::thread::spawn(|| {
        let namespace = File::open("/run/netns/client").expect("client namespace");
        // SAFETY: setns only changes this short-lived thread's network namespace.
        let switched = unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) };
        assert_eq!(switched, 0, "setns: {}", std::io::Error::last_os_error());
        UdpSocket::bind(format!("{CLIENT_IP}:0")).expect("client socket")
    })
    .join()
    .expect("client thread")
}

fn endpoints(keys: &QuicCidKeys) -> (quinn::Endpoint, quinn::Endpoint) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["quic.test".to_string()]).expect("cert");
    let cert = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).expect("key");

    let mut server_tls = rustls::ServerConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server tls");
    server_tls.max_early_data_size = u32::MAX;
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_tls).expect("quic server"),
    ));
    let mut endpoint_config = quinn::EndpointConfig::default();
    let generator_keys = keys.clone();
    endpoint_config.cid_generator(move || generator_keys.generator());
    let server = quinn::Endpoint::new(
        endpoint_config,
        Some(server_config),
        UdpSocket::bind(SERVER).expect("server socket"),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("server endpoint");

    let mut roots = RootCertStore::empty();
    roots.add(cert).expect("root");
    let mut client_tls = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.enable_early_data = true;
    let mut client = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        client_socket(),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client_tls).expect("quic client"),
    )));
    (server, client)
}

async fn serve(server: quinn::Endpoint) {
    while let Some(incoming) = server.accept().await {
        tokio::spawn(async move {
            let Ok(connecting) = incoming.accept() else {
                return;
            };
            let connection = match connecting.into_0rtt() {
                Ok((connection, _)) => connection,
                Err(connecting) => match connecting.await {
                    Ok(connection) => connection,
                    Err(_) => return,
                },
            };
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                let _ = recv.read_to_end(64).await;
                let chunk = vec![0x5a; CHUNK];
                for _ in 0..DOWNLOAD / CHUNK {
                    if send.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
                let _ = send.finish();
            }
        });
    }
}

fn quic_drops(maps: &XdpMaps) -> u64 {
    maps.stat_counters().expect("counters")[usize::from(PRESET_QUIC_ANOMALY)]
}

/// The server rotates its key halfway through a download and the client moves to another port,
/// as behind a NAT that rebinds. XDP must pass every packet of the old CIDs on the new path, and
/// a connection made after the rotation must use the new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the KVM guest of ditchddos-l3/tests/vm-test.sh"]
async fn connection_ids_survive_key_rotation_and_rebinding_through_xdp() {
    let maps = Arc::new(XdpMaps::open(&pin_dir()).expect("open pinned maps"));
    let before = maps.quic().expect("quic config");
    let mut ports = [0; 8];
    ports[0] = 4433;
    maps.write_quic(&QuicCell {
        enabled: true,
        ports,
        ..before
    })
    .expect("quic port");

    let keys = QuicCidKeys::new(Some(Arc::clone(&maps)));
    let (server, client) = endpoints(&keys);
    tokio::spawn(serve(server));
    let drops = quic_drops(&maps);

    let server_addr: SocketAddr = SERVER.parse().expect("address");
    let connection = client
        .connect(server_addr, "quic.test")
        .expect("connect")
        .await
        .expect("handshake through XDP");
    let (mut send, mut recv) = connection.open_bi().await.expect("stream");
    send.write_all(b"get").await.expect("request");
    send.finish().expect("finish");

    let mut received = 0;
    let mut buffer = vec![0; CHUNK];
    let mut moved = false;
    while let Some(read) = tokio::time::timeout(Duration::from_secs(20), recv.read(&mut buffer))
        .await
        .expect("the download stalled")
        .expect("read")
    {
        received += read;
        if !moved && received >= DOWNLOAD / 2 {
            keys.rotate();
            client.rebind(client_socket()).expect("rebind");
            moved = true;
        }
    }
    assert_eq!(received, DOWNLOAD);

    let second = client
        .connect(server_addr, "quic.test")
        .expect("connect")
        .await
        .expect("a handshake after the rotation");
    let (mut send, mut recv) = second.open_bi().await.expect("stream");
    send.write_all(b"get").await.expect("request");
    send.finish().expect("finish");
    let body = recv.read_to_end(DOWNLOAD).await.expect("second download");
    assert_eq!(body.len(), DOWNLOAD);

    second.close(0u32.into(), b"done");
    let early_data = early_data_round_trip(&client, server_addr).await;
    assert!(early_data, "the server accepted the 0-RTT request");

    assert_eq!(quic_drops(&maps), drops, "XDP dropped none of our packets");
    keys.release();
    maps.write_quic(&before).expect("restore");
}

/// The ticket from an earlier connection lets the request travel in 0-RTT packets, whose DCID the
/// client chose, so XDP meters them with the Initials instead of checking a tag.
async fn early_data_round_trip(client: &quinn::Endpoint, server: SocketAddr) -> bool {
    let warm = client
        .connect(server, "quic.test")
        .expect("connect")
        .await
        .expect("handshake for a ticket");
    let (mut send, mut recv) = warm.open_bi().await.expect("stream");
    send.write_all(b"get").await.expect("request");
    send.finish().expect("finish");
    recv.read_to_end(DOWNLOAD).await.expect("download");
    warm.close(0u32.into(), b"done");

    let connecting = client.connect(server, "quic.test").expect("connect");
    let Ok((connection, accepted)) = connecting.into_0rtt() else {
        panic!("no ticket for 0-RTT");
    };
    let (mut send, mut recv) = connection.open_bi().await.expect("stream");
    send.write_all(b"get").await.expect("request");
    send.finish().expect("finish");
    let body = recv.read_to_end(DOWNLOAD).await.expect("0-RTT download");
    assert_eq!(body.len(), DOWNLOAD);
    accepted.await
}
