pub mod acme;
pub mod cert;
pub mod ja4;
pub mod policy;
mod renewal;
mod responder;

use rustls::crypto::CryptoProvider;
use std::sync::{Arc, OnceLock};

pub use acme::{
    ACME_CHALLENGE_PREFIX, AcmeChallengeStore, AcmeError, AcmeManager, AcmeManagerBuilder,
    AcmeReconcileReport, ChallengeTokenGuard, DEFAULT_ACME_CHECK_INTERVAL, is_valid_acme_token,
};
pub use cert::{
    CertRegistry, CertSource, RegisteredCert, TlsError, acme_cert_paths,
    is_valid_dns_domain_or_wildcard, load_certified_key_from_pem_bytes,
    load_certified_key_from_pem_files, load_registered_cert_from_pem_bytes,
    load_registered_cert_from_pem_files, parse_leaf_validity_unix_secs,
};
pub use ja4::{
    Ja4Error, Ja4Fingerprint, Ja4QuicServerConfig, Ja4Transport, ParsedClientHello,
    QuicHandshakeMetadata, RecordingStream, is_grease_u16, parse_client_hello_handshake,
    parse_client_hello_records,
};
pub(crate) use policy::client_authorities;
pub use policy::{
    AlpnPolicy, DynamicSniResolver, NegotiatedAlpn, ResolverScope, TlsPolicyMatrix,
    TlsPolicyRejection, TlsProtocolVersion, TlsVersionPolicy,
};
pub use renewal::{RenewalStatus, SuggestedWindow};

static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

/// `X25519MLKEM768` in the IANA TLS Supported Groups registry.
pub const X25519_MLKEM768: u16 = 0x11ec;

/// Picks the key exchange for every TLS connection of this process, the first call winning, so
/// it runs at startup before anything opens a connection. Post-quantum puts the hybrid
/// X25519MLKEM768 group (from aws-lc-rs) first; ring keeps everything else, and a peer without it
/// gets X25519 as before. Returns whether post-quantum is on, which a later call cannot change.
pub fn init_crypto_provider(post_quantum: bool) -> bool {
    offers_post_quantum(PROVIDER.get_or_init(|| build_provider(post_quantum)))
}

fn build_provider(post_quantum: bool) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    if post_quantum {
        provider
            .kx_groups
            .insert(0, rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768);
    }
    let provider = Arc::new(provider);
    // Libraries that build their own configs (the ACME client) take the process default, which
    // rustls cannot pick by itself once two providers are compiled in.
    let _ = CryptoProvider::install_default(CryptoProvider::clone(&provider));
    provider
}

fn offers_post_quantum(provider: &CryptoProvider) -> bool {
    provider
        .kx_groups
        .iter()
        .any(|group| u16::from(group.name()) == X25519_MLKEM768)
}

/// The provider [`init_crypto_provider`] chose, post-quantum where nothing chose yet.
#[must_use]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::clone(PROVIDER.get_or_init(|| build_provider(true)))
}

#[must_use]
pub fn post_quantum_active() -> bool {
    offers_post_quantum(&crypto_provider())
}

/// The group a rustls server settles on for a client listing `client_groups`: the first one it
/// supports, in the client's order.
#[must_use]
pub fn chosen_key_exchange(client_groups: &[u16]) -> Option<u16> {
    let provider = crypto_provider();
    client_groups.iter().copied().find(|group| {
        provider
            .kx_groups
            .iter()
            .any(|ours| u16::from(ours.name()) == *group)
    })
}

/// The host's trust store, or the bundled Mozilla roots where it has none.
pub(crate) fn system_root_store() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if roots.is_empty() {
        roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    }
    roots
}

/// Only where the operator vouches for the network path, such as `verify_tls: false`. Signatures
/// are still checked, so the peer must hold the key of the certificate it shows.
#[derive(Debug)]
pub(crate) struct AcceptAnyServerCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hybrid_group_comes_first_and_follows_the_client_order() {
        assert!(post_quantum_active());
        assert_eq!(
            u16::from(crypto_provider().kx_groups[0].name()),
            X25519_MLKEM768
        );
        // A client preferring X25519 keeps it, as rustls follows the client's order.
        assert_eq!(
            chosen_key_exchange(&[0x001d, X25519_MLKEM768]),
            Some(0x001d)
        );
        assert_eq!(
            chosen_key_exchange(&[0x0a0a, X25519_MLKEM768, 0x001d]),
            Some(X25519_MLKEM768)
        );
        assert_eq!(chosen_key_exchange(&[0x0100]), None);
    }
}
