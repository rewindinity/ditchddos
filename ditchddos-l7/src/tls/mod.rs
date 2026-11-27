pub mod acme;
pub mod cert;
pub mod ja4;
pub mod policy;
mod renewal;
mod responder;

use rustls::crypto::CryptoProvider;
use std::sync::{Arc, LazyLock};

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
pub use policy::{
    AlpnPolicy, DynamicSniResolver, NegotiatedAlpn, ResolverScope, TlsPolicyMatrix,
    TlsPolicyRejection, TlsProtocolVersion, TlsVersionPolicy,
};
pub use renewal::{RenewalStatus, SuggestedWindow};

static RING_PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    let _ = rustls::crypto::ring::default_provider().install_default();
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
});

#[must_use]
pub fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::clone(&RING_PROVIDER)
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
            &ring_crypto_provider().signature_verification_algorithms,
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
            &ring_crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        ring_crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
