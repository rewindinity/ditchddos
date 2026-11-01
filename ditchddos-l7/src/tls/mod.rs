pub mod acme;
pub mod cert;
pub mod ja4;
pub mod policy;

use rustls::crypto::CryptoProvider;
use std::sync::{Arc, LazyLock};

pub use acme::{
    ACME_CHALLENGE_PREFIX, AcmeChallengeStore, AcmeError, AcmeManager, AcmeManagerBuilder,
    AcmeReconcileReport, ChallengeTokenGuard, DEFAULT_ACME_CHECK_INTERVAL,
    DEFAULT_ACME_RENEW_BEFORE, is_valid_acme_token,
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
