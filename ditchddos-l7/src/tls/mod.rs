pub mod cert;
pub mod ja4;
pub mod policy;

use rustls::crypto::CryptoProvider;
use std::sync::{Arc, LazyLock};

pub use cert::{
    CertRegistry, TlsError, load_certified_key_from_pem_bytes, load_certified_key_from_pem_files,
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

static RING_PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(rustls::crypto::ring::default_provider()));

#[must_use]
pub fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::clone(&RING_PROVIDER)
}
