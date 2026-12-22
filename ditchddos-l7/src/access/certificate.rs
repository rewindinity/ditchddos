//! TLS client certificates: what a domain's authorities accept, and who a certificate names.

use crate::config::{ClientCertificateConfig, certificate_fingerprint};
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// Asks for a certificate without demanding one, so that the public paths of the domain and the
/// page that explains a refusal stay reachable.
///
/// # Errors
/// PEM without a certificate, or an authority that cannot sign.
pub fn verifier(ca_pem: &str) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        let certificate = certificate.map_err(|err| format!("not PEM: {err}"))?;
        roots.add(certificate).map_err(|err| err.to_string())?;
    }
    if roots.is_empty() {
        return Err("no certificate in PEM form".to_string());
    }
    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crate::tls::crypto_provider())
        .allow_unauthenticated()
        .build()
        .map_err(|err| err.to_string())
}

/// The certificate a client proved to hold in its TLS handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// The domain whose authorities the certificate was checked against, and those authorities.
    pub domain: String,
    pub ca_pem: Arc<str>,
    pub common_name: Option<String>,
    pub emails: Vec<String>,
    /// SHA-256 in lowercase hex.
    pub fingerprint: String,
}

impl ClientIdentity {
    #[must_use]
    pub fn read(der: &[u8], domain: String, ca_pem: Arc<str>) -> Option<Self> {
        let (_, certificate) = X509Certificate::from_der(der).ok()?;
        let mut emails: Vec<String> = certificate
            .subject()
            .iter_email()
            .filter_map(|email| email.as_str().ok())
            .map(str::to_ascii_lowercase)
            .collect();
        if let Ok(Some(names)) = certificate.subject_alternative_name() {
            emails.extend(
                names
                    .value
                    .general_names
                    .iter()
                    .filter_map(|name| match name {
                        GeneralName::RFC822Name(email) => Some(email.to_ascii_lowercase()),
                        _ => None,
                    }),
            );
        }
        let fingerprint =
            Sha256::digest(der)
                .iter()
                .fold(String::with_capacity(64), |mut hex, byte| {
                    use std::fmt::Write as _;
                    let _ = write!(hex, "{byte:02x}");
                    hex
                });
        Some(Self {
            domain,
            ca_pem,
            common_name: certificate
                .subject()
                .iter_common_name()
                .next()
                .and_then(|name| name.as_str().ok())
                .map(str::to_owned),
            emails,
            fingerprint,
        })
    }

    /// What the backend is told.
    #[must_use]
    pub fn name(&self) -> &str {
        self.common_name
            .as_deref()
            .or_else(|| self.emails.first().map(String::as_str))
            .unwrap_or(&self.fingerprint)
    }

    #[must_use]
    pub fn is_allowed(&self, config: &ClientCertificateConfig) -> bool {
        config.allowed.is_empty()
            || config
                .allowed
                .iter()
                .map(|entry| entry.trim())
                .any(|entry| {
                    self.common_name.as_deref() == Some(entry)
                        || self
                            .emails
                            .iter()
                            .any(|email| email.eq_ignore_ascii_case(entry))
                        || certificate_fingerprint(entry).is_some_and(|hex| hex == self.fingerprint)
                })
    }
}
