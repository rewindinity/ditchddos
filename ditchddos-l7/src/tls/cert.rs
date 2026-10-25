use crate::config::{DitchConfig, TlsCertConfig, normalize_domain};
use crate::layout::DirectoryLayout;
use crate::tls::ring_crypto_provider;
use arc_swap::ArcSwap;
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tracing::{debug, info};

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("failed to read TLS file `{path}`: {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse PEM certificate chain `{path}`: {source}")]
    ParseCertPem {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("certificate PEM `{path}` did not contain any X.509 certificates")]
    EmptyCertChain { path: PathBuf },

    #[error("failed to parse PEM private key `{path}`: {source}")]
    ParseKeyPem {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "private key PEM `{path}` did not contain a supported private key (PKCS#8, PKCS#1, or SEC1)"
    )]
    MissingPrivateKey { path: PathBuf },

    #[error("unsupported or invalid private key for `{label}`: {source}")]
    InvalidSigningKey {
        label: String,
        #[source]
        source: rustls::Error,
    },

    #[error("certificate and private key mismatch for `{label}`: {source}")]
    KeyMismatch {
        label: String,
        #[source]
        source: rustls::Error,
    },

    #[error("failed to build rustls ServerConfig: {0}")]
    BuildServerConfig(#[from] rustls::Error),

    #[error(
        "failed to build QUIC TLS ServerConfig: missing TLS_AES_128_GCM_SHA256 initial cipher suite"
    )]
    QuicInitialCipherSuite,
}

pub fn load_certified_key_from_pem_bytes(
    cert_pem: &[u8],
    key_pem: &[u8],
    label: &str,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let mut cert_reader = BufReader::new(cert_pem);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| TlsError::ParseCertPem {
            path: PathBuf::from(label),
            source,
        })?;

    if certs.is_empty() {
        return Err(TlsError::EmptyCertChain {
            path: PathBuf::from(label),
        });
    }

    let mut key_reader = BufReader::new(key_pem);
    let private_key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|source| TlsError::ParseKeyPem {
            path: PathBuf::from(label),
            source,
        })?
        .ok_or_else(|| TlsError::MissingPrivateKey {
            path: PathBuf::from(label),
        })?;

    let provider = ring_crypto_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(private_key)
        .map_err(|source| TlsError::InvalidSigningKey {
            label: label.to_string(),
            source,
        })?;

    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|source| TlsError::KeyMismatch {
            label: label.to_string(),
            source,
        })?;

    Ok(Arc::new(certified))
}

pub fn load_certified_key_from_pem_files(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let cert_bytes = fs::read(cert_path).map_err(|source| TlsError::ReadFile {
        path: cert_path.to_path_buf(),
        source,
    })?;
    let key_bytes = fs::read(key_path).map_err(|source| TlsError::ReadFile {
        path: key_path.to_path_buf(),
        source,
    })?;

    let label = cert_path.display().to_string();
    load_certified_key_from_pem_bytes(&cert_bytes, &key_bytes, &label)
}

/// Lock-free certificate store backed by [`ArcSwap`] for zero-contention TLS handshakes and ACME hot-swaps.
#[derive(Debug, Clone)]
pub struct CertRegistry {
    entries: Arc<ArcSwap<HashMap<String, Arc<CertifiedKey>>>>,
}

impl Default for CertRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl CertRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        }
    }

    pub fn from_config_and_layout(
        config: &DitchConfig,
        layout: &DirectoryLayout,
    ) -> Result<Self, TlsError> {
        let registry = Self::new();
        registry.sync_from_config(config, layout)?;
        Ok(registry)
    }

    pub fn sync_from_config(
        &self,
        config: &DitchConfig,
        layout: &DirectoryLayout,
    ) -> Result<usize, TlsError> {
        let mut next_map = HashMap::with_capacity(config.domains.len());

        for domain_cfg in &config.domains {
            let domain_key = normalize_domain(&domain_cfg.domain).into_owned();
            if domain_key.is_empty() {
                continue;
            }

            match &domain_cfg.tls {
                TlsCertConfig::Custom {
                    cert_path,
                    key_path,
                } => {
                    let resolved_cert =
                        resolve_cert_path(cert_path, layout.certs_custom_dir(), layout.base_dir());
                    let resolved_key =
                        resolve_cert_path(key_path, layout.certs_custom_dir(), layout.base_dir());
                    let certified =
                        load_certified_key_from_pem_files(&resolved_cert, &resolved_key)?;
                    info!(
                        domain = %domain_key,
                        cert = %resolved_cert.display(),
                        "Loaded custom TLS certificate into lock-free CertRegistry"
                    );
                    next_map.insert(domain_key, certified);
                }
                TlsCertConfig::Acme => {
                    if let Some((acme_cert, acme_key)) =
                        find_existing_acme_cert_pair(&domain_key, layout.certs_acme_dir())
                    {
                        let certified = load_certified_key_from_pem_files(&acme_cert, &acme_key)?;
                        info!(
                            domain = %domain_key,
                            cert = %acme_cert.display(),
                            "Loaded provisioned ACME TLS certificate into lock-free CertRegistry"
                        );
                        next_map.insert(domain_key, certified);
                    } else {
                        debug!(
                            domain = %domain_key,
                            "ACME certificate not yet provisioned on disk; awaiting ACME worker"
                        );
                    }
                }
            }
        }

        let count = next_map.len();
        self.entries.store(Arc::new(next_map));
        Ok(count)
    }

    pub fn upsert(&self, domain: &str, certified_key: Arc<CertifiedKey>) {
        let key = normalize_domain(domain).into_owned();
        self.entries.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(key.clone(), Arc::clone(&certified_key));
            next
        });
    }

    pub fn remove(&self, domain: &str) -> bool {
        let key = normalize_domain(domain);
        let mut removed = false;
        self.entries.rcu(|current| {
            let mut next = (**current).clone();
            removed = next.remove(key.as_ref()).is_some();
            next
        });
        removed
    }

    /// Resolves exact domain certificates first, falling back to single-label `*.parent` wildcards.
    #[must_use]
    pub fn resolve(&self, sni_host: &str) -> Option<Arc<CertifiedKey>> {
        let canonical = normalize_domain(sni_host);
        if canonical.is_empty() {
            return None;
        }

        let guard = self.entries.load();
        if let Some(exact) = guard.get(canonical.as_ref()) {
            return Some(Arc::clone(exact));
        }

        if let Some((_, parent)) = canonical.split_once('.')
            && !parent.is_empty()
            && parent.contains('.')
        {
            let wildcard = format!("*.{parent}");
            if let Some(wildcard_cert) = guard.get(&wildcard) {
                return Some(Arc::clone(wildcard_cert));
            }
        }

        None
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.load().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.load().is_empty()
    }
}

fn resolve_cert_path(configured: &Path, custom_dir: &Path, base_dir: &Path) -> PathBuf {
    if configured.is_absolute() {
        return configured.to_path_buf();
    }

    let in_custom = custom_dir.join(configured);
    if in_custom.exists() {
        return in_custom;
    }

    let in_base = base_dir.join(configured);
    if in_base.exists() {
        return in_base;
    }

    in_custom
}

fn find_existing_acme_cert_pair(domain: &str, acme_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let sanitized = domain.replace("*.", "_wildcard_.");
    for candidate_name in [domain, sanitized.as_str()] {
        let flat_cert = acme_dir.join(format!("{candidate_name}.pem"));
        let flat_key = acme_dir.join(format!("{candidate_name}.key"));
        if flat_cert.is_file() && flat_key.is_file() {
            return Some((flat_cert, flat_key));
        }

        let nested_dir = acme_dir.join(candidate_name);
        let nested_cert = nested_dir.join("fullchain.pem");
        let nested_key = nested_dir.join("privkey.pem");
        if nested_cert.is_file() && nested_key.is_file() {
            return Some((nested_cert, nested_key));
        }
    }
    None
}
