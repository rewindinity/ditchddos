use crate::config::{DitchConfig, TlsCertConfig, normalize_domain};
use crate::layout::DirectoryLayout;
use crate::tls::crypto_provider;
use arc_swap::ArcSwap;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tracing::{debug, info, warn};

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
        source: rustls::pki_types::pem::Error,
    },

    #[error("certificate PEM `{path}` did not contain any X.509 certificates")]
    EmptyCertChain { path: PathBuf },

    #[error("failed to parse leaf X.509 certificate for `{label}`: {reason}")]
    ParseX509 { label: String, reason: String },

    #[error("failed to parse PEM private key `{path}`: {source}")]
    ParseKeyPem {
        path: PathBuf,
        #[source]
        source: rustls::pki_types::pem::Error,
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

    #[error("invalid DNS domain identifier `{domain}`")]
    InvalidDomainName { domain: String },

    #[error("failed to build rustls ServerConfig: {0}")]
    BuildServerConfig(#[from] rustls::Error),

    #[error(
        "failed to build QUIC TLS ServerConfig: missing TLS_AES_128_GCM_SHA256 initial cipher suite"
    )]
    QuicInitialCipherSuite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertSource {
    Custom,
    Acme,
}

#[derive(Debug, Clone)]
pub struct RegisteredCert {
    certified_key: Arc<CertifiedKey>,
    not_before_unix_secs: i64,
    not_after_unix_secs: i64,
    source: CertSource,
}

impl RegisteredCert {
    pub fn from_certified_key(
        certified_key: Arc<CertifiedKey>,
        source: CertSource,
        label: &str,
    ) -> Result<Self, TlsError> {
        let leaf = certified_key
            .end_entity_cert()
            .map_err(|_| TlsError::EmptyCertChain {
                path: PathBuf::from(label),
            })?;
        let (not_before_unix_secs, not_after_unix_secs) =
            parse_leaf_validity_unix_secs(leaf, label)?;

        Ok(Self {
            certified_key,
            not_before_unix_secs,
            not_after_unix_secs,
            source,
        })
    }

    #[must_use]
    pub const fn certified_key(&self) -> &Arc<CertifiedKey> {
        &self.certified_key
    }

    #[must_use]
    pub const fn not_before_unix_secs(&self) -> i64 {
        self.not_before_unix_secs
    }

    #[must_use]
    pub const fn not_after_unix_secs(&self) -> i64 {
        self.not_after_unix_secs
    }

    #[must_use]
    pub const fn source(&self) -> CertSource {
        self.source
    }

    #[must_use]
    pub fn expires_within(&self, now: SystemTime, window: Duration) -> bool {
        let now_secs = now
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let window_secs = i64::try_from(window.as_secs()).unwrap_or(i64::MAX);
        self.not_after_unix_secs.saturating_sub(now_secs) <= window_secs
    }

    /// Whether the PEM file at `path` starts with this certificate, which spares reading its key.
    fn leaf_is_in(&self, path: &Path) -> bool {
        let Ok(pem) = read_pem_file(path) else {
            return false;
        };
        let first = CertificateDer::pem_slice_iter(&pem).next();
        matches!(
            (first, self.certified_key.end_entity_cert()),
            (Some(Ok(on_disk)), Ok(held)) if on_disk == *held
        )
    }

    fn same_leaf_der(&self, other: &Self) -> bool {
        match (
            self.certified_key.end_entity_cert(),
            other.certified_key.end_entity_cert(),
        ) {
            (Ok(a), Ok(b)) => a.as_ref() == b.as_ref() && self.source == other.source,
            _ => false,
        }
    }
}

pub fn parse_leaf_validity_unix_secs(
    cert_der: &CertificateDer<'_>,
    label: &str,
) -> Result<(i64, i64), TlsError> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert_der.as_ref()).map_err(|err| {
        TlsError::ParseX509 {
            label: label.to_string(),
            reason: err.to_string(),
        }
    })?;
    let validity = parsed.validity();
    Ok((
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    ))
}

pub fn load_registered_cert_from_pem_bytes(
    cert_pem: &[u8],
    key_pem: &[u8],
    label: &str,
    source: CertSource,
) -> Result<RegisteredCert, TlsError> {
    let certified_key = load_certified_key_from_pem_bytes(cert_pem, key_pem, label)?;
    RegisteredCert::from_certified_key(certified_key, source, label)
}

pub fn load_registered_cert_from_pem_files(
    cert_path: &Path,
    key_path: &Path,
    source: CertSource,
) -> Result<RegisteredCert, TlsError> {
    let certified_key = load_certified_key_from_pem_files(cert_path, key_path)?;
    let label = cert_path.display().to_string();
    RegisteredCert::from_certified_key(certified_key, source, &label)
}

pub fn load_certified_key_from_pem_bytes(
    cert_pem: &[u8],
    key_pem: &[u8],
    label: &str,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem)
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

    let private_key = match PrivateKeyDer::from_pem_slice(key_pem) {
        Ok(key) => key,
        Err(pem::Error::NoItemsFound) => {
            return Err(TlsError::MissingPrivateKey {
                path: PathBuf::from(label),
            });
        }
        Err(source) => {
            return Err(TlsError::ParseKeyPem {
                path: PathBuf::from(label),
                source,
            });
        }
    };

    let provider = crypto_provider();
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
    let cert_bytes = read_pem_file(cert_path).map_err(|source| TlsError::ReadFile {
        path: cert_path.to_path_buf(),
        source,
    })?;
    let key_bytes = read_pem_file(key_path).map_err(|source| TlsError::ReadFile {
        path: key_path.to_path_buf(),
        source,
    })?;

    let label = cert_path.display().to_string();
    load_certified_key_from_pem_bytes(&cert_bytes, &key_bytes, &label)
}

/// More than any certificate chain or key needs.
const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;

/// A configured path may name a device, a FIFO or a huge file; only a regular file of a sane size
/// is read.
pub(crate) fn read_pem_file(path: &Path) -> std::io::Result<Vec<u8>> {
    use crate::cluster::files::{UnfitFile, read_regular_file};
    read_regular_file(path, MAX_PEM_FILE_BYTES).map_err(|err| match err {
        UnfitFile::Io(err) => err,
        unfit => std::io::Error::other(unfit.to_string()),
    })
}

#[must_use]
pub fn is_valid_dns_domain_or_wildcard(domain: &str) -> bool {
    let canonical = normalize_domain(domain);
    let body = canonical.strip_prefix("*.").unwrap_or(&canonical);
    if body.is_empty() || body.len() > 253 || !body.contains('.') {
        return false;
    }

    body.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub fn acme_cert_paths(domain: &str, acme_dir: &Path) -> Result<(PathBuf, PathBuf), TlsError> {
    let canonical = normalize_domain(domain);
    if !is_valid_dns_domain_or_wildcard(&canonical) {
        return Err(TlsError::InvalidDomainName {
            domain: domain.to_string(),
        });
    }

    let sanitized = canonical.replace("*.", "_wildcard_.");
    Ok((
        acme_dir.join(format!("{sanitized}.pem")),
        acme_dir.join(format!("{sanitized}.key")),
    ))
}

type CertMap = HashMap<String, RegisteredCert>;

/// Lock-free certificate store backed by [`ArcSwap`] for zero-contention TLS handshakes and ACME hot-swaps.
#[derive(Debug, Clone)]
pub struct CertRegistry {
    entries: Arc<ArcSwap<CertMap>>,
    generation: Arc<AtomicU64>,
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
            generation: Arc::new(AtomicU64::new(1)),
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
        self.replace_with(|current| Self::load_strictly(config, layout, current))
    }

    /// Puts in place what `build` makes of the current certificates, and returns how many those
    /// are. Reading the files takes a while, so a certificate that arrived meanwhile, from ACME or
    /// an upload, starts it over instead of being lost.
    fn replace_with<E>(
        &self,
        mut build: impl FnMut(&CertMap) -> Result<CertMap, E>,
    ) -> Result<usize, E> {
        loop {
            let current = self.entries.load_full();
            let next = build(&current)?;
            let count = next.len();
            if maps_have_identical_certs(&current, &next) {
                return Ok(count);
            }
            let previous = self.entries.compare_and_swap(&current, Arc::new(next));
            if Arc::ptr_eq(&previous, &current) {
                self.generation.fetch_add(1, Ordering::Release);
                return Ok(count);
            }
        }
    }

    fn load_strictly(
        config: &DitchConfig,
        layout: &DirectoryLayout,
        current_snapshot: &CertMap,
    ) -> Result<CertMap, TlsError> {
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
                    ..
                } => {
                    let resolved_cert =
                        resolve_cert_path(cert_path, layout.certs_custom_dir(), layout.base_dir());
                    let resolved_key =
                        resolve_cert_path(key_path, layout.certs_custom_dir(), layout.base_dir());
                    let registered = load_registered_cert_from_pem_files(
                        &resolved_cert,
                        &resolved_key,
                        CertSource::Custom,
                    )?;
                    info!(
                        domain = %domain_key,
                        cert = %resolved_cert.display(),
                        not_after = registered.not_after_unix_secs(),
                        "Loaded custom TLS certificate into lock-free CertRegistry"
                    );
                    next_map.insert(domain_key, registered);
                }
                TlsCertConfig::Acme { .. } => {
                    if let Some((acme_cert, acme_key)) =
                        find_existing_acme_cert_pair(&domain_key, layout.certs_acme_dir())
                    {
                        let registered = load_registered_cert_from_pem_files(
                            &acme_cert,
                            &acme_key,
                            CertSource::Acme,
                        )?;
                        info!(
                            domain = %domain_key,
                            cert = %acme_cert.display(),
                            not_after = registered.not_after_unix_secs(),
                            "Loaded provisioned ACME TLS certificate into lock-free CertRegistry"
                        );
                        next_map.insert(domain_key, registered);
                    } else if let Some(existing) = current_snapshot.get(&domain_key)
                        && existing.source() == CertSource::Acme
                    {
                        next_map.insert(domain_key, existing.clone());
                    } else {
                        debug!(
                            domain = %domain_key,
                            "ACME certificate not yet provisioned on disk; awaiting ACME worker"
                        );
                    }
                }
                TlsCertConfig::NoCertificate => {}
            }
        }

        Ok(next_map)
    }

    /// [`Self::reconcile_from_config_lenient`] on the blocking pool, since it reads every
    /// certificate file.
    pub async fn reconcile_off_runtime(
        self: &Arc<Self>,
        config: Arc<DitchConfig>,
        layout: DirectoryLayout,
    ) {
        let registry = Arc::clone(self);
        let reconciled = tokio::task::spawn_blocking(move || {
            registry.reconcile_from_config_lenient(&config, &layout);
        })
        .await;
        if let Err(err) = reconciled {
            tracing::warn!(%err, "The certificate reconcile task failed");
        }
    }

    pub fn reconcile_from_config_lenient(&self, config: &DitchConfig, layout: &DirectoryLayout) {
        let Ok(_) = self.replace_with(|current| {
            Ok::<_, std::convert::Infallible>(Self::load_leniently(config, layout, current))
        });
    }

    fn load_leniently(
        config: &DitchConfig,
        layout: &DirectoryLayout,
        current_snapshot: &CertMap,
    ) -> CertMap {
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
                    ..
                } => {
                    let resolved_cert =
                        resolve_cert_path(cert_path, layout.certs_custom_dir(), layout.base_dir());
                    let resolved_key =
                        resolve_cert_path(key_path, layout.certs_custom_dir(), layout.base_dir());
                    match load_registered_cert_from_pem_files(
                        &resolved_cert,
                        &resolved_key,
                        CertSource::Custom,
                    ) {
                        Ok(registered) => {
                            next_map.insert(domain_key, registered);
                        }
                        Err(err) => {
                            warn!(
                                domain = %domain_key,
                                cert = %resolved_cert.display(),
                                error = %err,
                                "Failed to reload custom TLS certificate; retaining active certificate if present"
                            );
                            if let Some(existing) = current_snapshot.get(&domain_key) {
                                next_map.insert(domain_key, existing.clone());
                            }
                        }
                    }
                }
                TlsCertConfig::Acme { .. } => {
                    let existing = current_snapshot
                        .get(&domain_key)
                        .filter(|existing| existing.source() == CertSource::Acme);
                    let on_disk =
                        find_existing_acme_cert_pair(&domain_key, layout.certs_acme_dir()).filter(
                            |(cert, _)| existing.is_none_or(|existing| !existing.leaf_is_in(cert)),
                        );
                    let loaded = on_disk.and_then(|(acme_cert, acme_key)| {
                        load_registered_cert_from_pem_files(&acme_cert, &acme_key, CertSource::Acme)
                            .inspect_err(|err| {
                                warn!(
                                    domain = %domain_key,
                                    cert = %acme_cert.display(),
                                    error = %err,
                                    "Failed to load on-disk ACME certificate; retaining active certificate if present"
                                );
                            })
                            .ok()
                    });
                    // Another node may have renewed it and pushed the files. A file older than the
                    // certificate in use is what a failed write left behind.
                    let newest = match (existing, loaded) {
                        (Some(existing), Some(loaded))
                            if loaded.not_before_unix_secs() < existing.not_before_unix_secs() =>
                        {
                            Some(existing.clone())
                        }
                        (existing, loaded) => loaded.or_else(|| existing.cloned()),
                    };
                    if let Some(cert) = newest {
                        next_map.insert(domain_key, cert);
                    }
                }
                TlsCertConfig::NoCertificate => {}
            }
        }

        next_map
    }

    pub fn upsert(&self, domain: &str, certified_key: Arc<CertifiedKey>) {
        let label = normalize_domain(domain);
        let registered = RegisteredCert::from_certified_key(
            Arc::clone(&certified_key),
            CertSource::Custom,
            &label,
        )
        .unwrap_or(RegisteredCert {
            certified_key,
            not_before_unix_secs: 0,
            not_after_unix_secs: i64::MAX,
            source: CertSource::Custom,
        });
        self.upsert_registered(&label, registered);
    }

    pub fn upsert_registered(&self, domain: &str, cert: RegisteredCert) {
        let key = normalize_domain(domain).into_owned();
        self.entries.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(key.clone(), cert.clone());
            next
        });
        self.generation.fetch_add(1, Ordering::Release);
    }

    pub fn remove(&self, domain: &str) -> bool {
        let key = normalize_domain(domain);
        let mut removed = false;
        self.entries.rcu(|current| {
            let mut next = (**current).clone();
            removed = next.remove(key.as_ref()).is_some();
            next
        });
        if removed {
            self.generation.fetch_add(1, Ordering::Release);
        }
        removed
    }

    #[must_use]
    pub fn get_exact(&self, domain: &str) -> Option<RegisteredCert> {
        let canonical = normalize_domain(domain);
        if canonical.is_empty() {
            return None;
        }
        self.entries.load().get(canonical.as_ref()).cloned()
    }

    /// Resolves exact domain certificates first, falling back to single-label `*.parent` wildcards.
    #[must_use]
    pub fn resolve(&self, sni_host: &str) -> Option<Arc<CertifiedKey>> {
        self.resolve_registered(sni_host)
            .map(|entry| Arc::clone(entry.certified_key()))
    }

    #[must_use]
    pub fn resolve_registered(&self, sni_host: &str) -> Option<RegisteredCert> {
        let canonical = normalize_domain(sni_host);
        if canonical.is_empty() {
            return None;
        }

        let guard = self.entries.load();
        if let Some(exact) = guard.get(canonical.as_ref()) {
            return Some(exact.clone());
        }

        if let Some((_, parent)) = canonical.split_once('.')
            && !parent.is_empty()
            && parent.contains('.')
        {
            let wildcard = format!("*.{parent}");
            if let Some(wildcard_cert) = guard.get(&wildcard) {
                return Some(wildcard_cert.clone());
            }
        }

        None
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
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

fn maps_have_identical_certs(left: &CertMap, right: &CertMap) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .all(|(k, v)| right.get(k).is_some_and(|rv| v.same_leaf_der(rv)))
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
    if !is_valid_dns_domain_or_wildcard(domain) {
        return None;
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};
    use time::{Duration as TimeDuration, OffsetDateTime};

    fn make_cert_with_lifetime_days(domain: &str, days: i64) -> (String, String) {
        let mut params = CertificateParams::new(vec![domain.to_string()]).expect("params");
        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::hours(1);
        params.not_after = now + TimeDuration::days(days);
        let key = KeyPair::generate().expect("keypair");
        let cert = params.self_signed(&key).expect("self_signed");
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn parses_x509_expiration_and_detects_30_day_renewal_window() {
        let (pem_20d, key_20d) = make_cert_with_lifetime_days("expiring.example.com", 20);
        let reg_20d = load_registered_cert_from_pem_bytes(
            pem_20d.as_bytes(),
            key_20d.as_bytes(),
            "expiring.example.com",
            CertSource::Acme,
        )
        .expect("parse 20d cert");

        let (pem_60d, key_60d) = make_cert_with_lifetime_days("fresh.example.com", 60);
        let reg_60d = load_registered_cert_from_pem_bytes(
            pem_60d.as_bytes(),
            key_60d.as_bytes(),
            "fresh.example.com",
            CertSource::Acme,
        )
        .expect("parse 60d cert");

        let thirty_days = Duration::from_secs(30 * 24 * 60 * 60);
        let now = SystemTime::now();
        assert!(reg_20d.expires_within(now, thirty_days));
        assert!(!reg_60d.expires_within(now, thirty_days));
    }

    #[test]
    fn rejects_mismatched_keypair_and_traversal_domain_names() {
        let (cert_a, _) = make_cert_with_lifetime_days("a.example.com", 30);
        let (_, key_b) = make_cert_with_lifetime_days("b.example.com", 30);
        let err = load_certified_key_from_pem_bytes(cert_a.as_bytes(), key_b.as_bytes(), "a")
            .unwrap_err();
        assert!(matches!(err, TlsError::KeyMismatch { .. }));

        let dir = Path::new("/tmp/acme");
        assert!(acme_cert_paths("../etc/passwd", dir).is_err());
        assert!(acme_cert_paths("sub/example.com", dir).is_err());
        assert!(acme_cert_paths("valid.example.com", dir).is_ok());
        assert!(acme_cert_paths("*.example.com", dir).is_ok());
    }

    #[test]
    fn a_renewed_acme_certificate_on_disk_replaces_the_one_in_memory() {
        let dir = tempfile::tempdir().expect("dir");
        let layout = DirectoryLayout::new(dir.path());
        std::fs::create_dir_all(layout.certs_acme_dir()).expect("acme dir");
        let config: DitchConfig = serde_json::from_value(serde_json::json!({
            "domains": [{
                "domain": "edge.example.com",
                "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
                "tls": { "mode": "acme" }
            }]
        }))
        .expect("config");
        let (cert, key) =
            acme_cert_paths("edge.example.com", layout.certs_acme_dir()).expect("paths");
        let put = |pair: &(String, String)| {
            std::fs::write(&cert, &pair.0).expect("cert");
            std::fs::write(&key, &pair.1).expect("key");
        };
        let registry = CertRegistry::new();
        let not_after = || {
            registry
                .get_exact("edge.example.com")
                .expect("certificate")
                .not_after_unix_secs()
        };

        let old = make_cert_with_lifetime_days("edge.example.com", 5);
        put(&old);
        registry.reconcile_from_config_lenient(&config, &layout);
        let (before, generation) = (not_after(), registry.generation());
        registry.reconcile_from_config_lenient(&config, &layout);
        assert_eq!(registry.generation(), generation);

        put(&make_cert_with_lifetime_days("edge.example.com", 90));
        registry.reconcile_from_config_lenient(&config, &layout);
        let renewed = not_after();
        assert!(renewed > before);

        // Half a push, with a key that does not belong to the certificate, changes nothing.
        std::fs::write(&key, &old.1).expect("key");
        std::fs::write(
            &cert,
            make_cert_with_lifetime_days("edge.example.com", 40).0,
        )
        .expect("cert");
        registry.reconcile_from_config_lenient(&config, &layout);
        assert_eq!(not_after(), renewed);

        std::fs::remove_file(&cert).expect("remove");
        registry.reconcile_from_config_lenient(&config, &layout);
        assert_eq!(not_after(), renewed);
    }

    #[test]
    fn a_certificate_that_arrives_during_a_reconcile_is_kept() {
        let registered = |domain: &str| {
            let (cert, key) = make_cert_with_lifetime_days(domain, 30);
            load_registered_cert_from_pem_bytes(
                cert.as_bytes(),
                key.as_bytes(),
                domain,
                CertSource::Acme,
            )
            .expect("certificate")
        };
        let registry = CertRegistry::new();
        let (loaded, arriving) = (registered("a.example.com"), registered("b.example.com"));
        let mut rounds = 0;
        let count = registry.replace_with(|current| {
            rounds += 1;
            if rounds == 1 {
                registry.upsert_registered("b.example.com", arriving.clone());
            }
            let mut next = current.clone();
            next.insert("a.example.com".to_string(), loaded.clone());
            Ok::<_, TlsError>(next)
        });
        assert_eq!((count.expect("replaced"), rounds), (2, 2));
        assert!(registry.get_exact("a.example.com").is_some());
        assert!(registry.get_exact("b.example.com").is_some());
    }
}
