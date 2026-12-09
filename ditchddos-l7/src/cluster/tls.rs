use super::ClusterError;
use crate::config::ClusterTlsConfig;
use crate::tls::crypto_provider;
use arc_swap::ArcSwap;
use rustls::RootCertStore;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Both ends are ours, so there is no older client to stay compatible with.
static VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const ALPN_HTTP1: &[u8] = b"http/1.1";

fn file_error(path: &Path, reason: impl ToString) -> ClusterError {
    ClusterError::TlsFile {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    }
}

fn open(path: &Path) -> Result<BufReader<File>, ClusterError> {
    File::open(path)
        .map(BufReader::new)
        .map_err(|err| file_error(path, err))
}

fn load_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, ClusterError> {
    let certs = CertificateDer::pem_reader_iter(open(path)?)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| file_error(path, err))?;
    if certs.is_empty() {
        return Err(file_error(path, "no certificates found"));
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, ClusterError> {
    match PrivateKeyDer::from_pem_reader(open(path)?) {
        Ok(key) => Ok(key),
        Err(pem::Error::NoItemsFound) => Err(file_error(path, "no private key found")),
        Err(err) => Err(file_error(path, err)),
    }
}

fn load_roots(path: &Path) -> Result<RootCertStore, ClusterError> {
    let mut roots = RootCertStore::empty();
    for cert in load_chain(path)? {
        roots.add(cert).map_err(|err| file_error(path, err))?;
    }
    Ok(roots)
}

fn identity(
    tls: &ClusterTlsConfig,
    base_dir: &Path,
) -> Result<Option<(PathBuf, PathBuf)>, ClusterError> {
    match (&tls.cert_path, &tls.key_path) {
        (Some(cert), Some(key)) => Ok(Some((base_dir.join(cert), base_dir.join(key)))),
        (None, None) => Ok(None),
        _ => Err(ClusterError::TlsConfig(
            "`cert_path` and `key_path` must be set together".to_string(),
        )),
    }
}

/// The worker's certificate, which the panel may renew while the API runs.
pub(crate) struct ServerIdentity {
    current: ArcSwap<CertifiedKey>,
    cert_path: PathBuf,
    key_path: PathBuf,
}

impl std::fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerIdentity")
            .field("cert_path", &self.cert_path)
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for ServerIdentity {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.load_full())
    }
}

fn certified(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<CertifiedKey, String> {
    CertifiedKey::from_der(chain, key, &crypto_provider()).map_err(|err| err.to_string())
}

/// When the first certificate of a PEM chain stops being valid.
pub(crate) fn pem_expires_unix(pem: &[u8]) -> Option<u64> {
    let leaf = CertificateDer::pem_slice_iter(pem).next()?.ok()?;
    let (_, not_after) = crate::tls::parse_leaf_validity_unix_secs(&leaf, "cluster").ok()?;
    u64::try_from(not_after).ok()
}

impl ServerIdentity {
    fn load(cert_path: PathBuf, key_path: PathBuf) -> Result<Self, ClusterError> {
        let key = certified(load_chain(&cert_path)?, load_key(&key_path)?)
            .map_err(|reason| file_error(&cert_path, reason))?;
        Ok(Self {
            current: ArcSwap::from_pointee(key),
            cert_path,
            key_path,
        })
    }

    pub(crate) fn expires_unix(&self) -> Option<u64> {
        let current = self.current.load();
        let leaf = current.cert.first()?;
        let (_, not_after) = crate::tls::parse_leaf_validity_unix_secs(leaf, "cluster").ok()?;
        u64::try_from(not_after).ok()
    }

    pub(crate) fn paths(&self) -> (&Path, &Path) {
        (&self.cert_path, &self.key_path)
    }

    /// Checks that the pair belongs together, writes it over the files the API was started with,
    /// and serves it from the next handshake on.
    pub(crate) fn replace(&self, cert_pem: &str, key_pem: &str) -> Result<(), String> {
        let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| err.to_string())?;
        if chain.is_empty() {
            return Err("no certificate".to_string());
        }
        let key =
            PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|err| err.to_string())?;
        let next = certified(chain, key)?;
        super::files::atomic_write_private(&self.key_path, key_pem.as_bytes())
            .and_then(|()| super::files::atomic_write_private(&self.cert_path, cert_pem.as_bytes()))
            .map_err(|err| err.to_string())?;
        self.current.store(Arc::new(next));
        Ok(())
    }
}

pub(super) fn server_config(
    tls: &ClusterTlsConfig,
    base_dir: &Path,
) -> Result<rustls::ServerConfig, ClusterError> {
    server_config_with_identity(tls, base_dir).map(|(config, _)| config)
}

pub(super) fn server_config_with_identity(
    tls: &ClusterTlsConfig,
    base_dir: &Path,
) -> Result<(rustls::ServerConfig, Arc<ServerIdentity>), ClusterError> {
    let Some((cert, key)) = identity(tls, base_dir)? else {
        return Err(ClusterError::TlsConfig(
            "a worker needs `cert_path` and `key_path`".to_string(),
        ));
    };
    let identity = Arc::new(ServerIdentity::load(cert, key)?);

    let provider = crypto_provider();
    let verifier = match &tls.ca_path {
        Some(ca) => {
            let roots = load_roots(&base_dir.join(ca))?;
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(|err| ClusterError::TlsConfig(err.to_string()))?
        }
        None => WebPkiClientVerifier::no_client_auth(),
    };

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(VERSIONS)
        .map_err(|err| ClusterError::TlsConfig(err.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::clone(&identity) as Arc<dyn ResolvesServerCert>);
    config.alpn_protocols = vec![ALPN_HTTP1.to_vec()];
    Ok((config, identity))
}

pub(super) fn client_config(
    tls: Option<&ClusterTlsConfig>,
    base_dir: &Path,
) -> Result<rustls::ClientConfig, ClusterError> {
    let roots = match tls.and_then(|tls| tls.ca_path.as_ref()) {
        Some(ca) => load_roots(&base_dir.join(ca))?,
        None => crate::tls::system_root_store(),
    };
    let identity = tls.map_or(Ok(None), |tls| identity(tls, base_dir))?;

    let builder = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(VERSIONS)
        .map_err(|err| ClusterError::TlsConfig(err.to_string()))?
        .with_root_certificates(roots);
    let mut config = match identity {
        Some((cert, key)) => builder
            .with_client_auth_cert(load_chain(&cert)?, load_key(&key)?)
            .map_err(|err| ClusterError::TlsConfig(err.to_string()))?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![ALPN_HTTP1.to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(name: &str) -> (String, String) {
        let made = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("cert");
        (made.cert.pem(), made.signing_key.serialize_pem())
    }

    #[test]
    fn a_renewed_pair_is_served_and_written_and_a_mismatched_one_is_refused() {
        let dir = tempfile::TempDir::new().expect("dir");
        let (cert_path, key_path) = (dir.path().join("node.pem"), dir.path().join("node.key"));
        let (cert, key) = pair("10.0.0.2");
        std::fs::write(&cert_path, &cert).expect("cert");
        std::fs::write(&key_path, &key).expect("key");
        let identity = ServerIdentity::load(cert_path.clone(), key_path.clone()).expect("load");
        let before = identity.current.load_full();
        assert!(identity.expires_unix().is_some());

        let (other_cert, _) = pair("10.0.0.2");
        let (_, other_key) = pair("10.0.0.2");
        assert!(identity.replace(&other_cert, &other_key).is_err());
        assert_eq!(std::fs::read_to_string(&cert_path).expect("kept"), cert);
        assert!(Arc::ptr_eq(&before, &identity.current.load_full()));

        let (next_cert, next_key) = pair("10.0.0.2");
        identity.replace(&next_cert, &next_key).expect("renewed");
        assert_eq!(std::fs::read_to_string(&cert_path).expect("new"), next_cert);
        assert_eq!(std::fs::read_to_string(&key_path).expect("new"), next_key);
        assert!(!Arc::ptr_eq(&before, &identity.current.load_full()));
    }
}
