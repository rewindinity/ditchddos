use super::ClusterError;
use crate::config::ClusterTlsConfig;
use crate::tls::crypto_provider;
use arc_swap::ArcSwap;
use rustls::RootCertStore;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::UnixTime;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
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

/// The CA that a client certificate must come from, which a CA rotation replaces while the API
/// runs. It sends no CA names to clients: the panel has one certificate and sends it anyway.
#[derive(Debug)]
pub(crate) struct ReloadingVerifier {
    inner: std::sync::RwLock<Arc<dyn ClientCertVerifier>>,
}

impl ReloadingVerifier {
    fn current(&self) -> Arc<dyn ClientCertVerifier> {
        Arc::clone(
            &self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    fn set(&self, next: Arc<dyn ClientCertVerifier>) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }
}

impl ClientCertVerifier for ReloadingVerifier {
    fn offer_client_auth(&self) -> bool {
        self.current().offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.current().client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.current()
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.current().verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.current().verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.current().supported_verify_schemes()
    }
}

fn client_verifier(roots: RootCertStore) -> Result<Arc<dyn ClientCertVerifier>, String> {
    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crypto_provider())
        .build()
        .map_err(|err| err.to_string())
}

fn roots_from_pem(pem: &str) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots
            .add(cert.map_err(|err| err.to_string())?)
            .map_err(|err| err.to_string())?;
    }
    if roots.is_empty() {
        return Err("no CA certificate".to_string());
    }
    Ok(roots)
}

/// The worker's certificate and the CA it takes clients from, which the panel may renew or
/// rotate while the API runs.
pub(crate) struct ServerIdentity {
    current: ArcSwap<CertifiedKey>,
    cert_path: PathBuf,
    key_path: PathBuf,
    /// `None` when any client with the key may connect.
    clients: Option<(PathBuf, Arc<ReloadingVerifier>)>,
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
    fn load(
        cert_path: PathBuf,
        key_path: PathBuf,
        ca_path: Option<PathBuf>,
    ) -> Result<Self, ClusterError> {
        let key = certified(load_chain(&cert_path)?, load_key(&key_path)?)
            .map_err(|reason| file_error(&cert_path, reason))?;
        let clients = match ca_path {
            Some(path) => {
                let verifier = client_verifier(load_roots(&path)?)
                    .map_err(|reason| file_error(&path, reason))?;
                let reloading = Arc::new(ReloadingVerifier {
                    inner: std::sync::RwLock::new(verifier),
                });
                Some((path, reloading))
            }
            None => None,
        };
        Ok(Self {
            current: ArcSwap::from_pointee(key),
            cert_path,
            key_path,
            clients,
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

    pub(crate) fn ca_path(&self) -> Option<&Path> {
        self.clients.as_ref().map(|(path, _)| path.as_path())
    }

    #[cfg(test)]
    fn replace(&self, cert_pem: &str, key_pem: &str) -> Result<(), String> {
        self.apply(Some((cert_pem, key_pem)), None)
    }

    /// A new certificate, a new CA for clients, or both. Everything is checked before any file
    /// is written, so a refused change leaves the node as it was.
    pub(crate) fn apply(
        &self,
        pair: Option<(&str, &str)>,
        ca_pem: Option<&str>,
    ) -> Result<(), String> {
        let next = match pair {
            Some((cert_pem, key_pem)) => {
                let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| err.to_string())?;
                if chain.is_empty() {
                    return Err("no certificate".to_string());
                }
                let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
                    .map_err(|err| err.to_string())?;
                Some((certified(chain, key)?, cert_pem, key_pem))
            }
            None => None,
        };
        let verifier = match (ca_pem, &self.clients) {
            (Some(pem), Some(_)) => Some((client_verifier(roots_from_pem(pem)?)?, pem)),
            (Some(_), None) => {
                return Err(
                    "this node takes clients without a CA; set `cluster.tls.ca_path`".to_string(),
                );
            }
            (None, _) => None,
        };
        if let (Some((verifier, pem)), Some((path, reloading))) = (verifier, &self.clients) {
            super::files::atomic_write_private(path, pem.as_bytes())
                .map_err(|err| err.to_string())?;
            reloading.set(verifier);
        }
        if let Some((certified, cert_pem, key_pem)) = next {
            super::files::atomic_write_private(&self.key_path, key_pem.as_bytes())
                .and_then(|()| {
                    super::files::atomic_write_private(&self.cert_path, cert_pem.as_bytes())
                })
                .map_err(|err| err.to_string())?;
            self.current.store(Arc::new(certified));
        }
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
    let ca = tls.ca_path.as_ref().map(|ca| base_dir.join(ca));
    let identity = Arc::new(ServerIdentity::load(cert, key, ca)?);

    let provider = crypto_provider();
    let verifier: Arc<dyn ClientCertVerifier> = match &identity.clients {
        Some((_, reloading)) => Arc::clone(reloading) as Arc<dyn ClientCertVerifier>,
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

/// While the panel rotates its cluster CA, it trusts nodes with a certificate from either CA.
const NEXT_CA: &str = "ca-next.pem";

/// For the port nodes that fetch connect to: only a certificate from the cluster CA, or from the
/// one a rotation moves to, gets past the handshake.
pub(super) fn pull_server_config(
    cert: &Path,
    key: &Path,
    ca: &Path,
) -> Result<rustls::ServerConfig, ClusterError> {
    let mut roots = load_roots(ca)?;
    let next = ca.with_file_name(NEXT_CA);
    if next.is_file() {
        for cert in load_chain(&next)? {
            roots.add(cert).map_err(|err| file_error(&next, err))?;
        }
    }
    let verifier = client_verifier(roots).map_err(ClusterError::TlsConfig)?;
    let mut config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(VERSIONS)
        .map_err(|err| ClusterError::TlsConfig(err.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(load_chain(cert)?, load_key(key)?)
        .map_err(|err| ClusterError::TlsConfig(err.to_string()))?;
    config.alpn_protocols = vec![ALPN_HTTP1.to_vec()];
    Ok(config)
}

pub(super) fn client_config(
    tls: Option<&ClusterTlsConfig>,
    base_dir: &Path,
) -> Result<rustls::ClientConfig, ClusterError> {
    let roots = match tls.and_then(|tls| tls.ca_path.as_ref()) {
        Some(ca) => {
            let path = base_dir.join(ca);
            let mut roots = load_roots(&path)?;
            let next = path.with_file_name(NEXT_CA);
            if path.file_name().is_some_and(|name| name == "ca.pem") && next.is_file() {
                for cert in load_chain(&next)? {
                    roots.add(cert).map_err(|err| file_error(&next, err))?;
                }
            }
            roots
        }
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
        let identity =
            ServerIdentity::load(cert_path.clone(), key_path.clone(), None).expect("load");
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
