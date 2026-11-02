use super::ClusterError;
use crate::config::ClusterTlsConfig;
use crate::tls::ring_crypto_provider;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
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
    let certs = rustls_pemfile::certs(&mut open(path)?)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| file_error(path, err))?;
    if certs.is_empty() {
        return Err(file_error(path, "no certificates found"));
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, ClusterError> {
    rustls_pemfile::private_key(&mut open(path)?)
        .map_err(|err| file_error(path, err))?
        .ok_or_else(|| file_error(path, "no private key found"))
}

fn load_roots(path: &Path) -> Result<RootCertStore, ClusterError> {
    let mut roots = RootCertStore::empty();
    for cert in load_chain(path)? {
        roots.add(cert).map_err(|err| file_error(path, err))?;
    }
    Ok(roots)
}

fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if roots.is_empty() {
        roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    }
    roots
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

pub(super) fn server_config(
    tls: &ClusterTlsConfig,
    base_dir: &Path,
) -> Result<rustls::ServerConfig, ClusterError> {
    let Some((cert, key)) = identity(tls, base_dir)? else {
        return Err(ClusterError::TlsConfig(
            "a worker needs `cert_path` and `key_path`".to_string(),
        ));
    };

    let provider = ring_crypto_provider();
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
        .with_single_cert(load_chain(&cert)?, load_key(&key)?)
        .map_err(|err| ClusterError::TlsConfig(err.to_string()))?;
    config.alpn_protocols = vec![ALPN_HTTP1.to_vec()];
    Ok(config)
}

pub(super) fn client_config(
    tls: Option<&ClusterTlsConfig>,
    base_dir: &Path,
) -> Result<rustls::ClientConfig, ClusterError> {
    let roots = match tls.and_then(|tls| tls.ca_path.as_ref()) {
        Some(ca) => load_roots(&base_dir.join(ca))?,
        None => system_roots(),
    };
    let identity = tls.map_or(Ok(None), |tls| identity(tls, base_dir))?;

    let builder = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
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
