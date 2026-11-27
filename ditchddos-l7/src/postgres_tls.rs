use crate::tls::{AcceptAnyServerCert, ring_crypto_provider, system_root_store};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::config::{Host, SslMode};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_postgres::{Client, Connection, Socket};

#[derive(Debug, Error)]
pub enum PostgresUrlError {
    #[error("invalid PostgreSQL URL: {0}")]
    Invalid(String),

    #[error("unknown sslmode `{0}`: use disable, require, verify-ca or verify-full")]
    SslMode(String),

    #[error("sslrootcert `{path}`: {message}")]
    RootCert { path: PathBuf, message: String },

    #[error("{0}")]
    WeakVerification(&'static str),
}

/// libpq's modes. `Prefer` is only ever the default for loopback hosts, where nobody sits between
/// the node and the database; anywhere else the default is `VerifyFull`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgSslMode {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Roots {
    System,
    File(PathBuf),
}

/// A connection string with `sslmode` and `sslrootcert` taken out, because tokio-postgres knows
/// neither `verify-ca` nor `verify-full`.
#[derive(Debug, Clone)]
pub struct PostgresUrl {
    config: tokio_postgres::Config,
    mode: PgSslMode,
    roots: Roots,
}

impl PostgresUrl {
    /// Checks the string only. [`Self::connector`] reads `sslrootcert`.
    pub fn parse(raw: &str) -> Result<Self, PostgresUrlError> {
        let (rest, mode, root_cert) = split_tls_params(raw.trim())?;
        let config: tokio_postgres::Config = rest
            .parse()
            .map_err(|err: tokio_postgres::Error| PostgresUrlError::Invalid(err.to_string()))?;

        let roots = match root_cert.as_deref() {
            None | Some("system") => Roots::System,
            Some(path) => Roots::File(PathBuf::from(path)),
        };
        let system_named = root_cert.as_deref() == Some("system");
        // As in libpq 16: the system store holds every public CA, so it is trusted only together
        // with the host name, never for `verify-ca`, which takes any name.
        if system_named && mode.as_deref().is_some_and(|mode| mode != "verify-full") {
            return Err(PostgresUrlError::WeakVerification(
                "sslrootcert=system needs sslmode=verify-full",
            ));
        }
        let mode = match mode.as_deref() {
            None if system_named => PgSslMode::VerifyFull,
            Some("disable") => PgSslMode::Disable,
            Some("allow" | "prefer") => PgSslMode::Prefer,
            // As in libpq, a root certificate turns `require` into `verify-ca`.
            Some("require") if root_cert.is_some() => PgSslMode::VerifyCa,
            Some("require") => PgSslMode::Require,
            Some("verify-ca") => PgSslMode::VerifyCa,
            Some("verify-full") => PgSslMode::VerifyFull,
            Some(other) => return Err(PostgresUrlError::SslMode(other.to_string())),
            None if only_loopback(&config) => PgSslMode::Prefer,
            None => PgSslMode::VerifyFull,
        };
        if mode == PgSslMode::VerifyCa && roots == Roots::System {
            return Err(PostgresUrlError::WeakVerification(
                "sslmode=verify-ca needs sslrootcert naming a CA file; use verify-full to trust the \
                 system store",
            ));
        }
        Ok(Self {
            config,
            mode,
            roots,
        })
    }

    #[must_use]
    pub const fn ssl_mode(&self) -> PgSslMode {
        self.mode
    }

    pub const fn config_mut(&mut self) -> &mut tokio_postgres::Config {
        &mut self.config
    }

    pub fn connector(&self) -> Result<PgTls, PostgresUrlError> {
        let provider = ring_crypto_provider();
        let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|err| PostgresUrlError::Invalid(err.to_string()))?;
        let mut config = match self.mode {
            PgSslMode::Disable | PgSslMode::Prefer | PgSslMode::Require => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
                .with_no_client_auth(),
            PgSslMode::VerifyCa | PgSslMode::VerifyFull => {
                let roots = match &self.roots {
                    Roots::System => system_root_store(),
                    Roots::File(path) => load_roots(path)?,
                };
                let verifier =
                    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                        .build()
                        .map_err(|err| PostgresUrlError::Invalid(err.to_string()))?;
                let verifier: Arc<dyn ServerCertVerifier> = if self.mode == PgSslMode::VerifyCa {
                    Arc::new(ChainOnly(verifier))
                } else {
                    verifier
                };
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth()
            }
        };
        config.alpn_protocols = vec![b"postgresql".to_vec()];
        Ok(PgTls(Arc::new(config)))
    }

    /// The connection must be polled, by `tokio::spawn` or for its notifications.
    pub async fn connect(
        &self,
    ) -> Result<(Client, Connection<Socket, PgTlsStream<Socket>>), PostgresConnectError> {
        let tls = self.connector()?;
        let mut config = self.config.clone();
        config.ssl_mode(match self.mode {
            PgSslMode::Disable => SslMode::Disable,
            PgSslMode::Prefer => SslMode::Prefer,
            PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull => SslMode::Require,
        });
        Ok(config.connect(tls).await?)
    }

    pub async fn connect_spawned(
        &self,
        label: &'static str,
    ) -> Result<Client, PostgresConnectError> {
        let (client, connection) = self.connect().await?;
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                tracing::debug!(%err, label, "PostgreSQL connection closed");
            }
        });
        Ok(client)
    }
}

#[derive(Debug, Error)]
pub enum PostgresConnectError {
    #[error(transparent)]
    Url(#[from] PostgresUrlError),

    #[error("PostgreSQL error: {0}")]
    Database(#[from] tokio_postgres::Error),
}

fn only_loopback(config: &tokio_postgres::Config) -> bool {
    let tcp_loopback = |host: &str| {
        host.eq_ignore_ascii_case("localhost")
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.to_canonical().is_loopback())
    };
    config.get_hosts().iter().all(|host| match host {
        Host::Tcp(name) => tcp_loopback(name),
        Host::Unix(_) => true,
    }) && config
        .get_hostaddrs()
        .iter()
        .all(|ip| ip.to_canonical().is_loopback())
}

fn load_roots(path: &Path) -> Result<RootCertStore, PostgresUrlError> {
    let fail = |message: String| PostgresUrlError::RootCert {
        path: path.to_path_buf(),
        message,
    };
    let pem = std::fs::read(path).map_err(|err| fail(err.to_string()))?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        roots
            .add(cert.map_err(|err| fail(err.to_string()))?)
            .map_err(|err| fail(err.to_string()))?;
    }
    if roots.is_empty() {
        return Err(fail("no certificates".to_string()));
    }
    Ok(roots)
}

type TlsParams = (String, Option<String>, Option<String>);

fn split_tls_params(raw: &str) -> Result<TlsParams, PostgresUrlError> {
    if raw.starts_with("postgres://") || raw.starts_with("postgresql://") {
        split_url(raw)
    } else {
        split_key_values(raw)
    }
}

fn split_url(raw: &str) -> Result<TlsParams, PostgresUrlError> {
    let Some((base, query)) = raw.split_once('?') else {
        return Ok((raw.to_string(), None, None));
    };
    let (mut mode, mut root_cert) = (None, None);
    let mut kept = Vec::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match percent_decode(key)?.as_str() {
            "sslmode" => mode = Some(percent_decode(value)?),
            "sslrootcert" => root_cert = Some(percent_decode(value)?),
            _ => kept.push(pair),
        }
    }
    let rest = if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept.join("&"))
    };
    Ok((rest, mode, root_cert))
}

fn percent_decode(raw: &str) -> Result<String, PostgresUrlError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = raw
                .get(index + 1..index + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .ok_or_else(|| {
                    PostgresUrlError::Invalid(format!("bad percent escape in `{raw}`"))
                })?;
            out.push(hex);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| PostgresUrlError::Invalid(format!("`{raw}` is not UTF-8")))
}

/// `key=value` pairs, where a value may be single-quoted and backslash-escaped, as libpq reads them.
fn split_key_values(raw: &str) -> Result<TlsParams, PostgresUrlError> {
    let invalid = || PostgresUrlError::Invalid("malformed key=value connection string".to_string());
    let mut chars = raw.chars().peekable();
    let (mut mode, mut root_cert) = (None, None);
    let mut kept = Vec::new();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        while let Some(c) = chars.next_if(|c| *c != '=' && !c.is_whitespace()) {
            key.push(c);
        }
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        if chars.next() != Some('=') || key.is_empty() {
            return Err(invalid());
        }
        while chars.next_if(|c| c.is_whitespace()).is_some() {}

        let mut value = String::new();
        if chars.next_if_eq(&'\'').is_some() {
            loop {
                match chars.next().ok_or_else(invalid)? {
                    '\'' => break,
                    '\\' => value.push(chars.next().ok_or_else(invalid)?),
                    c => value.push(c),
                }
            }
        } else {
            while let Some(c) = chars.next_if(|c| !c.is_whitespace()) {
                if c == '\\' {
                    value.push(chars.next().ok_or_else(invalid)?);
                } else {
                    value.push(c);
                }
            }
        }

        match key.as_str() {
            "sslmode" => mode = Some(value),
            "sslrootcert" => root_cert = Some(value),
            _ => kept.push(format!(
                "{key}='{}'",
                value.replace('\\', "\\\\").replace('\'', "\\'")
            )),
        }
    }
    Ok((kept.join(" "), mode, root_cert))
}

/// `verify-ca`: the chain must lead to a trusted root, whatever name the certificate holds. The
/// chain is checked before the name, so a name mismatch means the chain itself was fine.
#[derive(Debug)]
struct ChainOnly(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for ChainOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self
            .0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

#[derive(Clone)]
pub struct PgTls(Arc<rustls::ClientConfig>);

impl<S> MakeTlsConnect<S> for PgTls
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type TlsConnect = PgTlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, domain: &str) -> Result<PgTlsConnect, io::Error> {
        let name = ServerName::try_from(
            domain
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
        )
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        Ok(PgTlsConnect {
            config: Arc::clone(&self.0),
            name,
        })
    }
}

pub struct PgTlsConnect {
    config: Arc<rustls::ClientConfig>,
    name: ServerName<'static>,
}

impl<S> TlsConnect<S> for PgTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<PgTlsStream<S>, io::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let stream = tokio_rustls::TlsConnector::from(self.config)
                .connect(self.name, stream)
                .await?;
            Ok(PgTlsStream(Box::new(stream)))
        })
    }
}

pub struct PgTlsStream<S>(Box<tokio_rustls::client::TlsStream<S>>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for PgTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for PgTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}

/// No `tls-server-end-point` binding: its hash follows the certificate's signature algorithm, and
/// a wrong guess would fail SCRAM-SHA-256-PLUS where plain SCRAM-SHA-256 works.
impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for PgTlsStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(raw: &str) -> PgSslMode {
        PostgresUrl::parse(raw).expect(raw).ssl_mode()
    }

    #[test]
    fn remote_hosts_default_to_verify_full_and_loopback_to_prefer() {
        assert_eq!(
            mode("postgres://u@db.example.com/ditch"),
            PgSslMode::VerifyFull
        );
        assert_eq!(
            mode("postgres://u@10.0.0.5:5432/ditch"),
            PgSslMode::VerifyFull
        );
        assert_eq!(mode("postgres://u@127.0.0.1/ditch"), PgSslMode::Prefer);
        assert_eq!(mode("postgres://u@[::1]:5432/ditch"), PgSslMode::Prefer);
        assert_eq!(mode("host=localhost user=u"), PgSslMode::Prefer);
        assert_eq!(mode("host=/run/postgresql user=u"), PgSslMode::Prefer);
        assert_eq!(
            mode("host=localhost,db.example.com user=u"),
            PgSslMode::VerifyFull
        );
    }

    #[test]
    fn every_libpq_mode_is_read_from_either_form() {
        for (value, expected) in [
            ("disable", PgSslMode::Disable),
            ("allow", PgSslMode::Prefer),
            ("prefer", PgSslMode::Prefer),
            ("require", PgSslMode::Require),
            ("verify-full", PgSslMode::VerifyFull),
        ] {
            assert_eq!(
                mode(&format!("postgres://u@db.example.com/d?sslmode={value}")),
                expected
            );
            assert_eq!(
                mode(&format!("host=db.example.com sslmode={value} user=u")),
                expected
            );
        }
        assert!(matches!(
            PostgresUrl::parse("postgres://u@db/d?sslmode=sometimes"),
            Err(PostgresUrlError::SslMode(_))
        ));
    }

    #[test]
    fn a_root_certificate_makes_require_verify_the_chain() {
        assert_eq!(
            mode("postgres://u@db.example.com/d?sslmode=require&sslrootcert=/etc/ca.pem"),
            PgSslMode::VerifyCa
        );
    }

    #[test]
    fn tls_parameters_are_removed_and_the_rest_is_kept() {
        let url = PostgresUrl::parse(
            "postgres://u:p%40ss@db.example.com:6432/ditch?application_name=edge&sslmode=verify-ca&sslrootcert=%2Fetc%2Fca%20dir%2Fca.pem&connect_timeout=3",
        )
        .expect("url");
        assert_eq!(url.roots, Roots::File(PathBuf::from("/etc/ca dir/ca.pem")));
        assert_eq!(url.config.get_application_name(), Some("edge"));
        assert_eq!(url.config.get_password(), Some(b"p@ss".as_slice()));
        assert_eq!(
            url.config.get_connect_timeout(),
            Some(&std::time::Duration::from_secs(3))
        );

        let kv = PostgresUrl::parse(
            r"host=db.example.com sslrootcert='/etc/my ca.pem' password = 'it\'s' sslmode=verify-full dbname=ditch",
        )
        .expect("kv");
        assert_eq!(kv.roots, Roots::File(PathBuf::from("/etc/my ca.pem")));
        assert_eq!(kv.config.get_password(), Some(b"it's".as_slice()));
        assert_eq!(kv.config.get_dbname(), Some("ditch"));
    }

    #[test]
    fn malformed_strings_are_refused() {
        for raw in [
            "host=db sslmode",
            "host='unterminated",
            "postgres://u@db/d?sslrootcert=%zz",
            "postgres://u@db:notaport/d",
        ] {
            assert!(PostgresUrl::parse(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn sslrootcert_is_read_only_when_connecting_and_must_hold_a_certificate() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "not a certificate").expect("write");
        let missing = dir.path().join("missing.pem");

        for path in [&empty, &missing] {
            let url = PostgresUrl::parse(&format!(
                "host=db.example.com sslmode=verify-full sslrootcert='{}'",
                path.display()
            ))
            .expect("parses without reading the file");
            assert!(matches!(
                url.connector(),
                Err(PostgresUrlError::RootCert { .. })
            ));
        }

        let system = PostgresUrl::parse("host=db.example.com sslrootcert=system").expect("system");
        assert_eq!(system.roots, Roots::System);
        assert_eq!(system.mode, PgSslMode::VerifyFull);
        assert!(system.connector().is_ok());
    }

    #[test]
    fn the_system_store_is_never_trusted_without_the_host_name() {
        for weak in [
            "postgres://u@db.example.com/d?sslmode=verify-ca",
            "host=db.example.com sslmode=verify-ca user=u",
            "postgres://u@db.example.com/d?sslmode=verify-ca&sslrootcert=system",
            "postgres://u@db.example.com/d?sslmode=require&sslrootcert=system",
        ] {
            assert!(
                matches!(
                    PostgresUrl::parse(weak),
                    Err(PostgresUrlError::WeakVerification(_))
                ),
                "{weak}"
            );
        }
        assert_eq!(
            mode("postgres://u@db.example.com/d?sslmode=verify-ca&sslrootcert=/etc/ca.pem"),
            PgSslMode::VerifyCa
        );
        assert_eq!(
            mode("postgres://u@db.example.com/d?sslmode=verify-full&sslrootcert=system"),
            PgSslMode::VerifyFull
        );
    }
}
