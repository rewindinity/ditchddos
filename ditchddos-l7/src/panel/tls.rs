use crate::cluster::files::atomic_write_private;
use crate::config::{ConfigEngine, DitchConfig, PanelTlsConfig, normalize_domain};
use crate::layout::DirectoryLayout;
use crate::tls::{
    AcmeManager, CertRegistry, load_certified_key_from_pem_bytes,
    load_certified_key_from_pem_files, parse_leaf_validity_unix_secs,
};
use arc_swap::ArcSwapOption;
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, SanType};
use ring::digest::{SHA256, digest};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

pub(crate) const SELF_SIGNED_DIR: &str = "panel-tls";
const SELF_SIGNED_VALID_DAYS: i64 = 365;
const SELF_SIGNED_RENEW_DAYS: i64 = 30;
const DAY_SECS: i64 = 86_400;
const RECHECK: Duration = Duration::from_secs(60);

/// The ACME registry wins whenever it holds the panel's domain, so a renewal applies at the next
/// handshake; until the first one is issued, `current` holds a self-signed stand-in.
#[derive(Debug, Default)]
pub struct PanelCertResolver {
    current: ArcSwapOption<CertifiedKey>,
    acme: ArcSwapOption<(Arc<CertRegistry>, String)>,
}

impl PanelCertResolver {
    pub(crate) fn served(&self) -> Option<Arc<CertifiedKey>> {
        if let Some(source) = self.acme.load_full()
            && let Some(issued) = source.0.get_exact(&source.1)
        {
            return Some(Arc::clone(issued.certified_key()));
        }
        self.current.load_full()
    }
}

impl ResolvesServerCert for PanelCertResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.served()
    }
}

#[derive(Clone, Default)]
pub struct PanelCertificates {
    pub registry: Arc<CertRegistry>,
    pub acme: Option<Arc<AcmeManager>>,
}

/// `None` means plaintext, which only a loopback bind gets.
#[must_use]
pub fn effective_tls(config: &DitchConfig, bind: SocketAddr) -> Option<PanelTlsConfig> {
    match &config.panel.tls {
        Some(tls) => Some(tls.clone()),
        None if bind.ip().is_loopback() => None,
        None => Some(PanelTlsConfig::SelfSigned),
    }
}

#[must_use]
pub fn fingerprint(key: &CertifiedKey) -> Option<String> {
    let leaf = key.end_entity_cert().ok()?;
    let hash = digest(&SHA256, leaf.as_ref());
    let mut out = String::with_capacity(95);
    for (index, byte) in hash.as_ref().iter().enumerate() {
        if index > 0 {
            out.push(':');
        }
        let _ = write!(out, "{byte:02X}");
    }
    Some(out)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// `panel.host`, or the bind address when it names one, plus the loopback names.
fn self_signed_names(config: &DitchConfig, bind: SocketAddr, domain: Option<&str>) -> Vec<String> {
    let mut names = Vec::new();
    match (domain, config.panel.host.as_deref().map(str::trim)) {
        (Some(domain), _) => names.push(normalize_domain(domain).into_owned()),
        (None, Some(host)) if !host.is_empty() => names.push(host.to_ascii_lowercase()),
        _ if !bind.ip().is_unspecified() && !bind.ip().is_loopback() => {
            names.push(bind.ip().to_string());
        }
        _ => {}
    }
    for loopback in ["localhost", "127.0.0.1", "::1"] {
        if !names.iter().any(|name| name == loopback) {
            names.push(loopback.to_string());
        }
    }
    names
}

fn generate(names: &[String]) -> Result<(String, String), String> {
    let mut params = CertificateParams::default();
    params.subject_alt_names = names
        .iter()
        .map(|name| match name.parse::<IpAddr>() {
            Ok(ip) => Ok(SanType::IpAddress(ip)),
            Err(_) => name
                .clone()
                .try_into()
                .map(SanType::DnsName)
                .map_err(|err| format!("`{name}`: {err}")),
        })
        .collect::<Result<_, _>>()?;
    params
        .distinguished_name
        .push(DnType::CommonName, "DitchDDoS panel");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(SELF_SIGNED_VALID_DAYS);

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| err.to_string())?;
    let cert = params.self_signed(&key).map_err(|err| err.to_string())?;
    Ok((cert.pem(), key.serialize_pem()))
}

struct SelfSignedFiles {
    cert: PathBuf,
    key: PathBuf,
    names: PathBuf,
}

impl SelfSignedFiles {
    fn in_state(layout: &DirectoryLayout) -> Self {
        let dir = layout.state_dir().join(SELF_SIGNED_DIR);
        Self {
            cert: dir.join("self-signed.crt"),
            key: dir.join("self-signed.key"),
            names: dir.join("self-signed.names"),
        }
    }

    /// The kept pair, unless it names other hosts or is due for replacement.
    fn load_fresh(&self, names: &[String]) -> Option<Arc<CertifiedKey>> {
        let stored = fs::read_to_string(&self.names).ok()?;
        if stored.lines().collect::<Vec<_>>() != names {
            return None;
        }
        let key = load_certified_key_from_pem_files(&self.cert, &self.key).ok()?;
        let (_, not_after) =
            parse_leaf_validity_unix_secs(key.end_entity_cert().ok()?, "panel").ok()?;
        (not_after - unix_now() > SELF_SIGNED_RENEW_DAYS * DAY_SECS).then_some(key)
    }

    fn create(&self, names: &[String]) -> Result<Arc<CertifiedKey>, String> {
        let (cert_pem, key_pem) = generate(names)?;
        let key =
            load_certified_key_from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes(), "panel")
                .map_err(|err| err.to_string())?;
        // Written key first, so that a crash in between leaves no certificate without its key.
        for (path, bytes) in [
            (&self.key, key_pem.as_bytes()),
            (&self.cert, cert_pem.as_bytes()),
            (&self.names, names.join("\n").as_bytes()),
        ] {
            atomic_write_private(path, bytes)
                .map_err(|err| format!("cannot write `{}`: {err}", path.display()))?;
        }
        Ok(key)
    }
}

pub(crate) struct PanelTls {
    layout: DirectoryLayout,
    bind: SocketAddr,
    certificates: PanelCertificates,
    resolver: Arc<PanelCertResolver>,
    announced: Mutex<Option<String>>,
}

impl PanelTls {
    /// Fails where the panel must not start: a custom pair that does not load, or a self-signed
    /// one that cannot be written.
    pub(crate) fn start(
        config: &DitchConfig,
        layout: &DirectoryLayout,
        bind: SocketAddr,
        certificates: PanelCertificates,
    ) -> Result<Option<Arc<Self>>, String> {
        let Some(tls) = effective_tls(config, bind) else {
            return Ok(None);
        };
        if config.panel.tls.is_none() {
            warn!(
                %bind,
                "`panel.tls` is not set for a panel reachable beyond this host; serving a \
                 self-signed certificate"
            );
        }
        let panel = Arc::new(Self {
            layout: layout.clone(),
            bind,
            certificates,
            resolver: Arc::default(),
            announced: Mutex::new(None),
        });
        panel.apply(config, &tls)?;
        panel.announce();
        Ok(Some(panel))
    }

    pub(crate) fn resolver(&self) -> Arc<PanelCertResolver> {
        Arc::clone(&self.resolver)
    }

    pub(crate) fn acceptor(&self) -> Result<TlsAcceptor, String> {
        let resolver: Arc<dyn ResolvesServerCert> = Arc::clone(&self.resolver) as _;
        let mut config = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|err| err.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    /// TLS 1.3 with the same certificates, for HTTP/3. No 0-RTT: early data could be replayed,
    /// and the panel changes state on most requests.
    pub(crate) fn quic_config(&self) -> Result<quinn::ServerConfig, String> {
        let resolver: Arc<dyn ResolvesServerCert> = Arc::clone(&self.resolver) as _;
        let mut config = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| err.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        config.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(config))
            .map_err(|err| err.to_string())?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        crate::server::quic::bound_memory(&mut transport);
        transport
            .max_concurrent_bidi_streams(quinn::VarInt::from_u32(
                crate::server::admin::H2_MAX_STREAMS,
            ))
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(3))
            .max_idle_timeout(Some(
                quinn::IdleTimeout::try_from(std::time::Duration::from_secs(60))
                    .map_err(|err| err.to_string())?,
            ));
        server.transport_config(Arc::new(transport));
        Ok(server)
    }

    fn apply(&self, config: &DitchConfig, tls: &PanelTlsConfig) -> Result<(), String> {
        let base = self.layout.base_dir();
        let replacement = match tls {
            PanelTlsConfig::Custom(pair) => load_certified_key_from_pem_files(
                &base.join(&pair.cert_path),
                &base.join(&pair.key_path),
            )
            .map_err(|err| err.to_string())?,
            PanelTlsConfig::SelfSigned => {
                self.self_signed(&self_signed_names(config, self.bind, None))?
            }
            PanelTlsConfig::Acme { domain } => {
                let domain = normalize_domain(domain).into_owned();
                self.resolver.acme.store(Some(Arc::new((
                    Arc::clone(&self.certificates.registry),
                    domain.clone(),
                ))));
                if let Some(acme) = &self.certificates.acme {
                    acme.trigger_reconcile();
                }
                self.self_signed(&self_signed_names(config, self.bind, Some(&domain)))?
            }
        };
        // Only once the replacement is loaded: until then the certificate in use keeps serving.
        if !matches!(tls, PanelTlsConfig::Acme { .. }) {
            self.resolver.acme.store(None);
        }
        let unchanged =
            self.resolver.current.load().as_ref().is_some_and(|held| {
                held.end_entity_cert().ok() == replacement.end_entity_cert().ok()
            });
        if !unchanged {
            self.resolver.current.store(Some(replacement));
        }
        Ok(())
    }

    fn self_signed(&self, names: &[String]) -> Result<Arc<CertifiedKey>, String> {
        let files = SelfSignedFiles::in_state(&self.layout);
        if let Some(key) = files.load_fresh(names) {
            return Ok(key);
        }
        let key = files.create(names)?;
        info!(?names, "Generated a self-signed panel certificate");
        Ok(key)
    }

    pub(crate) fn fingerprint(&self) -> Option<String> {
        fingerprint(&*self.resolver.served()?)
    }

    /// Logs the fingerprint whenever the served certificate changes, so that it can be compared
    /// with the one the browser shows.
    fn announce(&self) {
        let Some(served) = self.resolver.served() else {
            return;
        };
        let Some(current) = fingerprint(&served) else {
            return;
        };
        let Ok(mut announced) = self.announced.lock() else {
            return;
        };
        if announced.as_deref() != Some(current.as_str()) {
            info!(fingerprint = %current, "Panel certificate SHA-256 fingerprint");
            *announced = Some(current);
        }
    }

    /// Follows configuration changes and replaces certificates as they age. A plaintext panel
    /// cannot start serving TLS without a restart, since its listener is already bound.
    pub(crate) fn spawn(self: &Arc<Self>, engine: ConfigEngine) -> TlsRefresh {
        let (stop, mut stopped) = oneshot::channel();
        let panel = Arc::clone(self);
        let task = tokio::spawn(async move {
            let mut changes = engine.subscribe();
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    changed = changes.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(RECHECK) => {}
                }
                let config = engine.snapshot();
                let tls = effective_tls(&config, panel.bind).unwrap_or(PanelTlsConfig::SelfSigned);
                let worker = Arc::clone(&panel);
                let applied =
                    tokio::task::spawn_blocking(move || worker.apply(&config, &tls)).await;
                match applied {
                    Ok(Ok(())) => panel.announce(),
                    Ok(Err(err)) => {
                        warn!(%err, "Keeping the current panel certificate");
                    }
                    Err(err) => warn!(%err, "The panel certificate task failed"),
                }
            }
        });
        TlsRefresh { stop, task }
    }
}

pub(crate) struct TlsRefresh {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl TlsRefresh {
    pub(crate) async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

/// Two listeners clash when they share a port and either address covers the other.
#[must_use]
pub fn binds_overlap(left: SocketAddr, right: SocketAddr) -> bool {
    if left.port() == 0 || left.port() != right.port() {
        return false;
    }
    let covers = |wide: IpAddr, other: IpAddr| {
        wide == other
            || wide == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            || (wide == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && other.is_ipv4())
    };
    covers(left.ip(), right.ip()) || covers(right.ip(), left.ip())
}

pub(crate) fn custom_pair_loads(base_dir: &Path, cert: &Path, key: &Path) -> Result<(), String> {
    load_certified_key_from_pem_files(&base_dir.join(cert), &base_dir.join(key))
        .map(drop)
        .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn layout() -> (TempDir, DirectoryLayout) {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("dirs");
        (tmp, layout)
    }

    fn bind(addr: &str) -> SocketAddr {
        addr.parse().expect("addr")
    }

    #[test]
    fn a_public_bind_without_tls_gets_a_self_signed_certificate() {
        let config = DitchConfig::default();

        assert_eq!(effective_tls(&config, bind("127.0.0.1:8998")), None);
        assert_eq!(
            effective_tls(&config, bind("0.0.0.0:8998")),
            Some(PanelTlsConfig::SelfSigned)
        );
    }

    #[test]
    fn the_self_signed_certificate_names_the_panel_host() {
        let mut config = DitchConfig::default();
        assert_eq!(
            self_signed_names(&config, bind("192.0.2.10:8998"), None),
            ["192.0.2.10", "localhost", "127.0.0.1", "::1"]
        );
        config.panel.host = Some("Panel.Example.com".to_string());
        assert_eq!(
            self_signed_names(&config, bind("0.0.0.0:8998"), None)[0],
            "panel.example.com"
        );
    }

    #[test]
    fn a_kept_self_signed_certificate_is_reused_until_the_names_change() {
        let (_tmp, layout) = layout();
        let files = SelfSignedFiles::in_state(&layout);
        let names = vec!["panel.example.com".to_string(), "localhost".to_string()];

        let created = files.create(&names).expect("create");
        let reused = files.load_fresh(&names).expect("reuse");
        assert_eq!(fingerprint(&created), fingerprint(&reused));
        assert!(files.load_fresh(&["other.example".to_string()]).is_none());

        let leaf = created.end_entity_cert().expect("leaf");
        let (not_before, not_after) = parse_leaf_validity_unix_secs(leaf, "test").expect("dates");
        assert!((not_after - not_before - SELF_SIGNED_VALID_DAYS * DAY_SECS).abs() <= 3700);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&files.key).expect("key").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn fingerprints_are_colon_separated_sha256() {
        let (_tmp, layout) = layout();
        let key = SelfSignedFiles::in_state(&layout)
            .create(&["localhost".to_string()])
            .expect("create");

        let shown = fingerprint(&key).expect("fingerprint");
        assert_eq!(shown.len(), 95);
        assert_eq!(shown.matches(':').count(), 31);
    }

    #[test]
    fn acme_certificates_replace_the_stand_in_as_soon_as_they_exist() {
        let resolver = PanelCertResolver::default();
        let (_tmp, layout) = layout();
        let stand_in = SelfSignedFiles::in_state(&layout)
            .create(&["panel.example.com".to_string()])
            .expect("stand-in");
        resolver.current.store(Some(Arc::clone(&stand_in)));
        let registry = Arc::new(CertRegistry::new());
        resolver.acme.store(Some(Arc::new((
            Arc::clone(&registry),
            "panel.example.com".into(),
        ))));
        assert_eq!(
            resolver.served().and_then(|key| fingerprint(&key)),
            fingerprint(&stand_in)
        );

        let issued = rcgen::generate_simple_self_signed(vec!["panel.example.com".to_string()])
            .expect("issued");
        let issued = load_certified_key_from_pem_bytes(
            issued.cert.pem().as_bytes(),
            issued.signing_key.serialize_pem().as_bytes(),
            "issued",
        )
        .expect("load");
        registry.upsert("panel.example.com", Arc::clone(&issued));

        assert_eq!(
            resolver.served().and_then(|key| fingerprint(&key)),
            fingerprint(&issued)
        );
    }

    #[test]
    fn listeners_clash_on_a_shared_port_and_a_covering_address() {
        for (left, right, clash) in [
            ("0.0.0.0:8998", "127.0.0.1:8998", true),
            ("[::]:443", "10.0.0.1:443", true),
            ("10.0.0.1:443", "10.0.0.2:443", false),
            ("0.0.0.0:443", "[::1]:443", false),
            ("0.0.0.0:8998", "0.0.0.0:443", false),
            ("0.0.0.0:0", "0.0.0.0:0", false),
        ] {
            assert_eq!(
                binds_overlap(bind(left), bind(right)),
                clash,
                "{left} {right}"
            );
        }
    }
}
