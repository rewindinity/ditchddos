mod api;
mod assets;
mod auth;
mod bans;
mod notifications;
mod stats;

use crate::bans::ManualBans;
use crate::cli::OperatingMode;
use crate::cluster::files::atomic_write_private;
use crate::cluster::{ClusterManager, NodeRefresh, SyncedFiles};
use crate::config::{ConfigEngine, ConfigError, PanelTlsConfig};
use crate::ipset::IpSetManager;
use crate::layout::DirectoryLayout;
use crate::notify::{Discord, NodeWatch, Notifier, NotifierService};
use crate::optimization::ResponseCache;
use crate::server::admin::{AdminLimits, run_admin_listener};
use crate::tls::load_certified_key_from_pem_files;
use crate::xdp::{XdpControl, XdpMaps};
use auth::{LoginThrottle, Sessions, hash_password, random_hex};
use rustls::server::ResolvesServerCert;
use stats::Stats;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

const MAX_CONNECTIONS: usize = 256;
const INITIAL_PASSWORD_FILE: &str = "panel-initial-password";
/// A hash takes a core for about 100 ms, and this port has no WAF in front of it.
const MAX_CONCURRENT_HASHES: usize = 2;

#[derive(Debug, Error)]
pub enum PanelError {
    #[error("invalid `listeners.panel_bind` address `{address}`: {source}")]
    InvalidBindAddress {
        address: String,
        #[source]
        source: std::net::AddrParseError,
    },

    #[error("refusing a plaintext panel on non-loopback `{addr}`: set `panel.tls`")]
    PlaintextBind { addr: SocketAddr },

    #[error("failed to bind the panel on `{addr}`: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("panel TLS is unusable: {0}")]
    Tls(String),

    #[error("failed to generate the initial panel password")]
    GeneratePassword,

    #[error("failed to write `{path}`: {source}")]
    WritePassword {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(transparent)]
    Config(#[from] ConfigError),
}

/// Present when this process also runs the WAF, as `--all` does.
#[derive(Clone)]
pub struct LocalNode {
    pub xdp: Arc<dyn XdpControl>,
    /// Shows what `ditchddos-xdp attach` whitelisted, which a ban must not cover by accident.
    pub maps: Option<Arc<XdpMaps>>,
    pub cache: ResponseCache,
    pub refresh: NodeRefresh,
    pub xdp_active: bool,
    pub watch: NodeWatch,
}

#[derive(Clone)]
pub struct PanelContext {
    pub engine: ConfigEngine,
    pub layout: DirectoryLayout,
    pub ip_sets: IpSetManager,
    pub manager: ClusterManager,
    pub mode: OperatingMode,
    pub local: Option<LocalNode>,
    pub manual_bans: ManualBans,
}

pub(crate) struct Panel {
    context: PanelContext,
    files: SyncedFiles,
    sessions: Sessions,
    throttle: LoginThrottle,
    hashing: Semaphore,
    /// Held across read, change and save, so that two edits cannot lose one another.
    config_edits: Mutex<()>,
    stats: Stats,
    secure_cookies: bool,
    notifier: Notifier,
}

pub struct PanelServer {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
    notifier: NotifierService,
}

impl PanelServer {
    pub async fn start(context: PanelContext) -> Result<Self, PanelError> {
        Self::start_with_discord(context, Discord::default()).await
    }

    /// Notifications go out through `discord`, which tests point at a local server.
    pub async fn start_with_discord(
        context: PanelContext,
        discord: Discord,
    ) -> Result<Self, PanelError> {
        let config = context.engine.snapshot();
        let address = &config.listeners.panel_bind;
        let requested: SocketAddr =
            address
                .parse()
                .map_err(|source| PanelError::InvalidBindAddress {
                    address: address.clone(),
                    source,
                })?;

        let acceptor = match &config.panel.tls {
            Some(tls) => Some(
                single_cert_acceptor(tls, context.layout.base_dir()).map_err(PanelError::Tls)?,
            ),
            None if !requested.ip().is_loopback() => {
                return Err(PanelError::PlaintextBind { addr: requested });
            }
            None => None,
        };

        let listener = TcpListener::bind(requested)
            .await
            .map_err(|source| PanelError::Bind {
                addr: requested,
                source,
            })?;
        let addr = listener.local_addr().map_err(|source| PanelError::Bind {
            addr: requested,
            source,
        })?;

        ensure_password(&context).await?;

        let notifier = Notifier::new(
            context.engine.clone(),
            context.manager.clone(),
            context
                .local
                .as_ref()
                .map(|local| crate::notify::LocalSource {
                    watch: local.watch.clone(),
                    acme: local.refresh.acme.clone(),
                    certs: Some(Arc::clone(&local.refresh.certs)),
                    xdp_active: local.xdp_active,
                }),
            discord,
        );
        let notifier_service = notifier.spawn();

        let panel = Arc::new(Panel {
            files: SyncedFiles::new(context.layout.clone()),
            stats: Stats::new(context.engine.clone()),
            context,
            sessions: Sessions::default(),
            throttle: LoginThrottle::default(),
            hashing: Semaphore::new(MAX_CONCURRENT_HASHES),
            config_edits: Mutex::new(()),
            secure_cookies: acceptor.is_some(),
            notifier,
        });

        let (shutdown, shutdown_rx) = watch::channel(false);
        let limits = AdminLimits {
            max_connections: MAX_CONNECTIONS,
            keep_alive: true,
        };
        let task = tokio::spawn(run_admin_listener(
            listener,
            acceptor,
            limits,
            shutdown_rx,
            move |req, peer| {
                let panel = Arc::clone(&panel);
                async move { panel.handle(req, peer).await }
            },
        ));

        info!(%addr, "Management panel listening");
        Ok(Self {
            addr,
            shutdown,
            task,
            notifier: notifier_service,
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
        self.notifier.shutdown().await;
    }
}

/// What [`PanelServer::start`] would refuse, short of binding the port.
pub(crate) fn check_panel_config(
    config: &crate::config::DitchConfig,
    base_dir: &Path,
) -> Result<(), PanelError> {
    let address = &config.listeners.panel_bind;
    let requested: SocketAddr =
        address
            .parse()
            .map_err(|source| PanelError::InvalidBindAddress {
                address: address.clone(),
                source,
            })?;
    match &config.panel.tls {
        Some(tls) => single_cert_acceptor(tls, base_dir)
            .map(|_| ())
            .map_err(PanelError::Tls),
        None if !requested.ip().is_loopback() => Err(PanelError::PlaintextBind { addr: requested }),
        None => Ok(()),
    }
}

pub(crate) fn single_cert_acceptor(
    tls: &PanelTlsConfig,
    base_dir: &Path,
) -> Result<TlsAcceptor, String> {
    let key = load_certified_key_from_pem_files(
        &base_dir.join(&tls.cert_path),
        &base_dir.join(&tls.key_path),
    )
    .map_err(|err| err.to_string())?;

    #[derive(Debug)]
    struct OneCertificate(Arc<rustls::sign::CertifiedKey>);
    impl ResolvesServerCert for OneCertificate {
        fn resolve(
            &self,
            _hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    let mut config =
        rustls::ServerConfig::builder_with_provider(crate::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|err| err.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(OneCertificate(key)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Writes the password to an owner-only file rather than the log, which tends to be shipped
/// elsewhere. Deleting `panel.password_hash` and restarting is how to recover a lost one.
async fn ensure_password(context: &PanelContext) -> Result<(), PanelError> {
    let config = context.engine.snapshot();
    if config.panel.password_hash.is_some() {
        return Ok(());
    }

    let password = random_hex(16).ok_or(PanelError::GeneratePassword)?;
    let hash = tokio::task::spawn_blocking({
        let password = password.clone();
        move || hash_password(&password)
    })
    .await
    .ok()
    .flatten()
    .ok_or(PanelError::GeneratePassword)?;

    let path = context.layout.base_dir().join(INITIAL_PASSWORD_FILE);
    atomic_write_private(&path, format!("{password}\n").as_bytes()).map_err(|source| {
        PanelError::WritePassword {
            path: path.clone(),
            source,
        }
    })?;

    let mut updated = (*config).clone();
    updated.panel.password_hash = Some(hash);
    context.engine.save(updated).await?;

    warn!(path = %path.display(), "Generated the panel password; read it from this file");
    Ok(())
}
