mod access;
mod account;
mod activity;
mod agents;
mod api;
pub(crate) mod assets;
pub(crate) mod auth;
mod backup;
mod bans;
mod blocked_share;
mod capabilities;
mod certificates;
mod cluster;
mod defense;
mod domain_backup;
mod domains;
mod drops;
mod editors;
mod feeds;
mod ipinfo;
mod ipsets;
mod notifications;
mod passkeys;
pub mod recovery;
mod reports;
mod restore_points;
mod rule_checks;
mod rule_test;
mod secrets;
mod settings;
mod shield;
mod signin;
mod stats;
mod streams;
mod sync;
mod templates;
mod threats;
pub(crate) mod tls;
mod tokens;
pub(crate) mod totp;
mod under_attack;
mod users;
mod webauthn;
mod xdp;

use crate::bans::ManualBans;
use crate::cli::OperatingMode;
use crate::cluster::files::atomic_write_private;
use crate::cluster::{ClusterManager, NodeRefresh, SyncedFiles};
use crate::config::{CertPairConfig, ConfigEngine, ConfigError, DitchConfig, PanelTlsConfig};
use crate::ipset::IpSetManager;
use crate::layout::DirectoryLayout;
use crate::notify::{Discord, NodeWatch, Notifier, NotifierService};
use crate::optimization::ResponseCache;
use crate::server::admin::{AdminLimits, Admission, run_admin_listener};
use crate::tls::load_certified_key_from_pem_files;
use crate::xdp::{XdpControl, XdpMaps};
use auth::{LoginThrottle, Sessions, hash_password, random_hex};
use futures_util::future::BoxFuture;
use rustls::server::ResolvesServerCert;
use stats::Stats;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

pub(crate) use account::validate_panel_secrets;

/// What tests replace: where notifications go and where ipinfo.io is asked.
#[derive(Debug, Default)]
pub struct PanelOptions {
    pub channels: crate::notify::Channels,
    pub ipinfo_origin: Option<String>,
}
pub(crate) use access::{check_allowed_networks, network_allows, own_network};
pub(crate) use api::{CONTENT_POLICY, certificate_file_stem};
pub use tls::{PanelCertResolver, PanelCertificates, binds_overlap, effective_tls, fingerprint};

const MAX_CONNECTIONS: usize = 256;
/// A browser opens six at most; the rest of a busy address waits for them.
pub(crate) const MAX_CONNECTIONS_PER_ADDRESS: usize = 16;
pub(crate) use activity::ACTIVITY_FILE;
pub(crate) use restore_points::DIR as RESTORE_POINTS_DIR;

pub(crate) const INITIAL_PASSWORD_FILE: &str = "panel-initial-password";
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

    #[error("`listeners.panel_bind` `{panel}` clashes with `{name}` `{other}`")]
    ListenerClash {
        panel: SocketAddr,
        name: &'static str,
        other: String,
    },

    #[error("failed to bind the panel on `{addr}`: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("panel TLS is unusable: {0}")]
    Tls(String),

    #[error("{0}")]
    Access(String),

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
    pub threats: crate::threats::ThreatStore,
    pub certificates: PanelCertificates,
    /// `None` shows no feeds of this node.
    pub feeds: Option<crate::feeds::Feeds>,
    /// The one the local node and the control socket use too, so that a switch applies at once.
    pub under_attack: crate::under_attack::UnderAttack,
}

pub(crate) struct Panel {
    context: PanelContext,
    files: SyncedFiles,
    sessions: Sessions,
    throttle: LoginThrottle,
    hashing: Semaphore,
    /// Password checks of a signed-in administrator, which sign-in traffic must not starve.
    step_up_hashing: Semaphore,
    /// The same for panel users, who must not hold up the administrator's confirmations.
    user_step_up_hashing: Semaphore,
    user_sign_ins: auth::UserLimiter,
    user_wrong_passwords: auth::UserLimiter,
    /// Domains whose certificate is being ordered by hand, so that repeated requests for one
    /// domain cannot queue in front of the orders of the others.
    renewing: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Held across read, change and save, so that two edits cannot lose one another.
    config_edits: Mutex<()>,
    blocklist_edits: Mutex<()>,
    stats: Stats,
    secure_cookies: bool,
    notifier: Notifier,
    totp: account::TotpState,
    passkey_challenges: passkeys::Challenges,
    report_store: crate::notify::ReportStore,
    ipinfo: ipinfo::IpInfo,
    drops: drops::DropHistory,
    activity: activity::Activity,
    /// What restart-only settings were when this process started.
    boot: Arc<DitchConfig>,
    /// `None` for a plaintext panel.
    panel_cert: Option<Arc<tls::PanelCertResolver>>,
    under_attack: crate::under_attack::UnderAttack,
    token_use: tokens::TokenUse,
    firewall_confirmation: xdp::FirewallConfirmation,
}

pub struct PanelServer {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
    sampler: JoinHandle<()>,
    restore_points: JoinHandle<()>,
    blocked_share: JoinHandle<()>,
    firewall_watch: JoinHandle<()>,
    /// HTTP/3 on the panel's UDP port, when `panel.http3` is on for a TLS panel.
    h3: Option<JoinHandle<()>>,
    notifier: NotifierService,
    tls: Option<tls::TlsRefresh>,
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
        Self::start_with_channels(context, crate::notify::Channels::with_discord(discord)).await
    }

    pub async fn start_with_channels(
        context: PanelContext,
        channels: crate::notify::Channels,
    ) -> Result<Self, PanelError> {
        Self::start_with_options(
            context,
            PanelOptions {
                channels,
                ..PanelOptions::default()
            },
        )
        .await
    }

    /// Boxed so that this crate compiles the panel once. The body of a plain `async fn` is compiled
    /// again in every crate that awaits it, which here means each test binary.
    pub fn start_with_options(
        context: PanelContext,
        options: PanelOptions,
    ) -> BoxFuture<'static, Result<Self, PanelError>> {
        Box::pin(Self::bind_and_spawn(context, options))
    }

    async fn bind_and_spawn(
        context: PanelContext,
        options: PanelOptions,
    ) -> Result<Self, PanelError> {
        crate::static_host::guard::protect(&context.layout);
        let channels = options.channels;
        let report_store = crate::notify::ReportStore::load(context.layout.reports_dir());
        let ipinfo = ipinfo::IpInfo::new(
            context.layout.ipinfo_cache_file(),
            options.ipinfo_origin.as_deref(),
        );
        let config = context.engine.snapshot();
        let requested = panel_bind(&config, context.mode)?;
        let panel_tls = tls::PanelTls::start(
            &config,
            &context.layout,
            requested,
            context.certificates.clone(),
        )
        .map_err(PanelError::Tls)?;
        let acceptor = match &panel_tls {
            Some(panel_tls) => Some(panel_tls.acceptor().map_err(PanelError::Tls)?),
            None => None,
        };

        // On 0.0.0.0 the panel takes IPv6 too, as the public listeners do; `allowed_networks`
        // covers both families.
        let listener = crate::net::listen(requested, true)
            .await
            .map_err(|source| PanelError::Bind {
                addr: requested,
                source,
            })?;
        let addr = listener.local_addr().map_err(|source| PanelError::Bind {
            addr: requested,
            source,
        })?;
        crate::net::register_admin_listener(addr);

        ensure_password(&context).await?;

        let under_attack = context.under_attack.clone();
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
            channels,
        )
        .with_under_attack(under_attack.clone())
        .with_reports(report_store.clone())
        .with_announced_file(context.layout.under_attack_announced_file());
        let notifier_service = notifier.spawn();

        let context_engine = context.engine.clone();
        let drops = drops::DropHistory::default();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let sampler = drops.spawn(
            context
                .local
                .as_ref()
                .map(|local| (config.node_id.clone(), Arc::clone(&local.xdp))),
            context.manager.clone(),
            shutdown_rx.clone(),
        );
        let activity = activity::Activity::new(context_engine.clone(), context.layout.state_dir());
        let panel = Arc::new(Panel {
            files: SyncedFiles::new(context.layout.clone()),
            stats: Stats::new(context.engine.clone()),
            context,
            sessions: Sessions::default(),
            throttle: LoginThrottle::default(),
            hashing: Semaphore::new(MAX_CONCURRENT_HASHES),
            step_up_hashing: Semaphore::new(1),
            user_step_up_hashing: Semaphore::new(1),
            user_sign_ins: auth::UserLimiter::default(),
            user_wrong_passwords: auth::UserLimiter::default(),
            renewing: std::sync::Mutex::default(),
            config_edits: Mutex::new(()),
            blocklist_edits: Mutex::new(()),
            secure_cookies: acceptor.is_some(),
            notifier,
            totp: account::TotpState::default(),
            passkey_challenges: passkeys::Challenges::default(),
            report_store,
            ipinfo,
            drops,
            activity,
            boot: Arc::clone(&config),
            panel_cert: panel_tls.as_ref().map(|panel_tls| panel_tls.resolver()),
            under_attack,
            token_use: tokens::TokenUse::default(),
            firewall_confirmation: xdp::FirewallConfirmation::default(),
        });

        let limits = AdminLimits {
            max_connections: MAX_CONNECTIONS,
            keep_alive: true,
            per_address: MAX_CONNECTIONS_PER_ADDRESS,
            reserved: MAX_CONNECTIONS / 4,
        };
        let admission: Arc<dyn Admission> = Arc::clone(&panel) as Arc<dyn Admission>;
        let restore_points =
            restore_points::spawn_schedule(Arc::clone(&panel), shutdown_rx.clone());
        let blocked_share = blocked_share::spawn_watch(Arc::clone(&panel), shutdown_rx.clone());
        let firewall_watch = xdp::spawn_firewall_watch(Arc::clone(&panel), shutdown_rx.clone());
        let quic = match &panel_tls {
            Some(panel_tls) if config.panel.http3 => panel_quic_endpoint(panel_tls, addr),
            _ => None,
        };
        let alt_svc = quic.as_ref().and_then(|_| {
            http::HeaderValue::from_str(&format!("h3=\":{}\"; ma=86400", addr.port())).ok()
        });
        let handler = move |req, peer| {
            let panel = Arc::clone(&panel);
            let alt_svc = alt_svc.clone();
            async move {
                let mut response = panel.handle(req, peer).await;
                if let Some(alt_svc) = alt_svc {
                    response
                        .headers_mut()
                        .insert(http::header::ALT_SVC, alt_svc);
                }
                response
            }
        };
        let h3 = quic.map(|endpoint| {
            tokio::spawn(crate::server::admin_h3::run_admin_h3_listener(
                endpoint,
                limits,
                Some(Arc::clone(&admission)),
                shutdown_rx.clone(),
                handler.clone(),
            ))
        });
        let task = tokio::spawn(run_admin_listener(
            listener,
            acceptor,
            limits,
            Some(admission),
            shutdown_rx,
            handler,
        ));

        info!(
            %addr,
            tls = acceptor_label(panel_tls.is_some()),
            http3 = h3.is_some(),
            "Management panel listening"
        );
        Ok(Self {
            addr,
            shutdown,
            task,
            sampler,
            restore_points,
            blocked_share,
            firewall_watch,
            h3,
            notifier: notifier_service,
            tls: panel_tls.map(|panel_tls| panel_tls.spawn(context_engine)),
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
        let _ = self.sampler.await;
        let _ = self.restore_points.await;
        let _ = self.blocked_share.await;
        let _ = self.firewall_watch.await;
        if let Some(h3) = self.h3 {
            let _ = h3.await;
        }
        self.notifier.shutdown().await;
        if let Some(tls) = self.tls {
            tls.shutdown().await;
        }
    }
}

/// A port taken on UDP leaves the panel on TCP alone, as a busy metrics port does.
fn panel_quic_endpoint(panel_tls: &tls::PanelTls, addr: SocketAddr) -> Option<quinn::Endpoint> {
    let opened = panel_tls
        .quic_config()
        .map_err(std::io::Error::other)
        .and_then(|config| {
            let socket = crate::net::bind_udp(addr, true)?;
            quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(config),
                socket,
                Arc::new(quinn::TokioRuntime),
            )
        });
    match opened {
        Ok(endpoint) => Some(endpoint),
        Err(err) => {
            warn!(%addr, %err, "The panel could not open its HTTP/3 port, so it serves HTTP/1.1 and HTTP/2 only");
            None
        }
    }
}

const fn acceptor_label(tls: bool) -> &'static str {
    if tls { "https" } else { "plaintext" }
}

/// The panel's address, refused where it would share a port with a listener of the same node.
fn panel_bind(config: &DitchConfig, mode: OperatingMode) -> Result<SocketAddr, PanelError> {
    let address = &config.listeners.panel_bind;
    let panel: SocketAddr = address
        .parse()
        .map_err(|source| PanelError::InvalidBindAddress {
            address: address.clone(),
            source,
        })?;
    let listeners = &config.listeners;
    let l7 = [
        ("listeners.http_bind", &listeners.http_bind),
        ("listeners.https_bind", &listeners.https_bind),
    ];
    let cluster = [("cluster.api_bind", &config.cluster.api_bind)];
    let others = l7.iter().filter(|_| mode.runs_waf()).chain(cluster.iter());
    for (name, other) in others {
        if let Ok(other_addr) = other.parse::<SocketAddr>()
            && binds_overlap(panel, other_addr)
        {
            return Err(PanelError::ListenerClash {
                panel,
                name,
                other: (*other).clone(),
            });
        }
    }
    Ok(panel)
}

/// What [`PanelServer::start`] would refuse, short of binding the port or writing a certificate.
pub(crate) fn check_panel_config(
    config: &DitchConfig,
    base_dir: &Path,
    mode: OperatingMode,
) -> Result<(), PanelError> {
    panel_bind(config, mode)?;
    access::check_allowed_networks(&config.panel.allowed_networks).map_err(PanelError::Access)?;
    match &config.panel.tls {
        Some(PanelTlsConfig::Custom(pair)) => {
            tls::custom_pair_loads(base_dir, &pair.cert_path, &pair.key_path)
                .map_err(PanelError::Tls)
        }
        _ => Ok(()),
    }
}

pub(crate) fn single_cert_acceptor(
    tls: &CertPairConfig,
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

    let mut config = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| err.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(OneCertificate(key)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Writes the password to an owner-only file rather than the log, which tends to be shipped
/// elsewhere. `ditchddos admin reset-password` recovers a lost one.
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

    warn!(
        path = %path.display(),
        username = %config.panel.admin_username,
        "Generated the panel password; read it from this file"
    );
    Ok(())
}

#[cfg(any(test, fuzzing))]
pub(crate) fn fuzz_webauthn(attestation: &[u8]) -> bool {
    webauthn::RelyingParty::from_host("localhost", true)
        .is_ok_and(|rp| webauthn::register(&rp, attestation).is_ok())
}
