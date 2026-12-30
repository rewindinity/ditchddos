//! DitchDDoS L7 WAF, Reverse Proxy, XDP Integration, and Control Plane.

pub mod access;
pub mod adaptive;
pub mod agents;
pub mod apiguard;
pub mod bans;
pub mod challenge;
pub mod cli;
pub mod cluster;
pub mod config;
pub mod config_check;
#[cfg(unix)]
pub mod control;
pub mod defense;
pub mod edge;
pub mod emergency;
pub mod error_pages;
pub mod export;
pub mod feeds;
#[cfg(any(test, fuzzing))]
pub mod fuzzing;
pub mod graphql;
pub mod i18n;
pub mod ipset;
pub mod layout;
pub mod metrics;
pub mod net;
pub mod notify;
#[cfg(unix)]
pub mod operate;
pub mod optimization;
pub mod panel;
pub mod postgres_tls;
pub mod proxy;
pub mod replay;
pub(crate) mod rule_test;
pub mod server;
pub mod setup;
pub mod static_host;
pub mod streams;
pub(crate) mod striped;
pub mod supervise;
pub mod telemetry;
pub mod threats;
pub mod tls;
pub mod under_attack;
pub mod uptime;
pub mod waf;
pub mod waiting_room;
pub mod xdp;

use futures_util::future::BoxFuture;
use std::sync::Arc;
use thiserror::Error;
use tracing::{error, info, warn};

pub use challenge::{
    CLEARANCE_COOKIE, ClearanceKey, ClientBinding, TurnstileClient, VERIFY_CAPTCHA_PATH,
    VERIFY_POW_PATH,
};
pub use cli::{CliArgs, Command, OperatingMode};
pub use cluster::{
    ClusterError, ClusterManager, ClusterService, NodeRefresh, NodeReply, NodeStatus, WorkerApi,
    WorkerApiContext,
};
pub use config::{ConfigEngine, ConfigError, DitchConfig};
pub use error_pages::{ErrorPages, ErrorPagesReloadReport, RayId};
pub use ipset::{
    IpSetCategory, IpSetError, IpSetInfo, IpSetLookup, IpSetManager, IpSetReloadReport,
    IpSetSnapshot,
};
pub use layout::{DirectoryLayout, LayoutError};
pub use metrics::{MetricsError, MetricsServer, MetricsSources};
pub use optimization::{
    CACHE_TAG, CacheKey, CacheTestRequest, CacheTestResult, CacheVariant, CachedResponse,
    PurgeRequest, ResponseCache, X_CACHE, client_accepts_gzip, evaluate_request_for_test,
    is_compressible_content_type,
};
pub use panel::{LocalNode, PanelContext, PanelError, PanelOptions, PanelServer};
pub use proxy::{
    ActiveWsGuard, ActiveWsTracker, BackendOrigin, BackendPool, BackendScheme, ProxyError,
    ReverseProxy, ReverseProxyBuilder, WebSocketFrameViolation, WsFrameInspector,
};
pub use server::{L7Server, L7ServerBuilder, ServerError};
pub use static_host::{StaticFileServer, StaticHostError, detect_mime_type};
pub use telemetry::{
    Counters, LogRecord, OverallRow, PostgresTelemetryStore, RequestProbe, RetentionCutoffs,
    StoreOpener, Telemetry, TelemetryService, TelemetryStore, TelemetryStoreError,
};
pub use tls::{AcmeChallengeStore, AcmeError, AcmeManager, CertRegistry, Ja4Fingerprint, TlsError};
pub use uptime::{BackendHealth, HealthTracker, UptimeFastPath};
pub use waf::{
    BanLookup, BanPreset, BanRequest, BanSink, NoopBanSink, WafConfigError, WafDecision, WafEngine,
    WafRequest, WafRule, WafVerdict,
};
pub use xdp::{
    BanBackend, BanList, BanRecord, BanTable, CidrRule, SyncReport, XdpControl, XdpError,
    XdpManager, XdpMaps,
};

#[derive(Debug, Error)]
pub enum BootstrapError {
    #[error(transparent)]
    Layout(#[from] LayoutError),

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    IpSet(#[from] IpSetError),

    #[error(transparent)]
    Xdp(#[from] XdpError),

    #[error(transparent)]
    ManualBans(#[from] bans::ManualBanError),

    #[error(transparent)]
    UnderAttack(#[from] under_attack::UnderAttackError),
}

#[derive(Debug, Clone)]
pub struct RuntimeContext {
    pub mode: OperatingMode,
    pub xdp_active: bool,
    pub layout: DirectoryLayout,
    pub config_engine: ConfigEngine,
    pub ip_sets: IpSetManager,
    pub error_pages: ErrorPages,
    pub bans: BanBackend,
    pub manual_bans: bans::ManualBans,
    pub threats: threats::ThreatStore,
    pub under_attack: under_attack::UnderAttack,
    pub defense: defense::Defense,
    /// The panel's ACME certificate, kept apart from those of protected domains.
    pub panel_certs: Arc<tls::CertRegistry>,
    /// Written to XDP before the QUIC listener issues its first connection ID.
    pub quic_cids: xdp::quic::QuicCidKeys,
    pub feeds: feeds::Feeds,
}

impl RuntimeContext {
    /// Initializes directory layout, loads lock-free configuration, and verifies eBPF maps when XDP is required.
    ///
    /// Boxed for the reason given at [`crate::PanelServer::start_with_options`].
    pub fn bootstrap(args: &CliArgs) -> BoxFuture<'_, Result<Self, BootstrapError>> {
        Box::pin(Self::prepare(args))
    }

    async fn prepare(args: &CliArgs) -> Result<Self, BootstrapError> {
        let mode = args.operating_mode();
        let xdp_active = args.requires_xdp();

        let layout = DirectoryLayout::with_config_path(args.base_dir(), args.config_path());
        layout.ensure_directories()?;
        static_host::guard::protect(&layout);

        let config_engine = ConfigEngine::load_or_init(layout.config_file()).await?;
        let post_quantum = config_engine.load().listeners.post_quantum;
        if crate::tls::init_crypto_provider(post_quantum) != post_quantum {
            // Only a configuration database reached over TLS opens a connection this early.
            tracing::warn!(
                post_quantum,
                "TLS key exchange was chosen before the configuration loaded; restart to apply it"
            );
        }

        let maps = open_xdp(&layout, &config_engine, mode, xdp_active);
        if let Some(maps) = &maps {
            start_xdp_upkeep(maps);
        }

        let ip_sets = IpSetManager::load_from_layout(&layout).await?;
        let Stores {
            manual_bans,
            threats,
            under_attack,
        } = open_stores(&layout, &config_engine, mode)?;

        let quic_cids = xdp::quic::QuicCidKeys::new(maps.clone());
        let feeds = feeds::Feeds::new(
            config_engine.clone(),
            layout.clone(),
            ip_sets.clone(),
            mode,
            maps.clone(),
        );
        // Last: the XDP manager syncs the IP sets, manual bans and Under Attack state into the maps.
        let bans = start_ban_backend(
            maps,
            &config_engine,
            &ip_sets,
            &manual_bans,
            &under_attack,
            mode,
        )
        .await?;
        restore_ban_snapshot(&layout, &bans).await;
        let error_pages = ErrorPages::new(layout.templates_errors_dir());
        let defense = defense::Defense::load(
            config_engine.clone(),
            mode.runs_waf().then(|| layout.defense_file()),
        );

        info!(
            ?mode,
            xdp_active,
            base_dir = %layout.base_dir().display(),
            config_file = %layout.config_file().display(),
            "DitchDDoS runtime bootstrap complete"
        );

        Ok(Self {
            mode,
            xdp_active,
            layout,
            config_engine,
            ip_sets,
            error_pages,
            bans,
            manual_bans,
            threats,
            under_attack,
            defense,
            panel_certs: Arc::default(),
            quic_cids,
            feeds,
        })
    }

    /// Keeps the long WAF and rate-limit bans for the next start, if
    /// `xdp.persist_bans_longer_than_secs` asks for it.
    pub async fn save_ban_snapshot(&self) {
        let threats = self.threats.clone();
        let _ = tokio::task::spawn_blocking(move || {
            threats.flush_after_queue(std::time::Duration::from_secs(2));
        })
        .await;
        let longer_than = self.config_engine.load().xdp.persist_bans_longer_than_secs;
        if longer_than == 0 || !self.mode.runs_waf() {
            return;
        }
        let (path, bans) = (self.layout.ban_snapshot_file(), self.bans.clone());
        let saved = tokio::task::spawn_blocking(move || {
            bans::snapshot::save(&path, &bans, longer_than, challenge::unix_now())
        })
        .await;
        match saved {
            Ok(Ok(count)) => info!(count, "Saved the long bans for the next start"),
            Ok(Err(err)) => warn!(%err, "Failed to save the long bans"),
            Err(err) => warn!(%err, "The ban snapshot task failed"),
        }
    }
}

fn open_xdp(
    layout: &DirectoryLayout,
    config_engine: &ConfigEngine,
    mode: OperatingMode,
    xdp_active: bool,
) -> Option<Arc<XdpMaps>> {
    if xdp_active {
        let bpf_pin_dir = config_engine.load().xdp.bpf_pin_dir.clone();
        // A kernel whose verifier refuses the object, or an emergency detach followed by a
        // reboot, leaves no maps. The sites stay up with L7 enforcing bans itself, which the
        // `xdp_enforced` alert and metric report; the XDP unit restarts L7 once it attaches.
        let opened = open_xdp_maps(layout, &bpf_pin_dir);
        note_xdp_unavailable(layout, opened.as_ref().err());
        match opened {
            Ok(maps) => {
                maps.set_internal_interfaces(&config_engine.load().xdp.internal_interfaces);
                Some(maps)
            }
            Err(err) => {
                let marker = layout.emergency_marker();
                if marker.exists() {
                    warn!(%err, "Starting without XDP while the emergency bypass is on");
                } else {
                    error!(
                        %err,
                        bpf_pin_dir = %bpf_pin_dir.display(),
                        "XDP is not available, so L7 starts without it: L7 rejects banned clients itself and the XDP features are off until ditchddos-xdp attaches (journalctl -u 'ditchddos-xdp@*')"
                    );
                }
                None
            }
        }
    } else {
        info!(
            ?mode,
            "Running without XDP requirement (--no-xdp or --panel-only)"
        );
        None
    }
}

fn start_xdp_upkeep(maps: &Arc<XdpMaps>) {
    let seeding = Arc::downgrade(maps);
    crate::supervise::spawn_critical("L7 ban reseed", async move {
        let mut every = tokio::time::interval(xdp::L7_BAN_RESEED);
        loop {
            every.tick().await;
            let Some(maps) = seeding.upgrade() else {
                return;
            };
            let _ = tokio::task::spawn_blocking(move || maps.seed_l7_bans()).await;
        }
    });
    let interfaces = maps.attached();
    for (interface, _) in interfaces
        .iter()
        .filter(|(_, mode)| *mode == xdp::ATTACH_GENERIC)
    {
        warn!(
            interface,
            "XDP runs in generic mode here, because the driver has no native support: each packet costs several times more and is dropped only after the kernel has allocated a buffer for it"
        );
    }
    if interfaces.is_empty() {
        warn!(
            bpf_pin_dir = %maps.pin_dir().display(),
            "The eBPF maps are pinned but the XDP program is not attached to any interface, so packets are not being filtered"
        );
    }
    info!(
        bpf_pin_dir = %maps.pin_dir().display(),
        ?interfaces,
        "Opened the pinned eBPF maps"
    );
}

struct Stores {
    manual_bans: bans::ManualBans,
    threats: threats::ThreatStore,
    under_attack: under_attack::UnderAttack,
}

fn open_stores(
    layout: &DirectoryLayout,
    config_engine: &ConfigEngine,
    mode: OperatingMode,
) -> Result<Stores, BootstrapError> {
    let manual_bans = bans::ManualBans::load(layout.bans_file())?;
    let threats = threats::ThreatStore::load(layout.threats_file());
    if mode.runs_waf() {
        threats.spawn_worker(config_engine.clone());
    }
    let under_attack = under_attack::UnderAttack::load(
        layout.under_attack_file(),
        layout.under_attack_local_file(),
    )?;
    under_attack.refresh(&config_engine.snapshot(), challenge::unix_now());
    Ok(Stores {
        manual_bans,
        threats,
        under_attack,
    })
}

async fn start_ban_backend(
    maps: Option<Arc<XdpMaps>>,
    config_engine: &ConfigEngine,
    ip_sets: &IpSetManager,
    manual_bans: &bans::ManualBans,
    under_attack: &under_attack::UnderAttack,
    mode: OperatingMode,
) -> Result<BanBackend, BootstrapError> {
    Ok(match maps {
        Some(maps) => {
            XdpManager::new(
                Arc::clone(&maps),
                config_engine.clone(),
                ip_sets.clone(),
                manual_bans.clone(),
            )
            .with_under_attack(under_attack.clone())
            .start()
            .await?;
            xdp::SynProxyController::new(Arc::clone(&maps), config_engine.clone(), mode)
                .with_under_attack(under_attack.clone())
                .start();
            xdp::FirewallController::new(Arc::clone(&maps), config_engine.clone(), mode).start();
            xdp::StageController::new(
                Arc::clone(&maps),
                config_engine.clone(),
                ip_sets.clone(),
                under_attack.clone(),
            )
            .start();
            xdp::spawn_offload(Arc::clone(&maps), config_engine.clone(), ip_sets.clone());
            BanBackend::Xdp(maps)
        }
        None => BanBackend::Memory(BanTable::default()),
    })
}

fn open_xdp_maps(
    layout: &DirectoryLayout,
    bpf_pin_dir: &std::path::Path,
) -> Result<Arc<XdpMaps>, BootstrapError> {
    layout.verify_xdp_environment(bpf_pin_dir)?;
    Ok(Arc::new(XdpMaps::open(bpf_pin_dir)?))
}

fn note_xdp_unavailable(layout: &DirectoryLayout, err: Option<&BootstrapError>) {
    let path = layout.xdp_unavailable_file();
    let written = match err {
        // Replaced rather than written into, which would follow a link in its place.
        Some(err) => layout::write_atomic(&path, format!("{err}\n").as_bytes(), false)
            .map_err(|err| err.source),
        None => match std::fs::remove_file(&path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            other => other,
        },
    };
    if let Err(err) = written {
        warn!(%err, path = %path.display(), "Could not update the XDP availability note");
    }
}

async fn restore_ban_snapshot(layout: &DirectoryLayout, bans: &BanBackend) {
    let (path, bans) = (layout.ban_snapshot_file(), bans.clone());
    let restored = tokio::task::spawn_blocking(move || {
        bans::snapshot::restore(&path, &bans, &bans, challenge::unix_now())
    })
    .await;
    match restored {
        Ok(Ok(0)) => {}
        Ok(Ok(count)) => info!(count, "Restored the bans saved at the last shutdown"),
        Ok(Err(err)) => warn!(%err, "Failed to restore the bans saved at the last shutdown"),
        Err(err) => warn!(%err, "The ban restore task failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use tempfile::TempDir;

    #[tokio::test]
    async fn bootstrap_succeeds_with_no_xdp_flag() {
        let tmp = TempDir::new().expect("tempdir");
        let args = CliArgs::try_parse_from([
            "ditchddos",
            "--all",
            "--no-xdp",
            "--base-dir",
            tmp.path().to_str().expect("utf8 path"),
        ])
        .expect("parse args");

        let ctx = RuntimeContext::bootstrap(&args)
            .await
            .expect("bootstrap succeeds");

        assert_eq!(ctx.mode, OperatingMode::All);
        assert!(!ctx.xdp_active);
        assert!(ctx.layout.config_file().is_file());
        assert_eq!(ctx.config_engine.load().node_id, "default");
    }

    #[tokio::test]
    async fn bootstrap_runs_without_xdp_when_the_maps_are_missing() {
        let tmp = TempDir::new().expect("tempdir");
        let args = CliArgs::try_parse_from([
            "ditchddos",
            "--waf-only",
            "--base-dir",
            tmp.path().to_str().expect("utf8 path"),
        ])
        .expect("parse args");

        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("dirs");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        let mut cfg = (**engine.load()).clone();
        cfg.xdp.bpf_pin_dir = tmp.path().join("missing_bpf");
        engine.save_local(cfg).expect("save");

        let ctx = RuntimeContext::bootstrap(&args)
            .await
            .expect("a node without XDP still serves");
        assert!(
            ctx.xdp_active,
            "the node still expects XDP, so it reports it as not enforcing"
        );
        assert!(matches!(ctx.bans, BanBackend::Memory(_)));
        assert!(!ctx.bans.enforced_at_l3());
        assert!(ctx.layout.xdp_unavailable_file().is_file());
    }

    #[cfg(unix)]
    #[test]
    fn the_xdp_note_and_the_templates_never_follow_a_link() {
        use std::os::unix::fs::symlink;
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path().join("base"));
        let victim = tmp.path().join("victim");
        let absent = tmp.path().join("absent");
        std::fs::write(&victim, "kept").expect("write");
        std::fs::create_dir_all(layout.templates_errors_dir()).expect("templates");
        symlink(&absent, layout.templates_errors_dir().join("403.html")).expect("link");
        layout.ensure_directories().expect("dirs");
        assert!(!absent.exists());

        symlink(&victim, layout.xdp_unavailable_file()).expect("link");
        let err = layout
            .verify_xdp_environment(std::path::Path::new("/none\nssh-ed25519 AAAA\n"))
            .expect_err("no such directory");
        note_xdp_unavailable(&layout, Some(&err.into()));
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "kept");
        let note = std::fs::read_to_string(layout.xdp_unavailable_file()).expect("read");
        assert_eq!(note.lines().count(), 1, "{note}");
    }

    fn no_xdp_args(tmp: &TempDir) -> CliArgs {
        CliArgs::try_parse_from([
            "ditchddos",
            "--no-xdp",
            "--base-dir",
            tmp.path().to_str().expect("utf8 path"),
        ])
        .expect("parse args")
    }

    #[tokio::test]
    async fn bootstrap_loads_ip_sets_from_the_base_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("dirs");
        std::fs::write(layout.ipsets_geoip_dir().join("PL.cidr"), "192.0.2.0/24\n")
            .expect("write set");

        let ctx = RuntimeContext::bootstrap(&no_xdp_args(&tmp))
            .await
            .expect("bootstrap succeeds");

        let ip = "192.0.2.1".parse().expect("ip");
        assert_eq!(ctx.ip_sets.load().lookup(ip).country(), Some("PL"));
    }

    #[tokio::test]
    async fn bootstrap_fails_rather_than_running_without_a_broken_ip_set() {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("dirs");
        std::fs::write(
            layout.ipsets_malicious_dir().join("spamhaus.cidr"),
            "<html>503</html>\n",
        )
        .expect("write set");

        let err = RuntimeContext::bootstrap(&no_xdp_args(&tmp))
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            BootstrapError::IpSet(IpSetError::NoValidEntries { .. })
        ));
    }
}
