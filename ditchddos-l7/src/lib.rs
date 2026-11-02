//! DitchDDoS L7 WAF, Reverse Proxy, XDP Integration, and Control Plane.

pub mod challenge;
pub mod cli;
pub mod cluster;
pub mod config;
pub mod error_pages;
pub mod ipset;
pub mod layout;
pub mod optimization;
pub mod panel;
pub mod proxy;
pub mod server;
pub mod static_host;
pub mod telemetry;
pub mod tls;
pub mod uptime;
pub mod waf;
pub mod xdp;

use std::sync::Arc;
use thiserror::Error;
use tracing::{error, info, warn};

pub use challenge::{
    CLEARANCE_COOKIE, ClearanceKey, ClientBinding, TurnstileClient, VERIFY_CAPTCHA_PATH,
    VERIFY_POW_PATH,
};
pub use cli::{CliArgs, OperatingMode};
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
pub use optimization::{
    CacheKey, CacheVariant, CachedResponse, ResponseCache, X_CACHE, client_accepts_gzip,
    is_compressible_content_type,
};
pub use panel::{LocalNode, PanelContext, PanelError, PanelServer};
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
    BanPreset, BanRequest, BanSink, NoopBanSink, WafConfigError, WafDecision, WafEngine,
    WafRequest, WafRule, WafVerdict,
};
pub use xdp::{BanBackend, BanList, BanRecord, BanTable, CidrRule, XdpControl, XdpError, XdpMaps};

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
}

impl RuntimeContext {
    /// Initializes directory layout, loads lock-free configuration, and verifies eBPF maps when XDP is required.
    pub async fn bootstrap(args: &CliArgs) -> Result<Self, BootstrapError> {
        let mode = args.operating_mode();
        let xdp_active = args.requires_xdp();

        let layout = DirectoryLayout::with_config_path(args.base_dir(), args.config_path());
        layout.ensure_directories()?;

        let config_engine = ConfigEngine::load_or_init(layout.config_file()).await?;

        let bans = if xdp_active {
            let bpf_pin_dir = config_engine.load().xdp.bpf_pin_dir.clone();
            layout.verify_xdp_environment(&bpf_pin_dir)?;

            let maps = Arc::new(XdpMaps::open(&bpf_pin_dir)?);
            maps.apply_presets(&config_engine.load().xdp)?;
            spawn_preset_sync(config_engine.clone(), Arc::clone(&maps));

            let interfaces = maps.attached_interfaces();
            if interfaces.is_empty() {
                warn!(
                    bpf_pin_dir = %bpf_pin_dir.display(),
                    "The eBPF maps are pinned but the XDP program is not attached to any interface, so packets are not being filtered"
                );
            }
            info!(
                bpf_pin_dir = %bpf_pin_dir.display(),
                ?interfaces,
                "Opened the pinned eBPF maps"
            );
            BanBackend::Xdp(maps)
        } else {
            info!(
                ?mode,
                "Running without XDP requirement (--no-xdp or --panel-only)"
            );
            BanBackend::Memory(BanTable::default())
        };

        let ip_sets = IpSetManager::load_from_layout(&layout).await?;
        let error_pages = ErrorPages::new(layout.templates_errors_dir());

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
        })
    }
}

fn spawn_preset_sync(engine: ConfigEngine, maps: Arc<XdpMaps>) {
    let mut changes = engine.subscribe();
    tokio::spawn(async move {
        while changes.changed().await.is_ok() {
            if let Err(err) = maps.apply_presets(&engine.load().xdp) {
                error!(%err, "Failed to apply the XDP presets; the XDP program keeps the previous ones");
            }
        }
    });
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
    async fn bootstrap_fails_when_xdp_required_and_maps_missing() {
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

        let err = RuntimeContext::bootstrap(&args).await.unwrap_err();
        assert!(matches!(
            err,
            BootstrapError::Layout(LayoutError::MissingBpfPinDir { .. })
        ));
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
