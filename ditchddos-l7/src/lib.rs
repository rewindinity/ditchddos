//! DitchDDoS L7 WAF, Reverse Proxy, XDP Integration, and Control Plane.

pub mod cli;
pub mod config;
pub mod layout;
pub mod optimization;
pub mod proxy;
pub mod server;
pub mod static_host;
pub mod tls;

use thiserror::Error;
use tracing::info;

pub use cli::{CliArgs, OperatingMode};
pub use config::{ConfigEngine, ConfigError, DitchConfig};
pub use layout::{DirectoryLayout, LayoutError};
pub use optimization::{
    CacheKey, CacheVariant, CachedResponse, ResponseCache, X_CACHE, client_accepts_gzip,
    is_compressible_content_type,
};
pub use proxy::{
    ActiveWsGuard, ActiveWsTracker, BackendOrigin, BackendPool, BackendScheme, ProxyError,
    ReverseProxy, ReverseProxyBuilder, WebSocketFrameViolation, WsFrameInspector,
};
pub use server::{L7Server, L7ServerBuilder, ServerError};
pub use static_host::{StaticFileServer, StaticHostError, detect_mime_type};
pub use tls::{AcmeChallengeStore, AcmeError, AcmeManager, CertRegistry, Ja4Fingerprint, TlsError};

#[derive(Debug, Error)]
pub enum BootstrapError {
    #[error(transparent)]
    Layout(#[from] LayoutError),

    #[error(transparent)]
    Config(#[from] ConfigError),
}

#[derive(Debug, Clone)]
pub struct RuntimeContext {
    pub mode: OperatingMode,
    pub xdp_active: bool,
    pub layout: DirectoryLayout,
    pub config_engine: ConfigEngine,
}

impl RuntimeContext {
    /// Initializes directory layout, loads lock-free configuration, and verifies eBPF maps when XDP is required.
    pub async fn bootstrap(args: &CliArgs) -> Result<Self, BootstrapError> {
        let mode = args.operating_mode();
        let xdp_active = args.requires_xdp();

        let layout = DirectoryLayout::with_config_path(args.base_dir(), args.config_path());
        layout.ensure_directories()?;

        let config_engine = ConfigEngine::load_or_init(layout.config_file()).await?;

        if xdp_active {
            let bpf_pin_dir = config_engine.load().xdp.bpf_pin_dir.clone();
            layout.verify_xdp_environment(&bpf_pin_dir)?;
            info!(
                bpf_pin_dir = %bpf_pin_dir.display(),
                "Verified active XDP environment and pinned eBPF maps"
            );
        } else {
            info!(
                ?mode,
                "Running without XDP requirement (--no-xdp or --panel-only)"
            );
        }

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
        })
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
}
