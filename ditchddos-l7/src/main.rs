use anyhow::{Context, Result};
use clap::Parser;
use ditchddos_l7::{CliArgs, RuntimeContext};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = CliArgs::parse();
    let runtime = RuntimeContext::bootstrap(&args)
        .await
        .context("failed to bootstrap DitchDDoS runtime")?;

    let cfg = runtime.config_engine.load();
    info!(
        node_id = %cfg.node_id,
        mode = ?runtime.mode,
        xdp_active = runtime.xdp_active,
        domains_configured = cfg.domains.len(),
        "DitchDDoS initialized and ready"
    );

    Ok(())
}
