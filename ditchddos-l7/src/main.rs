use anyhow::{Context, Result};
use clap::Parser;
use ditchddos_l7::{CliArgs, L7Server, RuntimeContext};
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
    drop(cfg);

    if runtime.mode.runs_waf() {
        let server = L7Server::from_runtime(&runtime)
            .context("failed to initialize TLS certificates and L7 listener builder")?
            .bind_and_spawn()
            .await
            .context("failed to bind DitchDDoS L7 HTTP/HTTPS/HTTP3 listeners")?;

        wait_for_shutdown_signal().await;
        info!("Shutdown signal received; draining DitchDDoS L7 listeners");
        server.shutdown().await;
    } else {
        info!("Running in --panel-only mode; L7 WAF/Proxy listeners disabled");
    }

    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
