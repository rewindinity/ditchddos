use anyhow::{Context, Result};
use clap::Parser;
use ditchddos_l7::{
    CliArgs, ClusterManager, L7Server, LocalNode, NodeRefresh, OperatingMode, PanelContext,
    PanelServer, RuntimeContext, WorkerApi, WorkerApiContext,
};
use std::sync::Arc;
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
    ditchddos_l7::server::raise_nofile_limit();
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

    let manager = runtime
        .mode
        .runs_panel()
        .then(|| ClusterManager::new(runtime.config_engine.clone(), runtime.layout.clone()));
    let cluster_sync = manager.as_ref().map(ClusterManager::spawn);

    #[cfg(unix)]
    spawn_reload_on_sighup(&runtime, manager.clone());

    if runtime.mode.runs_waf() {
        let server = L7Server::from_runtime(&runtime)
            .context("failed to initialize TLS certificates and L7 listener builder")?
            .bind_and_spawn()
            .await
            .context("failed to bind DitchDDoS L7 HTTP/HTTPS/HTTP3 listeners")?;

        let worker_api = if runtime.mode == OperatingMode::WafOnly {
            WorkerApi::start(WorkerApiContext::from_runtime(&runtime, &server))
                .await
                .context("failed to start the cluster API")?
        } else {
            None
        };
        let panel = match &manager {
            Some(manager) => {
                let local = LocalNode {
                    xdp: Arc::new(runtime.bans.clone()),
                    cache: server.response_cache().clone(),
                    refresh: NodeRefresh {
                        layout: runtime.layout.clone(),
                        certs: Arc::clone(server.cert_registry()),
                        acme: server.acme_manager().cloned(),
                        error_pages: runtime.error_pages.clone(),
                    },
                    xdp_active: runtime.xdp_active,
                };
                Some(start_panel(&runtime, manager.clone(), Some(local)).await?)
            }
            None => None,
        };

        wait_for_shutdown_signal().await;
        info!("Shutdown signal received; draining DitchDDoS L7 listeners");
        if let Some(panel) = panel {
            panel.shutdown().await;
        }
        if let Some(worker_api) = worker_api {
            worker_api.shutdown().await;
        }
        server.shutdown().await;
    } else {
        info!("Running in --panel-only mode; L7 WAF/Proxy listeners disabled");
        let panel = match &manager {
            Some(manager) => Some(start_panel(&runtime, manager.clone(), None).await?),
            None => None,
        };
        wait_for_shutdown_signal().await;
        if let Some(panel) = panel {
            panel.shutdown().await;
        }
    }

    if let Some(cluster_sync) = cluster_sync {
        cluster_sync.shutdown().await;
    }

    Ok(())
}

async fn start_panel(
    runtime: &RuntimeContext,
    manager: ClusterManager,
    local: Option<LocalNode>,
) -> Result<PanelServer> {
    PanelServer::start(PanelContext {
        engine: runtime.config_engine.clone(),
        layout: runtime.layout.clone(),
        ip_sets: runtime.ip_sets.clone(),
        manager,
        mode: runtime.mode,
        local,
    })
    .await
    .context("failed to start the management panel")
}

/// Stopgap reload trigger for `.cidr` files and custom error pages until the Panel/API exists. The
/// handler is installed before this returns because `SIGHUP` would otherwise terminate the process.
/// A panel also broadcasts what changed. Only `--panel-only` rereads `config.json`, because it serves
/// no traffic that a bad edit could break, and workers validate what they receive.
#[cfg(unix)]
fn spawn_reload_on_sighup(runtime: &RuntimeContext, manager: Option<ClusterManager>) {
    use tokio::signal::unix::{SignalKind, signal};
    use tracing::error;

    let mut sighup = match signal(SignalKind::hangup()) {
        Ok(sighup) => sighup,
        Err(err) => {
            error!(%err, "Failed to install SIGHUP handler; reloading by signal is unavailable");
            return;
        }
    };

    let ip_sets = runtime.ip_sets.clone();
    let error_pages = runtime.error_pages.clone();
    let config_engine = runtime.config_engine.clone();
    let rereads_config = runtime.mode == OperatingMode::PanelOnly;
    tokio::spawn(async move {
        while sighup.recv().await.is_some() {
            if rereads_config && let Err(err) = config_engine.reload().await {
                error!(%err, "Configuration reload failed; keeping the active configuration");
            }

            match ip_sets.reload().await {
                Ok(report) => info!(?report, "Reloaded IP sets on SIGHUP"),
                Err(err) => error!(%err, "IP set reload failed; keeping the active sets"),
            }

            let report = error_pages.reload(config_engine.snapshot()).await;
            info!(?report, "Reloaded custom error pages on SIGHUP");

            if let Some(manager) = &manager {
                manager.request_sync();
            }
        }
    });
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
