use super::Panel;
use super::drops::DropSeries;
use crate::challenge::unix_now;
use crate::cluster::XdpNodeStatus;
use crate::config::{XdpLimitsConfig, XdpLimitsOverride};
use crate::server::admin::Refusal;
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LimitsUpdate {
    /// `None` hands the limits back to `ditchddos-xdp`.
    limits: Option<XdpLimitsConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NodeLimitsUpdate {
    /// This node's `node_id`, or a worker URL, as in the bans table.
    node: String,
    limits: Option<XdpLimitsOverride>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TrustedUpdate {
    trusted_networks: Vec<String>,
}

#[derive(Debug, Serialize)]
struct NodeXdp {
    node: String,
    local: bool,
    status: Option<XdpNodeStatus>,
    error: Option<String>,
}

impl Panel {
    async fn local_xdp_status(&self) -> Result<Option<XdpNodeStatus>, Refusal> {
        let Some(local) = &self.context.local else {
            return Ok(None);
        };
        let xdp = Arc::clone(&local.xdp);
        let status = tokio::task::spawn_blocking(move || xdp.status())
            .await
            .map_err(Refusal::internal)?;
        Ok(Some(XdpNodeStatus::new(
            &self.context.engine.load(),
            status,
        )))
    }

    pub(super) async fn xdp(&self) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.snapshot();
        let (local, workers) =
            tokio::join!(self.local_xdp_status(), self.context.manager.xdp_statuses());
        let local = local?.map(|status| NodeXdp {
            node: config.node_id.clone(),
            local: true,
            status: Some(status),
            error: None,
        });
        let nodes: Vec<NodeXdp> = local
            .into_iter()
            .chain(workers.into_iter().map(|reply| {
                let (status, error) = match reply.result {
                    Ok(status) => (Some(status), None),
                    Err(error) => (None, Some(error)),
                };
                NodeXdp {
                    node: reply.url,
                    local: false,
                    status,
                    error,
                }
            }))
            .collect();

        Ok(json!({
            "limits": config.xdp.limits,
            "defaults": XdpLimitsConfig::default(),
            "synproxy": config.xdp.synproxy,
            "quic": config.xdp.quic,
            "trusted_networks": config.xdp.trusted_networks,
            "trusted_effective": crate::bans::guard_exempt_networks(&config, &crate::bans::known_resolvers())
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            "nodes": nodes,
        }))
    }

    pub(super) async fn update_synproxy(
        &self,
        synproxy: crate::config::SynProxyConfig,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_config(move |config| {
            config.xdp.synproxy = synproxy;
            Ok(())
        })
        .await?;
        self.xdp().await
    }

    pub(super) async fn update_quic(
        &self,
        quic: crate::config::XdpQuicConfig,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_config(move |config| {
            config.xdp.quic = quic;
            Ok(())
        })
        .await?;
        self.xdp().await
    }

    pub(super) async fn update_trusted(
        &self,
        update: TrustedUpdate,
    ) -> Result<serde_json::Value, Refusal> {
        let trusted: Vec<String> = update
            .trusted_networks
            .iter()
            .map(|entry| entry.trim().to_owned())
            .filter(|entry| !entry.is_empty())
            .collect();
        crate::config_check::check_trusted_networks(&trusted).map_err(Refusal::unprocessable)?;
        self.edit_config(move |config| {
            config.xdp.trusted_networks = trusted;
            Ok(())
        })
        .await?;
        self.xdp().await
    }

    pub(super) async fn update_limits(
        &self,
        update: LimitsUpdate,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_config(move |config| {
            config.xdp.limits = update.limits;
            Ok(())
        })
        .await?;
        self.xdp().await
    }

    pub(super) async fn update_node_limits(
        &self,
        update: NodeLimitsUpdate,
    ) -> Result<serde_json::Value, Refusal> {
        let limits = update.limits.filter(|limits| !limits.is_empty());
        let is_local =
            self.context.local.is_some() && update.node == self.context.engine.load().node_id;
        if is_local {
            self.edit_config(move |config| {
                config.xdp.node_limits = limits;
                Ok(())
            })
            .await?;
        } else {
            match self
                .context
                .manager
                .set_node_limits(&update.node, limits.as_ref())
                .await
            {
                None => {
                    return Err(Refusal::not_found(format!("no node named {}", update.node)));
                }
                Some(Err(error)) => return Err(Refusal::new(StatusCode::BAD_GATEWAY, error)),
                Some(Ok(_)) => {}
            }
        }
        self.xdp().await
    }

    pub(super) fn drop_series(&self, hours: u32) -> DropSeries {
        self.drops.series(hours, unix_now())
    }
}
