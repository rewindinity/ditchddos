use super::{ApiState, DEFAULT_BAN_LIMIT, MAX_BAN_LIMIT, MAX_CONFIG_BYTES};
use crate::cluster::wire::{FlushReply, UnbanReply, XdpDrops, XdpNodeStatus};
use crate::config::XdpLimitsOverride;
use crate::config_check::validate_config;
use crate::server::admin::{Refusal, read_body};
use crate::waf::BanPreset;
use crate::xdp::{BanList, named_drops};
use hyper::body::Incoming;
use std::net::IpAddr;
use std::sync::Arc;
use tracing::info;

impl ApiState {
    pub(super) async fn bans(&self, query: Option<&str>) -> Result<BanList, Refusal> {
        let limit = query
            .and_then(|query| query.strip_prefix("limit="))
            .and_then(|limit| limit.parse::<usize>().ok())
            .unwrap_or(DEFAULT_BAN_LIMIT)
            .min(MAX_BAN_LIMIT);
        let xdp = Arc::clone(&self.context.xdp);
        tokio::task::spawn_blocking(move || xdp.bans(limit))
            .await
            .map_err(Refusal::internal)
    }

    pub(super) async fn xdp_status(&self) -> Result<XdpNodeStatus, Refusal> {
        let xdp = Arc::clone(&self.context.xdp);
        let status = tokio::task::spawn_blocking(move || xdp.status())
            .await
            .map_err(Refusal::internal)?;
        Ok(XdpNodeStatus::new(&self.context.engine.load(), status))
    }

    pub(super) async fn xdp_drops(&self) -> Result<XdpDrops, Refusal> {
        let xdp = Arc::clone(&self.context.xdp);
        let dropped = tokio::task::spawn_blocking(move || xdp.drops())
            .await
            .map_err(Refusal::internal)?;
        Ok(XdpDrops {
            dropped: dropped.as_deref().map(named_drops),
        })
    }

    /// A node setting, so the config push that follows keeps it.
    pub(super) async fn put_node_limits(&self, body: Incoming) -> Result<XdpNodeStatus, Refusal> {
        let bytes = read_body(body, MAX_CONFIG_BYTES).await?;
        let limits: Option<XdpLimitsOverride> =
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;

        let _serialized = self.mutations.lock().await;
        let edit = self.context.engine.edit().await;
        let mut next = (*edit.current()).clone();
        next.xdp.node_limits = limits.filter(|limits| !limits.is_empty());
        validate_config(&next).map_err(Refusal::unprocessable)?;
        edit.save(next).await.map_err(Refusal::internal)?;
        drop(edit);
        drop(_serialized);

        info!("Applied the XDP limits the panel set for this node");
        self.xdp_status().await
    }

    pub(super) fn unban(&self, ip: &str) -> Result<UnbanReply, Refusal> {
        let ip: IpAddr = ip
            .parse()
            .map_err(|_| Refusal::bad_request("invalid IP address"))?;
        if let Some(defense) = &self.context.watch.defense {
            defense
                .shared_bans()
                .unbanned(ip, crate::challenge::unix_now());
        }
        Ok(UnbanReply {
            removed: self.context.xdp.unban(ip.to_canonical()),
        })
    }

    pub(super) fn flush_preset(&self, preset: &str) -> Result<FlushReply, Refusal> {
        let preset: BanPreset = serde_json::from_value(preset.into())
            .map_err(|_| Refusal::not_found("unknown preset"))?;
        Ok(FlushReply {
            removed: self.context.xdp.flush_preset(preset),
        })
    }
}
