use super::Panel;
use super::api::{hours_param, json_body};
use super::drops::DropSeries;
use super::tokens::TokenGrant;
use crate::challenge::unix_now;
use crate::cluster::XdpNodeStatus;
use crate::config::{XdpLimitsConfig, XdpLimitsOverride};
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, reply};
use http::StatusCode;
use http::{Method, Request};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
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
    pub(super) async fn local_xdp_status(&self) -> Result<Option<XdpNodeStatus>, Refusal> {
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FirewallUpdate {
    /// `None` hands the firewall back to `ditchddos-xdp firewall`.
    firewall: Option<crate::config::FirewallConfig>,
    /// Saves an SSH port that nothing on this node listens on.
    #[serde(default)]
    confirm_no_listener: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProtocolsUpdate {
    protocols: Option<crate::config::ProtocolsConfig>,
}

/// A stricter firewall change that comes back out unless confirmed in time.
#[derive(Debug, Clone)]
pub(super) struct PendingFirewall {
    /// The last confirmed firewall, which a timeout restores.
    previous: Option<crate::config::FirewallConfig>,
    deadline: tokio::time::Instant,
    deadline_unix: u64,
}

#[derive(Debug, Default)]
pub(super) struct FirewallConfirmation {
    pending: std::sync::Mutex<Option<PendingFirewall>>,
}

impl FirewallConfirmation {
    fn snapshot(&self) -> Option<PendingFirewall> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn replace(&self, next: Option<PendingFirewall>) -> Option<PendingFirewall> {
        std::mem::replace(
            &mut *self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            next,
        )
    }

    /// The pending change once its deadline has passed, taken out.
    fn take_expired(&self, now: tokio::time::Instant) -> Option<PendingFirewall> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pending
            .as_ref()
            .is_some_and(|change| change.deadline <= now)
        {
            pending.take()
        } else {
            None
        }
    }
}

pub(super) fn panel_port(config: &crate::config::DitchConfig) -> Option<u16> {
    config
        .listeners
        .panel_bind
        .parse::<std::net::SocketAddr>()
        .ok()
        .map(|address| address.port())
}

impl Panel {
    pub(super) async fn firewall_view(&self) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.snapshot();
        let open = crate::xdp::always_open(&config, self.context.mode);
        let local = self.local_xdp_status().await?;
        let pending = self.firewall_confirmation.snapshot().map(|change| {
            json!({
                "deadline": change.deadline_unix,
                "seconds_left": change.deadline_unix.saturating_sub(unix_now()),
            })
        });
        Ok(json!({
            "firewall": config.xdp.firewall,
            "protocols": config.xdp.protocols,
            "defaults": crate::config::FirewallConfig::default(),
            "protocol_defaults": crate::config::ProtocolsConfig::default(),
            "always_open": { "tcp": open.tcp, "udp": open.udp },
            "pending": pending,
            "status": local.and_then(|node| node.status.firewall),
        }))
    }

    pub(super) async fn update_firewall(
        &self,
        update: FirewallUpdate,
        client: std::net::IpAddr,
    ) -> Result<serde_json::Value, Refusal> {
        let before = self.context.engine.snapshot();
        let previous = before.xdp.firewall.clone();
        let next = update.firewall;
        if let Some(firewall) = &next {
            if let Some(port) = firewall.ssh_port
                && firewall.mode != crate::config::FirewallMode::NoBlock
                && self.context.local.is_some()
                && !update.confirm_no_listener
                && !crate::xdp::tcp_listening(port)
            {
                return Err(Refusal::new(
                    StatusCode::CONFLICT,
                    format!(
                        "nothing on this node listens on TCP port {port}; confirm that it is the SSH port to save it anyway"
                    ),
                ));
            }
            if let Some(port) = panel_port(&before)
                && !crate::xdp::session_survives(&before, self.context.mode, firewall, client, port)
            {
                return Err(Refusal::new(
                    StatusCode::CONFLICT,
                    format!(
                        "this change would cut your address {client} off from the panel port {port}"
                    ),
                ));
            }
        }
        let stricter = next
            .as_ref()
            .is_some_and(|firewall| previous.clone().unwrap_or_default().is_stricter(firewall));
        let confirm_secs = next.as_ref().map_or(0, |firewall| firewall.confirm_secs);
        self.edit_config(move |config| {
            config.xdp.firewall = next;
            Ok(())
        })
        .await?;
        if stricter {
            let earlier = self.firewall_confirmation.snapshot();
            self.firewall_confirmation.replace(Some(PendingFirewall {
                previous: earlier.map_or(previous, |change| change.previous),
                deadline: tokio::time::Instant::now()
                    + std::time::Duration::from_secs(confirm_secs),
                deadline_unix: unix_now() + confirm_secs,
            }));
        }
        self.firewall_view().await
    }

    pub(super) async fn confirm_firewall(&self) -> Result<serde_json::Value, Refusal> {
        if self.firewall_confirmation.replace(None).is_none() {
            return Err(Refusal::not_found(
                "no firewall change waits for a confirmation",
            ));
        }
        self.activity.record(
            super::activity::ActivityKind::Config,
            "Confirmed the firewall change",
            Vec::new(),
        );
        self.firewall_view().await
    }

    pub(super) async fn update_protocols(
        &self,
        update: ProtocolsUpdate,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_config(move |config| {
            config.xdp.protocols = update.protocols;
            Ok(())
        })
        .await?;
        self.firewall_view().await
    }

    /// Restores the firewall from before a change nobody confirmed.
    pub(super) async fn revert_unconfirmed_firewall(&self) {
        let Some(change) = self
            .firewall_confirmation
            .take_expired(tokio::time::Instant::now())
        else {
            return;
        };
        let previous = change.previous;
        let result = self
            .edit_config_noted(
                Some("Restored the firewall after an unconfirmed change".to_string()),
                move |config| {
                    config.xdp.firewall = previous;
                    Ok(())
                },
            )
            .await;
        match result {
            Ok(_) => tracing::warn!("A firewall change was not confirmed in time and was undone"),
            Err(Refusal(_, error)) => {
                tracing::error!(%error, "Could not undo an unconfirmed firewall change");
            }
        }
    }
}

pub(super) fn spawn_firewall_watch(
    panel: Arc<Panel>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    crate::supervise::spawn_critical("firewall confirmation watch", async move {
        loop {
            tokio::select! {
                () = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                _ = shutdown.changed() => return,
            }
            panel.revert_unconfirmed_firewall().await;
        }
    })
}

impl Panel {
    pub(super) fn captures(&self) -> crate::xdp::capture::Captures {
        crate::xdp::capture::Captures::new(
            self.context
                .local
                .as_ref()
                .and_then(|local| local.maps.clone()),
            &self.context.layout,
            Some(self.context.engine.clone()),
        )
    }

    pub(super) async fn capture_view(&self) -> Result<serde_json::Value, Refusal> {
        let captures = self.captures();
        tokio::task::spawn_blocking(move || view_of(&captures))
            .await
            .map_err(Refusal::internal)
    }

    pub(super) async fn start_capture(
        &self,
        request: crate::xdp::capture::CaptureRequest,
    ) -> Result<serde_json::Value, Refusal> {
        let captures = self.captures();
        captures
            .start(request, "manual")
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))?;
        self.activity.record(
            super::activity::ActivityKind::Config,
            "Started a packet capture",
            Vec::new(),
        );
        self.capture_view().await
    }

    pub(super) async fn capture_file(&self, name: &str) -> Result<Vec<u8>, Refusal> {
        let path = self
            .captures()
            .path(name)
            .ok_or_else(|| Refusal::not_found("no such capture"))?;
        tokio::fs::read(path).await.map_err(Refusal::internal)
    }

    pub(super) async fn delete_capture(&self, name: &str) -> Result<serde_json::Value, Refusal> {
        let (captures, target) = (self.captures(), name.to_owned());
        let deleted = tokio::task::spawn_blocking(move || captures.delete(&target))
            .await
            .map_err(Refusal::internal)?;
        if !deleted {
            return Err(Refusal::not_found(
                "no such capture, or it is still running",
            ));
        }
        self.capture_view().await
    }
}

impl Panel {
    pub(super) async fn xdp_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["xdp"]) => reply(self.xdp().await),
            (&Method::GET, ["xdp", "shield"]) => reply(self.shield_view().await),
            (&Method::PUT, ["xdp", "shield"]) => match json_body(req).await {
                Ok(update) => reply(self.update_shield(update, peer.ip().to_canonical()).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["xdp", "signatures", id, "drop"]) => {
                reply(self.change_l3_signature(id, Some(true)).await)
            }
            (&Method::POST, ["xdp", "signatures", id, "observe"]) => {
                reply(self.change_l3_signature(id, Some(false)).await)
            }
            (&Method::DELETE, ["xdp", "signatures", id]) => {
                reply(self.change_l3_signature(id, None).await)
            }
            (&Method::PUT, ["xdp", "limits"]) => match json_body(req).await {
                Ok(update) => reply(self.update_limits(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["xdp", "node-limits"]) => match json_body(req).await {
                Ok(update) => reply(self.update_node_limits(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["xdp", "synproxy"]) => match json_body(req).await {
                Ok(synproxy) => reply(self.update_synproxy(synproxy).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["xdp", "quic"]) => match json_body(req).await {
                Ok(quic) => reply(self.update_quic(quic).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["xdp", "trusted"]) => match json_body(req).await {
                Ok(update) => reply(self.update_trusted(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["xdp", "drops"]) => reply(Ok(self.drop_series(hours_param(req.uri())))),
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}

fn view_of(captures: &crate::xdp::capture::Captures) -> serde_json::Value {
    json!({
        "available": captures.available(),
        "running": captures.running(),
        "files": captures.list(),
        "defaults": crate::xdp::capture::CaptureRequest::default(),
        "presets": super::super::xdp::DROP_SLOTS.iter().map(|(_, name)| *name).collect::<Vec<_>>(),
    })
}
