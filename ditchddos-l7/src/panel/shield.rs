//! Protected targets, service filters, TCP state, packet signatures and observe mode.

use super::Panel;
use crate::config::{
    L3SignatureConfig, OBSERVABLE_PRESETS, ServiceKind, ServicesConfig, TARGET_PRESETS,
    TargetProfile, TcpStateConfig,
};
use crate::server::admin::Refusal;
use hyper::StatusCode;
use serde::{Deserialize, Deserializer};
use serde_json::json;
use std::net::IpAddr;

/// A field left out is `None`, and `null` is `Some(None)`.
#[allow(clippy::option_option)]
fn given<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Sections left out stay as they are; `null` hands one back to `ditchddos-xdp`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::option_option)]
pub(super) struct ShieldUpdate {
    observe: Option<Vec<String>>,
    #[serde(deserialize_with = "given")]
    targets: Option<Option<Vec<TargetProfile>>>,
    #[serde(deserialize_with = "given")]
    tcp_state: Option<Option<TcpStateConfig>>,
    #[serde(deserialize_with = "given")]
    services: Option<Option<ServicesConfig>>,
    #[serde(deserialize_with = "given")]
    signatures: Option<Option<L3SignatureConfig>>,
}

impl Panel {
    pub(super) async fn shield_view(&self) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.snapshot();
        let local = self.local_xdp_status().await?;
        let service_defaults: serde_json::Map<String, serde_json::Value> = ServiceKind::ALL
            .into_iter()
            .map(|kind| {
                (
                    kind.name().to_string(),
                    json!({
                        "tcp": kind.tcp(),
                        "udp": kind.udp(),
                        "rates": kind.default_rates(!kind.udp()),
                    }),
                )
            })
            .collect();
        Ok(json!({
            "observe": config.xdp.observe,
            "targets": config.xdp.targets,
            "tcp_state": config.xdp.tcp_state,
            "services": config.xdp.services,
            "signatures": config.xdp.signatures,
            "defaults": {
                "tcp_state": TcpStateConfig::default(),
                "signatures": L3SignatureConfig::default(),
                "limits": config.xdp.effective_limits().unwrap_or_default(),
                "services": service_defaults,
                "fivem_tcp": ServiceKind::Fivem.default_rates(true),
            },
            "observable_presets": OBSERVABLE_PRESETS,
            "target_presets": TARGET_PRESETS,
            "status": local.and_then(|node| node.status.shield),
        }))
    }

    pub(super) async fn update_shield(
        &self,
        update: ShieldUpdate,
        client: IpAddr,
    ) -> Result<serde_json::Value, Refusal> {
        if let (Some(Some(targets)), Some(local)) = (&update.targets, &self.context.local)
            && local.maps.is_some()
        {
            let config = self.context.engine.snapshot();
            let mut ports: Vec<u16> = config
                .xdp
                .firewall
                .iter()
                .filter_map(|f| f.ssh_port)
                .collect();
            ports.extend(super::xdp::panel_port(&config));
            let targets = targets.clone();
            let sets = self.context.ip_sets.snapshot();
            let cut_off = tokio::task::spawn_blocking(move || {
                crate::xdp::target_that_refuses(&targets, &sets, client, &ports)
            })
            .await
            .map_err(Refusal::internal)?;
            if let Some(name) = cut_off {
                return Err(Refusal::new(
                    StatusCode::CONFLICT,
                    format!(
                        "the target `{name}` covers this node, and its lists would cut your address {client} off from the panel or SSH"
                    ),
                ));
            }
        }
        self.edit_config(move |config| {
            let xdp = &mut config.xdp;
            if let Some(observe) = update.observe {
                xdp.observe = observe;
            }
            if let Some(targets) = update.targets {
                xdp.targets = targets;
            }
            if let Some(state) = update.tcp_state {
                xdp.tcp_state = state;
            }
            if let Some(services) = update.services {
                xdp.services = services;
            }
            if let Some(signatures) = update.signatures {
                xdp.signatures = signatures;
            }
            Ok(())
        })
        .await?;
        self.shield_view().await
    }

    /// `None` removes the signature; otherwise it drops or only observes.
    pub(super) async fn change_l3_signature(
        &self,
        id: &str,
        enforce: Option<bool>,
    ) -> Result<serde_json::Value, Refusal> {
        let Some(maps) = self
            .context
            .local
            .as_ref()
            .and_then(|local| local.maps.clone())
        else {
            return Err(Refusal::not_found("this node runs no XDP"));
        };
        let wanted = id.to_owned();
        let changed = tokio::task::spawn_blocking(move || match enforce {
            Some(enforce) => maps.set_signature(&wanted, enforce),
            None => maps.remove_signature(&wanted),
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::internal)?;
        if !changed {
            return Err(Refusal::not_found("no such signature"));
        }
        self.activity.record(
            super::activity::ActivityKind::Config,
            format!("Changed packet signature {id}"),
            Vec::new(),
        );
        self.shield_view().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_section_left_out_differs_from_one_handed_back() {
        let update: ShieldUpdate =
            serde_json::from_str(r#"{"targets": null, "tcp_state": {"mode": "observe"}}"#)
                .expect("update");
        assert_eq!(update.targets, Some(None));
        assert!(update.tcp_state.is_some_and(|state| state.is_some()));
        assert!(update.services.is_none() && update.observe.is_none());
    }
}
