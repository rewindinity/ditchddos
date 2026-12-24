use super::Panel;
use super::activity::ActivityKind;
use super::api::json_body;
use super::tokens::TokenGrant;
use crate::challenge::unix_now;
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, reply};
use crate::under_attack::{ALL_DOMAINS, Scope, Switch, settings_for};
use http::{Method, Request};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

/// A month: past that, `null` (until turned off) says what is meant.
const MAX_FOR_SECS: u64 = 30 * 86_400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UnderAttackSettings {
    settings: crate::config::UnderAttackConfig,
    xdp: crate::config::XdpUnderAttackConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UnderAttackSwitch {
    mode: Switch,
    /// Counted from now. Left out, the setting lasts until it is changed.
    #[serde(default)]
    for_secs: Option<u64>,
}

impl Panel {
    pub(super) fn under_attack_view(&self) -> serde_json::Value {
        let config = self.context.engine.snapshot();
        let now = unix_now();
        // This node's own state is `active`, current to the request; the notifier's lags a poll.
        let mut active_on = self.notifier.under_attack_nodes();
        for nodes in active_on.values_mut() {
            nodes.retain(|node| *node != config.node_id);
        }
        let domains: Vec<serde_json::Value> = self
            .under_attack
            .status(&config, now)
            .into_iter()
            .zip(&config.domains)
            .map(|(status, domain)| {
                let settings = settings_for(&config, domain);
                json!({
                    "active_on": active_on.remove(&status.domain).unwrap_or_default(),
                    "domain": status.domain,
                    "active": status.active,
                    "auto_suppressed": status.auto_suppressed,
                    "auto": settings.auto,
                    "auto_on_l3": settings.auto_on_l3,
                    "cluster_wide": settings.cluster_wide,
                    "challenge": settings.challenge,
                })
            })
            .collect();
        let global = self
            .under_attack
            .entries(Scope::Shared)
            .into_iter()
            .find(|entry| entry.domain == ALL_DOMAINS && entry.is_live(now));
        json!({
            "now": now,
            "domains": domains,
            "global": global,
            "settings": config.under_attack,
            "xdp": config.xdp.under_attack,
            "history": self.notifier.under_attack_history(),
        })
    }

    /// `name` is a configured domain, or `None` for every domain at once.
    pub(super) async fn switch_under_attack(
        &self,
        name: Option<&str>,
        switch: UnderAttackSwitch,
        grant: Option<&TokenGrant>,
    ) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.snapshot();
        let domain = match name {
            Some(name) => config
                .domains
                .iter()
                .find(|domain| domain.domain.eq_ignore_ascii_case(name))
                .map(|domain| domain.domain.clone())
                .ok_or_else(|| Refusal::not_found("no such domain"))?,
            None => ALL_DOMAINS.to_string(),
        };
        if switch
            .for_secs
            .is_some_and(|secs| secs == 0 || secs > MAX_FOR_SECS)
        {
            return Err(Refusal::unprocessable(format!(
                "for_secs is between 1 and {MAX_FOR_SECS}, or left out for until changed"
            )));
        }

        let under_attack = self.under_attack.clone();
        let applied = std::sync::Arc::clone(&config);
        let target = domain.clone();
        let for_secs = switch.for_secs.filter(|_| switch.mode != Switch::Auto);
        let by = super::activity::acting_label().unwrap_or_else(|| "panel".to_owned());
        tokio::task::spawn_blocking(move || {
            let now = unix_now();
            under_attack.set_manual(
                Scope::Shared,
                &target,
                switch.mode,
                for_secs,
                Some(by),
                now,
            )?;
            under_attack.refresh(&applied, now);
            Ok::<_, crate::under_attack::UnderAttackError>(())
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::unprocessable)?;
        self.context.manager.request_sync();

        let whom = if domain == ALL_DOMAINS {
            "every domain".to_string()
        } else {
            domain.clone()
        };
        let how = match (switch.mode, for_secs) {
            (Switch::On, Some(secs)) => format!("on for {}", duration_words(secs)),
            (Switch::On, None) => "on until turned off".to_string(),
            (Switch::Off, Some(secs)) => {
                format!(
                    "off, holding automatic activation back for {}",
                    duration_words(secs)
                )
            }
            (Switch::Off, None) => "off until changed".to_string(),
            (Switch::Auto, _) => "back to automatic".to_string(),
        };
        self.activity.record(
            ActivityKind::UnderAttack,
            format!("Under Attack mode for {whom}: {how}"),
            Vec::new(),
        );
        let mut view = self.under_attack_view();
        if grant.is_some_and(TokenGrant::is_limited) {
            view = only_domain(&view, &domain);
        }
        Ok(view)
    }

    pub(super) async fn save_under_attack_settings(
        &self,
        update: UnderAttackSettings,
    ) -> Result<serde_json::Value, Refusal> {
        let applied = self
            .edit_config(move |config| {
                config.under_attack = update.settings;
                config.xdp.under_attack = update.xdp;
                Ok(())
            })
            .await?;
        self.under_attack.refresh(&applied, unix_now());
        self.context.manager.request_sync();
        Ok(self.under_attack_view())
    }
}

/// For a caller limited to some domains, whom `GET /api/under-attack` refuses.
fn only_domain(view: &serde_json::Value, name: &str) -> serde_json::Value {
    let rows: Vec<serde_json::Value> = view["domains"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| {
            row["domain"]
                .as_str()
                .is_some_and(|domain| domain.eq_ignore_ascii_case(name))
        })
        .cloned()
        .map(|mut row| {
            // The names of the cluster's other nodes.
            if let Some(row) = row.as_object_mut() {
                row.remove("active_on");
            }
            row
        })
        .collect();
    json!({ "now": view["now"], "domains": rows })
}

fn duration_words(secs: u64) -> String {
    match secs {
        s if s % 3600 == 0 => format!("{} h", s / 3600),
        s if s % 60 == 0 => format!("{} min", s / 60),
        s => format!("{s} s"),
    }
}

impl Panel {
    pub(super) async fn under_attack_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["under-attack"]) => reply(Ok::<_, Refusal>(self.under_attack_view())),
            (&Method::POST, ["under-attack"]) => match json_body(req).await {
                Ok(switch) => reply(self.switch_under_attack(None, switch, grant).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["under-attack", "settings"]) => match json_body(req).await {
                Ok(settings) => reply(self.save_under_attack_settings(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}
