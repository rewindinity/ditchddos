use super::Panel;
use super::activity::ActivityKind;
use super::api::json_body;
use super::secrets;
use crate::challenge::unix_now;
use crate::cluster::DefenseRequest;
use crate::config::{
    CarpetConfig, DefenseConfig, EscalationConfig, LinkConfig, SharedBansConfig, UpstreamConfig,
};
use crate::defense::DefenseAction;
use crate::defense::mitigation::Mitigation;
use crate::server::admin::{ApiResponse, Refusal, reply};
use http::{Method, Request};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DefenseCommand {
    /// A worker's URL, or nothing for the node the panel runs on.
    #[serde(default)]
    node: Option<String>,
    request: DefenseAction,
}

/// All of them, so that a section left out cannot reset the provider's settings unnoticed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DefenseSettings {
    link: LinkConfig,
    carpet: CarpetConfig,
    escalation: EscalationConfig,
    upstream: UpstreamConfig,
    shared_bans: SharedBansConfig,
}

impl Panel {
    pub(super) fn defense_view(&self) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.snapshot();
        let local = self
            .context
            .local
            .as_ref()
            .and_then(|local| local.watch.defense.as_ref());
        let mut nodes = Vec::new();
        if let Some(defense) = local {
            nodes.push(json!({
                "node": config.node_id, "url": null, "seen_at": unix_now(),
                "report": defense.report(),
            }));
        }
        for (url, (seen_at, node, report)) in self.notifier.defense_reports() {
            if config.cluster.worker_nodes.contains(&url) {
                nodes.push(json!({
                    "node": node, "url": url, "seen_at": seen_at, "report": report,
                }));
            }
        }
        Ok(json!({
            "now": unix_now(),
            "nodes": nodes,
            "settings": secrets::redacted_defense(&config.defense).map_err(Refusal::internal)?,
            "filters_here": local.is_some(),
        }))
    }

    async fn act_on_defense(&self, command: DefenseCommand) -> Result<Mitigation, Refusal> {
        let by = super::activity::acting_label().unwrap_or_else(|| "panel".to_owned());
        let what = match &command.request {
            DefenseAction::Start(_) => "Asked the provider to filter",
            DefenseAction::Approve { .. } => "Approved filtering at the provider for",
            DefenseAction::Withdraw { .. } => "Withdrew filtering at the provider for",
        };
        let (done, node) = match command.node {
            Some(url) => {
                let request = DefenseRequest {
                    action: command.request,
                    by,
                };
                let done = self
                    .context
                    .manager
                    .act_on_defense(&url, &request)
                    .await
                    .map_err(Refusal::unprocessable)?;
                (done, url)
            }
            None => {
                let defense = self
                    .context
                    .local
                    .as_ref()
                    .and_then(|local| local.watch.defense.clone())
                    .ok_or_else(|| Refusal::not_found("this node runs no attack response"))?;
                let done = tokio::task::spawn_blocking(move || defense.act(command.request, &by))
                    .await
                    .map_err(Refusal::internal)?
                    .map_err(Refusal::unprocessable)?;
                (done, self.context.engine.load().node_id.clone())
            }
        };
        self.activity.record(
            ActivityKind::UnderAttack,
            format!("{what} {} on {node}", done.target),
            Vec::new(),
        );
        Ok(done)
    }

    async fn save_defense(&self, next: DefenseSettings) -> Result<serde_json::Value, Refusal> {
        self.edit_config(move |config| {
            let mut upstream = next.upstream;
            secrets::restore_upstream(&mut upstream, &config.defense.upstream);
            config.defense = DefenseConfig {
                link: next.link,
                carpet: next.carpet,
                escalation: next.escalation,
                upstream,
                shared_bans: next.shared_bans,
            };
            Ok(())
        })
        .await?;
        self.context.manager.request_sync();
        self.defense_view()
    }

    pub(super) async fn defense_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["defense"]) => reply(self.defense_view()),
            (&Method::POST, ["defense", "upstream"]) => match json_body(req).await {
                Ok(command) => reply(self.act_on_defense(command).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["defense", "settings"]) => match json_body(req).await {
                Ok(settings) => reply(self.save_defense(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}
