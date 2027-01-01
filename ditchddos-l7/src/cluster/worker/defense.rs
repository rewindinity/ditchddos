use super::{ApiState, MAX_CONFIG_BYTES};
use crate::challenge::unix_now;
use crate::config::SyncScope;
use crate::defense::mitigation::Mitigation;
use crate::defense::shared_bans::{Accepted, Outgoing, SharedBan};
use crate::defense::{Defense, DefenseAction};
use crate::server::admin::{Refusal, read_body};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};

/// An operator's action, with who took it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefenseRequest {
    #[serde(flatten)]
    pub action: DefenseAction,
    pub by: String,
}

impl ApiState {
    fn defense(&self) -> Result<&Defense, Refusal> {
        self.context
            .watch
            .defense
            .as_ref()
            .ok_or_else(|| Refusal::not_found("this node runs no attack response"))
    }

    pub(super) async fn act_on_defense(&self, body: Incoming) -> Result<Mitigation, Refusal> {
        let bytes = read_body(body, MAX_CONFIG_BYTES).await?;
        let request: DefenseRequest =
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        let defense = self.defense()?.clone();
        tokio::task::spawn_blocking(move || defense.act(request.action, &request.by))
            .await
            .map_err(Refusal::internal)?
            .map_err(Refusal::unprocessable)
    }

    pub(super) fn shared_bans(&self, epoch: &str, after: &str) -> Result<Outgoing, Refusal> {
        Ok(self.defense()?.shared_bans().outgoing(
            epoch.parse().unwrap_or_default(),
            after.parse().unwrap_or_default(),
            unix_now(),
        ))
    }

    pub(super) async fn accept_shared_bans(&self, body: Incoming) -> Result<Accepted, Refusal> {
        let bytes = read_body(body, MAX_CONFIG_BYTES).await?;
        let bans: Vec<SharedBan> = serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        let accepts = self.context.engine.load().cluster.accept.clone();
        if accepts.is_some_and(|scopes| !scopes.contains(&SyncScope::Bans)) {
            return Err(Refusal::unprocessable("this node takes no bans"));
        }
        let shared = self.defense()?.shared_bans().clone();
        let Some(backend) = self.context.watch.bans.clone() else {
            return Err(Refusal::not_found("this node bans nothing"));
        };
        tokio::task::spawn_blocking(move || shared.accept(&bans, &backend, unix_now()))
            .await
            .map_err(Refusal::internal)
    }
}
