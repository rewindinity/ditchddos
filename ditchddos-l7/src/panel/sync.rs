use super::Panel;
use crate::challenge::unix_now;
use crate::cluster::scopes::{self, SyncState};
use crate::config::SyncScope;
use crate::server::admin::Refusal;
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AcceptHeld {
    /// `None` takes every held scope.
    #[serde(default)]
    scopes: Option<Vec<SyncScope>>,
}

impl Panel {
    fn sync_file(&self) -> std::path::PathBuf {
        self.context.layout.cluster_sync_file()
    }

    async fn load_sync(&self) -> Result<SyncState, Refusal> {
        let path = self.sync_file();
        tokio::task::spawn_blocking(move || SyncState::load(&path))
            .await
            .map_err(Refusal::internal)
    }

    async fn save_sync(&self, state: SyncState) -> Result<(), Refusal> {
        let path = self.sync_file();
        tokio::task::spawn_blocking(move || state.save(&path))
            .await
            .map_err(Refusal::internal)?
            .map_err(Refusal::internal)
    }

    /// Where this node stands as the receiver of another edge's pushes.
    pub(super) async fn sync_view(&self) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.snapshot();
        let state = self.load_sync().await?;
        let accepted = scopes::accepted(&config);
        let changed = state.changed_locally(&config, &accepted, &config.cluster.local_paths);
        let current = serde_json::to_value(&*config).map_err(Refusal::internal)?;
        let held = match &state.held {
            Some(held) => {
                let incoming = serde_json::to_value(&held.config).map_err(Refusal::internal)?;
                let diff: Vec<serde_json::Value> = held
                    .scopes
                    .iter()
                    .map(|scope| {
                        json!({
                            "scope": scope,
                            "changes": scopes::diff(&current, &incoming, *scope),
                        })
                    })
                    .collect();
                Some(json!({
                    "received_unix": held.received_unix,
                    "source": held.source,
                    "scopes": held.scopes,
                    "diff": diff,
                }))
            }
            None => None,
        };
        let receiving = config.cluster.accept.is_some() && self.context.mode.runs_waf();
        let scope_rows: Vec<serde_json::Value> = SyncScope::ALL
            .into_iter()
            .map(|scope| {
                let state_name = if !accepted.contains(&scope) || !receiving {
                    "local"
                } else if state
                    .held
                    .as_ref()
                    .is_some_and(|held| held.scopes.contains(&scope))
                {
                    "held"
                } else if changed.contains(&scope) {
                    "changed_here"
                } else if state.applied.contains_key(&scope) {
                    "managed"
                } else {
                    "waiting"
                };
                json!({ "scope": scope, "state": state_name })
            })
            .collect();
        Ok(json!({
            "receiving": receiving,
            "source": state.source,
            "last_push_unix": (state.last_push_unix > 0).then_some(state.last_push_unix),
            "silent_secs": (state.last_push_unix > 0)
                .then(|| unix_now().saturating_sub(state.last_push_unix)),
            "promoted": state.promoted,
            "accept": config.cluster.accept,
            "local_paths": config.cluster.local_paths,
            "peer_scopes": config.cluster.peer_scopes,
            "scopes": scope_rows,
            "held": held,
            "origins": state.origins.len(),
        }))
    }

    /// The source is gone: this node edits its synced settings itself, runs ACME for its domains
    /// again, and holds every later push for review.
    pub(super) async fn promote(&self, promoted: bool) -> Result<serde_json::Value, Refusal> {
        let mut state = self.load_sync().await?;
        if state.promoted == promoted {
            return self.sync_view().await;
        }
        state.promoted = promoted;
        let config = self.context.engine.snapshot();
        scopes::set_certificate_handover(scopes::handover_domains(
            &state,
            &scopes::accepted(&config),
        ));
        self.save_sync(state).await?;
        self.activity.record(
            super::activity::ActivityKind::Config,
            if promoted {
                "Promoted this node over its sync source"
            } else {
                "Gave this node back to its sync source"
            },
            Vec::new(),
        );
        self.sync_view().await
    }

    /// Applies the held scopes of a push the operator reviewed.
    pub(super) async fn accept_held(
        &self,
        accept: AcceptHeld,
    ) -> Result<serde_json::Value, Refusal> {
        let _serialized = self.config_edits.lock().await;
        let mut state = self.load_sync().await?;
        let Some(held) = state.held.take() else {
            return Err(Refusal::not_found("no push waits for a review"));
        };
        let wanted: BTreeSet<SyncScope> = match accept.scopes {
            Some(list) => list.into_iter().collect(),
            None => held.scopes.iter().copied().collect(),
        };
        let taking: BTreeSet<SyncScope> = held
            .scopes
            .iter()
            .copied()
            .filter(|scope| wanted.contains(scope))
            .collect();
        if taking.is_empty() {
            return Err(Refusal::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "none of these scopes is held",
            ));
        }
        let edit = self.context.engine.edit().await;
        let before = edit.current();
        let merged = scopes::apply(
            &before,
            &held.config,
            &taking,
            &held.domain_scopes,
            &mut state,
            &held.source,
        )
        .map_err(Refusal::unprocessable)?;
        let rest: Vec<SyncScope> = held
            .scopes
            .iter()
            .copied()
            .filter(|scope| !taking.contains(scope))
            .collect();
        if !rest.is_empty() {
            state.held = Some(scopes::HeldPush {
                scopes: rest,
                ..held
            });
        }
        self.activity.record_config(
            &before,
            &merged,
            Some(format!(
                "Took {} from the sync source",
                scopes::join_scopes(&taking)
            )),
        );
        let applied = edit.save(merged).await.map_err(Refusal::internal)?;
        drop(edit);
        if let Some(local) = &self.context.local {
            local.refresh.refresh(Arc::clone(&applied)).await;
        }
        self.save_sync(state).await?;
        self.sync_view().await
    }

    pub(super) async fn discard_held(&self) -> Result<serde_json::Value, Refusal> {
        let mut state = self.load_sync().await?;
        if state.held.take().is_none() {
            return Err(Refusal::not_found("no push waits for a review"));
        }
        self.save_sync(state).await?;
        self.sync_view().await
    }

    /// What `node` would receive from this one in each offered scope, secrets redacted.
    pub(super) fn sync_preview(&self, node: &str) -> Result<serde_json::Value, Refusal> {
        let preview = self.context.manager.preview(node).ok_or_else(|| {
            Refusal::not_found(format!("{node} takes the whole configuration, not scopes"))
        })?;
        let status = self
            .context
            .manager
            .statuses()
            .into_iter()
            .find(|status| status.url == node);
        Ok(json!({
            "node": node,
            "scopes": preview,
            "status": status.map(|status| status.scopes),
        }))
    }

    /// Refuses an edit of what this node takes from its sync source, unless it was promoted.
    pub(super) fn check_managed(
        &self,
        before: &crate::config::DitchConfig,
        next: &crate::config::DitchConfig,
    ) -> Result<(), Refusal> {
        if before.cluster.accept.is_none() {
            return Ok(());
        }
        let state = SyncState::load(&self.sync_file());
        match scopes::managed_change(before, next, &state) {
            Some(scope) => Err(Refusal::new(
                StatusCode::CONFLICT,
                format!(
                    "the {scope} settings are managed by {}; promote this node to edit them here",
                    state.source.as_deref().unwrap_or("another node")
                ),
            )),
            None => Ok(()),
        }
    }
}
