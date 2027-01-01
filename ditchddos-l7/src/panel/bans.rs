use super::Panel;
use super::activity::{ActivityKind, Change};
use super::api::{json_body, outcomes, query_param};
use super::tokens::TokenGrant;
use crate::bans::{
    BanScope, BanTarget, EditError, MAX_NOTE_CHARS, ManualBan, ProtectedNetworks, is_too_broad,
    local_addresses,
};
use crate::challenge::unix_now;
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, reply};
use crate::waf::BanPreset;
use crate::xdp::BanList;
use http::StatusCode;
use http::{Method, Request, Uri};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewBan {
    target: String,
    /// `None` or `0` is permanent.
    #[serde(default)]
    duration_secs: Option<u64>,
    #[serde(default)]
    note: String,
    #[serde(default)]
    scope: BanScope,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BanChange {
    /// Counted from now. `0` makes the ban permanent.
    #[serde(default)]
    duration_secs: Option<u64>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    scope: Option<BanScope>,
}

#[derive(Serialize)]
pub(super) struct BanView {
    #[serde(flatten)]
    ban: ManualBan,
    remaining_secs: Option<u64>,
}

impl BanView {
    fn of(ban: ManualBan, now: u64) -> Self {
        Self {
            remaining_secs: ban.expires_at.map(|at| at.saturating_sub(now)),
            ban,
        }
    }
}

fn expiry(duration_secs: Option<u64>, now: u64) -> Option<u64> {
    duration_secs
        .filter(|secs| *secs > 0)
        .map(|secs| now.saturating_add(secs))
}

fn check_note(note: &str) -> Result<(), Refusal> {
    if note.chars().count() > MAX_NOTE_CHARS {
        return Err(Refusal::unprocessable(format!(
            "a note is at most {MAX_NOTE_CHARS} characters"
        )));
    }
    Ok(())
}

fn ban_details(ban: &ManualBan) -> Vec<Change> {
    let field = |path: &str, after: String| Change {
        path: path.to_owned(),
        before: None,
        after: Some(after),
    };
    vec![
        field(
            "expires_at",
            ban.expires_at
                .map_or_else(|| "permanent".to_owned(), |at| at.to_string()),
        ),
        field(
            "scope",
            serde_json::to_string(&ban.scope).unwrap_or_default(),
        ),
        field("note", ban.note.clone()),
    ]
}

fn parse_target(raw: &str) -> Result<BanTarget, Refusal> {
    raw.parse().map_err(Refusal::bad_request)
}

impl From<EditError<Refusal>> for Refusal {
    fn from(err: EditError<Refusal>) -> Self {
        match err {
            EditError::Refused(refusal) => refusal,
            EditError::Invalid(message) => Self::unprocessable(message),
            EditError::Store(err) => Self::internal(err),
        }
    }
}

impl Panel {
    /// Expired bans are dropped on every edit, which is the only time the file is written.
    async fn edit_bans<T: Send + 'static>(
        &self,
        change: impl FnOnce(&mut Vec<ManualBan>, u64) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Refusal> {
        let store = self.context.manual_bans.clone();
        let edited = tokio::task::spawn_blocking(move || {
            store.edit(|bans| {
                let now = unix_now();
                bans.retain(|ban| ban.is_live(now));
                change(bans, now)
            })
        })
        .await
        .map_err(Refusal::internal)?;
        Ok(edited?)
    }

    /// The node IDs a scope can name: this node when it filters, then every worker seen so far.
    fn scope_nodes(&self) -> Vec<String> {
        let local = self
            .context
            .local
            .is_some()
            .then(|| self.context.engine.load().node_id.clone());
        let mut nodes: Vec<String> = Vec::new();
        for node in local.into_iter().chain(
            self.context
                .manager
                .statuses()
                .into_iter()
                .filter_map(|status| status.node_id),
        ) {
            if !nodes.contains(&node) {
                nodes.push(node);
            }
        }
        nodes
    }

    pub(super) fn manual_bans(&self) -> serde_json::Value {
        let now = unix_now();
        let bans: Vec<BanView> = self
            .context
            .manual_bans
            .snapshot()
            .iter()
            .filter(|ban| ban.is_live(now))
            .map(|ban| BanView::of(ban.clone(), now))
            .collect();
        json!({ "now": now, "bans": bans, "nodes": self.scope_nodes() })
    }

    pub(super) async fn add_ban(&self, ban: NewBan, operator: IpAddr) -> Result<BanView, Refusal> {
        let target = parse_target(&ban.target)?;
        if let BanTarget::Network(network) = target
            && is_too_broad(&network)
        {
            return Err(Refusal::unprocessable(format!(
                "`{network}` is too broad to block: use at least /{} for IPv4 or /{} for IPv6",
                crate::bans::MIN_PREFIX_V4,
                crate::bans::MIN_PREFIX_V6
            )));
        }
        check_note(&ban.note)?;
        if !ban.force {
            let config = self.context.engine.snapshot();
            let maps = self
                .context
                .local
                .as_ref()
                .and_then(|local| local.maps.clone());
            let conflict = tokio::task::spawn_blocking(move || {
                ProtectedNetworks::gather(
                    &config,
                    maps.as_deref(),
                    &local_addresses(),
                    Some(operator),
                )
                .conflict(target)
            })
            .await
            .map_err(Refusal::internal)?;
            if let Some(conflict) = conflict {
                return Err(Refusal::unprocessable(format!(
                    "{conflict}; send `force: true` to ban it anyway"
                )));
            }
        }

        let creator = super::activity::acting_label()
            .unwrap_or_else(|| self.context.engine.load().panel.admin_username.clone());
        let view = self
            .edit_bans(move |bans, now| {
                if bans.iter().any(|existing| existing.target == target) {
                    return Err(Refusal::new(
                        StatusCode::CONFLICT,
                        format!("`{target}` is already banned; change it instead"),
                    ));
                }
                let added = ManualBan {
                    target,
                    expires_at: expiry(ban.duration_secs, now),
                    note: ban.note,
                    scope: ban.scope,
                    created_at: now,
                    created_by: Some(creator),
                };
                bans.push(added.clone());
                Ok(BanView::of(added, now))
            })
            .await?;
        self.context.manager.request_sync();
        self.activity.record(
            ActivityKind::Ban,
            format!("Banned {}", view.ban.target),
            ban_details(&view.ban),
        );
        Ok(view)
    }

    pub(super) async fn change_ban(
        &self,
        target: &str,
        change: BanChange,
    ) -> Result<BanView, Refusal> {
        let target = parse_target(target)?;
        if let Some(note) = &change.note {
            check_note(note)?;
        }
        let view = self
            .edit_bans(move |bans, now| {
                let ban = bans
                    .iter_mut()
                    .find(|ban| ban.target == target)
                    .ok_or_else(|| {
                        Refusal::not_found(format!("`{target}` is not banned by hand"))
                    })?;
                if change.duration_secs.is_some() {
                    ban.expires_at = expiry(change.duration_secs, now);
                }
                if let Some(note) = change.note {
                    ban.note = note;
                }
                if let Some(scope) = change.scope {
                    ban.scope = scope;
                }
                Ok(BanView::of(ban.clone(), now))
            })
            .await?;
        self.context.manager.request_sync();
        self.activity.record(
            ActivityKind::Ban,
            format!("Changed the ban of {}", view.ban.target),
            ban_details(&view.ban),
        );
        Ok(view)
    }

    /// The workers get the shorter list before the address is unbanned, so that none of them puts
    /// the ban back from its copy in between.
    pub(super) async fn remove_ban(&self, raw: &str) -> Result<serde_json::Value, Refusal> {
        let target = parse_target(raw)?;
        let listed = self
            .edit_bans(move |bans, _| {
                let before = bans.len();
                bans.retain(|ban| ban.target != target);
                Ok(bans.len() != before)
            })
            .await?;
        if listed {
            self.context.manager.sync_now().await;
            self.activity.record(
                ActivityKind::Unban,
                format!("Lifted the manual ban of {target}"),
                Vec::new(),
            );
        }

        match target {
            BanTarget::Address(ip) => {
                let mut lifted = self.unban(ip).await;
                lifted["listed"] = json!(listed);
                lifted["removed"] = json!(listed || lifted["removed"] == json!(true));
                Ok(lifted)
            }
            BanTarget::Network(_) if listed => Ok(json!({ "removed": true, "listed": true })),
            BanTarget::Network(network) => Err(Refusal::not_found(format!(
                "`{network}` is not blocked by hand"
            ))),
        }
    }

    /// Lifts the listed bans and every other manual ban, such as those added with the CLI.
    pub(super) async fn flush_manual(&self) -> Result<serde_json::Value, Refusal> {
        let listed = self
            .edit_bans(|bans, _| Ok(std::mem::take(bans).len()))
            .await?;
        self.context.manager.sync_now().await;
        self.activity.record(
            ActivityKind::Flush,
            format!("Emptied the list of {listed} manual bans"),
            Vec::new(),
        );
        let mut flushed = self.flush(BanPreset::Manual).await;
        flushed["listed"] = json!(listed);
        Ok(flushed)
    }
}

const DEFAULT_BAN_ROWS: usize = 1000;

#[derive(Debug, Serialize)]
pub(super) struct NodeBans {
    node: String,
    pub(super) list: Option<BanList>,
    error: Option<String>,
}

impl Panel {
    pub(super) async fn bans_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["bans"]) => reply(Ok(self.bans(req.uri()).await)),
            (&Method::GET, ["bans", "manual"]) => reply(Ok(self.manual_bans())),
            (&Method::POST, ["bans"]) => match json_body(req).await {
                Ok(ban) => reply(self.add_ban(ban, peer.ip().to_canonical()).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            // A subnet's slash may arrive encoded or as a separator.
            (&Method::PATCH, ["bans", target @ ..]) if matches!(target.len(), 1 | 2) => {
                let target = target.join("/");
                match json_body(req).await {
                    Ok(change) => reply(self.change_ban(&target, change).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::DELETE, ["bans", target @ ..]) if matches!(target.len(), 1 | 2) => {
                reply(self.remove_ban(&target.join("/")).await)
            }
            (&Method::DELETE, ["presets", "manual"]) => reply(self.flush_manual().await),
            (&Method::DELETE, ["presets", preset]) => reply(self.flush_preset(preset).await),
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    async fn bans(&self, uri: &Uri) -> Vec<NodeBans> {
        let limit = query_param(uri, "limit")
            .and_then(|limit| limit.parse().ok())
            .unwrap_or(DEFAULT_BAN_ROWS);
        self.bans_listed(limit).await
    }

    /// A limit of 0 asks each node for counts only, which it serves from a cached walk.
    pub(super) async fn bans_listed(&self, limit: usize) -> Vec<NodeBans> {
        let mut nodes = Vec::new();
        if let Some(local) = &self.context.local {
            let xdp = Arc::clone(&local.xdp);
            let (list, error) = match tokio::task::spawn_blocking(move || xdp.bans(limit)).await {
                Ok(list) => (Some(list), None),
                Err(err) => (None, Some(err.to_string())),
            };
            nodes.push(NodeBans {
                node: self.context.engine.load().node_id.clone(),
                list,
                error,
            });
        }
        for reply in self.context.manager.bans(limit).await {
            let (list, error) = match reply.result {
                Ok(list) => (Some(list.from_any_release()), None),
                Err(error) => (None, Some(error)),
            };
            nodes.push(NodeBans {
                node: reply.url,
                list,
                error,
            });
        }
        nodes
    }

    pub(super) async fn unban(&self, ip: IpAddr) -> serde_json::Value {
        let ip = ip.to_canonical();

        if let Some(defense) = self
            .context
            .local
            .as_ref()
            .and_then(|local| local.watch.defense.as_ref())
        {
            defense
                .shared_bans()
                .unbanned(ip, crate::challenge::unix_now());
        }
        let removed_here = self
            .context
            .local
            .as_ref()
            .is_some_and(|local| local.xdp.unban(ip));
        let replies = self.context.manager.unban(ip).await;
        let removed_there = replies
            .iter()
            .any(|reply| reply.result.as_ref().is_ok_and(|reply| reply.removed));

        self.activity
            .record(ActivityKind::Unban, format!("Unbanned {ip}"), Vec::new());
        json!({
            "removed": removed_here || removed_there,
            "nodes": outcomes(replies),
        })
    }

    async fn flush_preset(&self, preset: &str) -> Result<serde_json::Value, Refusal> {
        let preset: BanPreset = serde_json::from_value(preset.into())
            .map_err(|_| Refusal::not_found("unknown preset"))?;
        Ok(self.flush(preset).await)
    }

    pub(super) async fn flush(&self, preset: BanPreset) -> serde_json::Value {
        let mut removed = self
            .context
            .local
            .as_ref()
            .map_or(0, |local| local.xdp.flush_preset(preset));
        let replies = self.context.manager.flush_preset(preset).await;
        removed += replies
            .iter()
            .filter_map(|reply| reply.result.as_ref().ok())
            .map(|reply| reply.removed)
            .sum::<u64>();

        self.activity.record(
            ActivityKind::Flush,
            format!("Flushed {removed} {} bans", preset.as_str()),
            Vec::new(),
        );
        json!({ "removed": removed, "nodes": outcomes(replies) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_or_no_duration_is_permanent() {
        assert_eq!(expiry(None, 100), None);
        assert_eq!(expiry(Some(0), 100), None);
        assert_eq!(expiry(Some(60), 100), Some(160));
        assert_eq!(expiry(Some(u64::MAX), 100), Some(u64::MAX));
    }

    #[test]
    fn requests_with_unknown_fields_are_refused() {
        assert!(
            serde_json::from_str::<NewBan>(r#"{ "target": "192.0.2.1", "forse": true }"#).is_err()
        );
        assert!(serde_json::from_str::<BanChange>(r#"{ "duration": 5 }"#).is_err());
        let ban: NewBan = serde_json::from_str(r#"{ "target": "192.0.2.1" }"#).expect("minimal");
        assert_eq!(ban.scope, BanScope::All);
        assert!(!ban.force);
    }
}
