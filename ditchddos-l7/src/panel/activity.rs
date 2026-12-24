use super::Panel;
use super::api::query_param;
use super::secrets::{REDACTED, redact_for_diff};
use super::tokens::TokenGrant;
use crate::cluster::files::atomic_write_private;
use crate::config::{ConfigEngine, DitchConfig};
use crate::postgres_tls::PostgresUrl;
use crate::server::admin::{ApiResponse, Refusal, reply};
use http::{Method, Request, StatusCode, Uri};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tokio_postgres::Client;
use tracing::warn;

pub(crate) const ACTIVITY_FILE: &str = "activity.jsonl";
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_CHANGES: usize = 30;
const MAX_VALUE_CHARS: usize = 120;
const QUERY_TIMEOUT: Duration = Duration::from_secs(6);
pub(super) const MAX_ROWS: usize = 500;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS panel_activity (
        id BIGSERIAL PRIMARY KEY,
        at TIMESTAMPTZ NOT NULL,
        node_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        actor INET,
        summary TEXT NOT NULL,
        changes JSONB NOT NULL DEFAULT '[]'
    );
    CREATE INDEX IF NOT EXISTS panel_activity_id_desc ON panel_activity (id DESC);";

tokio::task_local! {
    /// The address of the operator whose request is being handled.
    pub(super) static ACTOR: Option<IpAddr>;
    /// The name of the API token the request came with, if it came with one.
    pub(super) static TOKEN: Option<String>;
}

/// The panel user or API token whose request is being handled, `None` for the administrator.
pub(super) fn acting_label() -> Option<String> {
    TOKEN.try_with(Clone::clone).ok().flatten()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ActivityKind {
    Config,
    Ban,
    Unban,
    Flush,
    SignIn,
    SignInFailed,
    SignOut,
    Sessions,
    Import,
    ApiKey,
    Feed,
    UnderAttack,
    Account,
    Simulation,
}

impl ActivityKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Ban => "ban",
            Self::Unban => "unban",
            Self::Flush => "flush",
            Self::SignIn => "sign_in",
            Self::SignInFailed => "sign_in_failed",
            Self::SignOut => "sign_out",
            Self::Sessions => "sessions",
            Self::Import => "import",
            Self::ApiKey => "api_key",
            Self::Feed => "feed",
            Self::UnderAttack => "under_attack",
            Self::Account => "account",
            Self::Simulation => "simulation",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Change {
    pub(super) path: String,
    pub(super) before: Option<String>,
    pub(super) after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ActivityEntry {
    pub(super) id: u64,
    pub(super) at: u64,
    pub(super) kind: ActivityKind,
    pub(super) actor: Option<IpAddr>,
    pub(super) summary: String,
    #[serde(default)]
    pub(super) changes: Vec<Change>,
}

fn short(value: &Value) -> String {
    let text = match value {
        Value::String(text) if text.starts_with(REDACTED) => REDACTED.to_owned(),
        Value::String(text) => text.clone(),
        other if other.to_string().contains(REDACTED) => REDACTED.to_owned(),
        other => other.to_string(),
    };
    if text.chars().count() > MAX_VALUE_CHARS {
        let cut: String = text.chars().take(MAX_VALUE_CHARS).collect();
        format!("{cut}…")
    } else {
        text
    }
}

/// Lists keyed by `domain` or `name` are compared item by item, so that editing one domain does not
/// read as a change to all of them.
fn keyed(items: &[Value]) -> Option<Vec<(String, &Value)>> {
    items
        .iter()
        .map(|item| {
            let key = item.get("domain").or_else(|| item.get("name"))?.as_str()?;
            Some((key.to_owned(), item))
        })
        .collect()
}

fn walk(path: &str, before: Option<&Value>, after: Option<&Value>, out: &mut Vec<Change>) {
    if before == after {
        return;
    }
    let child = |key: &str| {
        if path.is_empty() {
            key.to_owned()
        } else {
            format!("{path}.{key}")
        }
    };
    match (before, after) {
        (Some(Value::Object(old)), Some(Value::Object(new))) => {
            let mut keys: Vec<&String> = old.keys().chain(new.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                walk(&child(key), old.get(key), new.get(key), out);
            }
        }
        (Some(Value::Array(old)), Some(Value::Array(new))) => {
            if let (Some(old), Some(new)) = (keyed(old), keyed(new)) {
                let mut keys: Vec<&String> = old.iter().chain(&new).map(|(key, _)| key).collect();
                keys.sort();
                keys.dedup();
                for key in keys {
                    let from = old
                        .iter()
                        .find(|(name, _)| name == key)
                        .map(|(_, item)| *item);
                    let to = new
                        .iter()
                        .find(|(name, _)| name == key)
                        .map(|(_, item)| *item);
                    let at = format!("{path}[{key}]");
                    match (from, to) {
                        (Some(_), Some(_)) => walk(&at, from, to, out),
                        _ => out.push(Change {
                            path: at,
                            before: from.map(|_| "present".to_owned()),
                            after: to.map(|_| "present".to_owned()),
                        }),
                    }
                }
            } else {
                out.push(Change {
                    path: path.to_owned(),
                    before: before.map(short),
                    after: after.map(short),
                });
            }
        }
        _ => out.push(Change {
            path: path.to_owned(),
            before: before.filter(|value| !value.is_null()).map(short),
            after: after.filter(|value| !value.is_null()).map(short),
        }),
    }
}

/// What changed, with every credential shown as `<redacted>`.
pub(super) fn config_changes(before: &DitchConfig, after: &DitchConfig) -> Vec<Change> {
    let as_value = |config: &DitchConfig| {
        let mut value = serde_json::to_value(config).unwrap_or(Value::Null);
        redact_for_diff(&mut value);
        value
    };
    let mut changes = Vec::new();
    walk(
        "",
        Some(&as_value(before)),
        Some(&as_value(after)),
        &mut changes,
    );
    if changes.len() > MAX_CHANGES {
        let more = changes.len() - MAX_CHANGES;
        changes.truncate(MAX_CHANGES);
        changes.push(Change {
            path: format!("and {more} more"),
            before: None,
            after: None,
        });
    }
    changes
}

/// The first two levels of a path. Dots inside `[...]` belong to a domain name.
fn section_of(path: &str) -> &str {
    let mut depth = 0usize;
    let mut separators = 0;
    for (index, byte) in path.bytes().enumerate() {
        match byte {
            b'[' => depth += 1,
            b']' => depth = depth.saturating_sub(1),
            b'.' if depth == 0 => {
                separators += 1;
                if separators == 2 {
                    return &path[..index];
                }
            }
            _ => {}
        }
    }
    path
}

pub(super) fn summarize(changes: &[Change]) -> String {
    let mut sections: Vec<&str> = changes
        .iter()
        .map(|change| section_of(&change.path))
        .filter(|section| !section.starts_with("and "))
        .collect();
    sections.dedup();
    let shown: Vec<&str> = sections.iter().take(3).copied().collect();
    let rest = sections.len().saturating_sub(shown.len());
    let mut summary = format!("Changed {}", shown.join(", "));
    if rest > 0 {
        summary.push_str(&format!(" and {rest} more"));
    }
    summary
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

struct Inner {
    engine: ConfigEngine,
    file: PathBuf,
    connection: Mutex<Option<(String, Client)>>,
    next_id: AtomicU64,
    file_lock: std::sync::Mutex<()>,
}

/// Configuration changes, bans and sign-ins. Recording never blocks or fails the request that
/// caused it: a database that is down sends entries to the local file instead.
#[derive(Clone)]
pub(super) struct Activity {
    inner: Arc<Inner>,
}

impl Activity {
    pub(super) fn new(engine: ConfigEngine, state_dir: &std::path::Path) -> Self {
        let micros = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)
            });
        Self {
            inner: Arc::new(Inner {
                engine,
                file: state_dir.join(ACTIVITY_FILE),
                connection: Mutex::new(None),
                next_id: AtomicU64::new(micros),
                file_lock: std::sync::Mutex::new(()),
            }),
        }
    }

    pub(super) fn record(
        &self,
        kind: ActivityKind,
        summary: impl Into<String>,
        changes: Vec<Change>,
    ) {
        let actor = ACTOR.try_with(|actor| *actor).ok().flatten();
        let mut summary = summary.into();
        if let Some(token) = acting_label() {
            summary = format!("{summary} ({token})");
        }
        let entry = ActivityEntry {
            id: self.inner.next_id.fetch_add(1, Ordering::Relaxed),
            at: unix_now(),
            kind,
            actor,
            summary,
            changes,
        };
        let mut fields = serde_json::Map::new();
        if let Ok(serde_json::Value::Object(map)) = serde_json::to_value(&entry) {
            fields = map;
        }
        fields.remove("summary");
        crate::export::emit(
            crate::config::ExportEventKind::Activity,
            crate::config::ExportSeverity::Notice,
            None,
            entry.summary.clone(),
            fields,
        );
        let activity = self.clone();
        tokio::spawn(async move { activity.store(entry).await });
    }

    pub(super) fn record_config(
        &self,
        before: &DitchConfig,
        after: &DitchConfig,
        note: Option<String>,
    ) {
        let changes = config_changes(before, after);
        if changes.is_empty() {
            return;
        }
        let summary = note.unwrap_or_else(|| summarize(&changes));
        self.record(ActivityKind::Config, summary, changes);
    }

    /// The local file gets every entry, a database too: whoever may point the database elsewhere
    /// must not be able to keep later entries off this node.
    async fn store(&self, entry: ActivityEntry) {
        let url = self
            .inner
            .engine
            .load()
            .telemetry_postgres_url()
            .map(str::to_owned);
        let activity = self.clone();
        let local = entry.clone();
        let _ = tokio::task::spawn_blocking(move || activity.append(&local)).await;
        if let Some(url) = url {
            match tokio::time::timeout(QUERY_TIMEOUT, self.insert(&url, &entry)).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => warn!(%err, "The database refused an activity entry"),
                Err(_) => warn!("The database did not answer for an activity entry"),
            }
        }
    }

    async fn client(&self, url: &str) -> Result<Client, String> {
        if let Some((known, client)) = self.inner.connection.lock().await.take()
            && known == url
            && !client.is_closed()
        {
            return Ok(client);
        }
        let client = PostgresUrl::parse(url)
            .map_err(|err| err.to_string())?
            .connect_spawned("panel activity")
            .await
            .map_err(|err| err.to_string())?;
        client
            .batch_execute(SCHEMA)
            .await
            .map_err(|err| err.to_string())?;
        Ok(client)
    }

    async fn insert(&self, url: &str, entry: &ActivityEntry) -> Result<(), String> {
        let client = self.client(url).await?;
        let node = self.inner.engine.load().node_id.clone();
        let actor = entry.actor.map(|ip| ip.to_string());
        let changes = serde_json::to_string(&entry.changes).map_err(|err| err.to_string())?;
        let at = i64::try_from(entry.at).unwrap_or(i64::MAX);
        client
            .execute(
                "INSERT INTO panel_activity (at, node_id, kind, actor, summary, changes)
                 VALUES (to_timestamp($1::BIGINT), $2, $3, $4::TEXT::INET, $5, $6::TEXT::JSONB)",
                &[
                    &at,
                    &node,
                    &entry.kind.as_str(),
                    &actor,
                    &entry.summary,
                    &changes,
                ],
            )
            .await
            .map_err(|err| err.to_string())?;
        *self.inner.connection.lock().await = Some((url.to_owned(), client));
        Ok(())
    }

    /// Halves the file once it outgrows its cap, so the newest entries are always kept.
    fn append(&self, entry: &ActivityEntry) {
        let _guard = self.inner.file_lock.lock().expect("activity file lock");
        let Ok(mut line) = serde_json::to_vec(entry) else {
            return;
        };
        line.push(b'\n');
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let appended = options
            .open(&self.inner.file)
            .and_then(|mut file| file.write_all(&line).map(|()| file));
        match appended {
            Ok(file) => {
                if file
                    .metadata()
                    .is_ok_and(|meta| meta.len() > MAX_FILE_BYTES)
                    && let Ok(text) = std::fs::read_to_string(&self.inner.file)
                {
                    let lines: Vec<&str> = text.lines().collect();
                    let kept = lines[lines.len() / 2..].join("\n") + "\n";
                    if let Err(err) = atomic_write_private(&self.inner.file, kept.as_bytes()) {
                        warn!(%err, "Failed to trim the activity log");
                    }
                }
            }
            Err(err) => {
                warn!(%err, path = %self.inner.file.display(), "Failed to write the activity log")
            }
        }
    }

    fn read_file(&self, before: Option<u64>, limit: usize) -> Vec<ActivityEntry> {
        let _guard = self.inner.file_lock.lock().expect("activity file lock");
        let Ok(text) = std::fs::read_to_string(&self.inner.file) else {
            return Vec::new();
        };
        text.lines()
            .rev()
            .filter_map(|line| serde_json::from_str::<ActivityEntry>(line).ok())
            .filter(|entry| before.is_none_or(|before| entry.id < before))
            .take(limit)
            .collect()
    }

    /// Newest first. With a database, entries that fell back to the file are merged in.
    pub(super) async fn list(
        &self,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<ActivityEntry>, String> {
        let limit = limit.clamp(1, MAX_ROWS);
        let activity = self.clone();
        let mut entries = tokio::task::spawn_blocking(move || activity.read_file(before, limit))
            .await
            .map_err(|err| err.to_string())?;

        let url = self
            .inner
            .engine
            .load()
            .telemetry_postgres_url()
            .map(str::to_owned);
        if let Some(url) = url {
            let rows = tokio::time::timeout(QUERY_TIMEOUT, self.query(&url, before, limit))
                .await
                .map_err(|_| "the database did not answer in time".to_string())??;
            // Each entry is in the file too; the database's copy is listed.
            let same = |a: &ActivityEntry, b: &ActivityEntry| {
                a.at == b.at
                    && a.kind.as_str() == b.kind.as_str()
                    && a.actor == b.actor
                    && a.summary == b.summary
            };
            entries.retain(|local| !rows.iter().any(|row| same(local, row)));
            entries.extend(rows);
            entries.sort_by_key(|entry| std::cmp::Reverse(entry.id));
            entries.truncate(limit);
        }
        Ok(entries)
    }

    async fn query(
        &self,
        url: &str,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<ActivityEntry>, String> {
        let client = self.client(url).await?;
        let before = before.map(|id| i64::try_from(id).unwrap_or(i64::MAX));
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = client
            .query(
                "SELECT id, extract(epoch FROM at)::BIGINT, kind, host(actor), summary,
                        changes::TEXT
                 FROM panel_activity
                 WHERE ($1::BIGINT IS NULL OR id < $1)
                 ORDER BY id DESC
                 LIMIT $2",
                &[&before, &limit],
            )
            .await
            .map_err(|err| err.to_string())?;
        *self.inner.connection.lock().await = Some((url.to_owned(), client));

        Ok(rows
            .iter()
            .filter_map(|row| {
                let id: i64 = row.get(0);
                let at: i64 = row.get(1);
                let kind: String = row.get(2);
                let actor: Option<String> = row.get(3);
                let changes: String = row.get(5);
                Some(ActivityEntry {
                    id: u64::try_from(id).ok()?,
                    at: u64::try_from(at).unwrap_or(0),
                    kind: serde_json::from_value(Value::String(kind)).ok()?,
                    actor: actor.and_then(|actor| actor.parse().ok()),
                    summary: row.get(4),
                    changes: serde_json::from_str(&changes).unwrap_or_default(),
                })
            })
            .collect())
    }
}

impl Panel {
    pub(super) async fn activity_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["activity"]) => reply(self.activity_page(req.uri()).await),
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    async fn activity_page(&self, uri: &Uri) -> Result<serde_json::Value, Refusal> {
        let before = query_param(uri, "before").and_then(|id| id.parse().ok());
        let limit = query_param(uri, "limit")
            .and_then(|limit| limit.parse().ok())
            .unwrap_or(100);
        let entries = self
            .activity
            .list(before, limit)
            .await
            .map_err(|err| Refusal::new(StatusCode::BAD_GATEWAY, err))?;
        Ok(json!({ "entries": entries }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(name: &str, backend: &str) -> crate::config::DomainConfig {
        serde_json::from_value(serde_json::json!({
            "domain": name,
            "mode": { "type": "proxy", "backend_url": backend },
        }))
        .expect("domain")
    }

    #[test]
    fn a_domain_change_names_the_domain_and_the_field() {
        let before = DitchConfig {
            domains: vec![
                domain("a.example", "http://10.0.0.1"),
                domain("b.example", "http://10.0.0.2"),
            ],
            ..DitchConfig::default()
        };
        let mut after = before.clone();
        after.domains[1].mode = crate::config::DomainMode::proxy("http://10.0.0.9");
        after.domains.remove(0);

        let changes = config_changes(&before, &after);

        assert_eq!(
            changes,
            [
                Change {
                    path: "domains[a.example]".to_string(),
                    before: Some("present".to_string()),
                    after: None,
                },
                Change {
                    path: "domains[b.example].mode.backend_url".to_string(),
                    before: Some("http://10.0.0.2".to_string()),
                    after: Some("http://10.0.0.9".to_string()),
                },
            ]
        );
        assert_eq!(
            summarize(&changes),
            "Changed domains[a.example], domains[b.example].mode"
        );
    }

    #[test]
    fn a_new_credential_shows_as_changed_without_its_value() {
        let before = DitchConfig::default();
        let mut after = before.clone();
        after.panel.password_hash = Some("pbkdf2$secret".to_string());

        let changes = config_changes(&before, &after);

        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].path, "panel.password_hash");
        assert_eq!(changes[0].after.as_deref(), Some("<redacted>"));
        assert_eq!(changes[0].before, None);
    }

    #[test]
    fn long_diffs_are_cut_with_a_count() {
        let before = DitchConfig::default();
        let after = DitchConfig {
            domains: (0..40)
                .map(|index| domain(&format!("d{index}.example"), "http://10.0.0.1"))
                .collect(),
            ..DitchConfig::default()
        };

        let changes = config_changes(&before, &after);

        assert_eq!(changes.len(), MAX_CHANGES + 1);
        assert_eq!(changes[MAX_CHANGES].path, "and 10 more");
    }

    #[tokio::test]
    async fn without_a_database_entries_go_to_a_private_capped_file() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let engine =
            ConfigEngine::load_or_init_local(tmp.path().join("config.json")).expect("config");
        let activity = Activity::new(engine, tmp.path());
        let big = "x".repeat(4000);
        for index in 0..400 {
            let entry = ActivityEntry {
                id: index,
                at: 1,
                kind: ActivityKind::Ban,
                actor: None,
                summary: format!("{index} {big}"),
                changes: Vec::new(),
            };
            activity.append(&entry);
        }

        let file = tmp.path().join(ACTIVITY_FILE);
        assert!(std::fs::metadata(&file).expect("file").len() <= MAX_FILE_BYTES + 5000);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).expect("file").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let newest = activity.list(None, 3).await.expect("list");
        assert_eq!(
            newest.iter().map(|entry| entry.id).collect::<Vec<_>>(),
            [399, 398, 397]
        );
        let older = activity.list(Some(398), 1).await.expect("list");
        assert_eq!(older[0].id, 397);
    }
}
