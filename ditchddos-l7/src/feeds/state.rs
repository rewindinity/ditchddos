use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

pub const HISTORY_KEPT: usize = 20;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FeedStates {
    pub sources: BTreeMap<String, SourceState>,
    /// Per ISO code, whoever fills the set.
    pub countries: BTreeMap<String, SourceState>,
    /// The RIPEstat job as a whole: its schedule, retries and run history.
    pub countries_job: SourceState,
    /// Per ASN set, `AS<n>` or `group-<name>`.
    pub asns: BTreeMap<String, SourceState>,
    pub asns_job: SourceState,
    /// RIPEstat's holder name per `AS<n>`, for display.
    pub asn_holders: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceState {
    /// `<category>/<name>.cidr`, the file this feed owns.
    pub file: Option<String>,
    /// The URL the validators came from; another URL starts over.
    pub url: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub digest: Option<String>,
    /// What was subtracted last time; a change makes the next run download in full.
    pub protected_digest: Option<String>,
    pub entries: u64,
    pub prefixes_v4: u64,
    pub prefixes_v6: u64,
    pub last_attempt: Option<u64>,
    pub last_success: Option<u64>,
    pub last_change: Option<u64>,
    /// How many entries the last change added, or took away when negative.
    pub last_change_entries: i64,
    /// What the guards took out of the list in force.
    pub removed: Removed,
    pub last_error: Option<String>,
    pub consecutive_failures: u32,
    pub retry_step: u8,
    pub next_run: Option<u64>,
    pub held: Option<HeldResult>,
    pub history: VecDeque<RunRecord>,
}

impl SourceState {
    pub fn push_history(&mut self, record: RunRecord) {
        self.history.push_back(record);
        while self.history.len() > HISTORY_KEPT {
            self.history.pop_front();
        }
    }
}

/// A result the shrink guard stopped, kept in `state/feeds/<name>.held.cidr` until applied or
/// replaced by a later download.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HeldResult {
    pub at: u64,
    pub entries: u64,
    pub previous_entries: u64,
    pub prefixes_v4: u64,
    pub prefixes_v6: u64,
    pub digest: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub removed: Removed,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    Schedule,
    Retry,
    Manual,
    ApplyHeld,
    Upload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The file changed.
    Updated,
    /// Downloaded, and the same set as before.
    Unchanged,
    NotModified,
    Held,
    /// Too few entries, or nothing left after the guards.
    Rejected,
    Failed,
}

impl Outcome {
    #[must_use]
    pub const fn succeeded(self) -> bool {
        matches!(self, Self::Updated | Self::Unchanged | Self::NotModified)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Removed {
    pub too_broad: u64,
    pub bogons: u64,
    pub protected: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRecord {
    pub started_at: u64,
    pub duration_ms: u64,
    pub trigger: Trigger,
    pub outcome: Outcome,
    pub bytes: u64,
    pub entries_before: u64,
    pub entries_after: u64,
    #[serde(default)]
    pub removed: Removed,
    #[serde(default)]
    pub invalid_lines: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A missing or damaged file starts over: feeds fail safe, so the worst case is one full
/// download and no shrink guard for that run.
pub fn load(path: &Path) -> FeedStates {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|err| {
            tracing::warn!(path = %path.display(), %err, "Ignoring an unreadable feed state file");
            FeedStates::default()
        }),
        Err(_) => FeedStates::default(),
    }
}

pub fn save(path: &Path, states: &FeedStates) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(states).map_err(std::io::Error::other)?;
    crate::cluster::files::atomic_write_private(path, &bytes)
}
