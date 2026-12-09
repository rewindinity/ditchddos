mod agents;
mod archive;
mod asn;
mod countries;
mod cron;
mod database;
mod fetch;
mod files;
mod guards;
mod held;
pub use guards::{NormalizedList, is_global, normalize_ip_upload};
mod iso;
mod job;
mod presets;
mod report;
mod ripe;
mod run;
mod schedule;
mod service;
mod state;

pub use agents::{
    AGENT_PRESETS, AgentFeedView, AgentPreset, ResolvedAgentSource, agent_owner_of, agent_preset,
    resolve_agent_source, resolved_agent_sources, validate_agent_sources,
};
#[cfg(test)]
pub(crate) use archive::field_text;
pub use archive::{tar_entries, tar_entry_ranges};
pub use asn::{
    AsnList, AsnResult, AsnView, AsnsProgress, AsnsReport, JOB as ASNS_JOB, LookupAsn, MAX_ASNS,
    NetworkLookup, ResolvedAsns, asn_lists, resolve_asns, resolved_asns,
};
pub use countries::{
    CountriesProgress, CountriesReport, CountryResult, CountryView, ImportReport, ImportRequest,
    JOB as COUNTRIES_JOB, MIN_RIPE_INTERVAL_SECS, Provider, ResolvedCountries, SkippedCountry,
    resolve_countries, resolved_countries,
};
pub use database::{DatabaseSummary, split_csv};
pub use iso::{all_codes, country_code};
pub use ripe::{AnnouncedPrefixes, NetworkInfo, Pacing, RIPESTAT, RipeClient};

pub use fetch::{FeedUrl, Fetched, Fetcher, Validators};
pub use files::rfc3339;
pub use presets::{
    PRESETS, Preset, ResolvedSource, check_schedule, preset, preview_schedule, redacted_url,
    resolve, resolved_sources, validate_feeds,
};
pub use schedule::{MIN_INTERVAL_SECS, Schedule, jitter, parse_interval};
pub use service::initial_run;
pub use state::{
    FeedStates, HISTORY_KEPT, HeldResult, Outcome, Removed, RunRecord, SourceState, Trigger,
};

use crate::cli::OperatingMode;
use crate::cluster::{ClusterManager, FileKind};
use crate::config::{
    ConfigEngine, DitchConfig, FeedCategory, FeedFormat, FeedSchedule, FeedsConfig, FetchOn,
};
use crate::ipset::IpSetManager;
use crate::layout::DirectoryLayout;
use crate::xdp::XdpMaps;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;

use files::{Header, check_collision, write_text_file};

/// No catch-up burst after a restart: whatever is overdue waits this long.
const BOOT_DELAY: Duration = Duration::from_secs(60);
const RETRY_BACKOFF_SECS: [u64; 3] = [60, 300, 900];
const IDLE_RECHECK: Duration = Duration::from_secs(60);
/// Failures in a row, or intervals without a success, that make a feed count as failing.
const FAILING_AFTER: u32 = 3;

fn unix_now() -> u64 {
    crate::challenge::unix_now()
}

/// Set on a node whose source stopped sending feed files, so that it fetches them itself.
static FETCHED_FOR_SOURCE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn set_fetched_for_source(fetch: bool) {
    FETCHED_FOR_SOURCE.store(fetch, std::sync::atomic::Ordering::Relaxed);
}

fn fetched_for_source() -> bool {
    FETCHED_FOR_SOURCE.load(std::sync::atomic::Ordering::Relaxed)
}

/// A worker never runs a feed that its panel fetches and sends, and a panel-only node has no use
/// for its own copy when every node fetches for itself.
#[must_use]
pub fn fetches_here(config: &DitchConfig, mode: OperatingMode) -> bool {
    match config.feeds.fetch_on {
        FetchOn::Panel => mode.runs_panel() || (mode.runs_waf() && fetched_for_source()),
        FetchOn::EachNode => mode.runs_waf(),
    }
}

/// The feed that writes this set file, if any. Names compare without case, as set names do.
#[must_use]
pub fn owner_of(config: &FeedsConfig, kind: FileKind, file: &str) -> Option<String> {
    if kind == FileKind::Geoip
        && let Some(iso) = country_code(crate::ipset::strip_cidr_suffix(file))
        && let Some(writer) = resolved_countries(config).and_then(|resolved| resolved.writer(&iso))
    {
        return Some(writer);
    }
    if kind == FileKind::Asn {
        return resolved_asns(config)
            .filter(|resolved| resolved.writes(file))
            .map(|_| ASNS_JOB.to_string());
    }
    resolved_sources(config)
        .into_iter()
        .filter(|source| !source.format.is_country_database())
        .find(|source| source.file_kind() == kind && source.file_name().eq_ignore_ascii_case(file))
        .map(|source| source.name)
}

/// Feed files each node writes for itself, which the file sync must neither send nor remove.
#[must_use]
pub fn sync_exclusions(config: &DitchConfig) -> HashSet<(FileKind, String)> {
    if config.feeds.fetch_on != FetchOn::EachNode {
        return HashSet::new();
    }
    feed_files(config)
}

/// Every file a feed writes, whichever node fetches it.
#[must_use]
pub fn feed_files(config: &DitchConfig) -> HashSet<(FileKind, String)> {
    let mut files: HashSet<(FileKind, String)> = resolved_sources(&config.feeds)
        .into_iter()
        .filter(|source| !source.format.is_country_database())
        .map(|source| (source.file_kind(), source.file_name()))
        .collect();
    if let Some(resolved) = resolved_countries(&config.feeds) {
        files.extend(
            resolved
                .codes
                .iter()
                .filter(|(_, provider)| **provider != Provider::Upload)
                .map(|(iso, _)| (FileKind::Geoip, format!("{iso}.cidr"))),
        );
    }
    if let Some(resolved) = resolved_asns(&config.feeds) {
        files.extend(
            resolved
                .set_names()
                .into_iter()
                .map(|name| (FileKind::Asn, format!("{name}.cidr"))),
        );
    }
    files.extend(
        resolved_agent_sources(&config.agents)
            .into_iter()
            .map(|source| (FileKind::Agents, source.file_name())),
    );
    files
}

/// `stale` is a source that has not succeeded for [`FAILING_AFTER`] of its intervals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedStatus {
    Ok,
    Failed,
    Held,
    Stale,
    #[default]
    Pending,
}

impl FeedStatus {
    fn of(schedule: &Schedule, state: &SourceState, started_at: u64, now: u64) -> Self {
        let since = state.last_success.unwrap_or(started_at);
        let overdue = schedule.interval(now as i64).is_some_and(|interval| {
            now.saturating_sub(since) > interval.saturating_mul(u64::from(FAILING_AFTER))
        });
        if state.held.is_some() {
            Self::Held
        } else if state.consecutive_failures > 0 {
            Self::Failed
        } else if overdue {
            Self::Stale
        } else if state.last_success.is_none() {
            Self::Pending
        } else {
            Self::Ok
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedView {
    pub name: String,
    pub preset: Option<String>,
    pub category: FeedCategory,
    pub url: String,
    pub format: FeedFormat,
    pub schedule: FeedSchedule,
    /// `<category>/<name>.cidr`, or every country set a country database fills.
    pub file: String,
    pub running: bool,
    /// Kept out of the L7 table while XDP enforces it.
    pub xdp_only: bool,
    /// Without the run history, which `history` returns.
    pub state: SourceState,
    #[serde(default)]
    pub status: FeedStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedsReport {
    pub node_id: String,
    pub fetches_here: bool,
    pub feeds: Vec<FeedView>,
    /// User-Agent sources, which older nodes do not report.
    #[serde(default)]
    pub agents: Vec<AgentFeedView>,
}

/// What the panel alerts on. Travels in the node report, so workers that fetch for themselves are
/// covered too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedHealth {
    pub name: String,
    pub failing: bool,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    pub last_success: Option<u64>,
    pub held: Option<HeldResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSummary {
    pub feed: String,
    pub record: Option<RunRecord>,
    pub error: Option<String>,
}

struct Inner {
    engine: ConfigEngine,
    layout: DirectoryLayout,
    ip_sets: IpSetManager,
    mode: OperatingMode,
    maps: Option<Arc<XdpMaps>>,
    cluster: OnceLock<ClusterManager>,
    fetcher: Fetcher,
    states: Mutex<FeedStates>,
    saving: tokio::sync::Mutex<()>,
    runs: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The resolved source each next run was planned from.
    planned: Mutex<HashMap<String, ResolvedSource>>,
    planned_agents: Mutex<HashMap<String, ResolvedAgentSource>>,
    wake: Notify,
    started_at: u64,
    boot_delay: Duration,
    ripe: RipeClient,
    countries_job: job::JobSlot<CountriesProgress>,
    planned_countries: Mutex<Option<ResolvedCountries>>,
    asns_job: job::JobSlot<AsnsProgress>,
    planned_asns: Mutex<Option<ResolvedAsns>>,
    lookups: Mutex<HashMap<std::net::IpAddr, NetworkLookup>>,
}

/// Downloads the configured lists into `ipsets/<category>/<name>.cidr` on schedule. Every update is
/// checked by the guards before it replaces anything, and any failure leaves the previous file.
#[derive(Clone)]
pub struct Feeds {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Feeds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Feeds")
            .field("mode", &self.inner.mode)
            .finish_non_exhaustive()
    }
}

/// Dropping it also stops the scheduler. Runs already started finish on their own.
#[derive(Debug)]
pub struct FeedsService {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl FeedsService {
    pub async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum StateKey {
    Source(String),
    Country(String),
    CountriesJob,
    Asn(String),
    AsnsJob,
}

/// One file a list is committed to, and the state that records it.
struct Target {
    key: StateKey,
    path: PathBuf,
    held_path: PathBuf,
    /// `<category>/<file>`.
    file: String,
    url: String,
    min_entries: u64,
    max_shrink_milli: u32,
}

fn signed_delta(after: u64, before: u64) -> i64 {
    i64::try_from(after).unwrap_or(i64::MAX) - i64::try_from(before).unwrap_or(i64::MAX)
}

struct Attempt {
    outcome: Outcome,
    bytes: u64,
    entries_after: u64,
    removed: Removed,
    invalid_lines: u64,
    error: Option<String>,
}

impl Attempt {
    /// Before `commit` decides the outcome.
    const fn pending() -> Self {
        Self {
            outcome: Outcome::Unchanged,
            bytes: 0,
            entries_after: 0,
            removed: Removed {
                too_broad: 0,
                bogons: 0,
                protected: 0,
            },
            invalid_lines: 0,
            error: None,
        }
    }

    fn failed(error: impl Into<String>) -> Self {
        Self {
            outcome: Outcome::Failed,
            bytes: 0,
            entries_after: 0,
            removed: Removed::default(),
            invalid_lines: 0,
            error: Some(error.into()),
        }
    }
}
