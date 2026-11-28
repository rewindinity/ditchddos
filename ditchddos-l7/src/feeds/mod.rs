mod agents;
mod archive;
mod asn;
mod countries;
mod cron;
mod database;
mod fetch;
mod guards;
pub use guards::{NormalizedList, is_global, normalize_ip_upload};
mod iso;
mod presets;
mod ripe;
mod schedule;
mod state;

pub use agents::{
    AGENT_PRESETS, AgentFeedView, AgentPreset, ResolvedAgentSource, agent_owner_of, agent_preset,
    resolve_agent_source, resolved_agent_sources, validate_agent_sources,
};
#[cfg(test)]
pub(crate) use archive::field_text;
pub use archive::{tar_entries, tar_entry_ranges};
pub use asn::{
    AsnResult, AsnView, AsnsProgress, AsnsReport, JOB as ASNS_JOB, LookupAsn, MAX_ASNS,
    NetworkLookup, ResolvedAsns, resolve_asns, resolved_asns,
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
pub use presets::{
    PRESETS, Preset, ResolvedSource, check_schedule, preset, preview_schedule, redacted_url,
    resolve, resolved_sources, validate_feeds,
};
pub use schedule::{MIN_INTERVAL_SECS, Schedule, jitter, parse_interval};
pub use state::{
    FeedStates, HISTORY_KEPT, HeldResult, Outcome, Removed, RunRecord, SourceState, Trigger,
};

use crate::bans::{ProtectedNetworks, local_addresses};
use crate::cli::OperatingMode;
use crate::cluster::{ClusterManager, FileKind};
use crate::config::{
    ConfigEngine, DitchConfig, FeedCategory, FeedFormat, FeedSchedule, FeedsConfig, FetchOn,
};
use crate::ipset::{IpSetCategory, IpSetManager, RangeSet, asn_set_name, read_networks};
use crate::layout::DirectoryLayout;
use crate::xdp::XdpMaps;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;
use tracing::{info, warn};

/// No catch-up burst after a restart: whatever is overdue waits this long.
const BOOT_DELAY: Duration = Duration::from_secs(60);
const RETRY_BACKOFF_SECS: [u64; 3] = [60, 300, 900];
const IDLE_RECHECK: Duration = Duration::from_secs(60);
/// Failures in a row, or intervals without a success, that make a feed count as failing.
const FAILING_AFTER: u32 = 3;

fn unix_now() -> u64 {
    crate::challenge::unix_now()
}

/// A worker never runs a feed that its panel fetches, and a panel-only node has no use for its
/// own copy when every node fetches for itself.
#[must_use]
pub fn fetches_here(config: &DitchConfig, mode: OperatingMode) -> bool {
    match config.feeds.fetch_on {
        FetchOn::Panel => mode.runs_panel(),
        FetchOn::EachNode => mode.runs_waf(),
    }
}

#[must_use]
pub const fn file_kind(category: FeedCategory) -> FileKind {
    presets::file_kind(category)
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
    countries_lock: tokio::sync::Mutex<()>,
    progress: Mutex<Option<CountriesProgress>>,
    planned_countries: Mutex<Option<ResolvedCountries>>,
    asns_lock: tokio::sync::Mutex<()>,
    asn_progress: Mutex<Option<AsnsProgress>>,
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

impl Feeds {
    #[must_use]
    pub fn new(
        engine: ConfigEngine,
        layout: DirectoryLayout,
        ip_sets: IpSetManager,
        mode: OperatingMode,
        maps: Option<Arc<XdpMaps>>,
    ) -> Self {
        let fetcher = Fetcher::new().unwrap_or_else(|err| {
            warn!(%err, "No TLS trust store for feeds; HTTPS downloads will fail");
            Fetcher::with_tls_config(Arc::new(
                rustls::ClientConfig::builder_with_provider(crate::tls::ring_crypto_provider())
                    .with_safe_default_protocol_versions()
                    .expect("ring supports the default versions")
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
            ))
        });
        Self::with_fetcher(engine, layout, ip_sets, mode, maps, fetcher, BOOT_DELAY)
    }

    /// Tests trust their own certificate authority and shorten the wait after start.
    #[must_use]
    pub fn with_fetcher(
        engine: ConfigEngine,
        layout: DirectoryLayout,
        ip_sets: IpSetManager,
        mode: OperatingMode,
        maps: Option<Arc<XdpMaps>>,
        fetcher: Fetcher,
        boot_delay: Duration,
    ) -> Self {
        let states = state::load(&layout.feeds_state_file());
        let ripe = RipeClient::new(fetcher.clone(), RIPESTAT, Pacing::default());
        Self {
            inner: Arc::new(Inner {
                engine,
                layout,
                ip_sets,
                mode,
                maps,
                cluster: OnceLock::new(),
                fetcher,
                states: Mutex::new(states),
                saving: tokio::sync::Mutex::new(()),
                runs: Mutex::default(),
                planned: Mutex::default(),
                planned_agents: Mutex::default(),
                wake: Notify::new(),
                started_at: unix_now(),
                boot_delay,
                ripe,
                countries_lock: tokio::sync::Mutex::new(()),
                progress: Mutex::new(None),
                planned_countries: Mutex::new(None),
                asns_lock: tokio::sync::Mutex::new(()),
                asn_progress: Mutex::new(None),
                planned_asns: Mutex::new(None),
                lookups: Mutex::default(),
            }),
        }
    }

    /// Tests answer for RIPEstat themselves, and wait less between requests.
    #[must_use]
    pub fn with_ripe(mut self, base: &str, pacing: Pacing) -> Self {
        let inner = Arc::get_mut(&mut self.inner).expect("before the first clone");
        inner.ripe = RipeClient::new(inner.fetcher.clone(), base, pacing);
        self
    }

    /// A panel sends every changed feed file to its workers at once.
    pub fn attach_cluster(&self, manager: ClusterManager) {
        let _ = self.inner.cluster.set(manager);
    }

    #[must_use]
    pub fn fetches_here(&self) -> bool {
        fetches_here(&self.inner.engine.load(), self.inner.mode)
    }

    #[must_use]
    pub fn spawn(&self) -> FeedsService {
        let (stop, mut stopped) = oneshot::channel();
        let feeds = self.clone();
        let task = crate::supervise::spawn_critical("feeds", async move {
            let mut changes = feeds.inner.engine.subscribe();
            loop {
                let config = feeds.inner.engine.snapshot();
                let wait = if fetches_here(&config, feeds.inner.mode) {
                    feeds.tick(&config)
                } else {
                    IDLE_RECHECK
                };
                tokio::select! {
                    _ = &mut stopped => return,
                    () = tokio::time::sleep(wait) => {}
                    changed = changes.changed() => if changed.is_err() { return },
                    () = feeds.inner.wake.notified() => {}
                }
            }
        });
        FeedsService { stop, task }
    }

    /// Starts every run that is due, and returns how long to sleep before the next one.
    fn tick(&self, config: &DitchConfig) -> Duration {
        let sources = resolved_sources(&config.feeds);
        let agent_sources = resolved_agent_sources(&config.agents);
        self.forget_unconfigured(
            sources
                .iter()
                .map(|source| source.name.as_str())
                .chain(agent_sources.iter().map(|source| source.name.as_str()))
                .collect(),
        );
        let now = unix_now();
        let mut soonest = now + IDLE_RECHECK.as_secs();
        for source in agent_sources {
            let Some(next) = self.plan_agent(config, &source, now) else {
                continue;
            };
            if next > now {
                soonest = soonest.min(next);
                continue;
            }
            if self.is_running(&source.name) {
                continue;
            }
            let trigger = if self.state(&source.name).retry_step > 0 {
                Trigger::Retry
            } else {
                Trigger::Schedule
            };
            let feeds = self.clone();
            tokio::spawn(async move {
                if let Err(err) = feeds.run_agent(&source.name, trigger).await {
                    warn!(source = %source.name, %err, "User-Agent source run did not start");
                }
                feeds.inner.wake.notify_one();
            });
        }
        for source in sources {
            let Some(next) = self.plan(config, &source, now) else {
                continue;
            };
            if next > now {
                soonest = soonest.min(next);
                continue;
            }
            if self.is_running(&source.name) {
                continue;
            }
            let trigger = if self.state(&source.name).retry_step > 0 {
                Trigger::Retry
            } else {
                Trigger::Schedule
            };
            let feeds = self.clone();
            tokio::spawn(async move {
                if let Err(err) = feeds.run(&source.name, trigger).await {
                    warn!(feed = %source.name, %err, "Feed run did not start");
                }
                feeds.inner.wake.notify_one();
            });
        }
        match resolved_countries(&config.feeds).filter(|resolved| !resolved.ripe_codes().is_empty())
        {
            None => *self.inner.planned_countries.lock().expect("plan lock") = None,
            Some(resolved) => match (
                self.added_countries(&resolved),
                self.plan_countries(config, &resolved, now),
            ) {
                (added, Some(next)) if next > now && !added.is_empty() => {
                    soonest = soonest.min(next);
                    let feeds = self.clone();
                    tokio::spawn(async move {
                        if let Err(err) = feeds.update_countries(Some(added), Trigger::Manual).await
                        {
                            warn!(%err, "The added countries were not fetched");
                        }
                    });
                }
                (_, Some(next)) if next > now => soonest = soonest.min(next),
                (_, Some(_)) if !self.countries_running() => {
                    let trigger = if self.state_of(&StateKey::CountriesJob).retry_step > 0 {
                        Trigger::Retry
                    } else {
                        Trigger::Schedule
                    };
                    let feeds = self.clone();
                    tokio::spawn(async move {
                        if let Err(err) = feeds.update_countries(None, trigger).await {
                            warn!(%err, "The country job did not start");
                        }
                        feeds.inner.wake.notify_one();
                    });
                }
                (_, Some(_) | None) => {}
            },
        }
        match resolved_asns(&config.feeds) {
            None => *self.inner.planned_asns.lock().expect("plan lock") = None,
            Some(resolved) => match self.plan_asns(config, &resolved, now) {
                Some(next) if next > now => soonest = soonest.min(next),
                Some(_) if !self.asns_running() => {
                    let trigger = if self.state_of(&StateKey::AsnsJob).retry_step > 0 {
                        Trigger::Retry
                    } else {
                        Trigger::Schedule
                    };
                    let feeds = self.clone();
                    tokio::spawn(async move {
                        if let Err(err) = feeds.update_asns(None, trigger).await {
                            warn!(%err, "The ASN job did not start");
                        }
                        feeds.inner.wake.notify_one();
                    });
                }
                Some(_) | None => {}
            },
        }
        Duration::from_secs(soonest.saturating_sub(now).clamp(1, IDLE_RECHECK.as_secs()))
    }

    /// The next run, worked out again whenever the source's definition changes. After a restart
    /// a source whose last success is older than its interval runs once the boot delay passes.
    fn plan(&self, config: &DitchConfig, source: &ResolvedSource, now: u64) -> Option<u64> {
        let mut planned = self.inner.planned.lock().expect("plan lock");
        let unchanged = planned.get(&source.name) == Some(source);
        let mut states = self.inner.states.lock().expect("state lock");
        let state = states.sources.entry(source.name.clone()).or_default();
        if unchanged {
            return state.next_run;
        }
        planned.insert(source.name.clone(), source.clone());
        let earliest = self.inner.started_at + self.inner.boot_delay.as_secs();
        state.next_run = initial_run(
            &source.schedule,
            state.last_success,
            now,
            earliest,
            jitter_for(config, source, now),
        );
        state.next_run
    }

    fn forget_unconfigured(&self, configured: HashSet<&str>) {
        let forgotten: Vec<String> = {
            let mut states = self.inner.states.lock().expect("state lock");
            let gone: Vec<String> = states
                .sources
                .keys()
                .filter(|name| !configured.contains(name.as_str()))
                .cloned()
                .collect();
            for name in &gone {
                states.sources.remove(name);
            }
            gone
        };
        if forgotten.is_empty() {
            return;
        }
        self.inner
            .planned
            .lock()
            .expect("plan lock")
            .retain(|name, _| configured.contains(name.as_str()));
        self.inner
            .planned_agents
            .lock()
            .expect("plan lock")
            .retain(|name, _| configured.contains(name.as_str()));
        for name in &forgotten {
            let _ = fs::remove_file(self.held_path(name));
            let _ = fs::remove_file(self.agent_held_path(name));
            info!(feed = %name, "Forgot a feed that left the configuration; its file stays");
        }
        let feeds = self.clone();
        tokio::spawn(async move { feeds.save().await });
    }

    fn run_lock(&self, name: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut runs = self.inner.runs.lock().expect("run lock");
        Arc::clone(runs.entry(name.to_owned()).or_default())
    }

    fn is_running(&self, name: &str) -> bool {
        self.run_lock(name).try_lock().is_err()
    }

    fn state(&self, name: &str) -> SourceState {
        self.state_of(&StateKey::Source(name.to_owned()))
    }

    fn update(&self, name: &str, change: impl FnOnce(&mut SourceState)) {
        self.update_key(&StateKey::Source(name.to_owned()), change);
    }

    fn update_key(&self, key: &StateKey, change: impl FnOnce(&mut SourceState)) {
        let mut states = self.inner.states.lock().expect("state lock");
        change(match key {
            StateKey::Source(name) => states.sources.entry(name.clone()).or_default(),
            StateKey::Country(iso) => states.countries.entry(iso.clone()).or_default(),
            StateKey::CountriesJob => &mut states.countries_job,
            StateKey::Asn(name) => states.asns.entry(name.clone()).or_default(),
            StateKey::AsnsJob => &mut states.asns_job,
        });
    }

    fn state_of(&self, key: &StateKey) -> SourceState {
        let states = self.inner.states.lock().expect("state lock");
        match key {
            StateKey::Source(name) => states.sources.get(name).cloned(),
            StateKey::Country(iso) => states.countries.get(iso).cloned(),
            StateKey::CountriesJob => Some(states.countries_job.clone()),
            StateKey::Asn(name) => states.asns.get(name).cloned(),
            StateKey::AsnsJob => Some(states.asns_job.clone()),
        }
        .unwrap_or_default()
    }

    async fn save(&self) {
        let _serialized = self.inner.saving.lock().await;
        let snapshot = self.inner.states.lock().expect("state lock").clone();
        let path = self.inner.layout.feeds_state_file();
        match tokio::task::spawn_blocking(move || state::save(&path, &snapshot)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => warn!(%err, "Failed to save the feed state"),
            Err(err) => warn!(%err, "The feed state task failed"),
        }
    }

    fn source(&self, name: &str) -> Result<(Arc<DitchConfig>, ResolvedSource), String> {
        let config = self.inner.engine.snapshot();
        let source = resolved_sources(&config.feeds)
            .into_iter()
            .find(|source| source.name == name)
            .ok_or_else(|| format!("no feed named `{name}`"))?;
        Ok((config, source))
    }

    fn require_fetching(&self) -> Result<(), String> {
        if self.fetches_here() {
            return Ok(());
        }
        Err(match self.inner.engine.load().feeds.fetch_on {
            FetchOn::Panel => "feeds are fetched on the panel node, not here".to_string(),
            FetchOn::EachNode => "this node has no WAF, so it fetches no feeds".to_string(),
        })
    }

    /// "Update now". `None` runs every configured feed at once.
    /// `countries` and `asns` name the RIPEstat jobs.
    pub async fn update_now(&self, name: Option<&str>) -> Result<Vec<RunSummary>, String> {
        self.require_fetching()?;
        let config = self.inner.engine.snapshot();
        let ripe = resolved_countries(&config.feeds)
            .is_some_and(|resolved| !resolved.ripe_codes().is_empty());
        let asns = resolved_asns(&config.feeds).is_some();
        let mut names: Vec<String> = match name {
            Some(COUNTRIES_JOB) if ripe => vec![COUNTRIES_JOB.to_owned()],
            Some(ASNS_JOB) if asns => vec![ASNS_JOB.to_owned()],
            Some(name) => {
                if !self.is_agent_source(name) {
                    self.source(name)?;
                }
                vec![name.to_owned()]
            }
            None => config
                .feeds
                .sources
                .iter()
                .map(|source| source.name.clone())
                .chain(
                    config
                        .agents
                        .sources
                        .iter()
                        .map(|source| source.name.clone()),
                )
                .collect(),
        };
        if name.is_none() && ripe {
            names.push(COUNTRIES_JOB.to_owned());
        }
        if name.is_none() && asns {
            names.push(ASNS_JOB.to_owned());
        }
        let runs = names.iter().map(|name| async move {
            let run = if name == COUNTRIES_JOB {
                self.update_countries(None, Trigger::Manual).await
            } else if name == ASNS_JOB {
                self.update_asns(None, Trigger::Manual).await
            } else {
                self.run(name, Trigger::Manual).await
            };
            match run {
                Ok(record) => RunSummary {
                    feed: name.clone(),
                    error: record.error.clone(),
                    record: Some(record),
                },
                Err(error) => RunSummary {
                    feed: name.clone(),
                    record: None,
                    error: Some(error),
                },
            }
        });
        let summaries = futures_util::future::join_all(runs).await;
        self.inner.wake.notify_one();
        Ok(summaries)
    }

    /// Runs one feed now, waiting for a run already under way to end first.
    pub async fn run(&self, name: &str, trigger: Trigger) -> Result<RunRecord, String> {
        if self.is_agent_source(name) {
            return self.run_agent(name, trigger).await;
        }
        let (config, source) = self.source(name)?;
        let lock = self.run_lock(name);
        let _running = lock.lock().await;
        let started_at = unix_now();
        let clock = Instant::now();
        let before = self.state(name);
        self.update(name, |state| state.last_attempt = Some(started_at));

        let attempt = self.attempt(&config, &source, &before, trigger).await;
        let record = RunRecord {
            started_at,
            duration_ms: u64::try_from(clock.elapsed().as_millis()).unwrap_or(u64::MAX),
            trigger,
            outcome: attempt.outcome,
            bytes: attempt.bytes,
            entries_before: before.entries,
            entries_after: attempt.entries_after,
            removed: attempt.removed,
            invalid_lines: attempt.invalid_lines,
            error: attempt.error.clone(),
        };
        self.finish(&config, &source, &record);
        self.save().await;
        match record.outcome {
            Outcome::Failed | Outcome::Rejected => {
                warn!(feed = %name, outcome = ?record.outcome, error = ?record.error, "Feed update failed; the previous list stays")
            }
            Outcome::Held => {
                warn!(feed = %name, entries = record.entries_after, previous = record.entries_before, "Held a feed update that shrank the list")
            }
            Outcome::Updated => {
                info!(feed = %name, entries = record.entries_after, elapsed_ms = record.duration_ms, "Updated a feed")
            }
            Outcome::Unchanged | Outcome::NotModified => {}
        }
        Ok(record)
    }

    fn finish(&self, config: &DitchConfig, source: &ResolvedSource, record: &RunRecord) {
        self.finish_key(
            config,
            &StateKey::Source(source.name.clone()),
            &source.name,
            &source.schedule,
            record,
        );
    }

    /// Plans the next run: the regular one after a success, a backoff retry after a failure.
    fn finish_key(
        &self,
        config: &DitchConfig,
        key: &StateKey,
        name: &str,
        schedule: &Schedule,
        record: &RunRecord,
    ) {
        let now = unix_now();
        let jitter = schedule
            .interval(now as i64)
            .map_or(0, |interval| jitter(&config.node_id, name, interval));
        let regular = schedule
            .next_after(now as i64)
            .and_then(|next| u64::try_from(next).ok())
            .map(|next| next + jitter);
        let failed = !record.outcome.succeeded() && record.outcome != Outcome::Held;
        let mut summary = (None, (0, 0));
        self.update_key(key, |state| {
            if failed {
                state.consecutive_failures += 1;
                state.last_error.clone_from(&record.error);
                if record.trigger == Trigger::Manual {
                    state.next_run = state.next_run.or(regular);
                } else if usize::from(state.retry_step) < RETRY_BACKOFF_SECS.len() {
                    let retry = now + RETRY_BACKOFF_SECS[usize::from(state.retry_step)];
                    state.next_run = Some(regular.map_or(retry, |regular| regular.min(retry)));
                    state.retry_step += 1;
                } else {
                    state.next_run = regular;
                    state.retry_step = 0;
                }
            } else {
                state.consecutive_failures = 0;
                state.retry_step = 0;
                state.last_error = None;
                state.next_run = regular;
                if record.outcome != Outcome::Held {
                    state.last_success = Some(now);
                }
            }
            state.push_history(record.clone());
            summary = (state.last_success, (state.prefixes_v4, state.prefixes_v6));
        });
        crate::metrics::metrics().record_feed(name, summary.0, summary.1, failed);
    }

    fn held_path(&self, name: &str) -> PathBuf {
        self.inner
            .layout
            .feeds_held_dir()
            .join(format!("{name}.held.cidr"))
    }

    fn output_path(&self, source: &ResolvedSource) -> PathBuf {
        source
            .file_kind()
            .dir(&self.inner.layout)
            .join(source.file_name())
    }

    async fn protected(&self, config: &Arc<DitchConfig>) -> RangeSet {
        self.protected_for(config, true).await
    }

    /// ASN sets loaded as L3 `pass` count as protected for every other list, never for the ASN
    /// sets themselves, which would otherwise empty themselves.
    async fn protected_for(&self, config: &Arc<DitchConfig>, asn_pass: bool) -> RangeSet {
        let config = Arc::clone(config);
        let maps = self.inner.maps.clone();
        let sets = self.inner.ip_sets.snapshot();
        tokio::task::spawn_blocking(move || {
            let mut protected = RangeSet::new();
            let gathered =
                ProtectedNetworks::gather(&config, maps.as_deref(), &local_addresses(), None);
            for network in gathered.networks() {
                protected.add_network(network);
            }
            let pass: Vec<String> = config
                .xdp
                .xdp_asn_pass_sets
                .iter()
                .filter_map(|raw| asn_set_name(raw))
                .collect();
            for set in sets.sets().iter().filter(|set| {
                set.category == IpSetCategory::Uptime
                    || (asn_pass
                        && set.category == IpSetCategory::Asn
                        && pass.iter().any(|name| name.eq_ignore_ascii_case(&set.name)))
            }) {
                match read_networks(&set.path) {
                    Ok(networks) => networks.into_iter().for_each(|n| protected.add_network(n)),
                    Err(err) => {
                        warn!(%err, "A protected set could not be read for the feed guards")
                    }
                }
            }
            protected.normalize();
            protected
        })
        .await
        .unwrap_or_default()
    }

    async fn attempt(
        &self,
        config: &Arc<DitchConfig>,
        source: &ResolvedSource,
        before: &SourceState,
        trigger: Trigger,
    ) -> Attempt {
        if source.format.is_country_database() {
            return self.attempt_database(config, source, before, trigger).await;
        }
        let path = self.output_path(source);
        if let Err(err) = check_collision(&path) {
            return Attempt::failed(err);
        }
        let url = match FeedUrl::parse(&source.url) {
            Ok(url) => url,
            Err(err) => return Attempt::failed(err),
        };
        let protected = if source.category.drops() {
            Some(self.protected(config).await)
        } else {
            None
        };
        let protected_digest = protected.clone().map(|mut set| set.digest());

        let file_exists = path.is_file();
        let same_source = before.url.as_deref() == Some(source.url.as_str());
        let validators = match &before.held {
            Some(held) if same_source && before.protected_digest == protected_digest => {
                Validators {
                    etag: held.etag.clone(),
                    last_modified: held.last_modified.clone(),
                }
            }
            _ if same_source
                && file_exists
                && before.digest.is_some()
                && before.protected_digest == protected_digest =>
            {
                Validators {
                    etag: before.etag.clone(),
                    last_modified: before.last_modified.clone(),
                }
            }
            _ => Validators::default(),
        };

        // Parsed on the blocking pool as it arrives; what waits there is bounded by `max_bytes`,
        // as the download is.
        let (chunks, mut received) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let mut parser = guards::ListParser::new(source);
        let parsing = tokio::task::spawn_blocking(move || {
            let mut lines = fetch::Lines::default();
            while let Some(chunk) = received.blocking_recv() {
                lines.push(&chunk, &mut |line| parser.line(line));
            }
            lines.finish(&mut |line| parser.line(line));
            (parser, lines.too_long)
        });
        let fetched = {
            let mut sink = |chunk: &[u8]| {
                let _ = chunks.send(chunk.to_vec());
            };
            self.inner
                .fetcher
                .fetch(
                    &url,
                    source.allow_insecure,
                    &validators,
                    source.max_bytes,
                    &mut sink,
                )
                .await
        };
        let (validators, bytes) = match fetched {
            Err(err) => return Attempt::failed(err),
            Ok(Fetched::NotModified) => {
                return Attempt {
                    outcome: Outcome::NotModified,
                    entries_after: before.entries,
                    ..Attempt::pending()
                };
            }
            Ok(Fetched::Body { validators, bytes }) => (validators, bytes),
        };
        drop(chunks);
        let (parser, too_long) = match parsing.await {
            Ok(parsed) => parsed,
            Err(err) => return Attempt::failed(err.to_string()),
        };
        let invalid_lines = parser.invalid_lines + too_long as u64;
        let first_invalid = parser.first_invalid.clone();

        let guarded =
            match tokio::task::spawn_blocking(move || guards::apply(parser, protected.as_ref()))
                .await
            {
                Ok(guarded) => guarded,
                Err(err) => return Attempt::failed(err.to_string()),
            };
        let mut attempt = Attempt {
            outcome: Outcome::Updated,
            bytes,
            entries_after: guarded.entries,
            removed: guarded.removed,
            invalid_lines,
            error: None,
        };

        let target = Target {
            key: StateKey::Source(source.name.clone()),
            path,
            held_path: self.held_path(&source.name),
            file: format!("{}/{}", source.category.as_str(), source.file_name()),
            url: source.url.clone(),
            min_entries: source.min_entries,
            max_shrink_milli: source.max_shrink_milli,
        };
        let header = Header::new(
            format!("feed `{}`", source.name),
            &source.shown_url(),
            &validators,
            unix_now(),
            &guarded,
        );
        let changed = self
            .commit(
                &target,
                before,
                guarded,
                header,
                &validators,
                protected_digest,
                first_invalid,
                &mut attempt,
            )
            .await;
        if changed && let Err(err) = self.publish().await {
            attempt.outcome = Outcome::Failed;
            attempt.error = Some(err);
        }
        attempt
    }

    /// Decides what one guarded list does to its file: refused when too small, held when it
    /// shrank too far, left alone when unchanged, otherwise written. Returns whether the file
    /// changed; the caller reloads.
    #[allow(clippy::too_many_arguments)]
    async fn commit(
        &self,
        target: &Target,
        before: &SourceState,
        guarded: guards::Guarded,
        header: Header,
        validators: &Validators,
        protected_digest: Option<String>,
        first_invalid: Option<String>,
        attempt: &mut Attempt,
    ) -> bool {
        attempt.entries_after = guarded.entries;
        attempt.removed = guarded.removed;
        let prefixes = guarded.prefixes_v4 + guarded.prefixes_v6;
        if prefixes > crate::ipset::MAX_FEED_PREFIXES as u64 {
            attempt.outcome = Outcome::Rejected;
            attempt.error = Some(format!(
                "{prefixes} prefixes, more than the {} one feed may hold",
                crate::ipset::MAX_FEED_PREFIXES
            ));
            return false;
        }
        if guarded.entries < target.min_entries {
            attempt.outcome = Outcome::Rejected;
            let mut error = format!(
                "{} usable entries, fewer than min_entries {}",
                guarded.entries, target.min_entries
            );
            if let Some(sample) = first_invalid {
                error.push_str(&format!(
                    "; {} lines did not parse, the first being {sample:?}",
                    attempt.invalid_lines
                ));
            }
            attempt.error = Some(error);
            return false;
        }

        let path = &target.path;
        let file_exists = path.is_file();
        let previous = if before.digest.is_some() && file_exists {
            before.entries
        } else if file_exists {
            let existing = path.clone();
            tokio::task::spawn_blocking(move || {
                read_networks(&existing).map_or(0, |networks| {
                    RangeSet::from_networks(networks).normalize() as u64
                })
            })
            .await
            .unwrap_or(0)
        } else {
            0
        };
        let shrank = previous > 0
            && u128::from(guarded.entries) * 1000
                < u128::from(previous) * u128::from(target.max_shrink_milli);
        let now = unix_now();

        if shrank {
            let reason = format!(
                "{} entries, under {}‰ of the {previous} before",
                guarded.entries, target.max_shrink_milli
            );
            let same_as_held = before
                .held
                .as_ref()
                .is_some_and(|held| held.digest == guarded.digest);
            if !same_as_held {
                let held_path = target.held_path.clone();
                let mut set = guarded.set;
                let written = tokio::task::spawn_blocking(move || {
                    write_list(&held_path, &header, &mut set, true)
                })
                .await;
                if let Some(err) = join_error(written) {
                    attempt.outcome = Outcome::Failed;
                    attempt.error = Some(format!("could not keep the held result: {err}"));
                    return false;
                }
            }
            let held = HeldResult {
                at: if same_as_held {
                    before.held.as_ref().map_or(now, |held| held.at)
                } else {
                    now
                },
                entries: guarded.entries,
                previous_entries: previous,
                prefixes_v4: guarded.prefixes_v4,
                prefixes_v6: guarded.prefixes_v6,
                digest: guarded.digest.clone(),
                etag: validators.etag.clone(),
                last_modified: validators.last_modified.clone(),
                removed: guarded.removed,
                reason: reason.clone(),
            };
            self.update_key(&target.key, |state| {
                state.held = Some(held);
                state.url = Some(target.url.clone());
                state.file = Some(target.file.clone());
                state.protected_digest = protected_digest;
            });
            attempt.outcome = Outcome::Held;
            attempt.error = Some(reason);
            return false;
        }

        if before.digest.as_deref() == Some(guarded.digest.as_str()) && file_exists {
            attempt.outcome = Outcome::Unchanged;
        } else {
            let mut set = guarded.set;
            let destination = path.clone();
            let written = tokio::task::spawn_blocking(move || {
                write_list(&destination, &header, &mut set, false)
            })
            .await;
            if let Some(err) = join_error(written) {
                attempt.outcome = Outcome::Failed;
                attempt.error = Some(format!("could not write {}: {err}", path.display()));
                return false;
            }
            attempt.outcome = Outcome::Updated;
        }
        let changed = attempt.outcome == Outcome::Updated;
        self.update_key(&target.key, |state| {
            state.file = Some(target.file.clone());
            state.url = Some(target.url.clone());
            state.etag.clone_from(&validators.etag);
            state.last_modified.clone_from(&validators.last_modified);
            state.digest = Some(guarded.digest);
            state.protected_digest = protected_digest;
            if changed {
                state.last_change = Some(now);
                state.last_change_entries = signed_delta(guarded.entries, previous);
            }
            state.entries = guarded.entries;
            state.prefixes_v4 = guarded.prefixes_v4;
            state.prefixes_v6 = guarded.prefixes_v6;
            state.removed = guarded.removed;
            state.held = None;
        });
        let _ = fs::remove_file(&target.held_path);
        changed
    }

    /// Reloads at once instead of at the next 30 s tick, which also syncs XDP, and sends the file
    /// to the workers.
    async fn publish(&self) -> Result<(), String> {
        let reloaded = self.inner.ip_sets.reload().await;
        if let Some(manager) = self.inner.cluster.get() {
            manager.request_sync();
        }
        reloaded
            .map(drop)
            .map_err(|err| format!("the list was written, but the IP sets did not reload: {err}"))
    }

    /// "Apply anyway" for a result the shrink guard held.
    pub async fn apply_held(&self, name: &str) -> Result<RunRecord, String> {
        self.require_fetching()?;
        if self.is_agent_source(name) {
            return self.apply_held_agent(name).await;
        }
        let (config, source) = self.source(name)?;
        let lock = self.run_lock(name);
        let _running = lock.lock().await;
        let before = self.state(name);
        let held = before
            .held
            .clone()
            .ok_or_else(|| format!("`{name}` has no held result"))?;
        let started_at = unix_now();
        let clock = Instant::now();
        let (from, to) = (self.held_path(name), self.output_path(&source));
        self.place_held(&StateKey::Source(name.to_owned()), &held, from, to)
            .await?;
        let published = self.publish().await;
        let record = RunRecord {
            started_at,
            duration_ms: u64::try_from(clock.elapsed().as_millis()).unwrap_or(u64::MAX),
            trigger: Trigger::ApplyHeld,
            outcome: if published.is_ok() {
                Outcome::Updated
            } else {
                Outcome::Failed
            },
            bytes: 0,
            entries_before: before.entries,
            entries_after: held.entries,
            removed: held.removed,
            invalid_lines: 0,
            error: published.err(),
        };
        self.finish(&config, &source, &record);
        self.save().await;
        info!(feed = %name, entries = held.entries, "Applied a held feed update");
        Ok(record)
    }

    async fn place_held(
        &self,
        key: &StateKey,
        held: &HeldResult,
        from: PathBuf,
        to: PathBuf,
    ) -> Result<(), String> {
        check_collision(&to)?;
        let held_file = from.clone();
        let copied = tokio::task::spawn_blocking(move || copy_into_place(&from, &to)).await;
        if let Some(err) = join_error(copied) {
            return Err(format!("could not apply the held result: {err}"));
        }
        let now = unix_now();
        self.update_key(key, |state| {
            state.last_change_entries = signed_delta(held.entries, state.entries);
            state.digest = Some(held.digest.clone());
            state.etag.clone_from(&held.etag);
            state.last_modified.clone_from(&held.last_modified);
            state.entries = held.entries;
            state.prefixes_v4 = held.prefixes_v4;
            state.prefixes_v6 = held.prefixes_v6;
            state.removed = held.removed;
            state.last_change = Some(now);
            state.held = None;
        });
        let _ = fs::remove_file(held_file);
        Ok(())
    }

    #[must_use]
    pub fn report(&self) -> FeedsReport {
        let config = self.inner.engine.load();
        let states = self.inner.states.lock().expect("state lock").clone();
        let now = unix_now();
        let feeds = resolved_sources(&config.feeds)
            .into_iter()
            .map(|source| {
                let mut state = states
                    .sources
                    .get(&source.name)
                    .cloned()
                    .unwrap_or_default();
                state.history.clear();
                let file = match &state.file {
                    Some(files) if source.format.is_country_database() => files.clone(),
                    _ => format!("{}/{}", source.category.as_str(), source.file_name()),
                };
                if source.secret_url() {
                    state.url = state.url.as_deref().map(redacted_url);
                }
                FeedView {
                    status: FeedStatus::of(&source.schedule, &state, self.inner.started_at, now),
                    running: self.is_running(&source.name),
                    xdp_only: source.xdp_only,
                    file,
                    preset: source.preset.map(str::to_owned),
                    category: source.category,
                    url: source.shown_url(),
                    format: source.format,
                    schedule: source.schedule_config,
                    name: source.name,
                    state,
                }
            })
            .collect();
        FeedsReport {
            node_id: config.node_id.clone(),
            fetches_here: fetches_here(&config, self.inner.mode),
            feeds,
            agents: self.agent_report(),
        }
    }

    #[must_use]
    pub fn history(&self, name: &str) -> Option<Vec<RunRecord>> {
        if name == COUNTRIES_JOB {
            return self.country_history(name);
        }
        if name == ASNS_JOB {
            return self.asn_history(name);
        }
        let states = self.inner.states.lock().expect("state lock");
        states
            .sources
            .get(name)
            .map(|state| state.history.iter().rev().cloned().collect())
    }

    /// Empty where this node fetches nothing.
    #[must_use]
    pub fn health(&self) -> Vec<FeedHealth> {
        let config = self.inner.engine.load();
        if !fetches_here(&config, self.inner.mode) {
            return Vec::new();
        }
        let now = unix_now();
        let states = self.inner.states.lock().expect("state lock");
        let health = |name: String, schedule: &Schedule, state: SourceState| {
            let since = state.last_success.unwrap_or(self.inner.started_at);
            let overdue = schedule.interval(now as i64).is_some_and(|interval| {
                now.saturating_sub(since) > interval.saturating_mul(u64::from(FAILING_AFTER))
            });
            FeedHealth {
                failing: state.consecutive_failures >= FAILING_AFTER || overdue,
                consecutive_failures: state.consecutive_failures,
                last_error: state.last_error,
                last_success: state.last_success,
                held: state.held,
                name,
            }
        };
        let mut feeds: Vec<FeedHealth> = resolved_sources(&config.feeds)
            .into_iter()
            .map(|source| {
                let state = states
                    .sources
                    .get(&source.name)
                    .cloned()
                    .unwrap_or_default();
                health(source.name, &source.schedule, state)
            })
            .collect();
        for source in resolved_agent_sources(&config.agents) {
            let state = states
                .sources
                .get(&source.name)
                .cloned()
                .unwrap_or_default();
            feeds.push(health(source.name, &source.schedule, state));
        }
        if let Some(resolved) = resolved_countries(&config.feeds)
            && !resolved.ripe_codes().is_empty()
        {
            let mut job = health(
                COUNTRIES_JOB.to_string(),
                &resolved.schedule,
                states.countries_job.clone(),
            );
            job.held = resolved
                .ripe_codes()
                .iter()
                .find_map(|iso| states.countries.get(iso)?.held.clone());
            feeds.push(job);
        }
        if let Some(resolved) = resolved_asns(&config.feeds) {
            let mut job = health(
                ASNS_JOB.to_string(),
                &resolved.schedule,
                states.asns_job.clone(),
            );
            job.held = resolved
                .set_names()
                .iter()
                .find_map(|name| states.asns.get(name)?.held.clone());
            feeds.push(job);
        }
        feeds
    }
}

fn jitter_for(config: &DitchConfig, source: &ResolvedSource, now: u64) -> u64 {
    source.schedule.interval(now as i64).map_or(0, |interval| {
        jitter(&config.node_id, &source.name, interval)
    })
}

/// `None` for a manual source. A source that has never succeeded runs as soon as allowed.
#[must_use]
pub fn initial_run(
    schedule: &Schedule,
    last_success: Option<u64>,
    now: u64,
    earliest: u64,
    jitter: u64,
) -> Option<u64> {
    if *schedule == Schedule::Manual {
        return None;
    }
    let due = match last_success {
        Some(last) => schedule
            .next_after(i64::try_from(last).ok()?)
            .and_then(|next| u64::try_from(next).ok())?
            .saturating_add(jitter),
        None => now,
    };
    Some(due.max(earliest))
}

/// Two files that differ only in case would hold one set twice, which stops every reload.
fn check_collision(path: &Path) -> Result<(), String> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(());
    };
    let name = name.to_string_lossy();
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let other = entry.file_name();
        let other = other.to_string_lossy();
        if other != name && other.eq_ignore_ascii_case(&name) {
            return Err(format!(
                "`{other}` already holds a set of that name; remove it or rename the feed"
            ));
        }
    }
    Ok(())
}

struct Header {
    lines: Vec<String>,
}

impl Header {
    fn new(
        what: String,
        url: &str,
        validators: &Validators,
        fetched_at: u64,
        guarded: &guards::Guarded,
    ) -> Self {
        let mut lines = vec![
            format!("DitchDDoS {what}; the next update replaces this file."),
            format!("source: {url}"),
            format!("fetched_at: {}", rfc3339(fetched_at)),
        ];
        if let Some(etag) = &validators.etag {
            lines.push(format!("etag: {etag}"));
        }
        if let Some(last_modified) = &validators.last_modified {
            lines.push(format!("last_modified: {last_modified}"));
        }
        lines.push(format!(
            "prefixes: {} IPv4, {} IPv6, from {} listed entries",
            guarded.prefixes_v4, guarded.prefixes_v6, guarded.entries
        ));
        Self { lines }
    }
}

#[must_use]
pub fn rfc3339(unix: u64) -> String {
    let at = cron::utc_civil(i64::try_from(unix).unwrap_or(i64::MAX));
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        at.year, at.month, at.day, at.hour, at.minute, at.second
    )
}

fn join_error<E: std::fmt::Display>(result: Result<io::Result<()>, E>) -> Option<String> {
    match result {
        Ok(Ok(())) => None,
        Ok(Err(err)) => Some(err.to_string()),
        Err(err) => Some(err.to_string()),
    }
}

/// Hidden while partial, so that a reload never mistakes it for a list.
fn part_path(path: &Path) -> io::Result<PathBuf> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let mut part = std::ffi::OsString::from(".");
    part.push(name);
    part.push(".part");
    Ok(parent.join(part))
}

fn open_part(path: &Path, private: bool) -> io::Result<(PathBuf, File)> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(parent)?;
    let part = part_path(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let file = options.open(&part)?;
    Ok((part, file))
}

fn commit(part: &Path, path: &Path) -> io::Result<()> {
    fs::rename(part, path)?;
    File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
}

fn write_text_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (part, file) = open_part(path, false)?;
    let mut out = BufWriter::new(file);
    out.write_all(bytes)?;
    out.into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .sync_all()?;
    commit(&part, path)
}

fn write_list(path: &Path, header: &Header, set: &mut RangeSet, private: bool) -> io::Result<()> {
    let (part, file) = open_part(path, private)?;
    let mut out = BufWriter::with_capacity(256 * 1024, file);
    for line in &header.lines {
        writeln!(out, "# {line}")?;
    }
    let mut failed = None;
    set.for_each_network(|network| {
        if failed.is_none()
            && let Err(err) = writeln!(out, "{network}")
        {
            failed = Some(err);
        }
    });
    if let Some(err) = failed {
        return Err(err);
    }
    let file = out.into_inner().map_err(io::IntoInnerError::into_error)?;
    file.sync_all()?;
    drop(file);
    commit(&part, path)
}

fn copy_into_place(from: &Path, to: &Path) -> io::Result<()> {
    let (part, mut file) = open_part(to, false)?;
    io::copy(&mut File::open(from)?, &mut file)?;
    file.sync_all()?;
    drop(file);
    commit(&part, to)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restart_runs_overdue_sources_after_the_boot_delay_and_waits_for_the_rest() {
        let every = Schedule::Every(12 * 3600);
        let (now, earliest) = (1_000_000, 1_000_060);
        assert_eq!(initial_run(&every, None, now, earliest, 7), Some(earliest));
        assert_eq!(
            initial_run(&every, Some(now - 13 * 3600), now, earliest, 7),
            Some(earliest)
        );
        assert_eq!(
            initial_run(&every, Some(now - 3600), now, earliest, 7),
            Some(now + 11 * 3600 + 7)
        );
        assert_eq!(initial_run(&Schedule::Manual, None, now, earliest, 0), None);
    }

    #[test]
    fn timestamps_format_as_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_793_902_500), "2026-11-05T18:15:00Z");
    }

    #[test]
    fn a_case_twin_blocks_the_write() {
        let dir = tempfile::TempDir::new().expect("dir");
        fs::write(dir.path().join("HetrixTools.cidr"), "1.1.1.1\n").expect("twin");
        let err = check_collision(&dir.path().join("hetrixtools.cidr")).expect_err("twin");
        assert!(err.contains("HetrixTools.cidr"));
        check_collision(&dir.path().join("HetrixTools.cidr")).expect("itself");
        check_collision(&dir.path().join("other.cidr")).expect("unrelated");
    }

    #[test]
    fn lists_are_written_whole_with_their_header() {
        let dir = tempfile::TempDir::new().expect("dir");
        let path = dir.path().join("x.cidr");
        let mut set = RangeSet::from_networks(
            ["45.1.1.0", "45.1.1.1", "2a01:4f8::1"]
                .iter()
                .map(|raw| crate::ipset::parse_cidr_entry(raw).expect("entry")),
        );
        let header = Header {
            lines: vec!["source: https://lists.example/x".into()],
        };
        write_list(&path, &header, &mut set, false).expect("write");
        assert_eq!(
            fs::read_to_string(&path).expect("read"),
            "# source: https://lists.example/x\n45.1.1.0/31\n2a01:4f8::1/128\n"
        );
        assert!(!part_path(&path).expect("part").exists());
    }
}
