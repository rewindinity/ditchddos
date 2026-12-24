use super::archive::unpack;
use super::database::{self, DatabaseSummary};
use super::fetch::{FeedUrl, Fetched, Validators};
use super::guards::{self, ListParser};
use super::iso::country_code;
use super::job;
use super::presets::{ResolvedSource, resolve};
use super::schedule::Schedule;
use super::state::{HeldResult, Outcome, Removed, RunRecord, SourceState, Trigger};
use super::{Attempt, Feeds, Header, StateKey, Target, initial_run, unix_now};
use crate::cluster::FileKind;
use crate::config::{
    CsvOptions, DitchConfig, FeedCategory, FeedFormat, FeedSchedule, FeedsConfig, PROVIDER_RIPE,
    PROVIDER_UPLOAD,
};
use crate::ipset::{IpSetCategory, RangeSet};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tracing::{info, warn};

/// The RIPEstat job's name in the state, metrics, health and `ditchddos feeds update`. No feed may
/// take it.
pub const JOB: &str = "countries";
/// RIPEstat's fair-use expectations.
pub const MIN_RIPE_INTERVAL_SECS: u64 = 6 * 3600;
const DEFAULT_EVERY: &str = "24h";
const DEFAULT_MIN_PREFIX: (u8, u8) = (8, 16);
const DEFAULT_SHRINK_MILLI: u32 = 500;
/// What an uploaded or downloaded database may unpack to.
/// Real country databases unpack to tens of MB; the whole file is held while it is read.
const MAX_UNPACKED_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Provider {
    Ripe,
    Upload,
    Feed(String),
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ripe => f.write_str(PROVIDER_RIPE),
            Self::Upload => f.write_str(PROVIDER_UPLOAD),
            Self::Feed(name) => f.write_str(name),
        }
    }
}

/// `feeds.countries` checked: every code assigned, every provider found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCountries {
    pub codes: BTreeMap<String, Provider>,
    pub schedule: Schedule,
    pub schedule_config: FeedSchedule,
    pub min_entries: u64,
    pub max_shrink_milli: u32,
}

impl ResolvedCountries {
    #[must_use]
    pub fn ripe_codes(&self) -> Vec<String> {
        self.codes
            .iter()
            .filter(|(_, provider)| **provider == Provider::Ripe)
            .map(|(iso, _)| iso.clone())
            .collect()
    }

    #[must_use]
    pub fn of_feed(&self, feed: &str) -> BTreeSet<String> {
        self.codes
            .iter()
            .filter(|(_, provider)| matches!(provider, Provider::Feed(name) if name == feed))
            .map(|(iso, _)| iso.clone())
            .collect()
    }

    /// Who writes the file, if anyone but the operator does.
    #[must_use]
    pub fn writer(&self, iso: &str) -> Option<String> {
        match self.codes.get(iso)? {
            Provider::Ripe => Some(JOB.to_string()),
            Provider::Feed(name) => Some(name.clone()),
            Provider::Upload => None,
        }
    }
}

fn provider(raw: &str, sources: &[ResolvedSource]) -> Result<Provider, String> {
    match raw {
        PROVIDER_RIPE => Ok(Provider::Ripe),
        PROVIDER_UPLOAD => Ok(Provider::Upload),
        name => match sources.iter().find(|source| source.name == name) {
            Some(source) if source.format.is_country_database() => {
                Ok(Provider::Feed(name.to_owned()))
            }
            Some(_) => Err(format!(
                "feeds.countries: the feed `{name}` is no csv or archive feed, so it fills no countries"
            )),
            None => Err(format!(
                "feeds.countries: a provider is \"ripe\", \"upload\" or the name of a csv or archive feed, not `{name}`"
            )),
        },
    }
}

/// `None` when no countries are configured. Refuses a configuration in which two sources would
/// write one country.
pub fn resolve_countries(config: &FeedsConfig) -> Result<Option<ResolvedCountries>, String> {
    let sources: Vec<ResolvedSource> = config
        .sources
        .iter()
        .map(resolve)
        .collect::<Result<_, _>>()?;
    let databases: Vec<&ResolvedSource> = sources
        .iter()
        .filter(|source| source.format.is_country_database())
        .collect();
    let Some(countries) = &config.countries else {
        return match databases.first() {
            Some(feed) => Err(format!(
                "feed `{}` is a country database, but feeds.countries assigns it no country",
                feed.name
            )),
            None => Ok(None),
        };
    };

    let default = provider(&countries.provider, &sources)?;
    let mut codes = BTreeMap::new();
    for raw in &countries.codes {
        let iso = country_code(raw).ok_or_else(|| {
            format!("feeds.countries: `{raw}` is no ISO 3166-1 alpha-2 country code")
        })?;
        codes.insert(iso, default.clone());
    }
    for (raw, chosen) in &countries.overrides {
        let iso = country_code(raw).ok_or_else(|| {
            format!("feeds.countries.overrides: `{raw}` is no ISO 3166-1 alpha-2 country code")
        })?;
        let Some(slot) = codes.get_mut(&iso) else {
            return Err(format!(
                "feeds.countries.overrides names {iso}, which is not in feeds.countries.codes"
            ));
        };
        *slot = provider(chosen, &sources)?;
    }

    for source in sources.iter().filter(|source| {
        source.category == FeedCategory::Geoip && !source.format.is_country_database()
    }) {
        if let Some(iso) = country_code(&source.name)
            && codes.contains_key(&iso)
        {
            return Err(format!(
                "feed `{}` and feeds.countries would both write geoip/{iso}.cidr",
                source.name
            ));
        }
    }
    for feed in databases {
        if !codes
            .values()
            .any(|chosen| *chosen == Provider::Feed(feed.name.clone()))
        {
            return Err(format!(
                "feed `{}` is a country database, but feeds.countries assigns it no country",
                feed.name
            ));
        }
    }

    let schedule_config = countries
        .schedule
        .clone()
        .unwrap_or_else(|| FeedSchedule::Every(DEFAULT_EVERY.to_string()));
    let schedule =
        super::check_schedule(&schedule_config, unix_now() as i64, MIN_RIPE_INTERVAL_SECS)
            .map_err(|err| format!("feeds.countries.schedule: {err}"))?;
    let max_shrink_milli = countries
        .max_shrink_ratio
        .map_or(DEFAULT_SHRINK_MILLI, |ratio| ratio.milli());
    if max_shrink_milli > 1000 {
        return Err("feeds.countries.max_shrink_ratio is at most 1".to_string());
    }
    Ok(Some(ResolvedCountries {
        codes,
        schedule,
        schedule_config,
        min_entries: countries.min_entries.unwrap_or(1).max(1),
        max_shrink_milli,
    }))
}

#[must_use]
pub fn resolved_countries(config: &FeedsConfig) -> Option<ResolvedCountries> {
    resolve_countries(config).ok().flatten()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountryResult {
    pub iso: String,
    pub outcome: Outcome,
    pub entries: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The job under way, or the last one, for the panel's progress per ISO.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountriesProgress {
    pub trigger: Option<Trigger>,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub total: usize,
    pub done: usize,
    pub current: Option<String>,
    pub results: Vec<CountryResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountryView {
    pub iso: String,
    /// `ripe`, `upload` or a feed's name; `None` for a set nobody manages.
    pub provider: Option<String>,
    pub file: bool,
    /// Without the run history.
    pub state: SourceState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountriesReport {
    pub node_id: String,
    pub fetches_here: bool,
    pub configured: bool,
    pub schedule: Option<FeedSchedule>,
    pub running: bool,
    /// Without the run history.
    pub job: SourceState,
    pub progress: Option<CountriesProgress>,
    pub countries: Vec<CountryView>,
}

/// How an operator's own database is read.
#[derive(Debug, Clone, Deserialize)]
pub struct ImportRequest {
    pub format: FeedFormat,
    #[serde(default)]
    pub csv: CsvOptions,
    /// Every country in the database when left out.
    #[serde(default)]
    pub only: Option<Vec<String>>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedCountry {
    pub iso: String,
    pub written_by: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    pub dry_run: bool,
    pub database: DatabaseSummary,
    pub countries: Vec<CountryResult>,
    pub skipped: Vec<SkippedCountry>,
}

struct Guarded {
    iso: String,
    guarded: guards::Guarded,
    invalid_lines: u64,
    first_invalid: Option<String>,
}

fn job_outcome(results: &[CountryResult]) -> Outcome {
    let any = |wanted: Outcome| results.iter().any(|result| result.outcome == wanted);
    if any(Outcome::Failed) {
        Outcome::Failed
    } else if !results.is_empty() && results.iter().all(|r| r.outcome == Outcome::Rejected) {
        Outcome::Rejected
    } else if any(Outcome::Rejected) {
        Outcome::Failed
    } else if any(Outcome::Updated) {
        Outcome::Updated
    } else if any(Outcome::Held) {
        Outcome::Held
    } else if results.iter().all(|r| r.outcome == Outcome::NotModified) && !results.is_empty() {
        Outcome::NotModified
    } else {
        Outcome::Unchanged
    }
}

fn summarize_errors(results: &[CountryResult]) -> Option<String> {
    job::summarize_errors(results, |result| (&result.iso, result.error.as_deref()))
}

fn parse_codes(raw: &[String]) -> Result<Vec<String>, String> {
    let mut codes = BTreeSet::new();
    for code in raw {
        codes.insert(
            country_code(code)
                .ok_or_else(|| format!("`{code}` is no ISO 3166-1 alpha-2 country code"))?,
        );
    }
    Ok(codes.into_iter().collect())
}

impl Feeds {
    fn country_path(&self, iso: &str) -> PathBuf {
        FileKind::Geoip
            .dir(&self.inner.layout)
            .join(format!("{iso}.cidr"))
    }

    fn country_held_path(&self, iso: &str) -> PathBuf {
        self.inner
            .layout
            .feeds_held_dir()
            .join("countries")
            .join(format!("{iso}.held.cidr"))
    }

    fn country_target(&self, iso: &str, url: String, min_entries: u64, shrink: u32) -> Target {
        Target {
            key: StateKey::Country(iso.to_owned()),
            path: self.country_path(iso),
            held_path: self.country_held_path(iso),
            file: format!("geoip/{iso}.cidr"),
            url,
            min_entries,
            max_shrink_milli: shrink,
        }
    }

    /// Records one country's run in its own state, apart from the job's schedule.
    fn record_country(&self, iso: &str, record: &RunRecord) {
        let now = unix_now();
        let failed = !record.outcome.succeeded() && record.outcome != Outcome::Held;
        self.update_key(&StateKey::Country(iso.to_owned()), |state| {
            state.last_attempt = Some(record.started_at);
            if failed {
                state.consecutive_failures += 1;
                state.last_error.clone_from(&record.error);
            } else {
                state.consecutive_failures = 0;
                state.last_error = if record.outcome == Outcome::Held {
                    record.error.clone()
                } else {
                    None
                };
                if record.outcome != Outcome::Held {
                    state.last_success = Some(now);
                }
            }
            state.push_history(record.clone());
        });
    }

    #[must_use]
    pub fn countries_running(&self) -> bool {
        self.inner.countries_job.running()
    }

    /// Starts the job in the background, for the panel; its progress shows in the report.
    pub fn start_countries(&self, codes: Option<Vec<String>>) -> Result<(), String> {
        self.require_fetching()?;
        let config = self.inner.engine.snapshot();
        self.countries_to_run(&config, codes.as_deref(), Trigger::Manual)?;
        let feeds = self.clone();
        tokio::spawn(async move {
            if let Err(err) = feeds.update_countries(codes, Trigger::Manual).await {
                warn!(%err, "The country job did not run");
            }
        });
        Ok(())
    }

    fn countries_to_run(
        &self,
        config: &DitchConfig,
        codes: Option<&[String]>,
        trigger: Trigger,
    ) -> Result<(ResolvedCountries, Vec<String>), String> {
        let resolved = resolve_countries(&config.feeds)?
            .ok_or_else(|| "feeds.countries is not configured".to_string())?;
        let ripe = resolved.ripe_codes();
        let wanted = match codes {
            Some(codes) if !codes.is_empty() => {
                let codes = parse_codes(codes)?;
                if let Some(other) = codes.iter().find(|iso| !ripe.contains(iso)) {
                    return Err(match resolved.codes.get(other) {
                        Some(provider) => format!("{other} is filled by {provider}, not RIPEstat"),
                        None => format!("{other} is not in feeds.countries.codes"),
                    });
                }
                codes
            }
            _ if trigger == Trigger::Retry => {
                let states = self.inner.states.lock().expect("state lock");
                ripe.into_iter()
                    .filter(|iso| {
                        states.countries.get(iso).is_none_or(|state| {
                            state.last_error.is_some() || state.last_success.is_none()
                        })
                    })
                    .collect()
            }
            _ => ripe,
        };
        if wanted.is_empty() {
            return Err("no country here is filled by RIPEstat".to_string());
        }
        Ok((resolved, wanted))
    }

    /// Fetches each country from RIPEstat in turn. One failing leaves its previous set in place
    /// and does not stop the others; the sets reload once at the end.
    pub async fn update_countries(
        &self,
        codes: Option<Vec<String>>,
        trigger: Trigger,
    ) -> Result<RunRecord, String> {
        self.require_fetching()?;
        let config = self.inner.engine.snapshot();
        let (resolved, wanted) = self.countries_to_run(&config, codes.as_deref(), trigger)?;
        let _running = self.inner.countries_job.hold().await;
        let started_at = unix_now();
        let clock = Instant::now();
        self.inner.countries_job.begin(CountriesProgress {
            trigger: Some(trigger),
            started_at,
            total: wanted.len(),
            ..CountriesProgress::default()
        });
        self.update_key(&StateKey::CountriesJob, |state| {
            state.last_attempt = Some(started_at);
        });
        info!(
            countries = wanted.len(),
            ?trigger,
            "Updating country sets from RIPEstat"
        );

        let protected = self.protected(&config).await;
        let protected_digest = Some(protected.clone().digest());
        let protected = Arc::new(protected);
        let (mut results, mut changed) = (Vec::new(), false);
        let (mut bytes, mut before_total, mut after_total) = (0, 0, 0);
        let mut removed = Removed::default();
        for iso in &wanted {
            self.inner
                .countries_job
                .update(|progress| progress.current = Some(iso.clone()));
            let before = self.state_of(&StateKey::Country(iso.clone()));
            let url = self.inner.ripe.country_url(iso);
            let iso_started = unix_now();
            let iso_clock = Instant::now();
            let mut attempt = match self.inner.ripe.country(iso).await {
                Err(err) => Attempt::failed(err),
                // Some territories, such as Bouvet Island, have no address of their own. Refusing them
                // would fail the whole job, and retry it, for as long as they are configured.
                Ok(resources)
                    if resources.ipv4.is_empty()
                        && resources.ipv6.is_empty()
                        && before.entries == 0
                        && resolved.min_entries == 1 =>
                {
                    Attempt {
                        bytes: resources.bytes,
                        ..Attempt::pending()
                    }
                }
                Ok(resources) => {
                    let floors = DEFAULT_MIN_PREFIX;
                    let protected = Arc::clone(&protected);
                    let parsed = tokio::task::spawn_blocking(move || {
                        let mut parser =
                            ListParser::with_format(FeedFormat::Plain, floors.0, floors.1);
                        for entry in resources.ipv4.iter().chain(&resources.ipv6) {
                            parser.entry(entry);
                        }
                        let (invalid, first) = (parser.invalid_lines, parser.first_invalid.clone());
                        (
                            guards::apply(parser, Some(&protected)),
                            invalid,
                            first,
                            resources.bytes,
                        )
                    })
                    .await;
                    match parsed {
                        Err(err) => Attempt::failed(err.to_string()),
                        Ok((guarded, invalid_lines, first_invalid, size)) => {
                            let mut attempt = Attempt {
                                bytes: size,
                                invalid_lines,
                                ..Attempt::pending()
                            };
                            let target = self.country_target(
                                iso,
                                url.clone(),
                                resolved.min_entries,
                                resolved.max_shrink_milli,
                            );
                            let header = Header::new(
                                format!("country set `{iso}` from RIPEstat"),
                                &url,
                                &Validators::default(),
                                unix_now(),
                                &guarded,
                            );
                            changed |= self
                                .commit(
                                    &target,
                                    &before,
                                    guarded,
                                    header,
                                    &Validators::default(),
                                    protected_digest.clone(),
                                    first_invalid,
                                    &mut attempt,
                                )
                                .await;
                            attempt
                        }
                    }
                }
            };
            if attempt.outcome == Outcome::Failed && attempt.entries_after == 0 {
                attempt.entries_after = before.entries;
            }
            let record = RunRecord {
                started_at: iso_started,
                duration_ms: u64::try_from(iso_clock.elapsed().as_millis()).unwrap_or(u64::MAX),
                trigger,
                outcome: attempt.outcome,
                bytes: attempt.bytes,
                entries_before: before.entries,
                entries_after: attempt.entries_after,
                removed: attempt.removed,
                invalid_lines: attempt.invalid_lines,
                error: attempt.error.clone(),
            };
            self.record_country(iso, &record);
            bytes += record.bytes;
            before_total += record.entries_before;
            after_total += record.entries_after;
            removed.too_broad += record.removed.too_broad;
            removed.bogons += record.removed.bogons;
            removed.protected += record.removed.protected;
            if !record.outcome.succeeded() {
                warn!(country = %iso, outcome = ?record.outcome, error = ?record.error, "A country set was not updated; the previous one stays");
            }
            let result = CountryResult {
                iso: iso.clone(),
                outcome: record.outcome,
                entries: record.entries_after,
                error: record.error,
            };
            self.inner.countries_job.update(|progress| {
                progress.done += 1;
                progress.results.push(result.clone());
            });
            results.push(result);
        }

        let mut error = summarize_errors(&results);
        let mut outcome = job_outcome(&results);
        if changed && let Err(err) = self.publish().await {
            outcome = Outcome::Failed;
            error = Some(err);
        }
        self.sum_country_prefixes(&wanted);
        let record = RunRecord {
            started_at,
            duration_ms: u64::try_from(clock.elapsed().as_millis()).unwrap_or(u64::MAX),
            trigger,
            outcome,
            bytes,
            entries_before: before_total,
            entries_after: after_total,
            removed,
            invalid_lines: 0,
            error,
        };
        self.finish_key(
            &config,
            &StateKey::CountriesJob,
            JOB,
            &resolved.schedule,
            &record,
        );
        self.inner.countries_job.update(|progress| {
            progress.current = None;
            progress.finished_at = Some(unix_now());
        });
        self.save().await;
        info!(
            outcome = ?record.outcome,
            countries = wanted.len(),
            elapsed_ms = record.duration_ms,
            "Finished the country job"
        );
        Ok(record)
    }

    /// The job's totals, for metrics and the report, over every country it fills.
    fn sum_country_prefixes(&self, codes: &[String]) {
        let mut states = self.inner.states.lock().expect("state lock");
        let (mut v4, mut v6, mut entries) = (0, 0, 0);
        for iso in codes {
            if let Some(state) = states.countries.get(iso) {
                v4 += state.prefixes_v4;
                v6 += state.prefixes_v6;
                entries += state.entries;
            }
        }
        let job = &mut states.countries_job;
        (job.prefixes_v4, job.prefixes_v6, job.entries) = (v4, v6, entries);
    }

    /// A `csv` or `archive` feed: one download fills every country assigned to it.
    pub(super) async fn attempt_database(
        &self,
        config: &Arc<DitchConfig>,
        source: &ResolvedSource,
        before: &SourceState,
        trigger: Trigger,
    ) -> Attempt {
        let assigned = match resolved_countries(&config.feeds) {
            Some(resolved) => resolved.of_feed(&source.name),
            None => BTreeSet::new(),
        };
        if assigned.is_empty() {
            return Attempt::failed("feeds.countries assigns this feed no country");
        }
        let url = match FeedUrl::parse(&source.url) {
            Ok(url) => url,
            Err(err) => return Attempt::failed(err),
        };
        for iso in &assigned {
            if let Err(err) = super::check_collision(&self.country_path(iso)) {
                return Attempt::failed(err);
            }
        }
        let protected = self.protected(config).await;
        let protected_digest = Some(protected.clone().digest());
        let complete = assigned.iter().all(|iso| self.country_path(iso).is_file());
        let validators = if before.url.as_deref() == Some(source.url.as_str())
            && complete
            && before.digest.is_some()
            && before.protected_digest == protected_digest
            && before.file.as_deref() == Some(database_files(&assigned).as_str())
        {
            Validators {
                etag: before.etag.clone(),
                last_modified: before.last_modified.clone(),
            }
        } else {
            Validators::default()
        };

        let mut body = Vec::new();
        let fetched = self
            .inner
            .fetcher
            .fetch(
                &url,
                source.allow_insecure,
                &validators,
                source.max_bytes,
                &mut |chunk: &[u8]| body.extend_from_slice(chunk),
            )
            .await;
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

        let (format, csv) = (source.format, source.csv);
        let floors = (source.min_prefix_v4, source.min_prefix_v6);
        let wanted = assigned.clone();
        let parsed = tokio::task::spawn_blocking(move || {
            let unpacked = unpack(body, MAX_UNPACKED_BYTES)?;
            let sets =
                database::parse(unpacked, format, &csv, &|iso| wanted.contains(iso), floors)?;
            Ok::<_, String>(guard_all(sets, &wanted, floors, &protected))
        })
        .await;
        let (guarded, _summary) = match parsed {
            Ok(Ok(parsed)) => parsed,
            Ok(Err(err)) => return Attempt::failed(err),
            Err(err) => return Attempt::failed(err.to_string()),
        };

        let shown = source.shown_url();
        let (mut results, mut changed) = (Vec::new(), false);
        let mut total = Attempt {
            outcome: Outcome::Unchanged,
            bytes,
            entries_after: 0,
            removed: Removed::default(),
            invalid_lines: 0,
            error: None,
        };
        let mut digests = Vec::new();
        for item in guarded {
            let before_iso = self.state_of(&StateKey::Country(item.iso.clone()));
            let mut attempt = Attempt {
                invalid_lines: item.invalid_lines,
                ..Attempt::pending()
            };
            let target = self.country_target(
                &item.iso,
                source.url.clone(),
                source.min_entries,
                source.max_shrink_milli,
            );
            let header = Header::new(
                format!("country set `{}` from feed `{}`", item.iso, source.name),
                &shown,
                &validators,
                unix_now(),
                &item.guarded,
            );
            digests.push(format!("{}:{}", item.iso, item.guarded.digest));
            let started_at = unix_now();
            changed |= self
                .commit(
                    &target,
                    &before_iso,
                    item.guarded,
                    header,
                    &validators,
                    protected_digest.clone(),
                    item.first_invalid,
                    &mut attempt,
                )
                .await;
            let record = RunRecord {
                started_at,
                duration_ms: 0,
                trigger,
                outcome: attempt.outcome,
                bytes: 0,
                entries_before: before_iso.entries,
                entries_after: attempt.entries_after,
                removed: attempt.removed,
                invalid_lines: attempt.invalid_lines,
                error: attempt.error.clone(),
            };
            self.record_country(&item.iso, &record);
            total.entries_after += attempt.entries_after;
            total.invalid_lines += attempt.invalid_lines;
            total.removed.too_broad += attempt.removed.too_broad;
            total.removed.bogons += attempt.removed.bogons;
            total.removed.protected += attempt.removed.protected;
            results.push(CountryResult {
                iso: item.iso,
                outcome: attempt.outcome,
                entries: attempt.entries_after,
                error: attempt.error,
            });
        }
        total.outcome = job_outcome(&results);
        total.error = summarize_errors(&results);
        if changed && let Err(err) = self.publish().await {
            total.outcome = Outcome::Failed;
            total.error = Some(err);
        }
        let all_applied = results.iter().all(|result| result.outcome.succeeded());
        let digest = crate::cluster::sha256_hex(digests.join("\n").as_bytes());
        let (v4, v6) = assigned.iter().fold((0, 0), |(v4, v6), iso| {
            let state = self.state_of(&StateKey::Country(iso.clone()));
            (v4 + state.prefixes_v4, v6 + state.prefixes_v6)
        });
        let entries = total.entries_after;
        let now = unix_now();
        self.update(&source.name, |state| {
            state.file = Some(database_files(&assigned));
            state.url = Some(source.url.clone());
            state.protected_digest = protected_digest;
            state.digest = all_applied.then_some(digest);
            state.etag = validators.etag;
            state.last_modified = validators.last_modified;
            if changed {
                state.last_change = Some(now);
                state.last_change_entries = super::signed_delta(entries, state.entries);
            }
            state.entries = entries;
            state.prefixes_v4 = v4;
            state.prefixes_v6 = v6;
            state.removed = total.removed;
        });
        total
    }

    /// The operator's own database: an archive or a CSV. Countries RIPEstat or a feed fills are
    /// skipped; the rest pass the same guards as a feed, without the shrink guard, since the
    /// operator chose to replace them.
    pub async fn import_countries(
        &self,
        body: Vec<u8>,
        request: ImportRequest,
    ) -> Result<ImportReport, String> {
        if !request.format.is_country_database() {
            return Err("import a csv or an archive".to_string());
        }
        if request.format == FeedFormat::Csv {
            super::presets::check_csv(&request.csv)?;
        }
        let config = self.inner.engine.snapshot();
        let resolved = resolved_countries(&config.feeds);
        let only = request.only.as_deref().map(parse_codes).transpose()?;
        let writer = |iso: &str| resolved.as_ref().and_then(|resolved| resolved.writer(iso));
        let protected = self.protected(&config).await;
        let protected_digest = Some(protected.clone().digest());

        let wanted: BTreeSet<String> = super::iso::all_codes()
            .filter(|iso| {
                only.as_ref()
                    .is_none_or(|only| only.iter().any(|o| o == iso))
            })
            .map(str::to_owned)
            .collect();
        let (format, csv) = (request.format, request.csv);
        let floors = DEFAULT_MIN_PREFIX;
        let keep = wanted.clone();
        let parsed = tokio::task::spawn_blocking(move || {
            let unpacked = unpack(body, MAX_UNPACKED_BYTES)?;
            let sets = database::parse(unpacked, format, &csv, &|iso| keep.contains(iso), floors)?;
            let present: BTreeSet<String> = sets.sets.keys().cloned().collect();
            Ok::<_, String>(guard_all(sets, &present, floors, &protected))
        })
        .await
        .map_err(|err| err.to_string())??;
        let (guarded, summary) = parsed;

        let (mut countries, mut skipped, mut changed) = (Vec::new(), Vec::new(), false);
        for item in guarded {
            if let Some(written_by) = writer(&item.iso) {
                skipped.push(SkippedCountry {
                    iso: item.iso,
                    written_by,
                });
                continue;
            }
            if request.dry_run {
                countries.push(CountryResult {
                    outcome: if item.guarded.entries == 0 {
                        Outcome::Rejected
                    } else {
                        Outcome::Updated
                    },
                    entries: item.guarded.entries,
                    iso: item.iso,
                    error: None,
                });
                continue;
            }
            super::check_collision(&self.country_path(&item.iso))?;
            let before = self.state_of(&StateKey::Country(item.iso.clone()));
            let mut attempt = Attempt {
                invalid_lines: item.invalid_lines,
                ..Attempt::pending()
            };
            let target = self.country_target(&item.iso, PROVIDER_UPLOAD.to_string(), 1, 0);
            let header = Header::new(
                format!("country set `{}`, uploaded", item.iso),
                "upload",
                &Validators::default(),
                unix_now(),
                &item.guarded,
            );
            let started_at = unix_now();
            changed |= self
                .commit(
                    &target,
                    &before,
                    item.guarded,
                    header,
                    &Validators::default(),
                    protected_digest.clone(),
                    item.first_invalid,
                    &mut attempt,
                )
                .await;
            self.record_country(
                &item.iso,
                &RunRecord {
                    started_at,
                    duration_ms: 0,
                    trigger: Trigger::Upload,
                    outcome: attempt.outcome,
                    bytes: 0,
                    entries_before: before.entries,
                    entries_after: attempt.entries_after,
                    removed: attempt.removed,
                    invalid_lines: attempt.invalid_lines,
                    error: attempt.error.clone(),
                },
            );
            countries.push(CountryResult {
                iso: item.iso,
                outcome: attempt.outcome,
                entries: attempt.entries_after,
                error: attempt.error,
            });
        }
        if changed {
            self.publish().await?;
        }
        if !request.dry_run {
            self.save().await;
        }
        Ok(ImportReport {
            dry_run: request.dry_run,
            database: summary,
            countries,
            skipped,
        })
    }

    /// "Apply anyway" for a country the shrink guard held.
    pub async fn apply_held_country(&self, raw: &str) -> Result<RunRecord, String> {
        let iso = country_code(raw)
            .ok_or_else(|| format!("`{raw}` is no ISO 3166-1 alpha-2 country code"))?;
        let config = self.inner.engine.snapshot();
        let writer = resolved_countries(&config.feeds).and_then(|resolved| resolved.writer(&iso));
        if writer.is_some() {
            self.require_fetching()?;
        }
        let _running = self.inner.countries_job.hold().await;
        let key = StateKey::Country(iso.clone());
        let before = self.state_of(&key);
        let held: HeldResult = before
            .held
            .clone()
            .ok_or_else(|| format!("{iso} has no held result"))?;
        let started_at = unix_now();
        let clock = Instant::now();
        self.place_held(
            &key,
            &held,
            self.country_held_path(&iso),
            self.country_path(&iso),
        )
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
        self.record_country(&iso, &record);
        self.save().await;
        info!(country = %iso, entries = held.entries, "Applied a held country update");
        Ok(record)
    }

    #[must_use]
    pub fn countries_report(&self) -> CountriesReport {
        let config = self.inner.engine.load();
        let resolved = resolved_countries(&config.feeds);
        let states = self.inner.states.lock().expect("state lock").clone();
        let mut codes: BTreeSet<String> = states.countries.keys().cloned().collect();
        if let Some(resolved) = &resolved {
            codes.extend(resolved.codes.keys().cloned());
        }
        codes.extend(
            self.inner
                .ip_sets
                .load()
                .sets()
                .iter()
                .filter(|set| set.category == IpSetCategory::GeoIp)
                .filter_map(|set| country_code(&set.name)),
        );
        let countries = codes
            .into_iter()
            .map(|iso| {
                let mut state = states.countries.get(&iso).cloned().unwrap_or_default();
                state.history.clear();
                // Anything else came from a country database, whose URL holds a licence key, also
                // after the feed was given another URL or removed.
                state.url = state.url.map(|url| {
                    if url == PROVIDER_UPLOAD || url == self.inner.ripe.country_url(&iso) {
                        url
                    } else {
                        super::presets::redacted_url(&url)
                    }
                });
                CountryView {
                    provider: resolved
                        .as_ref()
                        .and_then(|resolved| resolved.codes.get(&iso))
                        .map(ToString::to_string),
                    file: self.country_path(&iso).is_file(),
                    iso,
                    state,
                }
            })
            .collect();
        let mut job = states.countries_job;
        job.history.clear();
        CountriesReport {
            node_id: config.node_id.clone(),
            fetches_here: super::fetches_here(&config, self.inner.mode),
            configured: resolved.is_some(),
            schedule: resolved.map(|resolved| resolved.schedule_config),
            running: self.countries_running(),
            job,
            progress: self.inner.countries_job.progress(),
            countries,
        }
    }

    #[must_use]
    pub fn country_history(&self, raw: &str) -> Option<Vec<RunRecord>> {
        let states = self.inner.states.lock().expect("state lock");
        let history = if raw == JOB {
            Some(&states.countries_job.history)
        } else {
            states
                .countries
                .get(&country_code(raw)?)
                .map(|state| &state.history)
        };
        history.map(|history| history.iter().rev().cloned().collect())
    }

    /// The next run of the RIPEstat job, worked out again whenever its definition changes.
    /// RIPEstat countries added since the last plan that were never fetched here, so that a
    /// country picked in the panel gets its set now and not at the next scheduled run. Empty on
    /// the first plan after a start, which keeps the boot delay, and for a manual schedule.
    pub(super) fn added_countries(&self, resolved: &ResolvedCountries) -> Vec<String> {
        let booting = unix_now() < self.inner.started_at + self.inner.boot_delay.as_secs();
        let planned = self.inner.planned_countries.lock().expect("plan lock");
        if (planned.is_none() && booting)
            || planned.as_ref() == Some(resolved)
            || resolved.schedule == Schedule::Manual
        {
            return Vec::new();
        }
        let states = self.inner.states.lock().expect("state lock");
        resolved
            .ripe_codes()
            .into_iter()
            .filter(|iso| !states.countries.contains_key(iso))
            .collect()
    }

    pub(super) fn plan_countries(
        &self,
        config: &DitchConfig,
        resolved: &ResolvedCountries,
        now: u64,
    ) -> Option<u64> {
        let mut planned = self.inner.planned_countries.lock().expect("plan lock");
        let mut states = self.inner.states.lock().expect("state lock");
        let job = &mut states.countries_job;
        if planned.as_ref() == Some(resolved) {
            return job.next_run;
        }
        *planned = Some(resolved.clone());
        let earliest = self.inner.started_at + self.inner.boot_delay.as_secs();
        let jitter = resolved
            .schedule
            .interval(now as i64)
            .map_or(0, |interval| super::jitter(&config.node_id, JOB, interval));
        job.next_run = initial_run(&resolved.schedule, job.last_success, now, earliest, jitter);
        job.next_run
    }
}

/// `geoip/PL.cidr, geoip/DE.cidr` for a feed's state.
fn database_files(assigned: &BTreeSet<String>) -> String {
    assigned
        .iter()
        .map(|iso| format!("geoip/{iso}.cidr"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Every country in `wanted` gets a result, so a country missing from the database is refused by
/// `min_entries` like an empty download.
fn guard_all(
    mut sets: database::CountrySets,
    wanted: &BTreeSet<String>,
    floors: (u8, u8),
    protected: &RangeSet,
) -> (Vec<Guarded>, DatabaseSummary) {
    let summary = sets.summary();
    let guarded = wanted
        .iter()
        .map(|iso| {
            let parser = sets
                .sets
                .remove(iso)
                .unwrap_or_else(|| ListParser::with_format(FeedFormat::Plain, floors.0, floors.1));
            let (invalid_lines, first_invalid) =
                (parser.invalid_lines, parser.first_invalid.clone());
            Guarded {
                iso: iso.clone(),
                guarded: guards::apply(parser, Some(protected)),
                invalid_lines: invalid_lines + summary.invalid_rows,
                first_invalid: first_invalid.or_else(|| summary.first_invalid.clone()),
            }
        })
        .collect();
    (guarded, summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CountriesConfig, FeedSourceConfig};

    fn countries(codes: &[&str]) -> CountriesConfig {
        CountriesConfig {
            codes: codes.iter().map(|code| (*code).to_string()).collect(),
            ..CountriesConfig::default()
        }
    }

    fn database_feed(name: &str) -> FeedSourceConfig {
        FeedSourceConfig {
            url: Some("https://download.example/db.csv.gz?key=s3cret".into()),
            category: Some(FeedCategory::Geoip),
            format: Some(FeedFormat::Csv),
            preset: None,
            ..FeedSourceConfig::from_preset(name, "x")
        }
    }

    #[test]
    fn codes_are_checked_deduplicated_and_assigned() {
        let mut config = FeedsConfig {
            sources: vec![database_feed("dbip")],
            countries: Some(countries(&["pl", "PL", "de", "CN"])),
            ..FeedsConfig::default()
        };
        if let Some(countries) = &mut config.countries {
            countries.overrides.insert("de".into(), "dbip".into());
            countries.overrides.insert("CN".into(), "upload".into());
        }
        let resolved = resolve_countries(&config)
            .expect("valid")
            .expect("configured");
        assert_eq!(resolved.ripe_codes(), ["PL"]);
        assert_eq!(resolved.of_feed("dbip"), BTreeSet::from(["DE".to_string()]));
        assert_eq!(resolved.writer("CN"), None);
        assert_eq!(resolved.writer("PL").as_deref(), Some(JOB));
        assert_eq!(resolved.schedule, Schedule::Every(24 * 3600));
    }

    #[test]
    fn conflicting_or_unknown_assignments_are_refused() {
        type Change = fn(&mut FeedsConfig);
        let cases: [(Change, &str); 8] = [
            (|c| c.countries = Some(countries(&["XX"])), "no ISO"),
            (|c| c.countries = Some(countries(&["UK"])), "no ISO"),
            (
                |c| {
                    let mut chosen = countries(&["PL"]);
                    chosen.overrides.insert("DE".into(), "upload".into());
                    c.countries = Some(chosen);
                },
                "not in feeds.countries.codes",
            ),
            (
                |c| {
                    let mut chosen = countries(&["PL"]);
                    chosen.provider = "nobody".into();
                    c.countries = Some(chosen);
                },
                "provider",
            ),
            (
                |c| {
                    c.sources.push(FeedSourceConfig {
                        url: Some("https://lists.example/pl.txt".into()),
                        category: Some(FeedCategory::Geoip),
                        preset: None,
                        ..FeedSourceConfig::from_preset("pl", "x")
                    });
                    c.countries = Some(countries(&["PL"]));
                },
                "both write geoip/PL.cidr",
            ),
            (
                |c| c.sources.push(database_feed("dbip")),
                "assigns it no country",
            ),
            (
                |c| {
                    let mut chosen = countries(&["PL"]);
                    chosen.schedule = Some(FeedSchedule::Every("1h".into()));
                    c.countries = Some(chosen);
                },
                "the minimum is 6 hours",
            ),
            (
                |c| {
                    c.sources.push(FeedSourceConfig {
                        url: Some("https://lists.example/m.txt".into()),
                        category: Some(FeedCategory::Malicious),
                        preset: None,
                        ..FeedSourceConfig::from_preset("plain", "x")
                    });
                    let mut chosen = countries(&["PL"]);
                    chosen.provider = "plain".into();
                    c.countries = Some(chosen);
                },
                "no csv or archive feed",
            ),
        ];
        for (change, needle) in cases {
            let mut config = FeedsConfig::default();
            change(&mut config);
            let err = resolve_countries(&config).expect_err(needle);
            assert!(err.contains(needle), "{needle}: {err}");
        }
    }

    #[test]
    fn a_job_counts_as_failed_when_any_country_did_not_update() {
        let result = |iso: &str, outcome| CountryResult {
            iso: iso.into(),
            outcome,
            entries: 1,
            error: (!matches!(outcome, Outcome::Updated | Outcome::Unchanged))
                .then(|| "why".to_string()),
        };
        assert_eq!(
            job_outcome(&[
                result("PL", Outcome::Updated),
                result("DE", Outcome::Unchanged)
            ]),
            Outcome::Updated
        );
        assert_eq!(
            job_outcome(&[
                result("PL", Outcome::Updated),
                result("DE", Outcome::Rejected)
            ]),
            Outcome::Failed
        );
        assert_eq!(
            job_outcome(&[result("PL", Outcome::Rejected)]),
            Outcome::Rejected
        );
        assert_eq!(
            job_outcome(&[
                result("PL", Outcome::Unchanged),
                result("DE", Outcome::Held)
            ]),
            Outcome::Held
        );
        let many: Vec<CountryResult> = ["A1", "A2", "A3", "A4", "A5", "A6", "A7"]
            .iter()
            .map(|iso| result(iso, Outcome::Failed))
            .collect();
        let text = summarize_errors(&many).expect("errors");
        assert!(text.starts_with("A1: why; A2: why"), "{text}");
        assert!(text.ends_with("and 2 more"), "{text}");
    }
}
