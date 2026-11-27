//! User-Agent sources: lists downloaded on a schedule into `agents/<category>/<name>.txt`. They share
//! the feed engine's names, state, schedules and history, and are normalized like an upload.

use super::fetch::{FeedUrl, Fetched, Validators};
use super::presets::check_schedule;
use super::schedule::{MIN_INTERVAL_SECS, Schedule};
use super::state::{HeldResult, Outcome, Removed, RunRecord, SourceState, Trigger};
use super::{FeedStatus, Feeds, StateKey, initial_run, jitter, rfc3339, unix_now};
use crate::agents::{
    AgentFormat, AgentSyntax, KeepWhere, NormalizeOptions, Normalized, check_category, normalize,
};
use crate::cluster::{FileKind, sha256_hex};
use crate::config::{AgentSourceConfig, AgentsConfig, DitchConfig, FeedSchedule, FeedsConfig};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tracing::{info, warn};

const DEFAULT_MAX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MAX_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_SHRINK_MILLI: u32 = 500;
const MAX_SOURCES: usize = 32;
const MAX_URL_BYTES: usize = 2048;

pub struct AgentPreset {
    pub name: &'static str,
    pub url: &'static str,
    pub category: &'static str,
    pub format: AgentFormat,
    pub syntax: AgentSyntax,
    pub column: Option<&'static str>,
    pub keep: Option<(&'static str, &'static [&'static str])>,
    pub every: &'static str,
    pub min_entries: u64,
}

/// Fresher copies of what the built-in sets were generated from. Their files extend the built-in
/// categories, and a pattern that matches a browser is still left out at load.
pub const AGENT_PRESETS: [AgentPreset; 3] = [
    // 1,489 regexes, 18.4 kB, on 2026-11-15.
    AgentPreset {
        name: "crawler_detect",
        url: "https://raw.githubusercontent.com/JayBizzle/Crawler-Detect/master/raw/Crawlers.txt",
        category: "other_bot",
        format: AgentFormat::Txt,
        syntax: AgentSyntax::Regex,
        column: None,
        keep: None,
        every: "24h",
        min_entries: 1000,
    },
    // 208 agents as the keys of one object, 92 kB, on 2026-11-15.
    AgentPreset {
        name: "ai_robots_txt",
        url: "https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json",
        category: "ai_crawler",
        format: AgentFormat::Json,
        syntax: AgentSyntax::Contains,
        column: None,
        keep: None,
        every: "24h",
        min_entries: 100,
    },
    // 1,572 rows, 434 kB, on 2026-11-15; 1,478 of them graded `none` or `low`.
    AgentPreset {
        name: "awesome_suspicious_agents",
        url: "https://raw.githubusercontent.com/mthcht/awesome-lists/main/Lists/suspicious_http_user_agents_list.csv",
        category: "malicious",
        format: AgentFormat::Csv,
        syntax: AgentSyntax::Glob,
        column: Some("http_user_agent"),
        keep: Some(("metadata_fp_risk", &["none", "low"])),
        every: "24h",
        min_entries: 1000,
    },
];

#[must_use]
pub fn agent_preset(name: &str) -> Option<&'static AgentPreset> {
    AGENT_PRESETS.iter().find(|preset| preset.name == name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAgentSource {
    pub name: String,
    pub preset: Option<&'static str>,
    pub category: String,
    pub url: String,
    pub options: NormalizeOptions,
    pub schedule: Schedule,
    pub schedule_config: FeedSchedule,
    pub allow_insecure: bool,
    pub max_bytes: u64,
    pub min_entries: u64,
    pub max_shrink_milli: u32,
}

impl ResolvedAgentSource {
    /// `<category>/<name>.txt`, a [`FileKind::Agents`] name.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}/{}.txt", self.category, self.name)
    }
}

pub fn resolve_agent_source(source: &AgentSourceConfig) -> Result<ResolvedAgentSource, String> {
    let name = &source.name;
    let context = |error: String| format!("agents.sources `{name}`: {error}");
    if !FileKind::Malicious.accepts_name(&format!("{name}.cidr")) || name.contains('.') {
        return Err(context(
            "a name is letters, digits, dashes and underscores".to_string(),
        ));
    }
    let preset = match &source.preset {
        Some(wanted) => Some(agent_preset(wanted).ok_or_else(|| {
            let known: Vec<&str> = AGENT_PRESETS.iter().map(|preset| preset.name).collect();
            context(format!(
                "unknown preset `{wanted}`; known presets are {}",
                known.join(", ")
            ))
        })?),
        None => None,
    };
    let url = source
        .url
        .clone()
        .or_else(|| preset.map(|preset| preset.url.to_string()))
        .ok_or_else(|| context("needs a `url` or a `preset`".to_string()))?;
    FeedUrl::parse(&url).map_err(context)?;
    if url.len() > MAX_URL_BYTES {
        return Err(context("the URL is too long".to_string()));
    }
    if !url.starts_with("https://") && !source.allow_insecure {
        return Err(context(
            "only HTTPS is fetched unless `allow_insecure` is true".to_string(),
        ));
    }
    let category = source
        .category
        .clone()
        .or_else(|| preset.map(|preset| preset.category.to_string()))
        .ok_or_else(|| context("needs a `category`".to_string()))?;
    check_category(&category).map_err(context)?;
    let format = source
        .format
        .or_else(|| preset.map(|preset| preset.format))
        .unwrap_or_else(|| AgentFormat::guess(&url, b""));
    let keep = source.keep.clone().or_else(|| {
        preset
            .and_then(|preset| preset.keep)
            .map(|(column, values)| KeepWhere {
                column: column.to_string(),
                values: values.iter().map(|value| (*value).to_string()).collect(),
            })
    });
    if keep.is_some() && format == AgentFormat::Txt {
        return Err(context("`keep` needs the csv or json format".to_string()));
    }
    let options = NormalizeOptions {
        format,
        syntax: source
            .syntax
            .or_else(|| preset.map(|preset| preset.syntax))
            .unwrap_or_default(),
        column: source
            .column
            .clone()
            .or_else(|| preset.and_then(|preset| preset.column).map(str::to_string)),
        keep,
    };
    let schedule_config = match (&source.schedule, preset) {
        (Some(schedule), _) => schedule.clone(),
        (None, Some(preset)) => FeedSchedule::Every(preset.every.to_string()),
        (None, None) => FeedSchedule::Every("24h".to_string()),
    };
    let schedule =
        check_schedule(&schedule_config, unix_now() as i64, MIN_INTERVAL_SECS).map_err(context)?;
    let max_bytes = source.max_bytes.unwrap_or(DEFAULT_MAX_BYTES);
    if max_bytes == 0 || max_bytes > MAX_MAX_BYTES {
        return Err(context(format!(
            "`max_bytes` must be between 1 and {MAX_MAX_BYTES}"
        )));
    }
    let max_shrink_milli = source
        .max_shrink_ratio
        .map_or(DEFAULT_SHRINK_MILLI, |ratio| ratio.milli());
    if max_shrink_milli > 1000 {
        return Err(context("`max_shrink_ratio` is at most 1".to_string()));
    }
    Ok(ResolvedAgentSource {
        name: name.clone(),
        preset: preset.map(|preset| preset.name),
        category,
        url,
        options,
        schedule,
        schedule_config,
        allow_insecure: source.allow_insecure,
        max_bytes,
        min_entries: source
            .min_entries
            .or_else(|| preset.map(|preset| preset.min_entries))
            .unwrap_or(1),
        max_shrink_milli,
    })
}

/// Every source resolves, and no name is used twice, here or by an IP feed: they share one state.
pub fn validate_agent_sources(agents: &AgentsConfig, feeds: &FeedsConfig) -> Result<(), String> {
    if agents.sources.len() > MAX_SOURCES {
        return Err(format!(
            "agents.sources holds at most {MAX_SOURCES} sources"
        ));
    }
    let mut names: HashSet<String> = feeds
        .sources
        .iter()
        .map(|source| source.name.to_ascii_lowercase())
        .collect();
    names.insert(super::countries::JOB.to_string());
    names.insert(super::asn::JOB.to_string());
    for source in &agents.sources {
        resolve_agent_source(source)?;
        if !names.insert(source.name.to_ascii_lowercase()) {
            return Err(format!(
                "agents.sources `{}`: a feed, job or other source already has this name",
                source.name
            ));
        }
    }
    Ok(())
}

#[must_use]
pub fn resolved_agent_sources(agents: &AgentsConfig) -> Vec<ResolvedAgentSource> {
    agents
        .sources
        .iter()
        .filter_map(|source| resolve_agent_source(source).ok())
        .collect()
}

/// The source that writes `<category>/<name>.txt`, if any.
#[must_use]
pub fn agent_owner_of(agents: &AgentsConfig, file: &str) -> Option<String> {
    resolved_agent_sources(agents)
        .into_iter()
        .find(|source| source.file_name().eq_ignore_ascii_case(file))
        .map(|source| source.name)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentFeedView {
    pub name: String,
    pub preset: Option<String>,
    pub category: String,
    pub url: String,
    pub format: AgentFormat,
    pub schedule: FeedSchedule,
    /// `<category>/<name>.txt`.
    pub file: String,
    pub running: bool,
    pub state: SourceState,
    #[serde(default)]
    pub status: FeedStatus,
}

struct AgentAttempt {
    outcome: Outcome,
    bytes: u64,
    entries: u64,
    invalid: u64,
    error: Option<String>,
}

impl AgentAttempt {
    fn failed(error: impl Into<String>) -> Self {
        Self {
            outcome: Outcome::Failed,
            bytes: 0,
            entries: 0,
            invalid: 0,
            error: Some(error.into()),
        }
    }
}

impl Feeds {
    pub(super) fn agent_source(
        &self,
        name: &str,
    ) -> Option<(Arc<DitchConfig>, ResolvedAgentSource)> {
        let config = self.inner.engine.snapshot();
        let source = resolved_agent_sources(&config.agents)
            .into_iter()
            .find(|source| source.name == name)?;
        Some((config, source))
    }

    pub(super) fn plan_agent(
        &self,
        config: &DitchConfig,
        source: &ResolvedAgentSource,
        now: u64,
    ) -> Option<u64> {
        let mut planned = self.inner.planned_agents.lock().expect("plan lock");
        let unchanged = planned.get(&source.name) == Some(source);
        let mut states = self.inner.states.lock().expect("state lock");
        let state = states.sources.entry(source.name.clone()).or_default();
        if unchanged {
            return state.next_run;
        }
        planned.insert(source.name.clone(), source.clone());
        let earliest = self.inner.started_at + self.inner.boot_delay.as_secs();
        let spread = source.schedule.interval(now as i64).map_or(0, |interval| {
            jitter(&config.node_id, &source.name, interval)
        });
        state.next_run = initial_run(&source.schedule, state.last_success, now, earliest, spread);
        state.next_run
    }

    fn agent_path(&self, source: &ResolvedAgentSource) -> PathBuf {
        self.inner.layout.agents_dir().join(source.file_name())
    }

    pub(super) fn agent_held_path(&self, name: &str) -> PathBuf {
        self.inner
            .layout
            .feeds_held_dir()
            .join(format!("{name}.held.txt"))
    }

    pub(super) async fn run_agent(
        &self,
        name: &str,
        trigger: Trigger,
    ) -> Result<RunRecord, String> {
        let (config, source) = self
            .agent_source(name)
            .ok_or_else(|| format!("no source named `{name}`"))?;
        let lock = self.run_lock(name);
        let _running = lock.lock().await;
        let started_at = unix_now();
        let clock = Instant::now();
        let before = self.state(name);
        self.update(name, |state| state.last_attempt = Some(started_at));

        let attempt = self.attempt_agent(&source, &before).await;
        let record = RunRecord {
            started_at,
            duration_ms: u64::try_from(clock.elapsed().as_millis()).unwrap_or(u64::MAX),
            trigger,
            outcome: attempt.outcome,
            bytes: attempt.bytes,
            entries_before: before.entries,
            entries_after: attempt.entries,
            removed: Removed::default(),
            invalid_lines: attempt.invalid,
            error: attempt.error.clone(),
        };
        self.finish_key(
            &config,
            &StateKey::Source(name.to_owned()),
            name,
            &source.schedule,
            &record,
        );
        self.save().await;
        match record.outcome {
            Outcome::Failed | Outcome::Rejected => {
                warn!(source = %name, outcome = ?record.outcome, error = ?record.error, "User-Agent source update failed; the previous set stays");
            }
            Outcome::Held => {
                warn!(source = %name, entries = record.entries_after, previous = record.entries_before, "Held a User-Agent source update that shrank the set");
            }
            Outcome::Updated => {
                info!(source = %name, entries = record.entries_after, "Updated a User-Agent source");
            }
            Outcome::Unchanged | Outcome::NotModified => {}
        }
        Ok(record)
    }

    async fn attempt_agent(
        &self,
        source: &ResolvedAgentSource,
        before: &SourceState,
    ) -> AgentAttempt {
        let url = match FeedUrl::parse(&source.url) {
            Ok(url) => url,
            Err(err) => return AgentAttempt::failed(err),
        };
        let path = self.agent_path(source);
        let same_source = before.url.as_deref() == Some(source.url.as_str())
            && before.file.as_deref() == Some(source.file_name().as_str());
        let validators = match &before.held {
            Some(held) if same_source => Validators {
                etag: held.etag.clone(),
                last_modified: held.last_modified.clone(),
            },
            _ if same_source && path.is_file() && before.digest.is_some() => Validators {
                etag: before.etag.clone(),
                last_modified: before.last_modified.clone(),
            },
            _ => Validators::default(),
        };

        let mut body = Vec::new();
        let fetched = {
            let mut sink = |chunk: &[u8]| body.extend_from_slice(chunk);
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
            Err(err) => return AgentAttempt::failed(err),
            Ok(Fetched::NotModified) => {
                return AgentAttempt {
                    outcome: Outcome::NotModified,
                    bytes: 0,
                    entries: before.entries,
                    invalid: 0,
                    error: None,
                };
            }
            Ok(Fetched::Body { validators, bytes }) => (validators, bytes),
        };
        let options = source.options.clone();
        let normalized = match tokio::task::spawn_blocking(move || normalize(&body, &options)).await
        {
            Ok(Ok(normalized)) => normalized,
            Ok(Err(err)) => return AgentAttempt::failed(err),
            Err(err) => return AgentAttempt::failed(err.to_string()),
        };
        let mut attempt = AgentAttempt {
            outcome: Outcome::Updated,
            bytes,
            entries: normalized.entries as u64,
            invalid: normalized.invalid,
            error: None,
        };
        let changed = self
            .commit_agent(source, before, &normalized, &validators, path, &mut attempt)
            .await;
        if changed && let Err(err) = self.publish().await {
            attempt.outcome = Outcome::Failed;
            attempt.error = Some(err);
        }
        attempt
    }

    /// Refused when too small, held when it shrank too far, left alone when unchanged, otherwise
    /// written. Returns whether the file changed.
    async fn commit_agent(
        &self,
        source: &ResolvedAgentSource,
        before: &SourceState,
        normalized: &Normalized,
        validators: &Validators,
        path: PathBuf,
        attempt: &mut AgentAttempt,
    ) -> bool {
        let entries = normalized.entries as u64;
        if entries < source.min_entries {
            attempt.outcome = Outcome::Rejected;
            let mut error = format!(
                "{entries} usable patterns, fewer than min_entries {}",
                source.min_entries
            );
            if let Some(sample) = &normalized.first_invalid {
                error.push_str(&format!(
                    "; {} entries did not parse, the first being {sample:?}",
                    normalized.invalid
                ));
            }
            attempt.error = Some(error);
            return false;
        }
        let digest = sha256_hex(normalized.render(&[]).as_bytes());
        let mut header = vec![
            format!(
                "DitchDDoS User-Agent source `{}`; the next update replaces this file.",
                source.name
            ),
            format!("source: {}", source.url),
            format!("fetched_at: {}", rfc3339(unix_now())),
        ];
        if let Some(etag) = &validators.etag {
            header.push(format!("etag: {etag}"));
        }
        if let Some(last_modified) = &validators.last_modified {
            header.push(format!("last_modified: {last_modified}"));
        }
        header.push(format!("patterns: {entries}"));
        let text = normalized.render(&header);

        let file_exists = path.is_file();
        let previous = if file_exists { before.entries } else { 0 };
        let shrank = previous > 0
            && u128::from(entries) * 1000
                < u128::from(previous) * u128::from(source.max_shrink_milli);
        let now = unix_now();
        if shrank {
            let reason = format!(
                "{entries} patterns, under {}‰ of the {previous} before",
                source.max_shrink_milli
            );
            let same_as_held = before
                .held
                .as_ref()
                .is_some_and(|held| held.digest == digest);
            if !same_as_held {
                let held_path = self.agent_held_path(&source.name);
                if let Err(err) = write_text(held_path, text).await {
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
                entries,
                previous_entries: previous,
                prefixes_v4: 0,
                prefixes_v6: 0,
                digest,
                etag: validators.etag.clone(),
                last_modified: validators.last_modified.clone(),
                removed: Removed::default(),
                reason: reason.clone(),
            };
            let (url, file) = (source.url.clone(), source.file_name());
            self.update(&source.name, |state| {
                state.held = Some(held);
                state.url = Some(url);
                state.file = Some(file);
            });
            attempt.outcome = Outcome::Held;
            attempt.error = Some(reason);
            return false;
        }

        if before.digest.as_deref() == Some(digest.as_str()) && file_exists {
            attempt.outcome = Outcome::Unchanged;
        } else {
            if let Err(err) = write_text(path.clone(), text).await {
                attempt.outcome = Outcome::Failed;
                attempt.error = Some(format!("could not write {}: {err}", path.display()));
                return false;
            }
            attempt.outcome = Outcome::Updated;
        }
        let changed = attempt.outcome == Outcome::Updated;
        let (url, file) = (source.url.clone(), source.file_name());
        let validators = validators.clone();
        self.update(&source.name, |state| {
            state.file = Some(file);
            state.url = Some(url);
            state.etag = validators.etag;
            state.last_modified = validators.last_modified;
            state.digest = Some(digest);
            if changed {
                state.last_change = Some(now);
                state.last_change_entries = super::signed_delta(entries, previous);
            }
            state.entries = entries;
            state.prefixes_v4 = 0;
            state.prefixes_v6 = 0;
            state.held = None;
        });
        let _ = std::fs::remove_file(self.agent_held_path(&source.name));
        changed
    }

    pub(super) async fn apply_held_agent(&self, name: &str) -> Result<RunRecord, String> {
        let (config, source) = self
            .agent_source(name)
            .ok_or_else(|| format!("no source named `{name}`"))?;
        let lock = self.run_lock(name);
        let _running = lock.lock().await;
        let before = self.state(name);
        let held = before
            .held
            .clone()
            .ok_or_else(|| format!("`{name}` has no held result"))?;
        let started_at = unix_now();
        let clock = Instant::now();
        let (from, to) = (self.agent_held_path(name), self.agent_path(&source));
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
            removed: Removed::default(),
            invalid_lines: 0,
            error: published.err(),
        };
        self.finish_key(
            &config,
            &StateKey::Source(name.to_owned()),
            name,
            &source.schedule,
            &record,
        );
        self.save().await;
        info!(source = %name, entries = held.entries, "Applied a held User-Agent source update");
        Ok(record)
    }

    #[must_use]
    pub fn agent_report(&self) -> Vec<AgentFeedView> {
        let config = self.inner.engine.load();
        let states = self.inner.states.lock().expect("state lock").clone();
        let now = unix_now();
        resolved_agent_sources(&config.agents)
            .into_iter()
            .map(|source| {
                let mut state = states
                    .sources
                    .get(&source.name)
                    .cloned()
                    .unwrap_or_default();
                state.history.clear();
                AgentFeedView {
                    status: FeedStatus::of(&source.schedule, &state, self.inner.started_at, now),
                    running: self.is_running(&source.name),
                    file: source.file_name(),
                    preset: source.preset.map(str::to_owned),
                    category: source.category.clone(),
                    url: source.url.clone(),
                    format: source.options.format,
                    schedule: source.schedule_config.clone(),
                    name: source.name,
                    state,
                }
            })
            .collect()
    }

    /// Whether `name` is a User-Agent source rather than an IP feed.
    #[must_use]
    pub fn is_agent_source(&self, name: &str) -> bool {
        self.agent_source(name).is_some()
    }
}

async fn write_text(path: PathBuf, text: String) -> std::io::Result<()> {
    tokio::task::spawn_blocking(move || super::write_text_file(&path, text.as_bytes()))
        .await
        .map_err(std::io::Error::other)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Ratio;

    fn source(name: &str) -> AgentSourceConfig {
        AgentSourceConfig {
            preset: None,
            category: Some("partners".into()),
            url: Some("https://lists.example/agents.txt".into()),
            ..AgentSourceConfig::from_preset(name, "unused")
        }
    }

    #[test]
    fn presets_fill_what_a_source_leaves_out() {
        let resolved = resolve_agent_source(&AgentSourceConfig::from_preset(
            "awesome",
            "awesome_suspicious_agents",
        ))
        .expect("preset");
        assert_eq!(resolved.category, "malicious");
        assert_eq!(resolved.options.format, AgentFormat::Csv);
        assert_eq!(resolved.options.column.as_deref(), Some("http_user_agent"));
        assert_eq!(resolved.file_name(), "malicious/awesome.txt");
        assert_eq!(resolved.min_entries, 1000);
    }

    #[test]
    fn a_source_is_checked_and_shares_names_with_ip_feeds() {
        let plain = source("partners");
        assert!(resolve_agent_source(&plain).is_ok());
        for bad in [
            AgentSourceConfig {
                category: Some("Bad Name".into()),
                ..plain.clone()
            },
            AgentSourceConfig {
                url: Some("http://lists.example/a".into()),
                ..plain.clone()
            },
            AgentSourceConfig {
                max_shrink_ratio: Some(Ratio::from_milli(1500)),
                ..plain.clone()
            },
            AgentSourceConfig {
                preset: Some("nope".into()),
                ..plain.clone()
            },
            AgentSourceConfig {
                keep: Some(KeepWhere {
                    column: "a".into(),
                    values: vec![],
                }),
                format: Some(AgentFormat::Txt),
                ..plain.clone()
            },
        ] {
            assert!(resolve_agent_source(&bad).is_err(), "{bad:?}");
        }
        let agents = AgentsConfig {
            sources: vec![plain.clone()],
        };
        let feeds: FeedsConfig = serde_json::from_value(serde_json::json!({ "sources": [
            { "name": "partners", "preset": "uptimerobot" }
        ] }))
        .expect("feeds");
        assert!(validate_agent_sources(&agents, &feeds).is_err());
        assert!(validate_agent_sources(&agents, &FeedsConfig::default()).is_ok());
        assert_eq!(
            agent_owner_of(&agents, "partners/partners.txt").as_deref(),
            Some("partners")
        );
    }
}
