use super::fetch::Validators;
use super::guards::{self, ListParser};
use super::job;
use super::schedule::Schedule;
use super::state::{HeldResult, Outcome, Removed, RunRecord, SourceState, Trigger};
use super::{Attempt, Feeds, Header, StateKey, Target, initial_run, unix_now};
use crate::cluster::FileKind;
use crate::config::{DitchConfig, FeedFormat, FeedSchedule, FeedsConfig, PROVIDER_RIPE};
use crate::ipset::{
    IpSetCategory, RangeSet, asn_group_name, asn_number, asn_set_name, read_networks,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tracing::{info, warn};

/// The RIPEstat ASN job's name in the state, metrics, health and `ditchddos feeds update`.
pub const JOB: &str = "asns";
const DEFAULT_EVERY: &str = "24h";
const DEFAULT_MIN_PREFIX: (u8, u8) = (8, 16);
const DEFAULT_SHRINK_MILLI: u32 = 500;
/// At RIPEstat's pace of one request at a time, about ten minutes.
pub const MAX_ASNS: usize = 1000;
const MAX_GROUPS: usize = 64;
const LOOKUP_TTL_SECS: u64 = 24 * 3600;
const MAX_LOOKUPS_CACHED: usize = 4096;

/// `feeds.asns` checked. Every AS a group names is fetched as its own set too, so that the
/// longest prefix can say which AS an address belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAsns {
    pub numbers: BTreeSet<u32>,
    pub groups: BTreeMap<String, BTreeSet<u32>>,
    pub schedule: Schedule,
    pub schedule_config: FeedSchedule,
    pub min_entries: u64,
    pub max_shrink_milli: u32,
}

impl ResolvedAsns {
    /// Set names, which are also the file stems: `AS<n>` and `group-<name>`.
    #[must_use]
    pub fn set_names(&self) -> Vec<String> {
        self.numbers
            .iter()
            .map(|number| format!("AS{number}"))
            .chain(self.groups.keys().map(|group| format!("group-{group}")))
            .collect()
    }

    #[must_use]
    pub fn writes(&self, file: &str) -> bool {
        match asn_set_name(file) {
            Some(name) => self
                .set_names()
                .iter()
                .any(|own| own.eq_ignore_ascii_case(&name)),
            None => false,
        }
    }

    #[must_use]
    pub fn groups_of(&self, number: u32) -> Vec<&str> {
        self.groups
            .iter()
            .filter(|(_, members)| members.contains(&number))
            .map(|(group, _)| group.as_str())
            .collect()
    }
}

pub fn resolve_asns(config: &FeedsConfig) -> Result<Option<ResolvedAsns>, String> {
    let Some(asns) = &config.asns else {
        return Ok(None);
    };
    if asns.provider != PROVIDER_RIPE {
        return Err(format!(
            "feeds.asns.provider is \"ripe\", not `{}`; upload ASN sets under ipsets/asn instead",
            asns.provider
        ));
    }
    let parse = |raw: &str, place: &str| {
        asn_number(raw).ok_or_else(|| format!("{place}: `{raw}` is no AS number"))
    };
    let mut numbers = BTreeSet::new();
    for raw in &asns.numbers {
        numbers.insert(parse(raw, "feeds.asns.numbers")?);
    }
    if asns.groups.len() > MAX_GROUPS {
        return Err(format!(
            "feeds.asns.groups holds at most {MAX_GROUPS} groups"
        ));
    }
    let mut groups = BTreeMap::new();
    for (raw, members) in &asns.groups {
        let name = asn_group_name(raw).ok_or_else(|| {
            format!("feeds.asns.groups: `{raw}` is no group name; use letters, digits, - and _")
        })?;
        if members.is_empty() {
            return Err(format!("feeds.asns.groups.{raw} names no AS"));
        }
        let place = format!("feeds.asns.groups.{raw}");
        let members = members
            .iter()
            .map(|member| parse(member, &place))
            .collect::<Result<BTreeSet<u32>, String>>()?;
        numbers.extend(&members);
        if groups.insert(name, members).is_some() {
            return Err(format!(
                "feeds.asns.groups names `{raw}` twice; names ignore case"
            ));
        }
    }
    if numbers.len() > MAX_ASNS {
        return Err(format!(
            "feeds.asns names {} ASes; at most {MAX_ASNS}",
            numbers.len()
        ));
    }

    let schedule_config = asns
        .schedule
        .clone()
        .unwrap_or_else(|| FeedSchedule::Every(DEFAULT_EVERY.to_string()));
    let schedule = super::check_schedule(
        &schedule_config,
        unix_now() as i64,
        super::MIN_RIPE_INTERVAL_SECS,
    )
    .map_err(|err| format!("feeds.asns.schedule: {err}"))?;
    let max_shrink_milli = asns
        .max_shrink_ratio
        .map_or(DEFAULT_SHRINK_MILLI, |ratio| ratio.milli());
    if max_shrink_milli > 1000 {
        return Err("feeds.asns.max_shrink_ratio is at most 1".to_string());
    }
    Ok(Some(ResolvedAsns {
        numbers,
        groups,
        schedule,
        schedule_config,
        min_entries: asns.min_entries.unwrap_or(1).max(1),
        max_shrink_milli,
    }))
}

#[must_use]
pub fn resolved_asns(config: &FeedsConfig) -> Option<ResolvedAsns> {
    resolve_asns(config).ok().flatten()
}

/// A list of AS numbers bundled with the binary, which the panel offers as a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AsnList {
    /// Also the group name it suggests.
    pub name: &'static str,
    pub source: &'static str,
    pub numbers: Vec<u32>,
}

const BAD_ASN_LIST: &str = include_str!("asn_lists/bad-asn-list.csv");

/// `bad-asn-list.csv` rows are `<number>,"<holder>"` after an `ASN,Entity` header.
#[must_use]
pub fn asn_lists() -> Vec<AsnList> {
    let numbers: BTreeSet<u32> = BAD_ASN_LIST
        .lines()
        .filter_map(|line| line.split(',').next()?.trim().parse().ok())
        .collect();
    vec![AsnList {
        name: "bad_asn",
        source: "https://github.com/brianhama/bad-asn-list",
        numbers: numbers.into_iter().collect(),
    }]
}

/// "Which AS is this address?", answered by RIPEstat `network-info` on demand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkLookup {
    pub ip: IpAddr,
    pub prefix: Option<String>,
    pub asns: Vec<LookupAsn>,
    pub looked_up_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupAsn {
    pub name: String,
    pub number: u32,
    pub holder: Option<String>,
    /// Named in `feeds.asns`, directly or through a group.
    pub configured: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsnResult {
    pub name: String,
    pub outcome: Outcome,
    pub entries: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsnsProgress {
    pub trigger: Option<Trigger>,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub total: usize,
    pub done: usize,
    pub current: Option<String>,
    pub results: Vec<AsnResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsnView {
    /// `AS<n>` or `group-<name>`.
    pub name: String,
    pub number: Option<u32>,
    pub holder: Option<String>,
    /// The groups an AS belongs to, or the members of a group.
    pub groups: Vec<String>,
    pub members: Vec<String>,
    pub configured: bool,
    pub file: bool,
    /// Without the run history.
    pub state: SourceState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsnsReport {
    pub node_id: String,
    pub fetches_here: bool,
    pub configured: bool,
    pub schedule: Option<FeedSchedule>,
    pub running: bool,
    pub job: SourceState,
    pub progress: Option<AsnsProgress>,
    pub asns: Vec<AsnView>,
}

fn job_outcome(results: &[AsnResult]) -> Outcome {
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
    } else {
        Outcome::Unchanged
    }
}

fn summarize_errors(results: &[AsnResult]) -> Option<String> {
    job::summarize_errors(results, |result| (&result.name, result.error.as_deref()))
}

fn add_removed(total: &mut Removed, more: Removed) {
    total.too_broad += more.too_broad;
    total.bogons += more.bogons;
    total.protected += more.protected;
}

impl Feeds {
    fn asn_path(&self, name: &str) -> PathBuf {
        FileKind::Asn
            .dir(&self.inner.layout)
            .join(format!("{name}.cidr"))
    }

    fn asn_target(&self, name: &str, url: String, resolved: &ResolvedAsns) -> Target {
        Target {
            key: StateKey::Asn(name.to_owned()),
            path: self.asn_path(name),
            held_path: self
                .inner
                .layout
                .feeds_held_dir()
                .join("asns")
                .join(format!("{name}.held.cidr")),
            file: format!("asn/{name}.cidr"),
            url,
            min_entries: resolved.min_entries,
            max_shrink_milli: resolved.max_shrink_milli,
        }
    }

    fn record_asn(&self, name: &str, record: &RunRecord) {
        let now = unix_now();
        let failed = !record.outcome.succeeded() && record.outcome != Outcome::Held;
        self.update_key(&StateKey::Asn(name.to_owned()), |state| {
            state.last_attempt = Some(record.started_at);
            if failed {
                state.consecutive_failures += 1;
                state.last_error.clone_from(&record.error);
            } else {
                state.consecutive_failures = 0;
                state.last_error.clone_from(&record.error);
                if record.outcome != Outcome::Held {
                    state.last_success = Some(now);
                }
            }
            state.push_history(record.clone());
        });
    }

    #[must_use]
    pub fn asns_running(&self) -> bool {
        self.inner.asns_job.running()
    }

    /// Starts the job in the background, for the panel; its progress shows in the report.
    pub fn start_asns(&self, only: Option<Vec<String>>) -> Result<(), String> {
        self.require_fetching()?;
        let config = self.inner.engine.snapshot();
        self.asns_to_run(&config, only.as_deref())?;
        let feeds = self.clone();
        tokio::spawn(async move {
            if let Err(err) = feeds.update_asns(only, Trigger::Manual).await {
                warn!(%err, "The ASN job did not run");
            }
        });
        Ok(())
    }

    /// The ASes to fetch, and the groups to build again afterwards.
    fn asns_to_run(
        &self,
        config: &DitchConfig,
        only: Option<&[String]>,
    ) -> Result<(ResolvedAsns, Vec<u32>, Vec<String>), String> {
        let resolved = resolve_asns(&config.feeds)?
            .ok_or_else(|| "feeds.asns is not configured".to_string())?;
        let numbers: Vec<u32> = match only {
            Some(only) if !only.is_empty() => {
                let mut wanted = BTreeSet::new();
                for raw in only {
                    let number =
                        asn_number(raw).ok_or_else(|| format!("`{raw}` is no AS number"))?;
                    if !resolved.numbers.contains(&number) {
                        return Err(format!("AS{number} is not in feeds.asns"));
                    }
                    wanted.insert(number);
                }
                wanted.into_iter().collect()
            }
            _ => resolved.numbers.iter().copied().collect(),
        };
        if numbers.is_empty() {
            return Err("feeds.asns names no AS".to_string());
        }
        let groups = resolved
            .groups
            .iter()
            .filter(|(_, members)| numbers.iter().any(|number| members.contains(number)))
            .map(|(group, _)| group.clone())
            .collect();
        Ok((resolved, numbers, groups))
    }

    /// Fetches each AS from RIPEstat in turn, then builds every group touched as the union of its
    /// members' sets. A failing AS keeps its previous set, which its groups then use.
    pub async fn update_asns(
        &self,
        only: Option<Vec<String>>,
        trigger: Trigger,
    ) -> Result<RunRecord, String> {
        self.require_fetching()?;
        let config = self.inner.engine.snapshot();
        let (resolved, numbers, groups) = self.asns_to_run(&config, only.as_deref())?;
        let _running = self.inner.asns_job.hold().await;
        let started_at = unix_now();
        let clock = Instant::now();
        self.inner.asns_job.begin(AsnsProgress {
            trigger: Some(trigger),
            started_at,
            total: numbers.len() + groups.len(),
            ..AsnsProgress::default()
        });
        self.update_key(&StateKey::AsnsJob, |state| {
            state.last_attempt = Some(started_at);
        });
        info!(
            asns = numbers.len(),
            groups = groups.len(),
            ?trigger,
            "Updating ASN sets from RIPEstat"
        );

        let protected = self.protected_for(&config, false).await;
        let protected_digest = Some(protected.clone().digest());
        let protected = Arc::new(protected);
        let (mut results, mut changed) = (Vec::new(), false);
        let (mut bytes, mut before_total, mut after_total) = (0, 0, 0);
        let mut removed = Removed::default();
        let mut record_one = |feeds: &Self, name: &str, record: RunRecord| {
            feeds.record_asn(name, &record);
            bytes += record.bytes;
            before_total += record.entries_before;
            after_total += record.entries_after;
            add_removed(&mut removed, record.removed);
            if !record.outcome.succeeded() {
                warn!(set = %name, outcome = ?record.outcome, error = ?record.error, "An ASN set was not updated; the previous one stays");
            }
            let result = AsnResult {
                name: name.to_owned(),
                outcome: record.outcome,
                entries: record.entries_after,
                error: record.error,
            };
            feeds.inner.asns_job.update(|progress| {
                progress.done += 1;
                progress.results.push(result.clone());
            });
            results.push(result);
        };

        for number in &numbers {
            let name = format!("AS{number}");
            self.inner
                .asns_job
                .update(|progress| progress.current = Some(name.clone()));
            let before = self.state_of(&StateKey::Asn(name.clone()));
            let url = self.inner.ripe.announced_url(*number);
            let iso_started = unix_now();
            let one_clock = Instant::now();
            let mut attempt = match self.inner.ripe.announced_prefixes(*number).await {
                Err(err) => Attempt::failed(err),
                Ok(announced) => {
                    let mut parser = ListParser::with_format(
                        FeedFormat::Plain,
                        DEFAULT_MIN_PREFIX.0,
                        DEFAULT_MIN_PREFIX.1,
                    );
                    for prefix in &announced.prefixes {
                        parser.entry(prefix);
                    }
                    let mut attempt = Attempt {
                        bytes: announced.bytes,
                        invalid_lines: parser.invalid_lines,
                        ..Attempt::pending()
                    };
                    changed |= self
                        .guard_and_commit(
                            parser,
                            &protected,
                            protected_digest.clone(),
                            self.asn_target(&name, url.clone(), &resolved),
                            &before,
                            format!("ASN set `{name}` from RIPEstat announced-prefixes"),
                            &url,
                            &mut attempt,
                        )
                        .await;
                    attempt
                }
            };
            if attempt.outcome == Outcome::Failed && attempt.entries_after == 0 {
                attempt.entries_after = before.entries;
            }
            if !self.has_holder(&name)
                && let Ok(Some(holder)) = self.inner.ripe.holder(*number).await
            {
                self.inner
                    .states
                    .lock()
                    .expect("state lock")
                    .asn_holders
                    .insert(name.clone(), holder);
            }
            record_one(
                self,
                &name,
                RunRecord {
                    started_at: iso_started,
                    duration_ms: u64::try_from(one_clock.elapsed().as_millis()).unwrap_or(u64::MAX),
                    trigger,
                    outcome: attempt.outcome,
                    bytes: attempt.bytes,
                    entries_before: before.entries,
                    entries_after: attempt.entries_after,
                    removed: attempt.removed,
                    invalid_lines: attempt.invalid_lines,
                    error: attempt.error.clone(),
                },
            );
        }

        for group in &groups {
            let name = format!("group-{group}");
            self.inner
                .asns_job
                .update(|progress| progress.current = Some(name.clone()));
            let members = resolved.groups.get(group).cloned().unwrap_or_default();
            let before = self.state_of(&StateKey::Asn(name.clone()));
            let group_started = unix_now();
            let group_clock = Instant::now();
            let paths: Vec<(String, PathBuf)> = members
                .iter()
                .map(|number| {
                    let member = format!("AS{number}");
                    let path = self.asn_path(&member);
                    (member, path)
                })
                .collect();
            let read = tokio::task::spawn_blocking(move || {
                let mut parser = ListParser::with_format(
                    FeedFormat::Plain,
                    DEFAULT_MIN_PREFIX.0,
                    DEFAULT_MIN_PREFIX.1,
                );
                let mut missing = Vec::new();
                for (member, path) in paths {
                    match read_networks(&path) {
                        Ok(networks) => networks.into_iter().for_each(|n| parser.add(n)),
                        Err(_) => missing.push(member),
                    }
                }
                (parser, missing)
            })
            .await;
            let mut attempt = match read {
                Err(err) => Attempt::failed(err.to_string()),
                Ok((parser, missing)) => {
                    let mut attempt = Attempt::pending();
                    let source = format!("union of {}", members_text(&members));
                    changed |= self
                        .guard_and_commit(
                            parser,
                            &protected,
                            protected_digest.clone(),
                            self.asn_target(&name, source.clone(), &resolved),
                            &before,
                            format!("ASN group `{group}`"),
                            &source,
                            &mut attempt,
                        )
                        .await;
                    if !missing.is_empty() && attempt.error.is_none() {
                        attempt.error = Some(format!("no set yet for {}", missing.join(", ")));
                    }
                    attempt
                }
            };
            if attempt.outcome == Outcome::Failed && attempt.entries_after == 0 {
                attempt.entries_after = before.entries;
            }
            record_one(
                self,
                &name,
                RunRecord {
                    started_at: group_started,
                    duration_ms: u64::try_from(group_clock.elapsed().as_millis())
                        .unwrap_or(u64::MAX),
                    trigger,
                    outcome: attempt.outcome,
                    bytes: 0,
                    entries_before: before.entries,
                    entries_after: attempt.entries_after,
                    removed: attempt.removed,
                    invalid_lines: 0,
                    error: attempt.error.clone(),
                },
            );
        }

        let mut error = summarize_errors(&results);
        let mut outcome = job_outcome(&results);
        if changed && let Err(err) = self.publish().await {
            outcome = Outcome::Failed;
            error = Some(err);
        }
        self.sum_asn_prefixes(&resolved);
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
            &StateKey::AsnsJob,
            JOB,
            &resolved.schedule,
            &record,
        );
        self.inner.asns_job.update(|progress| {
            progress.current = None;
            progress.finished_at = Some(unix_now());
        });
        self.save().await;
        info!(
            outcome = ?record.outcome,
            elapsed_ms = record.duration_ms,
            "Finished the ASN job"
        );
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    async fn guard_and_commit(
        &self,
        parser: ListParser,
        protected: &Arc<RangeSet>,
        protected_digest: Option<String>,
        target: Target,
        before: &SourceState,
        what: String,
        url: &str,
        attempt: &mut Attempt,
    ) -> bool {
        let first_invalid = parser.first_invalid.clone();
        let protected = Arc::clone(protected);
        let guarded = match tokio::task::spawn_blocking(move || {
            guards::apply(parser, Some(&protected))
        })
        .await
        {
            Ok(guarded) => guarded,
            Err(err) => {
                *attempt = Attempt::failed(err.to_string());
                return false;
            }
        };
        let header = Header::new(what, url, &Validators::default(), unix_now(), &guarded);
        self.commit(
            &target,
            before,
            guarded,
            header,
            &Validators::default(),
            protected_digest,
            first_invalid,
            attempt,
        )
        .await
    }

    fn has_holder(&self, name: &str) -> bool {
        self.inner
            .states
            .lock()
            .expect("state lock")
            .asn_holders
            .contains_key(name)
    }

    fn sum_asn_prefixes(&self, resolved: &ResolvedAsns) {
        let mut states = self.inner.states.lock().expect("state lock");
        let (mut v4, mut v6, mut entries) = (0, 0, 0);
        for name in resolved.numbers.iter().map(|number| format!("AS{number}")) {
            if let Some(state) = states.asns.get(&name) {
                v4 += state.prefixes_v4;
                v6 += state.prefixes_v6;
                entries += state.entries;
            }
        }
        let job = &mut states.asns_job;
        (job.prefixes_v4, job.prefixes_v6, job.entries) = (v4, v6, entries);
    }

    /// "Apply anyway" for an AS or group the shrink guard held.
    pub async fn apply_held_asn(&self, raw: &str) -> Result<RunRecord, String> {
        self.require_fetching()?;
        let name = asn_set_name(raw).ok_or_else(|| format!("`{raw}` names no ASN set"))?;
        let config = self.inner.engine.snapshot();
        let resolved = resolve_asns(&config.feeds)?
            .ok_or_else(|| "feeds.asns is not configured".to_string())?;
        let _running = self.inner.asns_job.hold().await;
        let key = StateKey::Asn(name.clone());
        let before = self.state_of(&key);
        let held: HeldResult = before
            .held
            .clone()
            .ok_or_else(|| format!("{name} has no held result"))?;
        let started_at = unix_now();
        let clock = Instant::now();
        let target = self.asn_target(&name, String::new(), &resolved);
        self.place_held(&key, &held, target.held_path, target.path)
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
        self.record_asn(&name, &record);
        self.save().await;
        info!(set = %name, entries = held.entries, "Applied a held ASN update");
        Ok(record)
    }

    #[must_use]
    pub fn asns_report(&self) -> AsnsReport {
        let config = self.inner.engine.load();
        let resolved = resolved_asns(&config.feeds);
        let states = self.inner.states.lock().expect("state lock").clone();
        let mut names: BTreeSet<String> = states.asns.keys().cloned().collect();
        if let Some(resolved) = &resolved {
            names.extend(resolved.set_names());
        }
        names.extend(
            self.inner
                .ip_sets
                .load()
                .sets()
                .iter()
                .filter(|set| set.category == IpSetCategory::Asn)
                .map(|set| set.name.clone()),
        );
        let asns = names
            .into_iter()
            .map(|name| {
                let mut state = states.asns.get(&name).cloned().unwrap_or_default();
                state.history.clear();
                let number = asn_number(&name);
                let group = name.strip_prefix("group-");
                let (groups, members) = match (&resolved, number, group) {
                    (Some(resolved), Some(number), _) => (
                        resolved
                            .groups_of(number)
                            .into_iter()
                            .map(str::to_owned)
                            .collect(),
                        Vec::new(),
                    ),
                    (Some(resolved), None, Some(group)) => (
                        Vec::new(),
                        resolved
                            .groups
                            .get(group)
                            .into_iter()
                            .flatten()
                            .map(|number| format!("AS{number}"))
                            .collect(),
                    ),
                    _ => (Vec::new(), Vec::new()),
                };
                AsnView {
                    configured: resolved.as_ref().is_some_and(|r| r.writes(&name)),
                    holder: states.asn_holders.get(&name).cloned(),
                    file: self.asn_path(&name).is_file(),
                    number,
                    groups,
                    members,
                    name,
                    state,
                }
            })
            .collect();
        let mut job = states.asns_job;
        job.history.clear();
        AsnsReport {
            node_id: config.node_id.clone(),
            fetches_here: super::fetches_here(&config, self.inner.mode),
            configured: resolved.is_some(),
            schedule: resolved.map(|resolved| resolved.schedule_config),
            running: self.asns_running(),
            job,
            progress: self.inner.asns_job.progress(),
            asns,
        }
    }

    #[must_use]
    pub fn asn_history(&self, raw: &str) -> Option<Vec<RunRecord>> {
        let states = self.inner.states.lock().expect("state lock");
        let history = if raw == JOB {
            Some(&states.asns_job.history)
        } else {
            states
                .asns
                .get(&asn_set_name(raw)?)
                .map(|state| &state.history)
        };
        history.map(|history| history.iter().rev().cloned().collect())
    }

    pub(super) fn plan_asns(
        &self,
        config: &DitchConfig,
        resolved: &ResolvedAsns,
        now: u64,
    ) -> Option<u64> {
        let mut planned = self.inner.planned_asns.lock().expect("plan lock");
        let mut states = self.inner.states.lock().expect("state lock");
        let job = &mut states.asns_job;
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

impl Feeds {
    /// Cached for a day, so a busy log view costs RIPEstat little. Nothing on the request path
    /// calls this.
    pub async fn lookup_network(&self, ip: IpAddr) -> Result<NetworkLookup, String> {
        let ip = ip.to_canonical();
        let now = unix_now();
        let configured = || {
            resolved_asns(&self.inner.engine.load().feeds)
                .map(|resolved| resolved.numbers)
                .unwrap_or_default()
        };
        let cached = self
            .inner
            .lookups
            .lock()
            .expect("lookup lock")
            .get(&ip)
            .filter(|cached| now.saturating_sub(cached.looked_up_at) < LOOKUP_TTL_SECS)
            .cloned();
        if let Some(mut cached) = cached {
            let configured = configured();
            for asn in &mut cached.asns {
                asn.configured = configured.contains(&asn.number);
            }
            return Ok(cached);
        }
        let info = self.inner.ripe.network_info(ip).await?;
        let configured = configured();
        let mut asns = Vec::new();
        for number in info.asns {
            let name = format!("AS{number}");
            let known = self
                .inner
                .states
                .lock()
                .expect("state lock")
                .asn_holders
                .get(&name)
                .cloned();
            let holder = match known {
                Some(holder) => Some(holder),
                None => self.inner.ripe.holder(number).await.ok().flatten(),
            };
            asns.push(LookupAsn {
                configured: configured.contains(&number),
                name,
                number,
                holder,
            });
        }
        let lookup = NetworkLookup {
            ip,
            prefix: info.prefix,
            asns,
            looked_up_at: now,
        };
        let mut cache = self.inner.lookups.lock().expect("lookup lock");
        cache.retain(|_, cached| now.saturating_sub(cached.looked_up_at) < LOOKUP_TTL_SECS);
        if cache.len() >= MAX_LOOKUPS_CACHED
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, cached)| cached.looked_up_at)
                .map(|(ip, _)| *ip)
        {
            cache.remove(&oldest);
        }
        cache.insert(ip, lookup.clone());
        Ok(lookup)
    }
}

fn members_text(members: &BTreeSet<u32>) -> String {
    members
        .iter()
        .map(|number| format!("AS{number}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AsnsConfig;

    #[test]
    fn the_bundled_lists_make_valid_groups_within_the_limit() {
        for list in asn_lists() {
            assert!(list.numbers.len() > 500, "{} is nearly empty", list.name);
            assert!(list.numbers.len() <= MAX_ASNS, "{}", list.name);
            let members: Vec<String> = list.numbers.iter().map(|n| format!("AS{n}")).collect();
            let members: Vec<&str> = members.iter().map(String::as_str).collect();
            let resolved = resolve_asns(&asns(&[], &[(list.name, &members)]))
                .expect("valid")
                .expect("configured");
            assert_eq!(resolved.numbers.len(), list.numbers.len());
        }
    }

    fn asns(numbers: &[&str], groups: &[(&str, &[&str])]) -> FeedsConfig {
        FeedsConfig {
            asns: Some(AsnsConfig {
                numbers: numbers.iter().map(|n| (*n).to_string()).collect(),
                groups: groups
                    .iter()
                    .map(|(name, members)| {
                        (
                            (*name).to_string(),
                            members.iter().map(|m| (*m).to_string()).collect(),
                        )
                    })
                    .collect(),
                ..AsnsConfig::default()
            }),
            ..FeedsConfig::default()
        }
    }

    #[test]
    fn group_members_are_fetched_as_their_own_sets() {
        let resolved = resolve_asns(&asns(
            &["as13335", "13335"],
            &[("Hosting", &["AS16509", "14061"])],
        ))
        .expect("valid")
        .expect("configured");
        assert_eq!(
            resolved.numbers,
            BTreeSet::from([13335, 14061, 16509]),
            "deduplicated, members included"
        );
        assert_eq!(
            resolved.set_names(),
            ["AS13335", "AS14061", "AS16509", "group-hosting"]
        );
        assert!(resolved.writes("as16509.cidr"));
        assert!(resolved.writes("group:hosting"));
        assert!(!resolved.writes("AS1"));
        assert_eq!(resolved.groups_of(14061), ["hosting"]);
        assert_eq!(resolved.schedule, Schedule::Every(24 * 3600));
    }

    #[test]
    fn malformed_asn_configurations_are_refused() {
        for (config, needle) in [
            (asns(&["ASX"], &[]), "no AS number"),
            (asns(&["0"], &[]), "no AS number"),
            (asns(&["4294967295"], &[]), "no AS number"),
            (asns(&[], &[("a.b", &["1"])]), "no group name"),
            (asns(&[], &[("empty", &[])]), "names no AS"),
            (asns(&[], &[("x", &["AS1"]), ("X", &["AS2"])]), "twice"),
        ] {
            let err = resolve_asns(&config).expect_err(needle);
            assert!(err.contains(needle), "{needle}: {err}");
        }
        let mut fast = asns(&["1"], &[]);
        if let Some(asns) = &mut fast.asns {
            asns.schedule = Some(FeedSchedule::Every("1h".into()));
        }
        assert!(resolve_asns(&fast).expect_err("fast").contains("6 hours"));
        let mut upload = asns(&["1"], &[]);
        if let Some(asns) = &mut upload.asns {
            asns.provider = "upload".into();
        }
        assert!(
            resolve_asns(&upload)
                .expect_err("provider")
                .contains("ripe")
        );
    }

    #[test]
    fn error_summaries_name_each_set_and_stop_after_five() {
        let result = |name: &str, error: Option<&str>| AsnResult {
            name: name.to_string(),
            outcome: Outcome::Failed,
            entries: 0,
            error: error.map(str::to_string),
        };
        assert_eq!(summarize_errors(&[result("AS1", None)]), None);
        assert_eq!(
            summarize_errors(&[
                result("AS1", Some("timed out")),
                result("AS2", None),
                result("AS3", Some("bad: reply")),
            ])
            .as_deref(),
            Some("AS1: timed out; AS3: bad: reply")
        );
        let many: Vec<AsnResult> = (1..=7)
            .map(|n| result(&format!("AS{n}"), Some("why")))
            .collect();
        assert_eq!(
            summarize_errors(&many).as_deref(),
            Some("AS1: why; AS2: why; AS3: why; AS4: why; AS5: why; and 2 more")
        );
    }
}
