use super::files::{Header, check_collision, join_error, write_list};
use super::{
    ASNS_JOB, Attempt, COUNTRIES_JOB, FeedUrl, Feeds, Fetched, HeldResult, Outcome,
    RETRY_BACKOFF_SECS, ResolvedSource, RunRecord, RunSummary, Schedule, SourceState, StateKey,
    Target, Trigger, Validators, fetch, guards, jitter, resolved_asns, resolved_countries,
    signed_delta, unix_now,
};
use crate::bans::{ProtectedNetworks, local_addresses};
use crate::config::DitchConfig;
use crate::ipset::{IpSetCategory, RangeSet, asn_set_name, read_networks};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tracing::{info, warn};

impl Feeds {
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

    pub(super) fn finish(&self, config: &DitchConfig, source: &ResolvedSource, record: &RunRecord) {
        self.finish_key(
            config,
            &StateKey::Source(source.name.clone()),
            &source.name,
            &source.schedule,
            record,
        );
    }

    /// Plans the next run: the regular one after a success, a backoff retry after a failure.
    pub(super) fn finish_key(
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

    pub(super) fn held_path(&self, name: &str) -> PathBuf {
        self.inner
            .layout
            .feeds_held_dir()
            .join(format!("{name}.held.cidr"))
    }

    pub(super) fn output_path(&self, source: &ResolvedSource) -> PathBuf {
        source
            .file_kind()
            .dir(&self.inner.layout)
            .join(source.file_name())
    }

    pub(super) async fn protected(&self, config: &Arc<DitchConfig>) -> RangeSet {
        self.protected_for(config, true).await
    }

    /// ASN sets loaded as L3 `pass` count as protected for every other list, never for the ASN
    /// sets themselves, which would otherwise empty themselves.
    pub(super) async fn protected_for(
        &self,
        config: &Arc<DitchConfig>,
        asn_pass: bool,
    ) -> RangeSet {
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
    pub(super) async fn commit(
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
    pub(super) async fn publish(&self) -> Result<(), String> {
        let reloaded = self.inner.ip_sets.reload().await;
        if let Some(manager) = self.inner.cluster.get() {
            manager.request_sync();
        }
        reloaded
            .map(drop)
            .map_err(|err| format!("the list was written, but the IP sets did not reload: {err}"))
    }
}
