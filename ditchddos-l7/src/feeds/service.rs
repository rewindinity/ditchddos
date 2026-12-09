use super::{
    BOOT_DELAY, Feeds, FeedsService, Fetcher, IDLE_RECHECK, Inner, Pacing, RIPESTAT,
    ResolvedSource, RipeClient, Schedule, SourceState, StateKey, Trigger, fetches_here, jitter,
    job, resolved_agent_sources, resolved_asns, resolved_countries, resolved_sources, state,
    unix_now,
};
use crate::cli::OperatingMode;
use crate::cluster::ClusterManager;
use crate::config::{ConfigEngine, DitchConfig, FetchOn};
use crate::ipset::IpSetManager;
use crate::layout::DirectoryLayout;
use crate::xdp::XdpMaps;
use std::collections::HashSet;
use std::fs;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{Notify, oneshot};
use tracing::{info, warn};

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
                rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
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
                countries_job: job::JobSlot::default(),
                planned_countries: Mutex::new(None),
                asns_job: job::JobSlot::default(),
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

    /// Looks at the schedule again now, such as when this node starts fetching for itself.
    pub fn wake(&self) {
        self.inner.wake.notify_one();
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

    pub(super) fn run_lock(&self, name: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut runs = self.inner.runs.lock().expect("run lock");
        Arc::clone(runs.entry(name.to_owned()).or_default())
    }

    pub(super) fn is_running(&self, name: &str) -> bool {
        self.run_lock(name).try_lock().is_err()
    }

    pub(super) fn state(&self, name: &str) -> SourceState {
        self.state_of(&StateKey::Source(name.to_owned()))
    }

    pub(super) fn update(&self, name: &str, change: impl FnOnce(&mut SourceState)) {
        self.update_key(&StateKey::Source(name.to_owned()), change);
    }

    pub(super) fn update_key(&self, key: &StateKey, change: impl FnOnce(&mut SourceState)) {
        let mut states = self.inner.states.lock().expect("state lock");
        change(match key {
            StateKey::Source(name) => states.sources.entry(name.clone()).or_default(),
            StateKey::Country(iso) => states.countries.entry(iso.clone()).or_default(),
            StateKey::CountriesJob => &mut states.countries_job,
            StateKey::Asn(name) => states.asns.entry(name.clone()).or_default(),
            StateKey::AsnsJob => &mut states.asns_job,
        });
    }

    pub(super) fn state_of(&self, key: &StateKey) -> SourceState {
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

    pub(super) async fn save(&self) {
        let _serialized = self.inner.saving.lock().await;
        let snapshot = self.inner.states.lock().expect("state lock").clone();
        let path = self.inner.layout.feeds_state_file();
        match tokio::task::spawn_blocking(move || state::save(&path, &snapshot)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => warn!(%err, "Failed to save the feed state"),
            Err(err) => warn!(%err, "The feed state task failed"),
        }
    }

    pub(super) fn source(&self, name: &str) -> Result<(Arc<DitchConfig>, ResolvedSource), String> {
        let config = self.inner.engine.snapshot();
        let source = resolved_sources(&config.feeds)
            .into_iter()
            .find(|source| source.name == name)
            .ok_or_else(|| format!("no feed named `{name}`"))?;
        Ok((config, source))
    }

    pub(super) fn require_fetching(&self) -> Result<(), String> {
        if self.fetches_here() {
            return Ok(());
        }
        Err(match self.inner.engine.load().feeds.fetch_on {
            FetchOn::Panel => "feeds are fetched on the panel node, not here".to_string(),
            FetchOn::EachNode => "this node has no WAF, so it fetches no feeds".to_string(),
        })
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
}
