use super::{
    ASNS_JOB, COUNTRIES_JOB, FAILING_AFTER, FeedHealth, FeedStatus, FeedView, Feeds, FeedsReport,
    RunRecord, Schedule, SourceState, fetches_here, redacted_url, resolved_agent_sources,
    resolved_asns, resolved_countries, resolved_sources, unix_now,
};

impl Feeds {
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
