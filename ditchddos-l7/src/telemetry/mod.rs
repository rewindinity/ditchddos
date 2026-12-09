mod aggregate;
mod event;
mod store;
mod worker;

use crate::config::{ConfigEngine, DitchConfig, TelemetryMode};
use crate::ipset::IpSetManager;
use crate::server::handler::ReqBody;
use crate::server::metadata::RequestContext;
use arc_swap::ArcSwapOption;
use http::Request;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

pub use aggregate::{Counters, LogRecord, OverallRow};
pub use event::RequestProbe;
pub use store::{PostgresTelemetryStore, RetentionCutoffs, TelemetryStore, TelemetryStoreError};

pub(crate) use event::ByteMeter;
pub(crate) use store::ensure_schema;

use aggregate::{DomainTally, Tallies};
use event::RequestEvent;

pub(crate) type TallySlot = crate::server::runtime::Slot<Shared, Arc<DomainTally>>;
use worker::Pipeline;

/// Bounds shutdown against a database that stopped answering. The thread ends on its own once its
/// write times out.
const PIPELINE_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Takes the Postgres URL and the node ID.
pub type StoreOpener =
    Arc<dyn Fn(&str, &str) -> Result<Box<dyn TelemetryStore>, TelemetryStoreError> + Send + Sync>;

#[derive(Default)]
pub(crate) struct Shared {
    /// Empty whenever no pipeline runs, which is the only state `off` ever sees.
    sender: ArcSwapOption<mpsc::Sender<RequestEvent>>,
    tallies: Arc<Tallies>,
    lost: Arc<AtomicU64>,
    /// The store could not be opened, or its last write failed.
    failing: Arc<AtomicBool>,
    opener: Option<StoreOpener>,
}

fn add_lost(lost: &AtomicU64, count: u64) -> u64 {
    lost.fetch_add(count, Ordering::Relaxed) + count
}

/// The default has nowhere to write, so it stays off whatever the configuration says.
#[derive(Clone, Default)]
pub struct Telemetry {
    shared: Arc<Shared>,
}

impl fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Telemetry")
            .field("running", &self.is_running())
            .field("lost_events", &self.lost_events())
            .finish_non_exhaustive()
    }
}

impl Telemetry {
    #[must_use]
    pub fn postgres() -> Self {
        Self::with_store_opener(Arc::new(|url, node_id| {
            let store = PostgresTelemetryStore::open(url, node_id)?;
            Ok(Box::new(store) as Box<dyn TelemetryStore>)
        }))
    }

    #[must_use]
    pub fn with_store_opener(opener: StoreOpener) -> Self {
        Self {
            shared: Arc::new(Shared {
                opener: Some(opener),
                ..Shared::default()
            }),
        }
    }

    #[must_use]
    pub fn is_running(&self) -> bool {
        self.shared.sender.load().is_some()
    }

    #[must_use]
    pub fn is_failing(&self) -> bool {
        self.shared.failing.load(Ordering::Relaxed)
    }

    /// Events dropped so far to a full channel or buffer, or to a failed write.
    #[must_use]
    pub fn lost_events(&self) -> u64 {
        self.shared.lost.load(Ordering::Relaxed)
    }

    /// `None` when the request needs no telemetry, which is the whole cost of `off`.
    #[must_use]
    pub fn begin(&self, req: &Request<ReqBody>, ctx: &RequestContext) -> Option<RequestProbe> {
        let mut probe = RequestProbe::begin(self, ctx)?;
        probe.describe(req, ctx);
        Some(probe)
    }

    /// As [`Self::begin`], but in `full` mode the request is only counted until
    /// [`RequestProbe::describe`] is called, so one that gets no log row allocates nothing for it.
    #[must_use]
    pub fn begin_counting(&self, ctx: &RequestContext) -> Option<RequestProbe> {
        RequestProbe::begin(self, ctx)
    }

    fn send(&self, event: RequestEvent) {
        let sender = self.shared.sender.load();
        let Some(sender) = sender.as_ref() else {
            return;
        };
        if let Err(err) = sender.try_send(event) {
            add_lost(&self.shared.lost, 1);
            if matches!(err, mpsc::error::TrySendError::Full(_)) {
                crate::metrics::metrics().telemetry_dropped();
            }
        }
    }

    /// Follows the configuration from here on, so that a mode change needs no restart. Returns
    /// `None` if there is no store to write to.
    #[must_use]
    pub fn start(
        &self,
        engine: ConfigEngine,
        ip_sets: Option<IpSetManager>,
    ) -> Option<TelemetryService> {
        self.shared.opener.as_ref()?;

        let (stop, stopped) = oneshot::channel();
        let task = crate::supervise::spawn_critical(
            "telemetry",
            supervise(self.clone(), engine, ip_sets, stopped),
        );
        Some(TelemetryService { stop, task })
    }
}

/// Dropping it also stops the pipeline.
#[derive(Debug)]
pub struct TelemetryService {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl TelemetryService {
    /// Writes out what is buffered, within [`PIPELINE_STOP_TIMEOUT`].
    pub async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

#[derive(Clone, PartialEq, Eq)]
struct PipelineSettings {
    postgres_url: String,
    node_id: String,
    channel_capacity: usize,
}

impl PipelineSettings {
    /// `overall` and `full` share these, because the mode only decides what a request sends: that
    /// switch loses nothing.
    fn wanted_by(config: &DitchConfig) -> Option<Self> {
        if config.telemetry.mode == TelemetryMode::Off {
            return None;
        }
        let Some(postgres_url) = config.telemetry_postgres_url() else {
            warn!(
                "Telemetry stays off: neither `telemetry.postgres_url` nor `database_config_url` \
                 is set"
            );
            return None;
        };

        Some(Self {
            postgres_url: postgres_url.to_owned(),
            node_id: config.node_id.clone(),
            channel_capacity: config
                .telemetry
                .channel_capacity
                .clamp(1, Semaphore::MAX_PERMITS),
        })
    }
}

struct RunningPipeline {
    settings: PipelineSettings,
    done: oneshot::Receiver<()>,
}

impl Telemetry {
    fn launch(
        &self,
        settings: PipelineSettings,
        engine: &ConfigEngine,
        ip_sets: Option<IpSetManager>,
    ) -> Option<RunningPipeline> {
        let opener = self.shared.opener.as_ref()?;
        let store = match opener(&settings.postgres_url, &settings.node_id) {
            Ok(store) => store,
            Err(err) => {
                self.shared.failing.store(true, Ordering::Relaxed);
                error!(%err, "Telemetry stays off: the store could not be opened");
                return None;
            }
        };
        self.shared.failing.store(false, Ordering::Relaxed);

        // Counts from before this pipeline belong to no window it writes.
        drop(self.shared.tallies.take());
        let (sender, events) = mpsc::channel(settings.channel_capacity);
        let done = worker::spawn_thread(Pipeline {
            events,
            tallies: Arc::clone(&self.shared.tallies),
            store,
            lost: Arc::clone(&self.shared.lost),
            failing: Arc::clone(&self.shared.failing),
            engine: engine.clone(),
            ip_sets,
            max_buffered_logs: settings.channel_capacity,
        });
        match done {
            Ok(done) => {
                self.shared.sender.store(Some(Arc::new(sender)));
                info!(node_id = %settings.node_id, "Telemetry pipeline started");
                Some(RunningPipeline { settings, done })
            }
            Err(err) => {
                error!(%err, "Telemetry stays off: its thread could not be started");
                None
            }
        }
    }

    /// Dropping the sender closes the channel, which makes the pipeline flush and exit.
    async fn halt(&self, pipeline: RunningPipeline) {
        self.shared.sender.store(None);
        self.shared.failing.store(false, Ordering::Relaxed);
        if tokio::time::timeout(PIPELINE_STOP_TIMEOUT, pipeline.done)
            .await
            .is_err()
        {
            warn!("Telemetry pipeline did not finish flushing in time");
        }
    }
}

async fn supervise(
    telemetry: Telemetry,
    engine: ConfigEngine,
    ip_sets: Option<IpSetManager>,
    mut stopped: oneshot::Receiver<()>,
) {
    let mut changes = engine.subscribe();
    let mut running: Option<RunningPipeline> = None;

    loop {
        let wanted = PipelineSettings::wanted_by(&engine.load());
        if wanted.is_none() {
            telemetry.shared.failing.store(false, Ordering::Relaxed);
        }
        if running.as_ref().map(|pipeline| &pipeline.settings) != wanted.as_ref() {
            if let Some(pipeline) = running.take() {
                telemetry.halt(pipeline).await;
            }
            running =
                wanted.and_then(|settings| telemetry.launch(settings, &engine, ip_sets.clone()));
        }

        tokio::select! {
            changed = changes.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            _ = &mut stopped => break,
        }
    }

    if let Some(pipeline) = running {
        telemetry.halt(pipeline).await;
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::config::DomainConfig;
    use crate::server::metadata::ConnectionMetadata;
    use futures_util::future::{BoxFuture, pending};
    use std::sync::Mutex;
    use tokio::sync::mpsc::Receiver;

    pub(crate) struct Connected {
        pub(crate) telemetry: Telemetry,
        pub(crate) events: Receiver<RequestEvent>,
    }

    pub(crate) fn connected_telemetry(capacity: usize) -> Connected {
        let telemetry = Telemetry::default();
        let (sender, events) = mpsc::channel(capacity);
        telemetry.shared.sender.store(Some(Arc::new(sender)));
        Connected { telemetry, events }
    }

    /// How many requests were counted, and how many were queued with their detail.
    pub(crate) fn drain_requests(connected: &mut Connected) -> (usize, usize) {
        let mut detailed = 0;
        while connected.events.try_recv().is_ok() {
            detailed += 1;
        }
        (
            counted(&connected.telemetry).total_requests as usize,
            detailed,
        )
    }

    /// Takes every domain's counts, summed.
    pub(crate) fn counted(telemetry: &Telemetry) -> Counters {
        let mut sum = Counters::default();
        for (_, counters) in telemetry.shared.tallies.take() {
            sum.merge(counters);
        }
        sum
    }

    fn config_with_domain(name: &str, mode: TelemetryMode) -> Arc<DitchConfig> {
        let domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": name,
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
        }))
        .expect("domain");

        let mut config = DitchConfig {
            domains: vec![domain],
            ..DitchConfig::default()
        };
        config.telemetry.mode = mode;
        Arc::new(config)
    }

    pub(crate) fn domain_ref(name: &str) -> Arc<super::aggregate::DomainTally> {
        Arc::new(super::aggregate::DomainTally::new(name))
    }

    pub(crate) fn context_for(mode: TelemetryMode) -> RequestContext {
        let peer = "198.51.100.1:1000".parse().expect("peer");
        let local = "127.0.0.1:443".parse().expect("local");
        context_over(ConnectionMetadata::plaintext(peer, local), mode)
    }

    pub(crate) fn context_over(
        connection: ConnectionMetadata,
        mode: TelemetryMode,
    ) -> RequestContext {
        RequestContext::new(
            Arc::new(connection),
            config_with_domain("a.example", mode),
            "a.example".to_string(),
            Some(0),
        )
    }

    #[derive(Default)]
    struct StoreState {
        overall: Vec<OverallRow>,
        overall_attempts: usize,
        logs: Vec<LogRecord>,
        log_batches: usize,
        retention_runs: Vec<RetentionCutoffs>,
        retention_backlog: usize,
        failing: bool,
        hanging: bool,
    }

    #[derive(Clone, Default)]
    pub(crate) struct FakeStore(Arc<Mutex<StoreState>>);

    impl FakeStore {
        fn state(&self) -> std::sync::MutexGuard<'_, StoreState> {
            self.0.lock().expect("store lock")
        }

        pub(crate) fn set_failing(&self, failing: bool) {
            self.state().failing = failing;
        }

        pub(crate) fn set_hanging(&self, hanging: bool) {
            self.state().hanging = hanging;
        }

        pub(crate) fn set_retention_backlog(&self, chunks: usize) {
            self.state().retention_backlog = chunks;
        }

        pub(crate) fn overall(&self) -> Vec<OverallRow> {
            self.state().overall.clone()
        }

        pub(crate) fn overall_attempts(&self) -> usize {
            self.state().overall_attempts
        }

        pub(crate) fn logs(&self) -> Vec<LogRecord> {
            self.state().logs.clone()
        }

        pub(crate) fn log_batches(&self) -> usize {
            self.state().log_batches
        }

        pub(crate) fn retention_runs(&self) -> Vec<RetentionCutoffs> {
            self.state().retention_runs.clone()
        }

        fn outcome(&self) -> BoxFuture<'static, Result<(), TelemetryStoreError>> {
            let state = self.state();
            if state.hanging {
                return Box::pin(pending());
            }
            let failing = state.failing;
            Box::pin(async move {
                if failing {
                    Err(TelemetryStoreError::Unavailable("test".to_string()))
                } else {
                    Ok(())
                }
            })
        }
    }

    impl TelemetryStore for FakeStore {
        fn save_overall<'a>(
            &'a mut self,
            rows: &'a [OverallRow],
        ) -> BoxFuture<'a, Result<(), TelemetryStoreError>> {
            Box::pin(async move {
                self.state().overall_attempts += 1;
                self.outcome().await?;
                self.state().overall.extend_from_slice(rows);
                Ok(())
            })
        }

        fn save_logs<'a>(
            &'a mut self,
            rows: &'a [LogRecord],
        ) -> BoxFuture<'a, Result<(), TelemetryStoreError>> {
            Box::pin(async move {
                self.outcome().await?;
                let mut state = self.state();
                state.log_batches += 1;
                state.logs.extend_from_slice(rows);
                Ok(())
            })
        }

        fn delete_expired(
            &mut self,
            cutoffs: RetentionCutoffs,
        ) -> BoxFuture<'_, Result<bool, TelemetryStoreError>> {
            Box::pin(async move {
                self.outcome().await?;
                let mut state = self.state();
                state.retention_runs.push(cutoffs);
                let more = state.retention_backlog > 0;
                state.retention_backlog = state.retention_backlog.saturating_sub(1);
                Ok(more)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::FakeStore;
    use super::*;
    use crate::config::TelemetryConfig;
    use std::sync::atomic::AtomicUsize;
    use tempfile::TempDir;

    const URL: &str = "postgres://stats";

    fn telemetry_config(mode: TelemetryMode, postgres_url: Option<&str>) -> DitchConfig {
        DitchConfig {
            telemetry: TelemetryConfig {
                mode,
                postgres_url: postgres_url.map(str::to_string),
                ..TelemetryConfig::default()
            },
            ..DitchConfig::default()
        }
    }

    struct Rig {
        telemetry: Telemetry,
        engine: ConfigEngine,
        opened: Arc<AtomicUsize>,
        store: FakeStore,
        _tmp: TempDir,
    }

    impl Rig {
        fn new(config: DitchConfig) -> Self {
            let tmp = TempDir::new().expect("tempdir");
            let engine =
                ConfigEngine::load_or_init_local(tmp.path().join("config.json")).expect("config");
            engine.save_local(config).expect("save");

            let opened = Arc::new(AtomicUsize::new(0));
            let store = FakeStore::default();
            let (counter, handle) = (Arc::clone(&opened), store.clone());
            let telemetry = Telemetry::with_store_opener(Arc::new(move |_, _| {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(handle.clone()) as Box<dyn TelemetryStore>)
            }));

            Self {
                telemetry,
                engine,
                opened,
                store,
                _tmp: tmp,
            }
        }

        fn service(&self) -> TelemetryService {
            self.telemetry
                .start(self.engine.clone(), None)
                .expect("store configured")
        }

        fn set_mode(&self, mode: TelemetryMode) {
            let mut config = (**self.engine.load()).clone();
            config.telemetry.mode = mode;
            self.engine.save_local(config).expect("save");
        }

        fn opened(&self) -> usize {
            self.opened.load(Ordering::SeqCst)
        }

        async fn wait_until_running(&self, running: bool) {
            tokio::time::timeout(Duration::from_secs(5), async {
                while self.telemetry.is_running() != running {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("pipeline state settled");
        }
    }

    #[test]
    fn off_wants_no_pipeline_even_with_a_url() {
        let config = telemetry_config(TelemetryMode::Off, Some(URL));

        assert!(PipelineSettings::wanted_by(&config).is_none());
    }

    #[test]
    fn enabled_modes_without_a_url_want_no_pipeline() {
        for mode in [TelemetryMode::Overall, TelemetryMode::Full] {
            assert!(PipelineSettings::wanted_by(&telemetry_config(mode, None)).is_none());
        }
    }

    #[test]
    fn both_enabled_modes_want_the_same_pipeline() {
        let overall = telemetry_config(TelemetryMode::Overall, Some(URL));
        let full = telemetry_config(TelemetryMode::Full, Some(URL));

        assert!(PipelineSettings::wanted_by(&overall) == PipelineSettings::wanted_by(&full));
    }

    #[test]
    fn channel_capacities_tokio_would_panic_on_are_clamped() {
        for (requested, expected) in [(0, 1), (usize::MAX, Semaphore::MAX_PERMITS)] {
            let mut config = telemetry_config(TelemetryMode::Overall, Some(URL));
            config.telemetry.channel_capacity = requested;

            let settings = PipelineSettings::wanted_by(&config).expect("settings");

            assert_eq!(settings.channel_capacity, expected);
        }
    }

    #[tokio::test]
    async fn a_telemetry_without_a_store_has_nothing_to_supervise() {
        let rig = Rig::new(DitchConfig::default());

        assert!(
            Telemetry::default()
                .start(rig.engine.clone(), None)
                .is_none()
        );
    }

    #[tokio::test]
    async fn off_starts_no_thread_and_never_opens_a_store() {
        let rig = Rig::new(telemetry_config(TelemetryMode::Off, Some(URL)));
        let service = rig.service();

        tokio::task::yield_now().await;
        assert!(!rig.telemetry.is_running());
        service.shutdown().await;

        assert_eq!(rig.opened(), 0);
    }

    #[tokio::test]
    async fn the_mode_can_be_changed_without_a_restart() {
        let rig = Rig::new(telemetry_config(TelemetryMode::Off, Some(URL)));
        let service = rig.service();

        rig.set_mode(TelemetryMode::Overall);
        rig.wait_until_running(true).await;
        assert_eq!(rig.opened(), 1);

        rig.set_mode(TelemetryMode::Off);
        rig.wait_until_running(false).await;

        rig.set_mode(TelemetryMode::Full);
        rig.wait_until_running(true).await;
        assert_eq!(rig.opened(), 2);

        service.shutdown().await;
        assert!(!rig.telemetry.is_running());
    }

    #[tokio::test]
    async fn moving_between_overall_and_full_keeps_the_pipeline() {
        let rig = Rig::new(telemetry_config(TelemetryMode::Overall, Some(URL)));
        let service = rig.service();
        rig.wait_until_running(true).await;

        rig.set_mode(TelemetryMode::Full);
        rig.set_mode(TelemetryMode::Overall);
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert_eq!(rig.opened(), 1);
        service.shutdown().await;
    }

    #[tokio::test]
    async fn a_new_database_url_reopens_the_store() {
        let rig = Rig::new(telemetry_config(TelemetryMode::Overall, Some(URL)));
        let service = rig.service();
        rig.wait_until_running(true).await;

        let mut config = (**rig.engine.load()).clone();
        config.telemetry.postgres_url = Some("postgres://elsewhere".to_string());
        rig.engine.save_local(config).expect("save");

        tokio::time::timeout(Duration::from_secs(5), async {
            while rig.opened() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("store reopened");
        service.shutdown().await;
    }

    #[tokio::test]
    async fn changes_unrelated_to_telemetry_leave_the_pipeline_alone() {
        let rig = Rig::new(telemetry_config(TelemetryMode::Overall, Some(URL)));
        let service = rig.service();
        rig.wait_until_running(true).await;

        let mut config = (**rig.engine.load()).clone();
        config.global_cache_max_bytes += 1;
        rig.engine.save_local(config).expect("save");
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert_eq!(rig.opened(), 1);
        service.shutdown().await;
    }

    #[tokio::test]
    async fn turning_telemetry_off_flushes_what_it_was_holding() {
        let rig = Rig::new(telemetry_config(TelemetryMode::Overall, Some(URL)));
        let service = rig.service();
        rig.wait_until_running(true).await;

        let ctx = super::test_support::context_for(TelemetryMode::Overall);
        let req = Request::new(crate::server::handler::empty_response_body());
        let probe = rig.telemetry.begin(&req, &ctx).expect("probe");
        drop(probe.finish(
            http::Response::new(crate::server::handler::empty_response_body()),
            None,
        ));

        service.shutdown().await;

        assert_eq!(rig.store.overall()[0].counters.total_requests, 1);
    }

    #[tokio::test]
    async fn a_store_that_cannot_open_leaves_telemetry_off() {
        let tmp = TempDir::new().expect("tempdir");
        let engine =
            ConfigEngine::load_or_init_local(tmp.path().join("config.json")).expect("config");
        engine
            .save_local(telemetry_config(
                TelemetryMode::Full,
                Some("postgres://host:not-a-port/db"),
            ))
            .expect("save");

        let telemetry = Telemetry::postgres();
        let service = telemetry.start(engine, None).expect("store configured");

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!telemetry.is_running());
        service.shutdown().await;
    }

    #[tokio::test]
    async fn dropping_the_service_stops_the_pipeline() {
        let rig = Rig::new(telemetry_config(TelemetryMode::Overall, Some(URL)));
        let service = rig.service();
        rig.wait_until_running(true).await;

        drop(service);

        rig.wait_until_running(false).await;
    }
}
