use super::add_lost;
use super::aggregate::{Aggregator, LogBatch, LogsInFlight, OverallRow, Tallies, UnsavedOverall};
use super::event::RequestEvent;
use super::store::{RetentionCutoffs, TelemetryStore, TelemetryStoreError};
use crate::config::{ConfigEngine, DitchConfig};
use crate::ipset::IpSetManager;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime};
use tokio::runtime;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{self, Instant, Interval, MissedTickBehavior};
use tracing::{error, info, warn};

pub(super) const OVERALL_FLUSH_INTERVAL: Duration = Duration::from_secs(10);
pub(super) const LOGS_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
pub(super) const RETENTION_INTERVAL: Duration = Duration::from_secs(300);

/// Shipped as soon as a batch fills, so that a flood is not limited to one batch per interval.
pub(super) const LOG_BATCH_ROWS: usize = 10_000;
pub(super) const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_QUEUE_BATCHES: usize = 4;
const EVENT_BURST: usize = 1024;

const SECS_PER_HOUR: u64 = 3600;

pub(super) struct Pipeline {
    pub(super) events: mpsc::Receiver<RequestEvent>,
    pub(super) tallies: Arc<Tallies>,
    pub(super) store: Box<dyn TelemetryStore>,
    pub(super) lost: Arc<AtomicU64>,
    pub(super) failing: Arc<AtomicBool>,
    pub(super) engine: ConfigEngine,
    pub(super) ip_sets: Option<IpSetManager>,
    pub(super) max_buffered_logs: usize,
}

enum WriteJob {
    Overall(Vec<OverallRow>),
    Logs(LogBatch),
}

/// Runs off the proxy's runtime, so that database work never competes with request handling.
/// `done` resolves when the thread has finished, including when it panicked.
pub(super) fn spawn_thread(pipeline: Pipeline) -> io::Result<oneshot::Receiver<()>> {
    let (done_tx, done_rx) = oneshot::channel();
    thread::Builder::new()
        .name("ditch-telemetry".to_string())
        .spawn(move || {
            let _done = done_tx;
            match runtime::Builder::new_current_thread().enable_all().build() {
                Ok(runtime) => runtime.block_on(pipeline.run()),
                Err(err) => error!(%err, "Failed to build the telemetry runtime"),
            }
        })?;
    Ok(done_rx)
}

fn ticking_every(period: Duration) -> Interval {
    let mut interval = time::interval_at(Instant::now() + period, period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}

impl Pipeline {
    pub(super) async fn run(self) {
        let (jobs_tx, jobs_rx) = mpsc::channel(WRITE_QUEUE_BATCHES);
        let Self {
            events,
            tallies,
            store,
            lost,
            failing,
            engine,
            ip_sets,
            max_buffered_logs,
        } = self;

        let aggregator = Aggregator::new(ip_sets, max_buffered_logs, tallies);
        let in_flight = aggregator.in_flight();
        // Separate from the writer so that a slow database backs up the bounded job queue and never
        // the event channel, which keeps counting through an outage.
        tokio::join!(
            aggregate(events, jobs_tx, aggregator, &lost),
            write(
                jobs_rx,
                store,
                &lost,
                &in_flight,
                StoreHealth::reporting_to(failing),
                engine
            ),
        );
    }
}

async fn aggregate(
    mut events: mpsc::Receiver<RequestEvent>,
    jobs: mpsc::Sender<WriteJob>,
    mut aggregator: Aggregator,
    lost: &AtomicU64,
) {
    let mut overall_tick = ticking_every(OVERALL_FLUSH_INTERVAL);
    let mut logs_tick = ticking_every(LOGS_FLUSH_INTERVAL);
    let mut received = Vec::with_capacity(EVENT_BURST);
    let mut reported_lost = 0;

    loop {
        tokio::select! {
            // Ticks go first because a flood keeps the event branch ready at all times.
            biased;
            _ = overall_tick.tick() => {
                ship_overall(&jobs, &mut aggregator);
                let total_lost = add_lost(lost, aggregator.take_overflowed_logs());
                if total_lost > reported_lost {
                    let dropped = total_lost - reported_lost;
                    warn!(dropped, "Telemetry dropped events under load");
                    reported_lost = total_lost;
                }
            }
            _ = logs_tick.tick() => ship_logs(&jobs, &mut aggregator),
            count = events.recv_many(&mut received, EVENT_BURST) => {
                if count == 0 {
                    break;
                }
                for event in received.drain(..) {
                    aggregator.apply(event);
                }
                if aggregator.buffered_logs() >= LOG_BATCH_ROWS {
                    ship_logs(&jobs, &mut aggregator);
                }
            }
        }
    }

    let _ = jobs
        .send(WriteJob::Overall(
            aggregator.take_overall(SystemTime::now()),
        ))
        .await;
    while aggregator.buffered_logs() > 0 {
        if jobs
            .send(WriteJob::Logs(aggregator.take_log_batch()))
            .await
            .is_err()
        {
            break;
        }
    }
}

/// A full queue leaves the data in the aggregator: counters keep growing in place, and logs are
/// bounded by `max_buffered_logs` rows and a byte budget, counting the rows already shipped. An idle window still ships, because that is what retries
/// counters left over from an outage.
fn ship_overall(jobs: &mpsc::Sender<WriteJob>, aggregator: &mut Aggregator) {
    if let Ok(slot) = jobs.try_reserve() {
        slot.send(WriteJob::Overall(
            aggregator.take_overall(SystemTime::now()),
        ));
    }
}

fn ship_logs(jobs: &mpsc::Sender<WriteJob>, aggregator: &mut Aggregator) {
    while aggregator.buffered_logs() > 0 {
        let Ok(slot) = jobs.try_reserve() else {
            return;
        };
        slot.send(WriteJob::Logs(aggregator.take_log_batch()));
    }
}

fn retention_cutoffs(config: &DitchConfig, now: SystemTime) -> RetentionCutoffs {
    // Nothing predates the epoch, and timestamps that far back overflow the Postgres encoding.
    let cutoff = |hours: u32| {
        (hours > 0)
            .then(|| now.checked_sub(Duration::from_secs(u64::from(hours) * SECS_PER_HOUR)))
            .flatten()
            .filter(|cutoff| *cutoff >= SystemTime::UNIX_EPOCH)
    };
    RetentionCutoffs {
        overall_before: cutoff(config.telemetry.overall_retention_hours),
        logs_before: cutoff(config.telemetry.full_retention_hours),
        hourly_before: cutoff(config.telemetry.history_retention_days.saturating_mul(24)),
    }
}

/// Logs a store outage once, not on every flush while it lasts.
struct StoreHealth {
    failing: bool,
    shared: Arc<AtomicBool>,
}

impl StoreHealth {
    fn reporting_to(shared: Arc<AtomicBool>) -> Self {
        Self {
            failing: false,
            shared,
        }
    }

    fn note<T>(&mut self, outcome: Result<T, TelemetryStoreError>) -> Option<T> {
        match outcome {
            Ok(value) => {
                if std::mem::take(&mut self.failing) {
                    self.shared.store(false, Ordering::Relaxed);
                    info!("Telemetry store recovered");
                }
                Some(value)
            }
            Err(err) => {
                if !std::mem::replace(&mut self.failing, true) {
                    self.shared.store(true, Ordering::Relaxed);
                    warn!(%err, "Telemetry store failed; requests are unaffected");
                }
                None
            }
        }
    }
}

async fn with_timeout<T>(
    operation: impl Future<Output = Result<T, TelemetryStoreError>>,
) -> Result<T, TelemetryStoreError> {
    time::timeout(WRITE_TIMEOUT, operation)
        .await
        .unwrap_or_else(|_| {
            Err(TelemetryStoreError::Unavailable(format!(
                "no answer within {WRITE_TIMEOUT:?}"
            )))
        })
}

async fn write(
    mut jobs: mpsc::Receiver<WriteJob>,
    mut store: Box<dyn TelemetryStore>,
    lost: &AtomicU64,
    in_flight: &LogsInFlight,
    mut health: StoreHealth,
    engine: ConfigEngine,
) {
    let mut unsaved = UnsavedOverall::default();
    let mut retention_tick = time::interval(RETENTION_INTERVAL);
    retention_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            job = jobs.recv() => match job {
                None => break,
                Some(WriteJob::Overall(rows)) if unsaved.is_empty() => {
                    if !rows.is_empty()
                        && health.note(with_timeout(store.save_overall(&rows)).await).is_none()
                    {
                        unsaved.merge(rows);
                    }
                }
                Some(WriteJob::Overall(rows)) => {
                    unsaved.merge(rows);
                    let rows = unsaved.rows();
                    if health.note(with_timeout(store.save_overall(&rows)).await).is_some() {
                        unsaved.clear();
                    }
                }
                Some(WriteJob::Logs(batch)) => {
                    if health.note(with_timeout(store.save_logs(&batch.rows)).await).is_none() {
                        add_lost(lost, batch.rows.len() as u64);
                    }
                    in_flight.release(batch.rows.len(), batch.bytes);
                }
            },
            _ = retention_tick.tick() => {
                if health.note(with_timeout(store.maintain()).await) == Some(true) {
                    retention_tick.reset_immediately();
                }
                let cutoffs = retention_cutoffs(&engine.load(), SystemTime::now());
                if cutoffs.overall_before.is_none()
                    && cutoffs.logs_before.is_none()
                    && cutoffs.hourly_before.is_none()
                {
                    continue;
                }
                if health.note(with_timeout(store.delete_expired(cutoffs)).await) == Some(true) {
                    retention_tick.reset_immediately();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::event::RequestDetail;
    use super::super::event::RequestEvent;
    use super::super::test_support::{FakeStore, domain_ref};
    use super::*;
    use crate::config::{TelemetryConfig, WafAction};
    use crate::server::metadata::ConnectionMetadata;
    use std::sync::atomic::Ordering;
    use tempfile::TempDir;
    use tokio::task::JoinHandle;
    use tokio::time::sleep;

    struct Harness {
        events: mpsc::Sender<RequestEvent>,
        tallies: Arc<Tallies>,
        store: FakeStore,
        lost: Arc<AtomicU64>,
        engine: ConfigEngine,
        task: JoinHandle<()>,
        _tmp: TempDir,
    }

    fn start_with(store: FakeStore, telemetry: TelemetryConfig, max_logs: usize) -> Harness {
        let tmp = TempDir::new().expect("tempdir");
        let engine =
            ConfigEngine::load_or_init_local(tmp.path().join("config.json")).expect("config");
        let config = DitchConfig {
            telemetry,
            ..DitchConfig::default()
        };
        engine.save_local(config).expect("save");

        let (events, receiver) = mpsc::channel(max_logs.max(1));
        let lost = Arc::new(AtomicU64::new(0));
        let tallies = Arc::new(Tallies::default());
        let task = tokio::spawn(
            Pipeline {
                events: receiver,
                tallies: Arc::clone(&tallies),
                store: Box::new(store.clone()),
                lost: Arc::clone(&lost),
                failing: Arc::default(),
                engine: engine.clone(),
                ip_sets: None,
                max_buffered_logs: max_logs,
            }
            .run(),
        );

        Harness {
            events,
            tallies,
            store,
            lost,
            engine,
            task,
            _tmp: tmp,
        }
    }

    fn start(store: FakeStore) -> Harness {
        start_with(store, TelemetryConfig::default(), 256)
    }

    fn request_event() -> RequestEvent {
        let peer = "198.51.100.1:1000".parse().expect("peer");
        let local = "127.0.0.1:443".parse().expect("local");
        RequestEvent {
            domain: domain_ref("a.example"),
            action: WafAction::Pass,
            status: 200,
            detail: Box::new(RequestDetail {
                timestamp: SystemTime::now(),
                connection: Arc::new(ConnectionMetadata::plaintext(peer, local)),
                client_ip: peer.ip(),
                proxy_ip: None,
                method: http::Method::GET,
                url_path: "/".to_string(),
                user_agent: None,
                matched_rule_id: None,
            }),
        }
    }

    impl Harness {
        /// Counts a request, and queues its log row when `detail` is set.
        async fn send(&self, detail: bool) {
            self.tallies.domain("a.example").count(WafAction::Pass);
            if detail {
                self.events
                    .send(request_event())
                    .await
                    .expect("pipeline alive");
            }
        }

        async fn finish(self) -> FakeStore {
            drop(self.events);
            self.task.await.expect("pipeline finished");
            self.store
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overall_rows_are_flushed_every_ten_seconds() {
        let store = FakeStore::default();
        let harness = start(store.clone());

        harness.send(false).await;
        sleep(OVERALL_FLUSH_INTERVAL - Duration::from_millis(100)).await;
        assert!(store.overall().is_empty(), "too early");

        sleep(Duration::from_millis(200)).await;
        assert_eq!(store.overall().len(), 1);
        assert_eq!(store.overall()[0].counters.total_requests, 1);

        harness.send(false).await;
        harness.send(false).await;
        sleep(OVERALL_FLUSH_INTERVAL).await;
        assert_eq!(store.overall().len(), 2);
        assert_eq!(store.overall()[1].counters.total_requests, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_windows_write_nothing() {
        let store = FakeStore::default();
        let harness = start(store.clone());

        sleep(OVERALL_FLUSH_INTERVAL * 3).await;

        assert!(store.overall().is_empty());
        assert!(store.logs().is_empty());
        drop(harness);
    }

    #[tokio::test(start_paused = true)]
    async fn logs_are_flushed_within_two_seconds() {
        let store = FakeStore::default();
        let harness = start(store.clone());

        harness.send(true).await;
        sleep(Duration::from_secs(2)).await;

        assert_eq!(store.logs().len(), 1);
        assert_eq!(store.log_batches(), 1);
        assert!(store.overall().is_empty(), "counters wait for their tick");
        drop(harness);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_batch_is_shipped_without_waiting_for_the_tick() {
        let store = FakeStore::default();
        let harness = start_with(
            store.clone(),
            TelemetryConfig::default(),
            LOG_BATCH_ROWS * 2,
        );

        for _ in 0..LOG_BATCH_ROWS {
            harness.send(true).await;
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }

        assert_eq!(store.logs().len(), LOG_BATCH_ROWS);
        drop(harness);
    }

    #[tokio::test(start_paused = true)]
    async fn counters_survive_an_outage_and_are_written_once_it_ends() {
        let store = FakeStore::default();
        store.set_failing(true);
        let harness = start(store.clone());

        let past_a_tick = OVERALL_FLUSH_INTERVAL + Duration::from_millis(100);
        harness.send(false).await;
        sleep(past_a_tick).await;
        harness.send(false).await;
        sleep(past_a_tick).await;
        assert!(store.overall().is_empty());
        assert!(store.overall_attempts() >= 2);

        store.set_failing(false);
        harness.send(false).await;
        sleep(past_a_tick).await;

        let rows = store.overall();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].counters.total_requests, 3);
        assert_eq!(harness.lost.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn saved_counters_are_not_written_again() {
        let store = FakeStore::default();
        let harness = start(store.clone());

        harness.send(false).await;
        sleep(OVERALL_FLUSH_INTERVAL * 3).await;

        assert_eq!(store.overall().len(), 1);
        assert_eq!(store.overall_attempts(), 1);
        drop(harness);
    }

    #[tokio::test(start_paused = true)]
    async fn leftover_counters_are_retried_even_when_traffic_has_stopped() {
        let store = FakeStore::default();
        store.set_failing(true);
        let harness = start(store.clone());

        harness.send(false).await;
        sleep(OVERALL_FLUSH_INTERVAL + Duration::from_millis(100)).await;
        assert_eq!(store.overall_attempts(), 1);
        assert!(store.overall().is_empty());

        store.set_failing(false);
        sleep(OVERALL_FLUSH_INTERVAL).await;

        assert_eq!(store.overall().len(), 1);
        drop(harness);
    }

    #[tokio::test(start_paused = true)]
    async fn logs_are_dropped_and_reported_during_an_outage() {
        let store = FakeStore::default();
        store.set_failing(true);
        let harness = start(store.clone());

        harness.send(true).await;
        harness.send(true).await;
        sleep(Duration::from_secs(2)).await;
        assert_eq!(harness.lost.load(Ordering::Relaxed), 2);

        store.set_failing(false);
        harness.send(true).await;
        sleep(Duration::from_secs(2)).await;

        assert_eq!(store.logs().len(), 1, "failed batches are not retried");
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_store_never_stops_events_being_consumed() {
        let store = FakeStore::default();
        store.set_hanging(true);
        let harness = start_with(store.clone(), TelemetryConfig::default(), 8);

        // Far more than the channel holds, which would hang here if the worker stopped reading.
        for _ in 0..1_000 {
            harness.send(false).await;
            tokio::task::yield_now().await;
        }

        store.set_hanging(false);
        sleep(WRITE_TIMEOUT + OVERALL_FLUSH_INTERVAL * 2).await;

        let total: u64 = store
            .overall()
            .iter()
            .map(|row| row.counters.total_requests)
            .sum();
        assert_eq!(total, 1_000);
    }

    #[tokio::test(start_paused = true)]
    async fn log_memory_stays_bounded_while_the_store_hangs() {
        let store = FakeStore::default();
        store.set_hanging(true);
        let harness = start_with(store.clone(), TelemetryConfig::default(), 4);

        for _ in 0..20 {
            for _ in 0..10 {
                harness.send(true).await;
                tokio::task::yield_now().await;
            }
            sleep(LOGS_FLUSH_INTERVAL).await;
        }
        sleep(OVERALL_FLUSH_INTERVAL).await;

        assert!(harness.lost.load(Ordering::Relaxed) > 0);
        drop(harness);
    }

    #[tokio::test(start_paused = true)]
    async fn closing_the_channel_flushes_everything_that_was_buffered() {
        let store = FakeStore::default();
        let harness = start(store.clone());

        harness.send(true).await;
        harness.send(true).await;
        harness.send(false).await;
        let store = harness.finish().await;

        assert_eq!(store.overall()[0].counters.total_requests, 3);
        assert_eq!(store.logs().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn the_final_flush_is_a_last_chance_for_leftover_counters() {
        let store = FakeStore::default();
        store.set_failing(true);
        let harness = start(store.clone());

        harness.send(false).await;
        sleep(OVERALL_FLUSH_INTERVAL + Duration::from_millis(100)).await;
        assert_eq!(store.overall_attempts(), 1);
        assert!(store.overall().is_empty());

        store.set_failing(false);
        let store = harness.finish().await;

        assert_eq!(store.overall()[0].counters.total_requests, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn retention_runs_at_start_and_then_periodically() {
        let store = FakeStore::default();
        let harness = start(store.clone());

        tokio::task::yield_now().await;
        assert_eq!(store.retention_runs().len(), 1);

        sleep(RETENTION_INTERVAL + Duration::from_secs(1)).await;
        assert_eq!(store.retention_runs().len(), 2);
        drop(harness);
    }

    #[tokio::test(start_paused = true)]
    async fn a_large_backlog_is_deleted_in_chunks_without_waiting_for_the_next_interval() {
        let store = FakeStore::default();
        store.set_retention_backlog(3);
        let harness = start(store.clone());

        sleep(Duration::from_secs(1)).await;

        assert_eq!(store.retention_runs().len(), 4);
        drop(harness);
    }

    #[tokio::test(start_paused = true)]
    async fn retention_reads_the_live_configuration() {
        let store = FakeStore::default();
        let keep_everything = TelemetryConfig {
            overall_retention_hours: 0,
            full_retention_hours: 0,
            history_retention_days: 0,
            ..TelemetryConfig::default()
        };
        let harness = start_with(store.clone(), keep_everything, 256);

        sleep(Duration::from_secs(1)).await;
        assert!(store.retention_runs().is_empty());

        let mut config = (**harness.engine.load()).clone();
        config.telemetry.overall_retention_hours = 48;
        harness.engine.save_local(config).expect("save");
        sleep(RETENTION_INTERVAL).await;

        let runs = store.retention_runs();
        assert_eq!(runs.len(), 1);
        assert!(runs[0].overall_before.is_some());
        assert!(runs[0].logs_before.is_none());
        drop(harness);
    }

    #[test]
    fn retention_cutoffs_are_independent_and_zero_keeps_rows() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10 * 24 * 3600);
        let config = |overall_retention_hours, full_retention_hours| DitchConfig {
            telemetry: TelemetryConfig {
                overall_retention_hours,
                full_retention_hours,
                ..TelemetryConfig::default()
            },
            ..DitchConfig::default()
        };

        assert_eq!(
            retention_cutoffs(&config(24, 2), now),
            RetentionCutoffs {
                overall_before: Some(now - Duration::from_secs(24 * 3600)),
                logs_before: Some(now - Duration::from_secs(2 * 3600)),
                hourly_before: None,
            }
        );
        assert_eq!(
            retention_cutoffs(&config(0, 0), now),
            RetentionCutoffs {
                overall_before: None,
                logs_before: None,
                hourly_before: None,
            }
        );
    }

    #[test]
    fn a_retention_longer_than_the_clock_keeps_rows_instead_of_panicking() {
        let config = DitchConfig {
            telemetry: TelemetryConfig {
                overall_retention_hours: u32::MAX,
                ..TelemetryConfig::default()
            },
            ..DitchConfig::default()
        };

        let cutoffs = retention_cutoffs(&config, SystemTime::UNIX_EPOCH);

        assert_eq!(cutoffs.overall_before, None);
    }

    #[test]
    fn the_pipeline_thread_reports_when_it_ends() {
        let tmp = TempDir::new().expect("tempdir");
        let engine =
            ConfigEngine::load_or_init_local(tmp.path().join("config.json")).expect("config");
        let (events, receiver) = mpsc::channel(1);
        let done = spawn_thread(Pipeline {
            events: receiver,
            tallies: Arc::default(),
            store: Box::new(FakeStore::default()),
            lost: Arc::default(),
            failing: Arc::default(),
            engine,
            ip_sets: None,
            max_buffered_logs: 1,
        })
        .expect("thread");

        drop(events);

        let _ = done.blocking_recv();
    }
}
