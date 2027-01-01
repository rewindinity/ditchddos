//! How busy a domain's backend is, and how many requests it gets at once while it struggles.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const NO_LIMIT: u64 = u64::MAX;
/// Requests in flight that never count as strain, however slow they are.
const MIN_FLOOR: f64 = 8.0;
/// The limit never goes under this many times the usual number in flight.
const FLOOR_FACTOR: f64 = 2.0;
const SLOWER_BY: f64 = 3.0;
const SLOWER_BY_AT_LEAST_SECS: f64 = 0.2;
/// Seconds with answers after which the usual latency is known. Until then only errors count, as an
/// application whose requests wait on purpose would look slow from the start.
const LEARNT_AFTER: u64 = 30;
/// The averages follow normal traffic over about five minutes.
const LEARN_WEIGHT: f64 = 1.0 / 300.0;
const FAILED_SHARE: f64 = 0.3;
const MIN_FAILED_SAMPLES: u64 = 10;
/// Calm seconds after which the limit goes away.
const CALM_SECS: u32 = 30;
/// Out of ten places, those open to clients nothing is known about.
const UNKNOWN_SHARE: u64 = 7;

/// Who asks: a client with a clearance or a good record keeps its place when room runs out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    Known,
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UsualLoad {
    pub latency_secs: f64,
    pub in_flight: f64,
    pub samples: u64,
}

#[derive(Debug, Default)]
struct Learnt {
    latency_secs: f64,
    in_flight: f64,
    samples: u64,
    finished: u64,
    failed: u64,
    micros: u64,
    /// Seconds without a finished request, so that a backend that hangs shows as slow.
    silent_secs: u32,
    calm_secs: u32,
}

#[derive(Debug)]
pub(crate) struct BackendLoad {
    in_flight: AtomicU64,
    /// The most in flight at once since the last tick.
    peak: AtomicU64,
    finished: AtomicU64,
    failed: AtomicU64,
    micros: AtomicU64,
    limit: AtomicU64,
    learnt: Mutex<Learnt>,
}

impl Default for BackendLoad {
    fn default() -> Self {
        Self {
            in_flight: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            finished: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            micros: AtomicU64::new(0),
            limit: AtomicU64::new(NO_LIMIT),
            learnt: Mutex::default(),
        }
    }
}

/// One request at the backend, from being sent until its response head arrived.
pub(crate) struct Flight {
    load: Arc<BackendLoad>,
    started: Instant,
    /// There was no room, and it was let through because the domain only observes.
    pub(super) over: bool,
    failed: bool,
}

impl Flight {
    pub(crate) fn answered(mut self, healthy: bool) {
        self.failed = !healthy;
    }

    pub(super) fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

/// A client that leaves early still made the backend work, so its request counts all the same.
impl Drop for Flight {
    fn drop(&mut self) {
        let micros = u64::try_from(self.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.load.in_flight.fetch_sub(1, Ordering::AcqRel);
        self.load.micros.fetch_add(micros, Ordering::Relaxed);
        if self.failed {
            self.load.failed.fetch_add(1, Ordering::Relaxed);
        }
        self.load.finished.fetch_add(1, Ordering::Release);
    }
}

#[allow(clippy::cast_precision_loss)]
fn as_f64(value: u64) -> f64 {
    value as f64
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn as_u64(value: f64) -> u64 {
    value.max(0.0).round() as u64
}

impl BackendLoad {
    /// `None` when there is no room and `enforce` is set.
    pub(crate) fn begin(self: &Arc<Self>, standing: Standing, enforce: bool) -> Option<Flight> {
        let in_flight = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        let limit = self.limit.load(Ordering::Relaxed);
        let over = limit != NO_LIMIT
            && in_flight
                > match standing {
                    Standing::Known => limit,
                    Standing::Unknown => (limit * UNKNOWN_SHARE / 10).max(1),
                };
        if over && enforce {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        self.peak.fetch_max(in_flight, Ordering::Relaxed);
        Some(Flight {
            load: Arc::clone(self),
            started: Instant::now(),
            over,
            failed: false,
        })
    }

    /// What is usual for the backend, to outlive a restart during an attack.
    pub(crate) fn usual(&self) -> UsualLoad {
        let learnt = self.learnt.lock().unwrap_or_else(PoisonError::into_inner);
        UsualLoad {
            latency_secs: learnt.latency_secs,
            in_flight: learnt.in_flight,
            samples: learnt.samples,
        }
    }

    pub(crate) fn restore(&self, usual: UsualLoad) {
        let sound = |value: f64| value.is_finite() && value >= 0.0;
        let mut learnt = self.learnt.lock().unwrap_or_else(PoisonError::into_inner);
        if learnt.samples < usual.samples && sound(usual.latency_secs) && sound(usual.in_flight) {
            learnt.latency_secs = usual.latency_secs;
            learnt.in_flight = usual.in_flight;
            learnt.samples = usual.samples;
        }
    }

    pub(crate) fn limit(&self) -> Option<u64> {
        let limit = self.limit.load(Ordering::Relaxed);
        (limit != NO_LIMIT).then_some(limit)
    }

    /// Once a second: compares the backend with its usual self, then cuts the limit by a quarter
    /// while it struggles and lets it grow again once it does not. Strain needs more requests at
    /// once than usual, so a backend that is merely slow is left alone.
    pub(crate) fn tick(&self) {
        let mut learnt = self.learnt.lock().unwrap_or_else(PoisonError::into_inner);
        let finished_total = self.finished.load(Ordering::Acquire);
        let failed_total = self.failed.load(Ordering::Relaxed);
        let micros_total = self.micros.load(Ordering::Relaxed);
        let in_flight = self.in_flight.load(Ordering::Acquire);
        let peak = self.peak.swap(in_flight, Ordering::AcqRel).max(in_flight);
        let finished = finished_total.saturating_sub(learnt.finished);
        let failed = failed_total.saturating_sub(learnt.failed);
        let micros = micros_total.saturating_sub(learnt.micros);
        learnt.finished = finished_total;
        learnt.failed = failed_total;
        learnt.micros = micros_total;

        let latency = if finished > 0 {
            learnt.silent_secs = 0;
            as_f64(micros) / as_f64(finished) / 1_000_000.0
        } else if in_flight > 0 {
            learnt.silent_secs = learnt.silent_secs.saturating_add(1);
            f64::from(learnt.silent_secs)
        } else {
            learnt.silent_secs = 0;
            0.0
        };

        let usual = learnt.latency_secs;
        let floor = (learnt.in_flight * FLOOR_FACTOR).max(MIN_FLOOR);
        let slow = learnt.samples >= LEARNT_AFTER
            && latency >= (usual * SLOWER_BY).max(usual + SLOWER_BY_AT_LEAST_SECS);
        let failing =
            finished >= MIN_FAILED_SAMPLES && as_f64(failed) >= as_f64(finished) * FAILED_SHARE;
        let limit = self.limit.load(Ordering::Relaxed);

        if as_f64(peak) > floor && (slow || failing) {
            learnt.calm_secs = 0;
            let from = as_f64(limit.min(peak));
            self.limit
                .store(as_u64((from * 0.75).max(floor)), Ordering::Relaxed);
            return;
        }
        if limit != NO_LIMIT {
            learnt.calm_secs += 1;
            let next = if learnt.calm_secs >= CALM_SECS {
                NO_LIMIT
            } else {
                limit.saturating_add((limit / 10).max(1))
            };
            self.limit.store(next, Ordering::Relaxed);
            return;
        }
        if finished > 0 && !failing {
            learnt.samples += 1;
            let weight = (1.0 / as_f64(learnt.samples)).max(LEARN_WEIGHT);
            learnt.latency_secs += weight * (latency - learnt.latency_secs);
            learnt.in_flight += weight * (as_f64(peak) - learnt.in_flight);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl BackendLoad {
        /// One second in which `finished` requests took `latency` each, `at_once` at a time.
        fn second(&self, finished: u64, latency: Duration, at_once: u64, failed: u64) {
            let micros = u64::try_from(latency.as_micros()).expect("latency");
            self.finished.fetch_add(finished, Ordering::Relaxed);
            self.failed.fetch_add(failed, Ordering::Relaxed);
            self.micros.fetch_add(finished * micros, Ordering::Relaxed);
            self.peak.fetch_max(at_once, Ordering::Relaxed);
            self.tick();
        }

        fn calm() -> Arc<Self> {
            let load = Arc::new(Self::default());
            for _ in 0..60 {
                load.second(20, Duration::from_millis(50), 3, 0);
            }
            assert_eq!(load.limit(), None);
            load
        }
    }

    #[test]
    fn a_backend_slowed_by_a_crowd_gets_fewer_requests_until_it_recovers() {
        let load = BackendLoad::calm();

        load.second(20, Duration::from_secs(2), 100, 0);
        assert_eq!(load.limit(), Some(75));
        load.second(20, Duration::from_secs(2), 75, 0);
        assert_eq!(load.limit(), Some(56));
        for _ in 0..20 {
            load.second(20, Duration::from_secs(2), 40, 0);
        }
        assert_eq!(
            load.limit(),
            Some(8),
            "never under what the backend is used to"
        );

        load.second(20, Duration::from_millis(50), 8, 0);
        assert_eq!(load.limit(), Some(9));
        for _ in 0..CALM_SECS {
            load.second(20, Duration::from_millis(50), 3, 0);
        }
        assert_eq!(load.limit(), None);
    }

    #[test]
    fn slowness_or_a_crowd_alone_changes_nothing() {
        let load = BackendLoad::calm();
        load.second(3, Duration::from_secs(5), 4, 0);
        assert_eq!(load.limit(), None, "slow, but no busier than usual");
        load.second(500, Duration::from_millis(60), 90, 0);
        assert_eq!(load.limit(), None, "busy, but as fast as ever");
    }

    #[test]
    fn errors_and_silence_count_as_strain() {
        let failing = BackendLoad::calm();
        failing.second(40, Duration::from_millis(40), 60, 20);
        assert!(failing.limit().is_some());

        let hanging = BackendLoad::calm();
        let held: Vec<Flight> = (0..40)
            .map(|_| hanging.begin(Standing::Unknown, true).expect("room"))
            .collect();
        hanging.tick();
        assert!(hanging.limit().is_some(), "forty requests and no answer");
        drop(held);
    }

    #[test]
    fn long_polls_seen_right_after_a_start_are_not_strain() {
        let load = Arc::new(BackendLoad::default());
        let held: Vec<Flight> = (0..50)
            .map(|_| load.begin(Standing::Unknown, true).expect("room"))
            .collect();
        for _ in 0..40 {
            load.second(2, Duration::from_secs(30), 50, 0);
        }
        assert_eq!(load.limit(), None);
        drop(held);
    }

    #[test]
    fn what_was_usual_survives_a_restart() {
        let before = BackendLoad::calm();
        let after = Arc::new(BackendLoad::default());
        after.restore(before.usual());
        after.second(20, Duration::from_secs(2), 100, 0);
        assert_eq!(after.limit(), Some(75));

        after.restore(UsualLoad {
            latency_secs: f64::NAN,
            in_flight: 1.0,
            samples: u64::MAX,
        });
        assert!(after.usual().latency_secs.is_finite());
    }

    #[test]
    fn known_clients_keep_places_that_unknown_ones_cannot_take() {
        let load = Arc::new(BackendLoad::default());
        load.limit.store(10, Ordering::Relaxed);
        let mut held: Vec<Flight> = (0..7)
            .map(|_| load.begin(Standing::Unknown, true).expect("room"))
            .collect();
        assert!(load.begin(Standing::Unknown, true).is_none());
        held.extend((0..3).map(|_| load.begin(Standing::Known, true).expect("reserved")));
        assert!(load.begin(Standing::Known, true).is_none());
        let watched = load
            .begin(Standing::Unknown, false)
            .expect("only observing");
        assert!(watched.over);
        drop((held, watched));
        assert_eq!(load.in_flight.load(Ordering::Relaxed), 0);
    }
}
