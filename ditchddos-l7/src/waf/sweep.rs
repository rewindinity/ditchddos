//! The bounded sweep the client trackers share: at most one per interval, off the request path.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub(super) struct SweepClock(AtomicU64);

impl SweepClock {
    /// Whether this caller won the sweep that is due at `now`, if one is.
    pub(super) fn claim(&self, now: u64, interval_secs: u64) -> bool {
        let last = self.0.load(Ordering::Relaxed);
        now >= last.saturating_add(interval_secs)
            && self
                .0
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }
}

/// On the blocking pool inside a runtime, so a large table is not walked on a request worker.
pub(super) fn off_request<T: Send + Sync + 'static>(
    tracker: &Arc<T>,
    sweep: impl FnOnce(&T) + Send + 'static,
) {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => {
            let tracker = Arc::clone(tracker);
            runtime.spawn_blocking(move || sweep(&tracker));
        }
        Err(_) => sweep(tracker),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_caller_wins_each_due_sweep() {
        let clock = SweepClock::default();
        assert!(clock.claim(10, 5));
        assert!(!clock.claim(14, 5));
        assert!(clock.claim(15, 5));
        assert!(!clock.claim(15, 5));
        assert!(!clock.claim(3, 5));
    }

    #[test]
    fn without_a_runtime_the_sweep_runs_in_place() {
        let tracker = Arc::new(std::thread::current().id());
        let ran = Arc::new(std::sync::Mutex::new(None));
        let seen = Arc::clone(&ran);
        off_request(&tracker, move |caller| {
            *seen.lock().expect("lock") = Some(*caller == std::thread::current().id());
        });
        assert_eq!(*ran.lock().expect("lock"), Some(true));
    }

    #[tokio::test]
    async fn inside_a_runtime_the_sweep_runs_on_the_blocking_pool() {
        let tracker = Arc::new(std::thread::current().id());
        let (done, ran) = tokio::sync::oneshot::channel();
        off_request(&tracker, move |caller| {
            let _ = done.send(*caller == std::thread::current().id());
        });
        assert!(!ran.await.expect("ran"));
    }
}
