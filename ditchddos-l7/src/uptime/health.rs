use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendHealth {
    Healthy,
    Unhealthy,
}

type ProbeResult = watch::Receiver<Option<BackendHealth>>;

#[derive(Debug, Default)]
struct HealthSlot {
    last: Option<(BackendHealth, Instant)>,
    in_flight: Option<ProbeResult>,
}

impl HealthSlot {
    fn fresh(&self, ttl: Duration) -> Option<BackendHealth> {
        self.last
            .filter(|(_, checked_at)| checked_at.elapsed() < ttl)
            .map(|(health, _)| health)
    }

    /// A dropped sender means the probe task panicked, so its result will never arrive.
    fn running_probe(&self) -> Option<ProbeResult> {
        self.in_flight
            .as_ref()
            .filter(|result| result.has_changed().is_ok())
            .cloned()
    }
}

/// Slots are keyed by configured domain, never by client input, so the map cannot be grown remotely.
#[derive(Debug, Clone, Default)]
pub struct HealthTracker {
    slots: Arc<Mutex<HashMap<String, HealthSlot>>>,
}

impl HealthTracker {
    /// The probe runs as its own task. If it ran inside a request, a client that disconnects would
    /// cancel it, and spoofed `ua_only` clients could then drive one backend GET per connection.
    pub async fn status<F, Fut>(&self, domain: &str, ttl: Duration, probe: F) -> BackendHealth
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = BackendHealth> + Send + 'static,
    {
        let mut result = {
            let mut slots = self.lock();
            let slot = slots.entry(domain.to_owned()).or_default();

            if let Some(health) = slot.fresh(ttl) {
                return health;
            }

            match slot.running_probe() {
                Some(result) => result,
                None => {
                    let result = self.spawn_probe(domain.to_owned(), probe());
                    slot.in_flight = Some(result.clone());
                    result
                }
            }
        };

        match result.wait_for(Option::is_some).await {
            Ok(health) => health.unwrap_or(BackendHealth::Unhealthy),
            Err(_) => BackendHealth::Unhealthy,
        }
    }

    fn spawn_probe<Fut>(&self, domain: String, probe: Fut) -> ProbeResult
    where
        Fut: Future<Output = BackendHealth> + Send + 'static,
    {
        let (sender, result) = watch::channel(None);
        let tracker = self.clone();

        tokio::spawn(async move {
            let health = probe.await;

            let mut slots = tracker.lock();
            let slot = slots.entry(domain).or_default();
            slot.last = Some((health, Instant::now()));
            slot.in_flight = None;
            drop(slots);

            let _ = sender.send(Some(health));
        });

        result
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, HealthSlot>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    const LONG_TTL: Duration = Duration::from_secs(60);

    fn counted(
        probes: &Arc<AtomicUsize>,
        health: BackendHealth,
    ) -> impl Future<Output = BackendHealth> + Send + 'static {
        let probes = Arc::clone(probes);
        async move {
            probes.fetch_add(1, Ordering::SeqCst);
            health
        }
    }

    #[tokio::test]
    async fn fresh_state_is_served_without_probing() {
        let tracker = HealthTracker::default();
        let probes = Arc::new(AtomicUsize::new(0));

        for _ in 0..5 {
            let health = tracker
                .status("a.example", LONG_TTL, || {
                    counted(&probes, BackendHealth::Healthy)
                })
                .await;
            assert_eq!(health, BackendHealth::Healthy);
        }

        assert_eq!(probes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn unhealthy_state_is_cached_so_a_struggling_backend_is_not_polled() {
        let tracker = HealthTracker::default();
        let probes = Arc::new(AtomicUsize::new(0));

        for _ in 0..5 {
            let health = tracker
                .status("a.example", LONG_TTL, || {
                    counted(&probes, BackendHealth::Unhealthy)
                })
                .await;
            assert_eq!(health, BackendHealth::Unhealthy);
        }

        assert_eq!(probes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn expired_state_is_refreshed_with_the_new_result() {
        let tracker = HealthTracker::default();
        let probes = Arc::new(AtomicUsize::new(0));
        let ttl = Duration::from_millis(30);

        let first = tracker
            .status("a.example", ttl, || {
                counted(&probes, BackendHealth::Healthy)
            })
            .await;
        tokio::time::sleep(ttl * 2).await;
        let second = tracker
            .status("a.example", ttl, || {
                counted(&probes, BackendHealth::Unhealthy)
            })
            .await;

        assert_eq!(first, BackendHealth::Healthy);
        assert_eq!(second, BackendHealth::Unhealthy);
        assert_eq!(probes.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn domains_are_tracked_independently() {
        let tracker = HealthTracker::default();
        let probes = Arc::new(AtomicUsize::new(0));

        let up = tracker
            .status("up.example", LONG_TTL, || {
                counted(&probes, BackendHealth::Healthy)
            })
            .await;
        let down = tracker
            .status("down.example", LONG_TTL, || {
                counted(&probes, BackendHealth::Unhealthy)
            })
            .await;

        assert_eq!(up, BackendHealth::Healthy);
        assert_eq!(down, BackendHealth::Unhealthy);
        assert_eq!(probes.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_callers_share_one_probe() {
        let tracker = HealthTracker::default();
        let probes = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());

        let callers: Vec<_> = (0..64)
            .map(|_| {
                let tracker = tracker.clone();
                let probes = Arc::clone(&probes);
                let release = Arc::clone(&release);
                tokio::spawn(async move {
                    tracker
                        .status("a.example", LONG_TTL, move || async move {
                            probes.fetch_add(1, Ordering::SeqCst);
                            release.notified().await;
                            BackendHealth::Healthy
                        })
                        .await
                })
            })
            .collect();

        while probes.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        release.notify_one();

        for caller in callers {
            assert_eq!(caller.await.expect("join"), BackendHealth::Healthy);
        }
        assert_eq!(probes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn zero_ttl_still_coalesces_concurrent_callers() {
        let tracker = HealthTracker::default();
        let probes = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());

        let callers: Vec<_> = (0..8)
            .map(|_| {
                let tracker = tracker.clone();
                let probes = Arc::clone(&probes);
                let release = Arc::clone(&release);
                tokio::spawn(async move {
                    tracker
                        .status("a.example", Duration::ZERO, move || async move {
                            probes.fetch_add(1, Ordering::SeqCst);
                            release.notified().await;
                            BackendHealth::Healthy
                        })
                        .await
                })
            })
            .collect();

        while probes.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        release.notify_one();
        for caller in callers {
            caller.await.expect("join");
        }

        assert_eq!(probes.load(Ordering::SeqCst), 1);
        tracker
            .status("a.example", Duration::ZERO, || {
                counted(&probes, BackendHealth::Healthy)
            })
            .await;
        assert_eq!(probes.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn abandoned_callers_cannot_cancel_or_restart_a_probe() {
        let tracker = HealthTracker::default();
        let probes = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());

        for _ in 0..20 {
            let abandoned = tracker.status("a.example", LONG_TTL, {
                let probes = Arc::clone(&probes);
                let release = Arc::clone(&release);
                move || async move {
                    probes.fetch_add(1, Ordering::SeqCst);
                    release.notified().await;
                    BackendHealth::Healthy
                }
            });
            let _ = tokio::time::timeout(Duration::from_millis(1), abandoned).await;
        }
        assert_eq!(probes.load(Ordering::SeqCst), 1);

        release.notify_one();
        let health = tracker
            .status("a.example", LONG_TTL, || {
                counted(&probes, BackendHealth::Unhealthy)
            })
            .await;

        assert_eq!(health, BackendHealth::Healthy);
        assert_eq!(probes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn panicking_probe_fails_its_callers_without_wedging_the_slot() {
        let tracker = HealthTracker::default();
        let probes = Arc::new(AtomicUsize::new(0));

        let health = tracker
            .status("a.example", LONG_TTL, || async {
                panic!("probe failed unexpectedly");
            })
            .await;
        assert_eq!(health, BackendHealth::Unhealthy);

        let recovered = tracker
            .status("a.example", LONG_TTL, || {
                counted(&probes, BackendHealth::Healthy)
            })
            .await;
        assert_eq!(recovered, BackendHealth::Healthy);
        assert_eq!(probes.load(Ordering::SeqCst), 1);
    }
}
