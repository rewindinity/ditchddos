//! The cached health answer a verified uptime monitor gets before the WAF runs.

use criterion::{Criterion, criterion_group, criterion_main};
use ditchddos_l7::{BackendHealth, HealthTracker};
use std::hint::black_box;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(3600);
const THREADS: usize = 4;

fn cached(tracker: &HealthTracker, domain: &str) -> BackendHealth {
    let future = pin!(tracker.status(domain, TTL, || async { BackendHealth::Healthy }));
    match future.poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(health) => health,
        Poll::Pending => unreachable!("the slot is fresh"),
    }
}

fn health(c: &mut Criterion) {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let tracker = HealthTracker::default();
    let domains: Vec<String> = (0..THREADS).map(|n| format!("d{n}.example")).collect();
    runtime.block_on(async {
        for domain in &domains {
            tracker
                .status(domain, TTL, || async { BackendHealth::Healthy })
                .await;
        }
    });

    c.bench_function("uptime_health_cached", |b| {
        b.iter(|| cached(&tracker, black_box("d0.example")));
    });
    for (name, spread) in [
        ("uptime_health_cached_4_threads_one_domain", false),
        ("uptime_health_cached_4_threads_own_domain", true),
    ] {
        c.bench_function(name, |b| {
            b.iter_custom(|iters| {
                let started = Instant::now();
                std::thread::scope(|scope| {
                    for thread in 0..THREADS {
                        let domain = if spread {
                            &domains[thread]
                        } else {
                            &domains[0]
                        };
                        let tracker = &tracker;
                        scope.spawn(move || {
                            for _ in 0..iters {
                                black_box(cached(tracker, black_box(domain)));
                            }
                        });
                    }
                });
                started.elapsed()
            });
        });
    }
}

criterion_group!(benches, health);
criterion_main!(benches);
