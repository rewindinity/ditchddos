//! The SNI and Host lookup that every TLS handshake and every request makes.

use criterion::{Criterion, criterion_group, criterion_main};
use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig, DomainMode};
use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const DOMAINS: usize = 200;
const THREADS: usize = 8;

fn engine() -> (TempDir, ConfigEngine, Arc<DitchConfig>) {
    let dir = TempDir::new().expect("tempdir");
    let engine = ConfigEngine::load_or_init_local(dir.path().join("config.json")).expect("engine");
    let template = serde_json::json!({
        "domain": "",
        "mode": DomainMode::proxy("http://127.0.0.1:9".to_string()),
    });
    let mut config = DitchConfig::default();
    for index in 0..DOMAINS {
        let mut domain: DomainConfig = serde_json::from_value(template.clone()).expect("domain");
        domain.domain = if index % 4 == 0 {
            format!("*.tenant{index}.example.com")
        } else {
            format!("site{index}.example.com")
        };
        config.domains.push(domain);
    }
    let config = engine.save_local(config).expect("save");
    (dir, engine, config)
}

fn lookup(c: &mut Criterion) {
    let (_dir, engine, config) = engine();
    for (name, host, found) in [
        ("domain_lookup_exact", "site101.example.com", true),
        ("domain_lookup_wildcard", "shop.tenant100.example.com", true),
        ("domain_lookup_mixed_case", "Site101.Example.COM.", true),
        ("domain_lookup_miss", "unknown.example.org", false),
    ] {
        assert_eq!(engine.find_domain(&config, host).is_some(), found, "{host}");
        c.bench_function(name, |b| {
            b.iter(|| engine.find_domain(&config, black_box(host)).is_some());
        });
    }

    // Wall time over all lookups: contention on a shared cache line shows up here.
    c.bench_function("domain_lookup_exact_8_threads", |b| {
        b.iter_custom(|iters| {
            let per_thread = iters.div_ceil(THREADS as u64);
            let start = Instant::now();
            std::thread::scope(|scope| {
                for _ in 0..THREADS {
                    scope.spawn(|| {
                        for _ in 0..per_thread {
                            black_box(
                                engine.find_domain(&config, black_box("site101.example.com")),
                            );
                        }
                    });
                }
            });
            start.elapsed()
        });
    });
}

fn config() -> Criterion {
    Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(3))
}

criterion_group! {
    name = benches;
    config = config();
    targets = lookup
}
criterion_main!(benches);
