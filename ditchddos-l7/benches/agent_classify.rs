//! The User-Agent classification that the anti-bot and expression layers make per request.

use criterion::{Criterion, criterion_group, criterion_main};
use ditchddos_l7::agents::{AgentSetInfo, AgentSnapshot, LoadedAgentSet, Pattern};
use std::hint::black_box;

const BROWSER: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

fn with_file() -> AgentSnapshot {
    AgentSnapshot::build(vec![LoadedAgentSet {
        info: AgentSetInfo {
            category: "partners".into(),
            name: "bench".into(),
            builtin: false,
            path: None,
            patterns: 0,
            invalid: 0,
            browser_matches: 0,
        },
        patterns: ["*partnerbot*", "acme-exact", "re:^acme-[0-9]+$"]
            .iter()
            .filter_map(|line| Pattern::parse(line).expect("valid"))
            .collect(),
    }])
    .expect("snapshot")
}

fn classify(c: &mut Criterion) {
    let builtin = AgentSnapshot::builtin_ref();
    let custom = with_file();
    let random: Vec<String> = (0..4096)
        .map(|n| format!("Mozilla/5.0 (X11; Linux x86_64; rv:{n}) Gecko/20100101 Firefox/{n}.0"))
        .collect();

    c.bench_function("agent_classify_hit_browser", |b| {
        b.iter(|| builtin.classify(black_box(BROWSER.as_bytes())));
    });
    for (name, snapshot) in [
        ("agent_classify_random_builtin", builtin),
        ("agent_classify_random_with_file", &custom),
    ] {
        c.bench_function(name, |b| {
            let mut next = 0;
            b.iter(|| {
                next = (next + 1) % random.len();
                snapshot.classify(black_box(random[next].as_bytes()))
            });
        });
    }
    let none = builtin.classify(BROWSER.as_bytes());
    c.bench_function("agent_has_empty_match", |b| {
        b.iter(|| builtin.has(black_box(none), black_box("other_bot")));
    });
}

criterion_group!(benches, classify);
criterion_main!(benches);
