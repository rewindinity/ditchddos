//! The CRS subset at paranoia 1 and 2 over a normal request and an attack, as one request costs.

use criterion::{Criterion, criterion_group, criterion_main};
use ditchddos_l7::config::{CrsConfig, CrsMode};
use ditchddos_l7::waf::crs::{BUNDLED, BUNDLED_VERSION, Ruleset, head_values};
use std::hint::black_box;

fn request(uri: &str) -> http::Request<()> {
    http::Request::builder()
        .uri(uri)
        .header(
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
        )
        .header(
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        )
        .header("accept-language", "en-US,en;q=0.5")
        .header(
            "cookie",
            "session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln; theme=dark",
        )
        .header("referer", "https://shop.example/products?page=2")
        .body(())
        .expect("request")
}

fn crs(c: &mut Criterion) {
    let rules = Ruleset::compile(BUNDLED, BUNDLED_VERSION);
    let normal = request("/products?page=2&sort=price-asc&q=red+shoes&color=red&size=xl");
    let attack = request(
        "/p?id=1%20union%20select%20name%20from%20users&q=%3Cscript%3Ealert(1)%3C/script%3E",
    );
    for paranoia in [1, 2] {
        let config = CrsConfig {
            mode: CrsMode::Enforce,
            paranoia,
            ..CrsConfig::default()
        };
        for (name, req) in [("normal", &normal), ("attack", &attack)] {
            c.bench_function(&format!("crs_pl{paranoia}_{name}"), |b| {
                b.iter(|| {
                    let values = head_values(black_box(req));
                    black_box(rules.evaluate(&values, &config, req.uri().path()))
                });
            });
        }
    }
    c.bench_function("crs_compile", |b| {
        b.iter(|| black_box(Ruleset::compile(BUNDLED, BUNDLED_VERSION)));
    });
}

criterion_group!(benches, crs);
criterion_main!(benches);
