use criterion::{Criterion, criterion_group, criterion_main};
use ditchddos_l7::config::DomainConfig;
use ditchddos_l7::optimization::cache::{CacheRules, match_cache_rule};
use http::Method;
use http::header::{COOKIE, HeaderMap, HeaderValue};
use std::hint::black_box;

fn domain() -> DomainConfig {
    serde_json::from_value(serde_json::json!({
        "domain": "example.com",
        "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
        "optimization": {
            "cache_enabled": true,
            "cache": { "rules": [
                { "id": "api", "when": { "match_type": "prefix", "pattern": "/api/" },
                  "action": "bypass" },
                { "id": "images", "when": { "match_type": "regex",
                  "pattern": "^/media/[a-z0-9/_-]+\\.(?:png|jpe?g|webp|avif)$" }, "action": "cache" },
                { "id": "static", "when": { "extensions": [".css", ".js", ".woff2"] },
                  "action": "cache", "bypass_on_cookies": ["session"] },
            ] },
        },
    }))
    .expect("domain")
}

fn rules(c: &mut Criterion) {
    let domain = domain();
    let compiled = CacheRules::compile(&domain);
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_static("theme=dark; __ditch_clearance=abc; consent=1"),
    );

    c.bench_function("cache_rules_compile", |b| {
        b.iter(|| CacheRules::compile(black_box(&domain)));
    });
    for (name, path, expected) in [
        (
            "cache_rules_match_regex",
            "/media/2026/11/photo_1.webp",
            Some("images"),
        ),
        (
            "cache_rules_match_last",
            "/assets/app.3f9c2d.js",
            Some("static"),
        ),
        ("cache_rules_match_none", "/account/settings", None),
    ] {
        let matched = |path: &str| {
            match_cache_rule(&compiled, &Method::GET, path, None, "example.com", &headers)
                .map(|rule| rule.id.as_str())
        };
        assert_eq!(matched(path), expected, "{path}");
        c.bench_function(name, |b| b.iter(|| matched(black_box(path)).is_some()));
    }
}

criterion_group!(benches, rules);
criterion_main!(benches);
