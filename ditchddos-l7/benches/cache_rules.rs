use criterion::{Criterion, criterion_group, criterion_main};
use ditchddos_l7::config::DomainConfig;
use ditchddos_l7::optimization::cache::{CacheKey, CacheRules, CacheVariant, match_cache_rule};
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

fn keys(c: &mut Criterion) {
    let key_cfg = serde_json::from_value(serde_json::json!({
        "query": { "except": ["utm"] },
        "headers": ["Accept-Language"],
        "cookies": ["lang"],
    }))
    .expect("key config");
    let plain = Default::default();
    let mut headers = HeaderMap::new();
    headers.insert("accept-language", HeaderValue::from_static("pl"));
    headers.insert(COOKIE, HeaderValue::from_static("theme=dark; lang=cs"));
    for (name, cfg, query, encrypted, authority) in [
        (
            "cache_key_https_plain",
            &plain,
            Some("v=3"),
            true,
            "example.com",
        ),
        (
            "cache_key_http_port",
            &plain,
            Some("v=3"),
            false,
            "example.com:8080",
        ),
        (
            "cache_key_custom",
            &key_cfg,
            Some("b=2&utm=x&a=1"),
            true,
            "example.com",
        ),
    ] {
        c.bench_function(name, |b| {
            b.iter(|| {
                CacheKey::build_with_origin(
                    "example.com".into(),
                    "example.com",
                    black_box("/assets/app.3f9c2d.js"),
                    black_box(query),
                    &headers,
                    cfg,
                    encrypted,
                    black_box(authority),
                    CacheVariant::Identity,
                )
            });
        });
    }
}

criterion_group!(benches, rules, keys);
criterion_main!(benches);
