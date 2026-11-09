use criterion::{Criterion, criterion_group, criterion_main};
use ditchddos_l7::waf::lfi::LfiTargets;
use ditchddos_l7::waf::{RequestPath, builtin_rule, inspect_request_line};
use http::Uri;
use std::hint::black_box;

/// What `PathFilter` runs on every request with the LFI block on.
fn inspect(uri: &Uri, targets: &LfiTargets) -> bool {
    builtin_rule(&RequestPath::parse(uri), true).is_some()
        || inspect_request_line(uri, targets, true).is_some()
}

fn lfi(c: &mut Criterion) {
    let targets = LfiTargets::default();
    for (name, target, attack) in [
        (
            "lfi_typical_short_query",
            "/api/v1/users/42?fields=name,email&sort=-created_at",
            false,
        ),
        (
            "lfi_path_like_value",
            "/account/login?next=/account/settings&lang=en",
            false,
        ),
        (
            "lfi_static_asset",
            "/static/js/app.3f9c2d.js?v=1.2.3",
            false,
        ),
        (
            "lfi_traversal_attack",
            "/download?file=..%2f..%2f..%2fetc%2fpasswd",
            true,
        ),
        (
            "lfi_overlong_attack",
            "/view?page=%c0%ae%c0%ae%c0%af%c0%ae%c0%ae%c0%afetc%c0%afpasswd",
            true,
        ),
    ] {
        let uri: Uri = target.parse().expect("uri");
        assert_eq!(inspect(&uri, &targets), attack, "{target}");
        c.bench_function(name, |b| b.iter(|| inspect(black_box(&uri), &targets)));
    }
}

criterion_group!(benches, lfi);
criterion_main!(benches);
