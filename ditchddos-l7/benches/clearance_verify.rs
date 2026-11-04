use criterion::{Criterion, criterion_group, criterion_main};
use ditchddos_l7::challenge::{
    Clearance, ClearanceKey, ClientBinding, Transport, clearance_cookie,
};
use ditchddos_l7::config::{ChallengeType, DitchConfig};
use http::header::{COOKIE, HeaderMap, HeaderValue};
use std::hint::black_box;

const NOW: u64 = 1_800_000_000;
const EXPIRES: u64 = NOW + 1800;
const STACK: &str = "8daaf6152771_02713d6af862";
const USER_AGENT: &[u8] = b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
    (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

fn cookie_header(clearance: &str) -> HeaderMap {
    let value = format!(
        "_ga=GA1.2.1234567890.1700000000; theme=dark; \
         __ditch_clearance={clearance}; session=0123456789abcdef0123456789abcdef"
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_str(&value).expect("cookie header"),
    );
    headers
}

fn verify(key: &ClearanceKey, headers: &HeaderMap, binding: &ClientBinding<'_>) -> bool {
    clearance_cookie(headers).is_some_and(|cookie| {
        key.verify(cookie, binding, Transport::Tcp, false, NOW)
            .is_some()
    })
}

fn earned(expires_at: u64) -> Clearance<'static> {
    Clearance::earned(Transport::Tcp, STACK, ChallengeType::JsPow, expires_at)
}

fn clearance(c: &mut Criterion) {
    let config = DitchConfig {
        server_secret_key: "0123456789abcdef".repeat(4),
        ..DitchConfig::default()
    };
    let key = ClearanceKey::from_config(&config).expect("strong secret");
    let binding = ClientBinding {
        ip: "2001:db8::1".parse().expect("ip"),
        domain: "www.example.com",
        user_agent: USER_AGENT,
        tls_stack: STACK,
    };

    let valid = key.mint(&binding, &earned(EXPIRES));
    let forged = format!("{EXPIRES}.0.{STACK}.-.{}", "0".repeat(64));
    let expired = key.mint(&binding, &earned(NOW));

    let mut run = |name, cookie: &str, expected| {
        let headers = cookie_header(cookie);
        assert_eq!(verify(&key, &headers, &binding), expected);
        c.bench_function(name, |b| {
            b.iter(|| verify(&key, black_box(&headers), black_box(&binding)));
        });
    };
    run("clearance_valid", &valid, true);
    run("clearance_forged_signature", &forged, false);
    run("clearance_expired", &expired, false);
}

criterion_group!(benches, clearance);
criterion_main!(benches);
