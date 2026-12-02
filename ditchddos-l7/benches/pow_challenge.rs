use criterion::{Criterion, criterion_group, criterion_main};
use ditchddos_l7::challenge::{ClearanceKey, ClientBinding};
use ditchddos_l7::config::{
    ChallengeType, DitchConfig, DomainConfig, DomainMode, RuleAction, WafAction,
};
use sha2::{Digest, Sha256};
use std::hint::black_box;

const NOW: u64 = 1_800_000_000;
const ZEROS: u8 = 4;
const USER_AGENT: &[u8] = b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
    (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

fn solve(salt: &str) -> String {
    (0u64..)
        .map(|nonce| nonce.to_string())
        .find(|nonce| {
            let digest = Sha256::new()
                .chain_update(salt)
                .chain_update(nonce)
                .finalize();
            digest[0] == 0 && digest[1] == 0
        })
        .expect("a nonce exists")
}

fn pow(c: &mut Criterion) {
    let config = DitchConfig {
        server_secret_key: "0123456789abcdef".repeat(4),
        ..DitchConfig::default()
    };
    let key = ClearanceKey::from_config(&config).expect("strong secret");
    let binding = ClientBinding {
        ip: "2001:db8::1".parse().expect("ip"),
        domain: "www.example.com",
        user_agent: USER_AGENT,
        tls_stack: "8daaf6152771_02713d6af862",
    };

    c.bench_function("pow_mint_salt", |b| {
        b.iter(|| key.mint_salt(black_box(&binding), ZEROS, ChallengeType::JsPow, NOW));
    });

    let salt = key
        .mint_salt(&binding, ZEROS, ChallengeType::JsPow, NOW)
        .expect("salt");
    let nonce = solve(&salt);
    assert!(
        key.verify_proof(&salt, &nonce, &binding, ZEROS, NOW)
            .is_some()
    );
    c.bench_function("pow_verify_proof", |b| {
        b.iter(|| key.verify_proof(black_box(&salt), black_box(&nonce), &binding, ZEROS, NOW));
    });
}

/// A domain whose rules all challenge with Math, asked about a type it never serves: the full walk.
fn offers(c: &mut Criterion) {
    let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": "www.example.com",
        "mode": DomainMode::proxy("http://127.0.0.1:9".to_string()),
    }))
    .expect("domain");
    assert!(!domain.offers_challenge(ChallengeType::Turnstile));
    c.bench_function("challenge_offers_default_domain", |b| {
        b.iter(|| black_box(&domain).offers_challenge(black_box(ChallengeType::Turnstile)));
    });

    let math = RuleAction {
        action: WafAction::Challenge,
        ban_secs: None,
        challenge: Some(ChallengeType::Math),
    };
    for index in 0..250 {
        domain.waf.geoip_rules.insert(format!("C{index:03}"), math);
    }
    for index in 0..200 {
        domain.waf.asn_rules.insert(format!("AS{index}"), math);
    }
    assert!(domain.offers_challenge(ChallengeType::Math));
    assert!(!domain.offers_challenge(ChallengeType::Turnstile));
    c.bench_function("challenge_offers_450_rules", |b| {
        b.iter(|| black_box(&domain).offers_challenge(black_box(ChallengeType::Turnstile)));
    });

    // Built once per domain and configuration; verification then tests a bit.
    c.bench_function("challenge_offered_set_build_450_rules", |b| {
        b.iter(|| black_box(&domain).offered_challenges());
    });
    let offered = domain.offered_challenges();
    c.bench_function("challenge_offered_set_contains", |b| {
        b.iter(|| black_box(offered).contains(black_box(ChallengeType::Turnstile)));
    });
}

criterion_group!(benches, pow, offers);
criterion_main!(benches);
