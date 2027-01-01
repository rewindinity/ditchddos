//! What the fuzz targets in `fuzz/` run, and what `cargo test` runs over the seeds and quick
//! mutations of them. A target panics when a parser breaks a promise, not only when it crashes.

use crate::config::ProxyProtocolMode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::borrow::Cow;
use std::time::Instant;

pub type Target = fn(&[u8]);

/// The name of a target is also that of its seeds, `fuzz/seeds/NAME/`.
pub const TARGETS: &[(&str, Target)] = &[
    ("proxy_protocol", proxy_protocol),
    ("websocket", websocket),
    ("multipart", multipart),
    ("request_values", request_values),
    ("json_body", json_body),
    ("graphql", graphql),
    ("crs_rules", crs_rules),
    ("domain_rules", domain_rules),
    ("ip_lists", ip_lists),
    ("client_headers", client_headers),
    ("tokens", tokens),
    ("tls_hello", tls_hello),
    ("webauthn", webauthn),
    ("bgp", bgp),
];

fn text(data: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(data)
}

/// The first line, and what follows it.
fn split(data: &[u8]) -> (&[u8], &[u8]) {
    let end = data.iter().position(|byte| *byte == b'\n');
    end.map_or((data, &[]), |end| (&data[..end], &data[end + 1..]))
}

fn proxy_protocol(data: &[u8]) {
    use crate::server::proxy_protocol::parse;
    for mode in [
        ProxyProtocolMode::V1,
        ProxyProtocolMode::V2,
        ProxyProtocolMode::Any,
    ] {
        let whole = parse(data, mode);
        if let Ok(Some((client, used))) = &whole {
            assert!((1..=data.len()).contains(used));
            assert_eq!(
                parse(&data[..*used], mode).ok(),
                Some(Some((*client, *used))),
                "what follows the header changes nothing"
            );
            // However the bytes arrive, no shorter read names another client.
            for end in 0..*used {
                assert!(matches!(parse(&data[..end], mode), Ok(None)), "at {end}");
            }
        }
    }
}

fn websocket(data: &[u8]) {
    use crate::proxy::websocket::ClientWsFrameInspector;
    let Some((cut, frames)) = data.split_first() else {
        return;
    };
    let now = Instant::now();
    let limits = || ClientWsFrameInspector::new(4096, 1000);
    let whole = limits().inspect(frames, now);
    let (before, after) = frames.split_at(usize::from(*cut).min(frames.len()));
    let mut inspector = limits();
    let split = inspector
        .inspect(before, now)
        .and_then(|()| inspector.inspect(after, now));
    assert_eq!(whole, split, "reads split a frame anywhere");
}

fn graphql(data: &[u8]) {
    use crate::graphql::{MAX_NESTING, measure};
    let (variables, query) = split(data);
    let variables = serde_json::from_slice(variables).unwrap_or_default();
    if let Ok(found) = measure(&text(query), &[&variables]) {
        assert!(found.depth as usize <= MAX_NESTING, "{found:?}");
        assert!(found.cost >= u64::from(found.depth), "{found:?}");
    }
    let config = crate::config::GraphqlConfig::default();
    let _ = crate::graphql::check(&config, None, data);
    let _ = crate::graphql::check(&config, Some(&text(query)), data);
}

fn multipart(data: &[u8]) {
    use crate::waf::lfi;
    let (content_type, body) = split(data);
    let content_type = text(content_type);
    let boundaries = lfi::multipart_boundaries(&content_type);
    assert!(boundaries.len() <= lfi::MAX_MULTIPART_BOUNDARIES);
    for boundary in boundaries {
        for field in lfi::multipart_fields(body, boundary) {
            request_values(&field);
        }
    }
}

fn request_values(data: &[u8]) {
    use crate::waf::decode::{Leniency, fully_decoded};
    use crate::waf::{inject, lfi};
    let targets = lfi::LfiTargets::default();
    for placement in [lfi::Placement::Value, lfi::Placement::Path] {
        let _ = lfi::scan(data, placement, &targets);
    }
    let _ = lfi::scan_query(data, &targets);
    for kind in [inject::InjectionKind::Sqli, inject::InjectionKind::Xss] {
        let _ = inject::scan(data, kind);
    }
    for leniency in [Leniency::Strict, Leniency::Lenient] {
        let decoded = fully_decoded(data, leniency);
        // Every escape is longer than what it stands for, so a request cannot inflate itself.
        assert!(decoded.len() <= data.len(), "decoding never grows a value");
    }
}

fn json_body(data: &[u8]) {
    let mut seen = 0;
    let looks_like = crate::waf::json::scan(data, true, &mut |_, _| seen += 1);
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        assert!(looks_like, "valid JSON is recognized");
        let strings = strings_in(&value);
        assert!(seen >= strings, "{seen} values seen of {strings}");
        let schema = crate::config::BodySchema::default();
        let _ = crate::apiguard::schema::validate(&value, &schema);
    }
}

fn strings_in(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::String(_) => 1,
        serde_json::Value::Array(items) => items.iter().map(strings_in).sum(),
        // Members of the same name collapse here, so this is a lower bound.
        serde_json::Value::Object(members) => members.values().map(strings_in).sum(),
        _ => 0,
    }
}

fn crs_rules(data: &[u8]) {
    let _ = crate::waf::crs::Ruleset::compile(&text(data), "fuzz");
}

/// The rules of a domain as an operator, a push or an import writes them.
fn domain_rules(data: &[u8]) {
    use crate::config::{DitchConfig, DomainConfig, ExpressionRule, validate_expressions};
    if let Ok(rules) = serde_json::from_slice::<Vec<ExpressionRule>>(data) {
        let _ = validate_expressions(&rules, "fuzz");
    }
    let Ok(domain) = serde_json::from_slice::<DomainConfig>(data) else {
        return;
    };
    let saved = serde_json::to_vec(&domain).expect("a domain that was read can be saved");
    let again: DomainConfig = serde_json::from_slice(&saved).expect("and read again");
    assert!(again == domain, "saving changes nothing");
    let config = DitchConfig {
        domains: vec![domain],
        ..DitchConfig::default()
    };
    let _ = crate::config_check::validate_config(&config);
}

fn ip_lists(data: &[u8]) {
    use crate::ipset::{parse_cidr_entry, parse_cidr_list, parse_range_entry};
    let content = text(data);
    let _ = parse_cidr_list(&content);
    for line in content.lines() {
        if let Some(network) = parse_cidr_entry(line) {
            assert_eq!(parse_cidr_entry(&network.to_string()), Some(network));
        }
        if let Some((first, last)) = parse_range_entry(line) {
            assert!(first <= last && first.is_ipv4() == last.is_ipv4());
        }
    }
    let _ = crate::agents::Pattern::parse(content.lines().next().unwrap_or_default());
}

fn client_headers(data: &[u8]) {
    use crate::optimization::cache::{ByteRangeSpec, parse_byte_range};
    let mut headers = http::HeaderMap::new();
    let (first, rest) = split(data);
    let _ = crate::server::forwarded::parse_node(&text(first));
    let _ = crate::server::forwarded::forwarded_for(&text(first));
    let _ = crate::challenge::clearance::Clearance::parse(&text(first));
    if let Ok(value) = http::HeaderValue::from_bytes(first) {
        headers.insert(http::header::RANGE, value.clone());
        headers.insert(http::header::COOKIE, value);
        for total in [0, 1, rest.len()] {
            if let ByteRangeSpec::Satisfiable { start, end } =
                parse_byte_range(&headers, &http::HeaderMap::new(), total)
            {
                assert!(start <= end && end < total, "{start}-{end} of {total}");
            }
        }
        let targets = crate::waf::lfi::LfiTargets::default();
        let _ = crate::waf::lfi::scan_cookies(&headers, &targets);
    }
}

fn tokens(data: &[u8]) {
    use crate::apiguard::jwt::{Expect, parse_jwks, verify};
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"fuzz");
    let expect = Expect {
        hs256_key: Some(&key),
        jwks_url: None,
        issuer: None,
        audience: Some("fuzz"),
        leeway_secs: 60,
        require_exp: true,
    };
    let _ = parse_jwks(data);
    let content = text(data);
    assert!(verify(&content, &expect, 1000).is_err(), "nobody signed it");
    // Signed, to reach the claims.
    let mut token = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256"}"#),
        URL_SAFE_NO_PAD.encode(data)
    );
    let signature = ring::hmac::sign(&key, token.as_bytes());
    token.push('.');
    token.push_str(&URL_SAFE_NO_PAD.encode(signature));
    if verify(&token, &expect, 1000).is_ok() {
        let claims: serde_json::Value = serde_json::from_slice(data).expect("claims are JSON");
        assert!(claims["exp"].as_f64().is_some_and(|exp| exp > 900.0));
    }
}

fn tls_hello(data: &[u8]) {
    let _ = crate::tls::ja4::parse_client_hello_records(data);
    let _ = crate::tls::ja4::parse_client_hello_handshake(data);
}

fn webauthn(data: &[u8]) {
    let _ = crate::panel::fuzz_webauthn(data);
}

fn bgp(data: &[u8]) {
    use crate::defense::bgp::message::decode;
    if let Ok(Some((message, used))) = decode(data) {
        assert!((19..=data.len()).contains(&used));
        let alone = decode(&data[..used]).expect("the same message");
        assert!(alone == Some((message, used)));
        for end in 0..used {
            assert!(matches!(decode(&data[..end]), Ok(None)), "at {end}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// A few seconds of the same work as `fuzz/`, from the same start every time.
    /// `DITCHDDOS_FUZZ_ROUNDS` runs more.
    #[test]
    fn the_seeds_and_their_mutations_hold_every_promise() {
        let rounds: u32 = std::env::var("DITCHDDOS_FUZZ_ROUNDS")
            .ok()
            .and_then(|rounds| rounds.parse().ok())
            .unwrap_or(300);
        let seeds = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds");
        std::thread::scope(|scope| {
            for (name, target) in TARGETS {
                let seeds = seeds.join(name);
                std::thread::Builder::new()
                    .name((*name).to_string())
                    .spawn_scoped(scope, move || run(&seeds, *target, rounds))
                    .expect("thread");
            }
        });
    }

    fn run(seeds: &Path, target: Target, rounds: u32) {
        let mut inputs: Vec<Vec<u8>> = std::fs::read_dir(seeds)
            .unwrap_or_else(|err| panic!("{}: {err}", seeds.display()))
            .map(|entry| std::fs::read(entry.expect("entry").path()).expect("seed"))
            .collect();
        inputs.sort();
        assert!(!inputs.is_empty());
        let mut random = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |below: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            usize::try_from(random >> 33).expect("31 bits") % below.max(1)
        };
        target(&[]);
        for seed in &inputs {
            target(seed);
            for _ in 0..rounds {
                let mut input = seed.clone();
                for _ in 0..=next(4) {
                    let at = next(input.len());
                    match next(5) {
                        0 if !input.is_empty() => input[at] ^= 1 << next(8),
                        1 if !input.is_empty() => {
                            input[at] = [0, 0x7f, 0x80, 0xff, b'%', b'"'][next(6)];
                        }
                        2 => input.truncate(at),
                        3 => {
                            let other = &inputs[next(inputs.len())];
                            let from = next(other.len());
                            input.splice(at..at, other[from..].iter().copied().take(64));
                        }
                        _ => {
                            let end = (at + next(16)).min(input.len());
                            let again = input[at..end].to_vec();
                            input.splice(at..at, again);
                        }
                    }
                }
                let kept = input.clone();
                let outcome = std::panic::catch_unwind(|| target(&input));
                assert!(outcome.is_ok(), "broken by {:?}", text(&kept));
            }
        }
    }
}
