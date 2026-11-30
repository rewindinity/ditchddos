mod balloons;
mod basic;
mod color;
mod math;
mod session;
mod turnstile;

use super::clearance::{ClearanceKey, ClientBinding, unix_now, unix_now_ms};
use super::web::{
    Form, PostForm, back_to_page, bad_form, escape_html, html_response, not_found, read_post_form,
};
use crate::config::{ChallengeType, DomainConfig};
use crate::i18n::{Locale, PerLocale};
use crate::server::handler::{ReqBody, RespBody};
use crate::server::metadata::RequestContext;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::{HeaderMap, HeaderValue};
use http::{Request, Response};
use ring::aead::NONCE_LEN;
use ring::rand::{SecureRandom, SystemRandom};
use session::{Answer, Session};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

pub use turnstile::TurnstileClient;

pub const VERIFY_CAPTCHA_PATH: &str = "/_ditch/verify/captcha";

const PAGE_SOURCE: &str = include_str!("captcha.html");
/// Far above what one page draws, which is why [`Entropy`] never has to refill.
const ENTROPY_BYTES: usize = 512;

struct Puzzle {
    answer: Answer,
    ttl_ms: u64,
    view: View,
}

struct View {
    heading: String,
    style: String,
    fields: String,
    script: Option<&'static str>,
    policy: HeaderValue,
}

/// Reads one buffer per page, because a page can need dozens of values and is a cost an attacker
/// can trigger at will.
struct Entropy {
    bytes: [u8; ENTROPY_BYTES],
    position: usize,
    /// Kept apart from `bytes`, which may wrap, so that the token's nonce is never drawn twice.
    nonce: [u8; NONCE_LEN],
}

impl Entropy {
    fn new() -> Option<Self> {
        let mut read = [0; ENTROPY_BYTES + NONCE_LEN];
        SystemRandom::new().fill(&mut read).ok()?;
        let (bytes, nonce) = read.split_at(ENTROPY_BYTES);
        Some(Self {
            bytes: bytes.try_into().ok()?,
            position: 0,
            nonce: nonce.try_into().ok()?,
        })
    }

    fn byte(&mut self) -> u8 {
        let byte = self.bytes[self.position % ENTROPY_BYTES];
        self.position += 1;
        byte
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.byte())
    }

    /// The modulo bias of a 32-bit draw is negligible for ranges this small.
    fn below(&mut self, limit: usize) -> usize {
        u32::from_be_bytes(self.bytes()) as usize % limit
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for last in (1..items.len()).rev() {
            let other = self.below(last + 1);
            items.swap(last, other);
        }
    }

    /// Starts with a letter so that it is a valid CSS identifier.
    fn class_name(&mut self) -> ClassName {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut name = [b'k'; 7];
        for (index, byte) in self.bytes::<3>().into_iter().enumerate() {
            name[1 + index * 2] = HEX[usize::from(byte >> 4)];
            name[2 + index * 2] = HEX[usize::from(byte & 0x0f)];
        }
        ClassName(name)
    }
}

/// `k` and six hex digits, so it never needs its own allocation.
#[derive(Clone, Copy)]
struct ClassName([u8; 7]);

impl std::fmt::Display for ClassName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(std::str::from_utf8(&self.0).map_err(|_| std::fmt::Error)?)
    }
}

fn script_policy(script: Option<&str>, remote_origin: Option<&str>) -> HeaderValue {
    let mut policy = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; \
                      base-uri 'none'; frame-ancestors 'none'"
        .to_string();
    if let Some(script) = script {
        let hash = STANDARD.encode(Sha256::digest(script));
        let remote = remote_origin.unwrap_or_default();
        policy.push_str(&format!("; script-src 'sha256-{hash}' {remote}"));
    }
    if let Some(origin) = remote_origin {
        policy.push_str(&format!("; frame-src {origin}"));
    }
    HeaderValue::from_str(&policy).expect("visible ASCII policy")
}

struct PageParts {
    before_style: String,
    before_heading: String,
    before_notice: String,
    before_token: String,
    before_return_to: String,
    before_fields: String,
    before_script: String,
    tail: String,
}

static PAGES: LazyLock<PerLocale<PageParts>> = LazyLock::new(|| PerLocale::new(page_parts));

fn page_parts(l: &Locale) -> PageParts {
    let source = PAGE_SOURCE
        .replace("{{lang}}", l.code())
        .replace("{{title}}", &super::web::html(l, "Security check"))
        .replace("{{verify_path}}", VERIFY_CAPTCHA_PATH);
    let split = |source: &str, slot: &str| {
        let (head, rest) = source.split_once(slot).expect("page slot");
        (head.to_owned(), rest.to_owned())
    };

    let (before_style, rest) = split(&source, "{{style}}");
    let (before_heading, rest) = split(&rest, "{{heading}}");
    let (before_notice, rest) = split(&rest, "{{notice}}");
    let (before_token, rest) = split(&rest, "{{token}}");
    let (before_return_to, rest) = split(&rest, "{{return_to}}");
    let (before_fields, rest) = split(&rest, "{{fields}}");
    let (before_script, tail) = split(&rest, "{{script}}");
    PageParts {
        before_style,
        before_heading,
        before_notice,
        before_token,
        before_return_to,
        before_fields,
        before_script,
        tail,
    }
}

pub(super) fn challenge_page(
    key: &ClearanceKey,
    headers: &HeaderMap,
    ctx: &RequestContext,
    return_to: &str,
    kind: ChallengeType,
) -> Option<Response<RespBody>> {
    let challenge = &ctx.domain()?.challenge;
    let binding = ClientBinding::capture(headers, ctx)?;
    let mut rng = Entropy::new()?;
    let locale = super::web::page_locale(ctx, headers);

    let puzzle = match kind {
        ChallengeType::TotalBasic => basic::puzzle(locale),
        ChallengeType::Math => math::puzzle(&mut rng, locale),
        ChallengeType::Color => color::puzzle(&mut rng, locale),
        ChallengeType::Balloons => balloons::puzzle(&mut rng, locale),
        ChallengeType::Turnstile => turnstile::puzzle(challenge.usable_turnstile_keys()?.0, locale),
        ChallengeType::JsPow | ChallengeType::Managed => return None,
    };

    let issued_at_ms = unix_now_ms();
    let token = key.seal(
        rng.nonce,
        &binding,
        &Session {
            answer: puzzle.answer,
            issued_at_ms,
            expires_at_ms: issued_at_ms.saturating_add(puzzle.ttl_ms),
        },
    )?;
    let token_field = match puzzle.answer {
        Answer::Click => basic::locked_token(&token, &mut rng),
        _ => format!(r#"<input type="hidden" name="challenge_token" value="{token}">"#),
    };

    let View {
        heading,
        style,
        fields,
        script,
        policy,
    } = puzzle.view;
    let script_tag = script.map_or_else(String::new, |script| format!("<script>{script}</script>"));

    let page = PAGES.get(locale);
    let html = [
        page.before_style.as_str(),
        &style,
        &page.before_heading,
        &escape_html(&heading),
        &page.before_notice,
        super::web::notice(ctx, locale),
        &page.before_token,
        &token_field,
        &page.before_return_to,
        &escape_html(return_to),
        &page.before_fields,
        &fields,
        &page.before_script,
        &script_tag,
        &page.tail,
    ]
    .concat();

    Some(html_response(html, policy))
}

struct Submission<'a> {
    domain: &'a DomainConfig,
    form: &'a Form,
    token: &'a str,
}

/// Turnstile's TTL, the longest a token lives.
const SPENT_WINDOW_MS: u64 = 300_000;
const MAX_SPENT_PER_GENERATION: usize = 1 << 18;

/// A token takes one answer. Without this, one page (and with `pow_first_tier`, one proof of work)
/// buys every answer in a puzzle's range.
struct SpentTokens(Mutex<SpentGenerations>);

#[derive(Default)]
struct SpentGenerations {
    current: HashSet<u128>,
    previous: HashSet<u128>,
    rotated_at_ms: u64,
}

static SPENT_TOKENS: LazyLock<SpentTokens> =
    LazyLock::new(|| SpentTokens(Mutex::new(SpentGenerations::default())));

impl SpentTokens {
    /// `false` for a token that was already answered. A full generation rotates early instead of
    /// refusing, since refusing would lock every solver out; reuse then needs its sender to push
    /// two full generations of fresh tokens through first.
    fn spend(&self, token: &str, now_ms: u64) -> bool {
        let digest = Sha256::digest(token.as_bytes());
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        let id = u128::from_le_bytes(id);

        let mut spent = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now_ms >= spent.rotated_at_ms.saturating_add(SPENT_WINDOW_MS) {
            spent.rotate(now_ms);
        }
        if spent.current.contains(&id) || spent.previous.contains(&id) {
            return false;
        }
        if spent.current.len() >= MAX_SPENT_PER_GENERATION {
            spent.rotate(now_ms);
        }
        spent.current.insert(id)
    }
}

impl SpentGenerations {
    fn rotate(&mut self, now_ms: u64) {
        let current = std::mem::take(&mut self.current);
        self.previous = if now_ms >= self.rotated_at_ms.saturating_add(2 * SPENT_WINDOW_MS) {
            HashSet::new()
        } else {
            current
        };
        self.rotated_at_ms = now_ms;
    }
}

async fn solved(
    submission: &Submission<'_>,
    key: &ClearanceKey,
    turnstile: &TurnstileClient,
    headers: &HeaderMap,
    ctx: &RequestContext,
) -> Option<ChallengeType> {
    let Submission {
        domain,
        form,
        token,
    } = submission;
    let challenge = &domain.challenge;

    let session =
        ClientBinding::capture(headers, ctx).and_then(|binding| key.open(token, &binding))?;

    let now_ms = unix_now_ms();
    if !session.accepts_submission(domain, now_ms) || !SPENT_TOKENS.spend(token, now_ms) {
        return None;
    }

    let correct = match session.answer {
        Answer::Click => true,
        Answer::Number(expected) => form
            .decoded_field("answer")
            .is_some_and(|answer| math::is_correct(&answer, expected)),
        Answer::Choice(expected) => form
            .field("choice")
            .is_some_and(|choice| color::is_correct(choice, expected)),
        Answer::Balloons { seed, count } => form.field("hits").is_some_and(|hits| {
            let elapsed_ms = now_ms.saturating_sub(session.issued_at_ms);
            balloons::is_solved(hits, seed, count, elapsed_ms)
        }),
        Answer::Widget => {
            let client_ip = ctx.client_ip();
            match (
                challenge.usable_turnstile_keys(),
                form.decoded_field("cf-turnstile-response"),
            ) {
                (Some((_, secret)), Some(response)) => {
                    turnstile.verify(secret, &response, client_ip, token).await
                }
                _ => false,
            }
        }
    };
    correct.then(|| session.answer.kind())
}

pub(crate) async fn verify_captcha(
    key: Option<&ClearanceKey>,
    turnstile: &TurnstileClient,
    req: Request<ReqBody>,
    ctx: &RequestContext,
) -> Response<RespBody> {
    let offers_captcha = |domain: &&DomainConfig| {
        ChallengeType::ALL
            .into_iter()
            .any(|kind| {
                !matches!(kind, ChallengeType::JsPow | ChallengeType::Managed)
                    && domain.offers_challenge(kind)
            })
    };
    let (key, domain) = match (key, ctx.domain().filter(offers_captcha)) {
        (Some(key), Some(domain)) => (key, domain),
        _ => return not_found(&req),
    };

    let PostForm {
        headers,
        form,
        return_to,
    } = match read_post_form(req).await {
        Ok(post) => post,
        Err(refused) => return *refused,
    };
    let Some(token) = form.field("challenge_token") else {
        return bad_form();
    };

    let submission = Submission {
        domain,
        form: &form,
        token,
    };
    let clearance = solved(&submission, key, turnstile, &headers, ctx)
        .await
        .and_then(|tier| key.issue(&headers, ctx, tier, unix_now()));
    back_to_page(&return_to, clearance, &headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_spent_once_and_a_full_generation_rotates_early() {
        let spent = SpentTokens(Mutex::new(SpentGenerations::default()));
        assert!(spent.spend("a", 1_000));
        assert!(!spent.spend("a", 1_000 + SPENT_WINDOW_MS));
        assert!(spent.spend("a", 1_000 + 3 * SPENT_WINDOW_MS));

        let full = SpentTokens(Mutex::new(SpentGenerations::default()));
        for n in 0..MAX_SPENT_PER_GENERATION {
            assert!(full.spend(&n.to_string(), 1));
        }
        assert!(full.spend("next", 1));
        assert!(!full.spend("0", 1));
        assert!(!full.spend("next", 1));
    }
    use crate::config::{ChallengeConfig, DitchConfig};
    use crate::server::metadata::ConnectionMetadata;
    use crate::tls::{Ja4Fingerprint, TlsProtocolVersion};
    use http::StatusCode;
    use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY};
    use http_body_util::BodyExt;
    use std::net::SocketAddr;
    use std::sync::Arc;

    pub(super) fn entropy() -> Entropy {
        Entropy::new().expect("system randomness")
    }

    fn context(challenge: ChallengeConfig) -> RequestContext {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
        }))
        .expect("domain config");
        domain.challenge = challenge;

        let peer: SocketAddr = "203.0.113.7:1000".parse().expect("peer");
        let local: SocketAddr = "127.0.0.1:443".parse().expect("local");
        let connection = ConnectionMetadata::tls(
            peer,
            local,
            TlsProtocolVersion::Tls13,
            Some("example.com".to_string()),
            None,
            Some(Ja4Fingerprint::from(
                "t13d1516h2_8daaf6152771_02713d6af862".to_string(),
            )),
        );
        let config = DitchConfig {
            server_secret_key: "0123456789abcdef0123456789abcdef".to_string(),
            domains: vec![domain],
            ..DitchConfig::default()
        };
        RequestContext::new(
            Arc::new(connection),
            Arc::new(config),
            "example.com".to_string(),
            Some(0),
        )
    }

    fn challenge(active_type: ChallengeType) -> ChallengeConfig {
        ChallengeConfig {
            active_type,
            turnstile_site_key: Some("site-key".to_string()),
            turnstile_secret_key: Some("secret-key".to_string()),
            ..ChallengeConfig::default()
        }
    }

    async fn page(active_type: ChallengeType, return_to: &str) -> (http::response::Parts, String) {
        let ctx = context(challenge(active_type));
        let key = ClearanceKey::from_config(ctx.config()).expect("strong secret");

        let resp =
            challenge_page(&key, &HeaderMap::new(), &ctx, return_to, active_type).expect("page");

        let (parts, body) = resp.into_parts();
        let html = body.collect().await.expect("body").to_bytes();
        (parts, String::from_utf8(html.to_vec()).expect("utf8"))
    }

    const CAPTCHAS: [ChallengeType; 5] = [
        ChallengeType::TotalBasic,
        ChallengeType::Math,
        ChallengeType::Color,
        ChallengeType::Balloons,
        ChallengeType::Turnstile,
    ];

    fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
        let (_, rest) = text.split_once(start)?;
        Some(rest.split_once(end)?.0)
    }

    #[test]
    fn class_names_are_a_k_and_six_lowercase_hex_digits_of_the_draw() {
        let mut rng = Entropy::new().expect("entropy");
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                for c in [0x00, 0x09, 0x0a, 0x7f, 0xa0, 0xff] {
                    rng.bytes = [0; ENTROPY_BYTES];
                    rng.bytes[..3].copy_from_slice(&[a, b, c]);
                    rng.position = 0;
                    assert_eq!(
                        rng.class_name().to_string(),
                        format!("k{a:02x}{b:02x}{c:02x}")
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn every_captcha_renders_a_complete_uncacheable_page() {
        for active_type in CAPTCHAS {
            let (parts, html) = page(active_type, "/a?b=1&c=2").await;

            assert_eq!(parts.status, StatusCode::FORBIDDEN);
            assert_eq!(parts.headers[CACHE_CONTROL], "no-store");
            assert!(!html.contains("{{"), "{active_type:?}: {html}");
            assert!(html.contains(&format!(r#"action="{VERIFY_CAPTCHA_PATH}""#)));
            assert!(html.contains(r#"name="return_to" value="/a?b=1&amp;c=2""#));
            assert!(html.contains(r#"name="challenge_token""#));
        }
    }

    #[tokio::test]
    async fn the_policy_allows_each_inline_script_exactly_as_served_and_nothing_else() {
        for active_type in CAPTCHAS {
            let (parts, html) = page(active_type, "/").await;
            let policy = parts.headers[CONTENT_SECURITY_POLICY]
                .to_str()
                .expect("ascii");

            assert!(policy.starts_with("default-src 'none'"));
            assert!(policy.contains("form-action 'self'"));
            assert!(!policy.contains("unsafe-eval"));
            match between(&html, "<script>", "</script>") {
                Some(script) => {
                    let hash = STANDARD.encode(Sha256::digest(script));
                    assert!(
                        policy.contains(&format!("script-src 'sha256-{hash}'")),
                        "{policy}"
                    );
                }
                None => assert!(!policy.contains("script-src"), "{policy}"),
            }
        }
    }

    #[tokio::test]
    async fn only_turnstile_may_load_anything_from_another_origin() {
        for active_type in CAPTCHAS {
            let (parts, _) = page(active_type, "/").await;
            let policy = parts.headers[CONTENT_SECURITY_POLICY]
                .to_str()
                .expect("ascii");

            assert_eq!(
                policy.contains("https://challenges.cloudflare.com"),
                active_type == ChallengeType::Turnstile,
                "{policy}"
            );
        }
    }

    #[test]
    fn a_turnstile_domain_without_both_keys_gets_no_page() {
        for (site_key, secret_key) in [
            (None, Some("s")),
            (Some("k"), None),
            (Some("  "), Some("s")),
            (Some("k"), Some("")),
        ] {
            let ctx = context(ChallengeConfig {
                active_type: ChallengeType::Turnstile,
                turnstile_site_key: site_key.map(str::to_string),
                turnstile_secret_key: secret_key.map(str::to_string),
                ..ChallengeConfig::default()
            });
            let key = ClearanceKey::from_config(ctx.config()).expect("strong secret");

            let page = challenge_page(&key, &HeaderMap::new(), &ctx, "/", ChallengeType::Turnstile);
            assert!(page.is_none());
        }
    }

    #[test]
    fn js_pow_is_not_a_captcha() {
        let ctx = context(challenge(ChallengeType::JsPow));
        let key = ClearanceKey::from_config(ctx.config()).expect("strong secret");

        let page = challenge_page(&key, &HeaderMap::new(), &ctx, "/", ChallengeType::JsPow);
        assert!(page.is_none());
    }

    #[test]
    fn draws_stay_within_their_range_and_reach_all_of_it() {
        let mut rng = entropy();
        let mut seen = [false; 6];

        for _ in 0..100 {
            seen[rng.below(6)] = true;
        }

        assert!(seen.iter().all(|value| *value), "{seen:?}");
    }

    #[test]
    fn a_shuffle_keeps_every_item() {
        let mut rng = entropy();
        let mut items: Vec<usize> = (0..50).collect();

        rng.shuffle(&mut items);

        let shuffled = items.clone();
        items.sort_unstable();
        assert_ne!(shuffled, items);
        assert_eq!(items, (0..50).collect::<Vec<_>>());
    }

    #[test]
    fn the_buffer_outlasts_the_largest_page() {
        let mut rng = entropy();

        let _ = color::puzzle(&mut rng, crate::i18n::source());
        assert!(rng.position * 3 < ENTROPY_BYTES, "{}", rng.position);

        let mut rng = entropy();
        let _ = math::puzzle(&mut rng, crate::i18n::source());
        let _ = basic::locked_token(&"t".repeat(66), &mut rng);
        assert!(rng.position < ENTROPY_BYTES, "{}", rng.position);
    }
}
