use super::captcha;
use super::clearance::{ClearanceKey, ClientBinding, decode_hex, parse_digits, push_hex, unix_now};
use super::web::{
    PostForm, back_to_page, bad_form, escape_html, html_response, not_found, read_post_form,
    return_path,
};
use crate::config::ChallengeType;
use crate::i18n::{Locale, PerLocale};
use crate::metrics::{ClientTable, metrics};
use crate::server::handler::{ReqBody, RespBody};
use crate::server::metadata::RequestContext;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::HeaderValue;
use http::{Request, Response};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::{LazyLock, Mutex};

pub const VERIFY_POW_PATH: &str = "/_ditch/verify/pow";

const SIGNING_CONTEXT: &[u8] = b"ditchddos-pow-v1\0";
const RANDOM_BYTES: usize = 16;
/// It has to outlast a high difficulty on a slow phone.
const SALT_TTL_SECS: u64 = 300;
const MAX_SPENT_PER_GENERATION: usize = 1 << 18;
const MAX_NONCE_DIGITS: usize = 20;

const PAGE_SOURCE: &str = include_str!("pow.html");
const PAGE_SCRIPT: &str = include_str!("pow_page.js");
const WORKER_SCRIPT: &str = include_str!("pow_worker.js");
const SIGNALS_SCRIPT: &str = include_str!("managed_page.js");
/// The query that asks a managed page for its interactive fallback, for a browser without
/// JavaScript.
pub(super) const CAPTCHA_QUERY: &str = "__ditch_captcha=1";

/// Pre-split because rendering is a cost an attacker can trigger at will.
struct Page {
    before_notice: String,
    before_zeros: String,
    before_salt: String,
    before_return_to: String,
    tail: String,
    content_security_policy: HeaderValue,
}

static PAGES: LazyLock<PerLocale<Page>> = LazyLock::new(|| PerLocale::new(|l| page(l, false)));
static MANAGED_PAGES: LazyLock<PerLocale<Page>> =
    LazyLock::new(|| PerLocale::new(|l| page(l, true)));

/// The managed page waits for its signals before it submits the proof.
fn managed_script() -> String {
    format!(
        "{SIGNALS_SCRIPT}\n{}",
        PAGE_SCRIPT.replace(
            "function submit(nonce) {\n    form.elements.nonce.value = nonce;\n    form.submit();\n}",
            "function submit(nonce) {\n    form.elements.nonce.value = nonce;\n    signalsReady.then((signals) => {\n        form.elements.signals.value = signals;\n        form.submit();\n    });\n}",
        )
    )
}

fn page(l: &Locale, managed: bool) -> Page {
    let script = if managed {
        managed_script()
    } else {
        PAGE_SCRIPT.to_owned()
    };
    let noscript = if managed {
        format!(
            "<noscript><p>{} <a href=\"?{CAPTCHA_QUERY}\">{}</a></p></noscript>",
            super::web::html(l, "Without JavaScript this check needs a puzzle instead."),
            super::web::html(l, "Solve a puzzle")
        )
    } else {
        super::web::noscript(l)
    };
    let source = PAGE_SOURCE
        .replace("{{lang}}", l.code())
        .replace("{{title}}", &super::web::html(l, "Checking your browser"))
        .replace(
            "{{lead}}",
            &super::web::html(l, "This only takes a moment and needs no action from you."),
        )
        .replace("{{noscript}}", &noscript)
        .replace("{{verify_path}}", VERIFY_POW_PATH)
        .replace(
            r#"<input type="hidden" name="nonce">"#,
            if managed {
                r#"<input type="hidden" name="nonce">
        <input type="hidden" name="signals">"#
            } else {
                r#"<input type="hidden" name="nonce">"#
            },
        )
        .replace("{{worker_script}}", WORKER_SCRIPT)
        .replace("{{page_script}}", &script);

    let (before_notice, rest) = source.split_once("{{notice}}").expect("notice slot");
    let (before_zeros, rest) = rest.split_once("{{zeros}}").expect("zeros slot");
    let (before_salt, rest) = rest.split_once("{{salt}}").expect("salt slot");
    let (before_return_to, tail) = rest.split_once("{{return_to}}").expect("return_to slot");

    // The worker runs from a blob so that it is not one more request a challenged client has to
    // get past the WAF.
    let script_hash = STANDARD.encode(Sha256::digest(&script));
    let solver_hash = STANDARD.encode(Sha256::digest(WORKER_SCRIPT));
    let policy = format!(
        "default-src 'none'; script-src 'sha256-{script_hash}' 'sha256-{solver_hash}'; \
         worker-src blob:; \
         child-src blob:; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; \
         frame-ancestors 'none'"
    );

    Page {
        before_notice: before_notice.to_owned(),
        before_zeros: before_zeros.to_owned(),
        before_salt: before_salt.to_owned(),
        before_return_to: before_return_to.to_owned(),
        tail: tail.to_owned(),
        content_security_policy: HeaderValue::from_str(&policy).expect("visible ASCII policy"),
    }
}

fn salt_trailer(
    expires_at: u64,
    zeros: u8,
    target: ChallengeType,
    random: &[u8; RANDOM_BYTES],
) -> Vec<u8> {
    let mut trailer = Vec::with_capacity(8 + 2 + RANDOM_BYTES);
    trailer.extend_from_slice(&expires_at.to_be_bytes());
    trailer.push(zeros);
    trailer.push(target.id());
    trailer.extend_from_slice(random);
    trailer
}

fn leading_hex_zeros(digest: &[u8]) -> usize {
    digest
        .iter()
        .position(|byte| *byte != 0)
        .map_or(digest.len() * 2, |index| {
            index * 2 + usize::from(digest[index] < 0x10)
        })
}

impl ClearanceKey {
    /// Returns `{expires_at}.{zeros}.{target}.{random}.{signature}`, and `None` if the system RNG
    /// fails. `target` is what the proof leads to: a clearance for `js_pow`, or that Captcha.
    #[must_use]
    pub fn mint_salt(
        &self,
        binding: &ClientBinding<'_>,
        zeros: u8,
        target: ChallengeType,
        now: u64,
    ) -> Option<String> {
        let mut random = [0; RANDOM_BYTES];
        SystemRandom::new().fill(&mut random).ok()?;

        let expires_at = now.saturating_add(SALT_TTL_SECS);
        let tag = self.sign(
            SIGNING_CONTEXT,
            binding,
            &salt_trailer(expires_at, zeros, target, &random),
        );

        let mut salt = String::with_capacity(20 + 1 + 3 + 1 + 1 + 1 + RANDOM_BYTES * 2 + 1 + 64);
        let _ = write!(salt, "{expires_at}.{zeros}.{}.", target.id());
        push_hex(&mut salt, &random);
        salt.push('.');
        push_hex(&mut salt, tag.as_ref());
        Some(salt)
    }

    /// Returns the salt's target once the proof holds. `required_zeros` is the domain's current
    /// difficulty, so raising it during an attack also retires the easier salts that are still in
    /// circulation.
    #[must_use]
    pub fn verify_proof(
        &self,
        salt: &str,
        nonce: &str,
        binding: &ClientBinding<'_>,
        required_zeros: u8,
        now: u64,
    ) -> Option<ChallengeType> {
        if nonce.len() > MAX_NONCE_DIGITS || parse_digits::<u128>(nonce).is_none() {
            return None;
        }

        let mut fields = salt.split('.');
        let (Some(expires_at), Some(zeros), Some(target), Some(random), Some(signature), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return None;
        };
        let expires_at = parse_digits::<u64>(expires_at)?;
        let zeros = parse_digits::<u8>(zeros)?;
        let target = ChallengeType::from_id(parse_digits(target)?)?;
        let random = decode_hex::<RANDOM_BYTES>(random)?;
        let signature = decode_hex::<32>(signature)?;
        if expires_at <= now || zeros < required_zeros {
            return None;
        }

        let digest = Sha256::new()
            .chain_update(salt)
            .chain_update(nonce)
            .finalize();

        let proven = leading_hex_zeros(&digest) >= usize::from(zeros)
            && self.signature_matches(
                SIGNING_CONTEXT,
                binding,
                &salt_trailer(expires_at, zeros, target, &random),
                &signature,
            );
        proven.then_some(target)
    }
}

/// Salts that already bought a clearance or a Captcha, kept for two generations of
/// `SALT_TTL_SECS` so that every one that has not expired is remembered.
struct SpentSalts(Mutex<Generations>);

struct Generations {
    current: HashSet<u128>,
    previous: HashSet<u128>,
    rotated_at: u64,
}

static SPENT: LazyLock<SpentSalts> = LazyLock::new(SpentSalts::new);

impl SpentSalts {
    fn new() -> Self {
        Self(Mutex::new(Generations {
            current: HashSet::new(),
            previous: HashSet::new(),
            rotated_at: 0,
        }))
    }

    /// `false` when the salt was already spent. A full generation lets salts through unrecorded:
    /// a replay only renews its solver's own clearance, which beats refusing every visitor.
    fn spend(&self, salt: &str, now: u64) -> bool {
        let Some(signature) = salt.rsplit('.').next().and_then(decode_hex::<32>) else {
            return false;
        };
        let mut id = [0; 16];
        id.copy_from_slice(&signature[..16]);
        let id = u128::from_le_bytes(id);

        let mut spent = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now >= spent.rotated_at.saturating_add(SALT_TTL_SECS) {
            let current = std::mem::take(&mut spent.current);
            spent.previous = if now >= spent.rotated_at.saturating_add(2 * SALT_TTL_SECS) {
                HashSet::new()
            } else {
                current
            };
            spent.rotated_at = now;
        }
        if spent.current.contains(&id) || spent.previous.contains(&id) {
            return false;
        }
        if spent.current.len() >= MAX_SPENT_PER_GENERATION {
            metrics().client_table_full(ClientTable::PowSalts);
        } else {
            spent.current.insert(id);
        }
        true
    }
}

pub(super) fn challenge_page(
    key: &ClearanceKey,
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    target: ChallengeType,
) -> Option<Response<RespBody>> {
    let zeros = ctx.domain()?.challenge.pow_difficulty_zeros;
    let binding = ClientBinding::capture(req.headers(), ctx)?;
    let salt = key.mint_salt(&binding, zeros, target, unix_now())?;

    let locale = super::web::page_locale(ctx, req.headers());
    let page = if target == ChallengeType::Managed {
        MANAGED_PAGES.get(locale)
    } else {
        PAGES.get(locale)
    };
    let html = [
        page.before_notice.as_str(),
        super::web::notice(ctx, locale),
        &page.before_zeros,
        &zeros.to_string(),
        &page.before_salt,
        &salt,
        &page.before_return_to,
        &escape_html(return_path(req)),
        &page.tail,
    ]
    .concat();

    Some(html_response(html, page.content_security_policy.clone()))
}

pub(crate) async fn verify_pow(
    key: Option<&ClearanceKey>,
    req: Request<ReqBody>,
    ctx: &RequestContext,
) -> Response<RespBody> {
    let offered = ctx.offered_challenges();
    let domain = ctx.domain().filter(|domain| {
        offered.contains(ChallengeType::JsPow)
            || offered.contains(ChallengeType::Managed)
            || domain.challenge.pow_first_tier
    });
    let (key, domain) = match (key, domain) {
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
    let (Some(salt), Some(nonce)) = (form.field("challenge_salt"), form.field("nonce")) else {
        return bad_form();
    };

    let now = unix_now();
    let required_zeros = domain.challenge.pow_difficulty_zeros;
    let target = ClientBinding::capture(&headers, ctx)
        .and_then(|binding| key.verify_proof(salt, nonce, &binding, required_zeros, now))
        .filter(|target| offered.contains(*target))
        .filter(|_| SPENT.spend(salt, now));

    // A failed proof goes back through the challenge instead of being rejected: its usual causes
    // are a salt that expired in a sleeping tab and a browser that moved to HTTP/3 while solving.
    // A spent salt does the same, so a resubmitted form costs its sender a new proof.
    let Some(target) = target else {
        return back_to_page(&return_to, None, &headers);
    };
    if target == ChallengeType::JsPow {
        return back_to_page(&return_to, key.issue(&headers, ctx, target, now), &headers);
    }
    if target == ChallengeType::Managed {
        let signals = form.decoded_field("signals");
        let verdict = super::managed::score(signals.as_deref(), &headers);
        tracing::debug!(?verdict, "Scored a managed challenge");
        return match verdict {
            super::managed::Verdict::Pass => {
                back_to_page(&return_to, key.issue(&headers, ctx, target, now), &headers)
            }
            // No clearance: the client is challenged again, which the unsolved-challenge bans count.
            super::managed::Verdict::Automated => back_to_page(&return_to, None, &headers),
            super::managed::Verdict::Doubtful => captcha::challenge_page(
                key,
                &headers,
                ctx,
                &return_to,
                domain.challenge.managed_fallback,
            )
            .unwrap_or_else(|| back_to_page(&return_to, None, &headers)),
        };
    }

    // Captcha tokens only ever exist on this response, so the first tier cannot be skipped.
    captcha::challenge_page(key, &headers, ctx, &return_to, target)
        .unwrap_or_else(|| back_to_page(&return_to, None, &headers))
}

#[cfg(test)]
mod tests {
    use super::super::clearance::SIGNING_CONTEXT as CLEARANCE_CONTEXT;
    use super::*;
    use crate::config::{DitchConfig, DomainConfig};
    use crate::server::handler::empty_response_body;
    use crate::server::metadata::ConnectionMetadata;
    use crate::tls::{Ja4Fingerprint, TlsProtocolVersion};
    use http::StatusCode;
    use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY};
    use http_body_util::BodyExt;
    use std::net::SocketAddr;
    use std::sync::Arc;

    const NOW: u64 = 1_800_000_000;
    const ZEROS: u8 = 2;

    fn config() -> DitchConfig {
        DitchConfig {
            server_secret_key: "0123456789abcdef0123456789abcdef".to_string(),
            ..DitchConfig::default()
        }
    }

    fn key() -> ClearanceKey {
        ClearanceKey::from_config(&config()).expect("strong secret")
    }

    fn binding() -> ClientBinding<'static> {
        ClientBinding {
            ip: "203.0.113.7".parse().expect("ip"),
            domain: "example.com",
            user_agent: b"Mozilla/5.0 Chrome/130.0",
            tls_stack: "8daaf6152771_02713d6af862",
        }
    }

    fn zeros_of(salt: &str, nonce: &str) -> usize {
        let digest = Sha256::new()
            .chain_update(salt)
            .chain_update(nonce)
            .finalize();
        leading_hex_zeros(&digest)
    }

    fn solve(salt: &str, zeros: usize) -> String {
        (0u64..)
            .map(|nonce| nonce.to_string())
            .find(|nonce| zeros_of(salt, nonce) >= zeros)
            .expect("a nonce exists")
    }

    const TARGET: ChallengeType = ChallengeType::JsPow;

    fn salt() -> String {
        key()
            .mint_salt(&binding(), ZEROS, TARGET, NOW)
            .expect("salt")
    }

    fn proves(salt: &str, nonce: &str, binding: &ClientBinding<'_>, zeros: u8, now: u64) -> bool {
        key()
            .verify_proof(salt, nonce, binding, zeros, now)
            .is_some()
    }

    #[test]
    fn a_salt_has_the_expected_shape_and_never_repeats() {
        let first = salt();

        let fields: Vec<&str> = first.split('.').collect();
        assert_eq!(fields[0], (NOW + SALT_TTL_SECS).to_string());
        assert_eq!(fields[1], ZEROS.to_string());
        assert_eq!(fields[2], TARGET.id().to_string());
        assert_eq!(fields[3].len(), RANDOM_BYTES * 2);
        assert_eq!(fields[4].len(), 64);
        assert_ne!(first, salt());
    }

    #[test]
    fn a_proof_returns_the_target_its_salt_was_minted_for() {
        let salt = key()
            .mint_salt(&binding(), ZEROS, ChallengeType::Balloons, NOW)
            .expect("salt");
        let nonce = solve(&salt, usize::from(ZEROS));

        assert_eq!(
            key().verify_proof(&salt, &nonce, &binding(), ZEROS, NOW),
            Some(ChallengeType::Balloons)
        );
    }

    #[test]
    fn leading_zeros_are_counted_in_hex_digits() {
        assert_eq!(leading_hex_zeros(&[0xff, 0x00]), 0);
        assert_eq!(leading_hex_zeros(&[0x10, 0x00]), 0);
        assert_eq!(leading_hex_zeros(&[0x0f, 0x00]), 1);
        assert_eq!(leading_hex_zeros(&[0x00, 0x10]), 2);
        assert_eq!(leading_hex_zeros(&[0x00, 0x01]), 3);
        assert_eq!(leading_hex_zeros(&[0x00, 0x00]), 4);
    }

    #[test]
    fn a_solved_salt_verifies_and_an_unsolved_nonce_does_not() {
        let salt = salt();
        let solved = solve(&salt, usize::from(ZEROS));
        let unsolved = (0u64..)
            .map(|nonce| nonce.to_string())
            .find(|nonce| zeros_of(&salt, nonce) == usize::from(ZEROS) - 1)
            .expect("a nonce one digit short");

        assert!(proves(&salt, &solved, &binding(), ZEROS, NOW));
        assert!(!proves(&salt, &unsolved, &binding(), ZEROS, NOW));
    }

    #[test]
    fn a_salt_stops_working_at_its_expiry() {
        let salt = salt();
        let nonce = solve(&salt, usize::from(ZEROS));
        let expires_at = NOW + SALT_TTL_SECS;

        assert!(proves(&salt, &nonce, &binding(), ZEROS, expires_at - 1));
        assert!(!proves(&salt, &nonce, &binding(), ZEROS, expires_at));
    }

    #[test]
    fn raising_the_difficulty_retires_easier_salts_but_lowering_it_does_not() {
        let salt = salt();
        let nonce = solve(&salt, usize::from(ZEROS));

        assert!(!proves(&salt, &nonce, &binding(), ZEROS + 1, NOW));
        assert!(proves(&salt, &nonce, &binding(), ZEROS - 1, NOW));
    }

    #[test]
    fn a_salt_works_only_for_the_client_it_was_issued_to() {
        let salt = salt();
        let nonce = solve(&salt, usize::from(ZEROS));

        for other in [
            ClientBinding {
                ip: "203.0.113.8".parse().expect("ip"),
                ..binding()
            },
            ClientBinding {
                domain: "other.example.com",
                ..binding()
            },
            ClientBinding {
                user_agent: b"python-requests/2.32",
                ..binding()
            },
            ClientBinding {
                tls_stack: "ab0a1bf427ad_ecd0401ec68b",
                ..binding()
            },
        ] {
            assert!(!proves(&salt, &nonce, &other, ZEROS, NOW));
        }
    }

    #[test]
    fn editing_any_salt_field_breaks_it_even_with_a_valid_proof_of_the_edit() {
        let salt = salt();
        let fields: Vec<&str> = salt.split('.').collect();
        let flipped_random = format!("0{}", &fields[3][1..]);
        let flipped_random = if flipped_random == fields[3] {
            format!("1{}", &fields[3][1..])
        } else {
            flipped_random
        };
        let turnstile = ChallengeType::Turnstile.id();
        let (zeros, target, random, signature) = (fields[1], fields[2], fields[3], fields[4]);

        for edited in [
            format!("{}.{zeros}.{target}.{random}.{signature}", NOW + 86_400),
            format!("{}.0.{target}.{random}.{signature}", fields[0]),
            format!("{}.{zeros}.{turnstile}.{random}.{signature}", fields[0]),
            format!(
                "{}.{zeros}.{target}.{flipped_random}.{signature}",
                fields[0]
            ),
        ] {
            let nonce = solve(&edited, usize::from(ZEROS));

            assert!(!proves(&edited, &nonce, &binding(), 0, NOW), "{edited}");
        }
    }

    #[test]
    fn a_signature_made_for_a_clearance_cannot_sign_a_salt() {
        let (expires_at, random) = (NOW + 60, [7; RANDOM_BYTES]);
        let tag = key().sign(
            CLEARANCE_CONTEXT,
            &binding(),
            &salt_trailer(expires_at, 0, TARGET, &random),
        );

        let mut forged = format!("{expires_at}.0.0.");
        push_hex(&mut forged, &random);
        forged.push('.');
        push_hex(&mut forged, tag.as_ref());

        assert!(!proves(&forged, "0", &binding(), 0, NOW));
    }

    #[test]
    fn a_salt_is_spent_once_and_remembered_until_it_expires() {
        let spent = SpentSalts::new();
        let first = salt();
        let second = salt();

        assert!(spent.spend(&first, NOW));
        assert!(!spent.spend(&first, NOW));
        assert!(spent.spend(&second, NOW + SALT_TTL_SECS - 1));
        assert!(!spent.spend(&first, NOW + SALT_TTL_SECS));
        assert!(!spent.spend(&second, NOW + 2 * SALT_TTL_SECS - 1));
        assert!(spent.spend(&first, NOW + 3 * SALT_TTL_SECS));
    }

    #[test]
    fn malformed_proofs_are_rejected() {
        let salt = salt();
        let nonce = solve(&salt, usize::from(ZEROS));
        let fields: Vec<&str> = salt.split('.').collect();

        for broken in [
            String::new(),
            fields[..4].join("."),
            format!("{salt}.extra"),
            format!("+{salt}"),
            salt.to_ascii_uppercase(),
            format!(
                "{}.300.{}.{}.{}",
                fields[0], fields[2], fields[3], fields[4]
            ),
            format!("{}.{}.9.{}.{}", fields[0], fields[1], fields[3], fields[4]),
        ] {
            assert!(!proves(&broken, &nonce, &binding(), 0, NOW), "{broken:?}");
        }
        for broken in ["", "+1", "-1", "1.5", "abc", "0x10", &"1".repeat(21)] {
            assert!(!proves(&salt, broken, &binding(), 0, NOW), "{broken:?}");
        }
    }

    fn context(zeros: u8) -> RequestContext {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
        }))
        .expect("domain config");
        domain.challenge.pow_difficulty_zeros = zeros;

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
            domains: vec![domain],
            ..config()
        };
        RequestContext::new(
            Arc::new(connection),
            Arc::new(config),
            "example.com".to_string(),
            Some(0),
        )
    }

    async fn page_for(uri: &str, zeros: u8) -> (Response<RespBody>, String) {
        let req = Request::builder()
            .uri(uri)
            .body(empty_response_body())
            .expect("request");
        let resp = challenge_page(&key(), &req, &context(zeros), TARGET).expect("page");
        let (parts, body) = resp.into_parts();
        let html = body.collect().await.expect("body").to_bytes();
        (
            Response::from_parts(parts, empty_response_body()),
            String::from_utf8(html.to_vec()).expect("utf8"),
        )
    }

    fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
        let (_, rest) = text.split_once(start).expect("start marker");
        rest.split_once(end).expect("end marker").0
    }

    async fn page_in(accept_language: Option<&str>, page_language: Option<&str>) -> String {
        let mut builder = Request::builder().uri("/");
        if let Some(accept) = accept_language {
            builder = builder.header(http::header::ACCEPT_LANGUAGE, accept);
        }
        let req = builder.body(empty_response_body()).expect("request");
        let mut ctx = context(1);
        let mut config = ctx.config().clone();
        config.domains[0].challenge.page_language = page_language.map(str::to_owned);
        ctx = RequestContext::new(
            Arc::clone(ctx.connection_arc()),
            Arc::new(config),
            "example.com".to_string(),
            Some(0),
        );
        let resp = challenge_page(&key(), &req, &ctx, TARGET).expect("page");
        let html = resp.into_body().collect().await.expect("body").to_bytes();
        String::from_utf8(html.to_vec()).expect("utf8")
    }

    #[tokio::test]
    async fn the_page_speaks_the_language_the_domain_or_the_visitor_asks_for() {
        let polish = page_in(Some("pl-PL,pl;q=0.9,en;q=0.8"), None).await;
        assert!(polish.contains(r#"<html lang="pl">"#));
        assert!(polish.contains("<h1>Sprawdzamy Twoją przeglądarkę</h1>"));
        assert!(!polish.contains("{{"));

        let english = page_in(Some("ja-JP"), None).await;
        assert!(english.contains("<h1>Checking your browser</h1>"));

        let german = page_in(Some("de-DE"), None).await;
        assert!(german.contains(r#"<html lang="de">"#));
        assert!(german.contains("<h1>Ihr Browser wird überprüft</h1>"));

        let fixed = page_in(Some("pl"), Some("en")).await;
        assert!(fixed.contains(r#"<html lang="en">"#));
        let forced = page_in(None, Some("pl")).await;
        assert!(forced.contains("Włącz JavaScript, aby kontynuować."));
    }

    #[tokio::test]
    async fn the_page_carries_the_puzzle_and_no_unfilled_slots() {
        let (resp, html) = page_for("/a?b=1", 3).await;

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(resp.headers()[CACHE_CONTROL], "no-store");
        assert!(!html.contains("{{"), "{html}");
        assert!(html.contains(&format!(r#"action="{VERIFY_POW_PATH}""#)));
        assert!(html.contains(r#"data-zeros="3""#));
        assert!(html.contains(r#"name="return_to" value="/a?b=1""#));

        let salt = between(&html, r#"name="challenge_salt" value=""#, r#"""#);
        assert_eq!(salt.split('.').nth(1), Some("3"));
    }

    #[tokio::test]
    async fn the_policy_allows_the_page_script_exactly_as_served() {
        let (resp, html) = page_for("/", 1).await;

        let script = between(&html, "<script>", "</script>");
        let expected = STANDARD.encode(Sha256::digest(script));
        let policy = resp.headers()[CONTENT_SECURITY_POLICY]
            .to_str()
            .expect("ascii");
        assert!(
            policy.contains(&format!("script-src 'sha256-{expected}'")),
            "{policy}"
        );
    }

    #[tokio::test]
    async fn the_managed_page_sends_its_signals_under_the_same_policy() {
        let req = Request::builder()
            .uri("/")
            .body(empty_response_body())
            .expect("request");
        let resp = challenge_page(&key(), &req, &context(1), ChallengeType::Managed).expect("page");
        let policy = resp.headers()[CONTENT_SECURITY_POLICY]
            .to_str()
            .expect("ascii")
            .to_owned();
        let html = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes()
                .to_vec(),
        )
        .expect("utf8");
        assert!(html.contains(r#"name="signals""#));
        assert!(
            html.contains(&format!("?{CAPTCHA_QUERY}")),
            "a path without JavaScript"
        );
        let script = between(&html, "<script>", "</script>");
        assert!(script.contains("signalsReady.then"));
        let expected = STANDARD.encode(Sha256::digest(script));
        assert!(policy.contains(&format!("'sha256-{expected}'")), "{policy}");
    }

    #[tokio::test]
    async fn the_return_path_cannot_break_out_of_the_page_or_leave_the_site() {
        let (_, query) = page_for("/?a=1&b=%22%3E%3Cscript%3E&c='", 1).await;
        assert!(query.contains(r#"value="/?a=1&amp;b=%22%3E%3Cscript%3E&amp;c=&#39;""#));

        let (_, scheme_relative) = page_for("//evil.com/", 1).await;
        assert!(scheme_relative.contains(r#"name="return_to" value="/""#));

        let long = format!("/{}", "a".repeat(4096));
        let (_, oversized) = page_for(&long, 1).await;
        assert!(oversized.contains(r#"name="return_to" value="/""#));
    }
}
