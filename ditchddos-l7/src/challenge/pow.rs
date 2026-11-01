use super::NO_STORE;
use super::clearance::{ClearanceKey, ClientBinding, decode_hex, parse_digits, push_hex, unix_now};
use crate::config::ChallengeType;
use crate::server::handler::{
    ReqBody, RespBody, empty_response_body, full_response_body, plain_status_response,
};
use crate::server::metadata::RequestContext;
use crate::waf::without_body_for_head;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderValue, LOCATION, SET_COOKIE,
};
use http::uri::PathAndQuery;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use percent_encoding::percent_decode_str;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::sync::LazyLock;
use std::time::Duration;

pub const VERIFY_POW_PATH: &str = "/_ditch/verify/pow";

const SIGNING_CONTEXT: &[u8] = b"ditchddos-pow-v1\0";
const RANDOM_BYTES: usize = 16;
/// Replay is harmless within this window: the salt is bound to one client, which can only renew
/// its own clearance. It has to outlast a high difficulty on a slow phone.
const SALT_TTL_SECS: u64 = 300;
const MAX_NONCE_DIGITS: usize = 20;
const MAX_RETURN_PATH_BYTES: usize = 2048;
/// Fits a return path in which every byte is percent-encoded.
const MAX_FORM_BYTES: usize = 8192;
const FORM_READ_TIMEOUT: Duration = Duration::from_secs(5);

const PAGE_SOURCE: &str = include_str!("pow.html");
const PAGE_SCRIPT: &str = include_str!("pow_page.js");
const WORKER_SCRIPT: &str = include_str!("pow_worker.js");

/// Pre-split because rendering is a cost an attacker can trigger at will.
struct Page {
    before_zeros: String,
    before_salt: String,
    before_return_to: String,
    tail: String,
    content_security_policy: HeaderValue,
}

static PAGE: LazyLock<Page> = LazyLock::new(|| {
    let source = PAGE_SOURCE
        .replace("{{verify_path}}", VERIFY_POW_PATH)
        .replace("{{worker_script}}", WORKER_SCRIPT)
        .replace("{{page_script}}", PAGE_SCRIPT);

    let (before_zeros, rest) = source.split_once("{{zeros}}").expect("zeros slot");
    let (before_salt, rest) = rest.split_once("{{salt}}").expect("salt slot");
    let (before_return_to, tail) = rest.split_once("{{return_to}}").expect("return_to slot");

    // The worker runs from a blob so that it is not one more request a challenged client has to
    // get past the WAF.
    let script_hash = STANDARD.encode(Sha256::digest(PAGE_SCRIPT));
    let policy = format!(
        "default-src 'none'; script-src 'sha256-{script_hash}'; worker-src blob:; \
         child-src blob:; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; \
         frame-ancestors 'none'"
    );

    Page {
        before_zeros: before_zeros.to_owned(),
        before_salt: before_salt.to_owned(),
        before_return_to: before_return_to.to_owned(),
        tail: tail.to_owned(),
        content_security_policy: HeaderValue::from_str(&policy).expect("visible ASCII policy"),
    }
});

fn salt_trailer(expires_at: u64, zeros: u8, random: &[u8; RANDOM_BYTES]) -> Vec<u8> {
    let mut trailer = Vec::with_capacity(8 + 1 + RANDOM_BYTES);
    trailer.extend_from_slice(&expires_at.to_be_bytes());
    trailer.push(zeros);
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
    /// Returns `{expires_at}.{zeros}.{random}.{signature}`, and `None` if the system RNG fails.
    #[must_use]
    pub fn mint_salt(&self, binding: &ClientBinding<'_>, zeros: u8, now: u64) -> Option<String> {
        let mut random = [0; RANDOM_BYTES];
        SystemRandom::new().fill(&mut random).ok()?;

        let expires_at = now.saturating_add(SALT_TTL_SECS);
        let tag = self.sign(
            SIGNING_CONTEXT,
            binding,
            &salt_trailer(expires_at, zeros, &random),
        );

        let mut salt = String::with_capacity(20 + 1 + 3 + 1 + RANDOM_BYTES * 2 + 1 + 64);
        let _ = write!(salt, "{expires_at}.{zeros}.");
        push_hex(&mut salt, &random);
        salt.push('.');
        push_hex(&mut salt, tag.as_ref());
        Some(salt)
    }

    /// `required_zeros` is the domain's current difficulty, so raising it during an attack also
    /// retires the easier salts that are still in circulation.
    #[must_use]
    pub fn verify_proof(
        &self,
        salt: &str,
        nonce: &str,
        binding: &ClientBinding<'_>,
        required_zeros: u8,
        now: u64,
    ) -> bool {
        if nonce.len() > MAX_NONCE_DIGITS || parse_digits::<u128>(nonce).is_none() {
            return false;
        }

        let mut fields = salt.split('.');
        let (Some(expires_at), Some(zeros), Some(random), Some(signature), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return false;
        };
        let (Some(expires_at), Some(zeros), Some(random), Some(signature)) = (
            parse_digits::<u64>(expires_at),
            parse_digits::<u8>(zeros),
            decode_hex::<RANDOM_BYTES>(random),
            decode_hex::<32>(signature),
        ) else {
            return false;
        };
        if expires_at <= now || zeros < required_zeros {
            return false;
        }

        let digest = Sha256::new()
            .chain_update(salt)
            .chain_update(nonce)
            .finalize();

        leading_hex_zeros(&digest) >= usize::from(zeros)
            && self.signature_matches(
                SIGNING_CONTEXT,
                binding,
                &salt_trailer(expires_at, zeros, &random),
                &signature,
            )
    }
}

/// Browsers strip tabs and newlines and read `\` as `/`, so `/\evil.com` would leave the site.
fn is_local_path(path: &str) -> bool {
    path.len() <= MAX_RETURN_PATH_BYTES
        && path.starts_with('/')
        && !path.starts_with("//")
        && path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
}

fn escape_html(raw: &str) -> Cow<'_, str> {
    if !raw.contains(['&', '<', '>', '"', '\'']) {
        return Cow::Borrowed(raw);
    }

    let mut escaped = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    Cow::Owned(escaped)
}

pub(super) fn challenge_page(
    key: &ClearanceKey,
    req: &Request<ReqBody>,
    ctx: &RequestContext,
) -> Option<Response<RespBody>> {
    let zeros = ctx.domain()?.challenge.pow_difficulty_zeros;
    let binding = ClientBinding::capture(req.headers(), ctx)?;
    let salt = key.mint_salt(&binding, zeros, unix_now())?;

    let return_to = req
        .uri()
        .path_and_query()
        .map(PathAndQuery::as_str)
        .filter(|path| is_local_path(path))
        .unwrap_or("/");

    let page = &*PAGE;
    let html = [
        page.before_zeros.as_str(),
        &zeros.to_string(),
        &page.before_salt,
        &salt,
        &page.before_return_to,
        &escape_html(return_to),
        &page.tail,
    ]
    .concat();

    let mut resp = Response::new(full_response_body(html));
    *resp.status_mut() = StatusCode::FORBIDDEN;
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, NO_STORE);
    headers.insert(
        CONTENT_SECURITY_POLICY,
        page.content_security_policy.clone(),
    );
    Some(resp)
}

async fn read_form(body: ReqBody) -> Option<Bytes> {
    let collect = Limited::new(body, MAX_FORM_BYTES).collect();
    let collected = tokio::time::timeout(FORM_READ_TIMEOUT, collect)
        .await
        .ok()?
        .ok()?;
    Some(collected.to_bytes())
}

fn form_field<'a>(form: &'a str, name: &str) -> Option<&'a str> {
    form.split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
}

fn back_to_page(location: &str, clearance: Option<HeaderValue>) -> Response<RespBody> {
    let mut resp = Response::new(empty_response_body());
    *resp.status_mut() = StatusCode::SEE_OTHER;
    let headers = resp.headers_mut();
    headers.insert(
        LOCATION,
        HeaderValue::from_str(location).unwrap_or(HeaderValue::from_static("/")),
    );
    headers.insert(CACHE_CONTROL, NO_STORE);
    if let Some(clearance) = clearance {
        headers.insert(SET_COOKIE, clearance);
    }
    resp
}

pub(crate) async fn verify_pow(
    key: Option<&ClearanceKey>,
    req: Request<ReqBody>,
    ctx: &RequestContext,
) -> Response<RespBody> {
    let pow_domain = ctx
        .domain()
        .filter(|domain| domain.challenge.active_type == ChallengeType::JsPow);
    let (Some(key), Some(domain)) = (key, pow_domain) else {
        let not_found = plain_status_response(StatusCode::NOT_FOUND, "Not Found\n");
        return without_body_for_head(not_found, &req);
    };
    if *req.method() != Method::POST {
        let mut refused =
            plain_status_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed\n");
        refused
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("POST"));
        return without_body_for_head(refused, &req);
    }

    let (parts, body) = req.into_parts();
    let bad_form = || plain_status_response(StatusCode::BAD_REQUEST, "Invalid form\n");

    let Some(form) = read_form(body).await else {
        return bad_form();
    };
    let Ok(form) = std::str::from_utf8(&form) else {
        return bad_form();
    };
    let (Some(salt), Some(nonce)) = (
        form_field(form, "challenge_salt"),
        form_field(form, "nonce"),
    ) else {
        return bad_form();
    };

    let return_to = form_field(form, "return_to")
        .and_then(|value| percent_decode_str(value).decode_utf8().ok())
        .filter(|path| is_local_path(path))
        .unwrap_or(Cow::Borrowed("/"));

    let now = unix_now();
    let required_zeros = domain.challenge.pow_difficulty_zeros;
    let clearance = ClientBinding::capture(&parts.headers, ctx)
        .filter(|binding| key.verify_proof(salt, nonce, binding, required_zeros, now))
        .and_then(|_| key.issue(&parts.headers, ctx, now));

    // A failed proof goes back through the challenge instead of being rejected: its usual causes
    // are a salt that expired in a sleeping tab and a browser that moved to HTTP/3 while solving.
    back_to_page(&return_to, clearance)
}

#[cfg(test)]
mod tests {
    use super::super::clearance::SIGNING_CONTEXT as CLEARANCE_CONTEXT;
    use super::*;
    use crate::config::{DitchConfig, DomainConfig};
    use crate::server::metadata::ConnectionMetadata;
    use crate::tls::{Ja4Fingerprint, TlsProtocolVersion};
    use http_body_util::StreamBody;
    use std::convert::Infallible;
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

    fn salt() -> String {
        key().mint_salt(&binding(), ZEROS, NOW).expect("salt")
    }

    #[test]
    fn a_salt_has_the_expected_shape_and_never_repeats() {
        let first = salt();

        let fields: Vec<&str> = first.split('.').collect();
        assert_eq!(fields[0], (NOW + SALT_TTL_SECS).to_string());
        assert_eq!(fields[1], ZEROS.to_string());
        assert_eq!(fields[2].len(), RANDOM_BYTES * 2);
        assert_eq!(fields[3].len(), 64);
        assert_ne!(first, salt());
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

        assert!(key().verify_proof(&salt, &solved, &binding(), ZEROS, NOW));
        assert!(!key().verify_proof(&salt, &unsolved, &binding(), ZEROS, NOW));
    }

    #[test]
    fn a_salt_stops_working_at_its_expiry() {
        let salt = salt();
        let nonce = solve(&salt, usize::from(ZEROS));
        let expires_at = NOW + SALT_TTL_SECS;

        assert!(key().verify_proof(&salt, &nonce, &binding(), ZEROS, expires_at - 1));
        assert!(!key().verify_proof(&salt, &nonce, &binding(), ZEROS, expires_at));
    }

    #[test]
    fn raising_the_difficulty_retires_easier_salts_but_lowering_it_does_not() {
        let salt = salt();
        let nonce = solve(&salt, usize::from(ZEROS));

        assert!(!key().verify_proof(&salt, &nonce, &binding(), ZEROS + 1, NOW));
        assert!(key().verify_proof(&salt, &nonce, &binding(), ZEROS - 1, NOW));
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
            assert!(!key().verify_proof(&salt, &nonce, &other, ZEROS, NOW));
        }
    }

    #[test]
    fn editing_any_salt_field_breaks_it_even_with_a_valid_proof_of_the_edit() {
        let salt = salt();
        let fields: Vec<&str> = salt.split('.').collect();
        let flipped_random = format!("0{}", &fields[2][1..]);
        let flipped_random = if flipped_random == fields[2] {
            format!("1{}", &fields[2][1..])
        } else {
            flipped_random
        };

        for edited in [
            format!("{}.{}.{}.{}", NOW + 86_400, fields[1], fields[2], fields[3]),
            format!("{}.0.{}.{}", fields[0], fields[2], fields[3]),
            format!("{}.{}.{flipped_random}.{}", fields[0], fields[1], fields[3]),
        ] {
            let nonce = solve(&edited, usize::from(ZEROS));

            assert!(
                !key().verify_proof(&edited, &nonce, &binding(), 0, NOW),
                "{edited}"
            );
        }
    }

    #[test]
    fn a_signature_made_for_a_clearance_cannot_sign_a_salt() {
        let (expires_at, random) = (NOW + 60, [7; RANDOM_BYTES]);
        let tag = key().sign(
            CLEARANCE_CONTEXT,
            &binding(),
            &salt_trailer(expires_at, 0, &random),
        );

        let mut forged = format!("{expires_at}.0.");
        push_hex(&mut forged, &random);
        forged.push('.');
        push_hex(&mut forged, tag.as_ref());

        assert!(!key().verify_proof(&forged, "0", &binding(), 0, NOW));
    }

    #[test]
    fn malformed_proofs_are_rejected() {
        let salt = salt();
        let nonce = solve(&salt, usize::from(ZEROS));
        let fields: Vec<&str> = salt.split('.').collect();

        for broken in [
            String::new(),
            fields[..3].join("."),
            format!("{salt}.extra"),
            format!("+{salt}"),
            salt.to_ascii_uppercase(),
            format!("{}.300.{}.{}", fields[0], fields[2], fields[3]),
        ] {
            assert!(
                !key().verify_proof(&broken, &nonce, &binding(), 0, NOW),
                "{broken:?}"
            );
        }
        for broken in ["", "+1", "-1", "1.5", "abc", "0x10", &"1".repeat(21)] {
            assert!(
                !key().verify_proof(&salt, broken, &binding(), 0, NOW),
                "{broken:?}"
            );
        }
    }

    #[test]
    fn only_paths_on_this_site_are_followed() {
        for path in ["/", "/a/b?x=1&y=2", "/%2F%2Fevil.com", "/.//evil.com"] {
            assert!(is_local_path(path), "{path}");
        }

        let too_long = format!("/{}", "a".repeat(MAX_RETURN_PATH_BYTES));
        for path in [
            "",
            "a",
            "//evil.com",
            "/\\evil.com",
            "\\\\evil.com",
            "https://evil.com",
            "/\t/evil.com",
            "/a b",
            "/\r\nSet-Cookie: x=1",
            "/caf\u{e9}",
            &too_long,
        ] {
            assert!(!is_local_path(path), "{path:?}");
        }
    }

    #[test]
    fn html_is_escaped_only_when_needed() {
        assert!(matches!(escape_html("/plain?a=1"), Cow::Borrowed(_)));
        assert_eq!(
            escape_html(r#"/?a=1&b="><script>'"#),
            "/?a=1&amp;b=&quot;&gt;&lt;script&gt;&#39;"
        );
    }

    #[test]
    fn form_fields_match_exact_names_and_the_first_value_wins() {
        let form = "xnonce=1&nonce=2&nonce=3&empty=&challenge_salt=a.b";

        assert_eq!(form_field(form, "nonce"), Some("2"));
        assert_eq!(form_field(form, "empty"), Some(""));
        assert_eq!(form_field(form, "challenge_salt"), Some("a.b"));
        assert_eq!(form_field(form, "salt"), None);
    }

    fn body(chunks: Vec<&'static [u8]>) -> ReqBody {
        let frames = chunks
            .into_iter()
            .map(|chunk| Ok::<_, Infallible>(http_body::Frame::data(Bytes::from_static(chunk))));
        StreamBody::new(futures_util::stream::iter(frames))
            .map_err(|never| match never {})
            .boxed()
    }

    #[tokio::test]
    async fn forms_are_limited_in_size() {
        let filler: &'static [u8] = vec![b'a'; MAX_FORM_BYTES].leak();

        assert_eq!(
            read_form(body(vec![b"a=1", b"&b=2"])).await.as_deref(),
            Some(&b"a=1&b=2"[..])
        );
        assert!(read_form(body(vec![filler])).await.is_some());
        assert!(read_form(body(vec![filler, b"a"])).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_upload_is_abandoned() {
        let stalled = StreamBody::new(futures_util::stream::pending::<
            Result<http_body::Frame<Bytes>, Infallible>,
        >())
        .map_err(|never| match never {})
        .boxed();

        assert!(read_form(stalled).await.is_none());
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
        let resp = challenge_page(&key(), &req, &context(zeros)).expect("page");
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
    async fn the_return_path_cannot_break_out_of_the_page_or_leave_the_site() {
        let (_, query) = page_for("/?a=1&b=%22%3E%3Cscript%3E&c='", 1).await;
        assert!(query.contains(r#"value="/?a=1&amp;b=%22%3E%3Cscript%3E&amp;c=&#39;""#));

        let (_, scheme_relative) = page_for("//evil.com/", 1).await;
        assert!(scheme_relative.contains(r#"name="return_to" value="/""#));

        let long = format!("/{}", "a".repeat(MAX_RETURN_PATH_BYTES));
        let (_, oversized) = page_for(&long, 1).await;
        assert!(oversized.contains(r#"name="return_to" value="/""#));
    }

    #[tokio::test]
    async fn a_return_path_in_which_every_byte_is_encoded_still_fits_the_form() {
        let encoded = "%41".repeat(MAX_RETURN_PATH_BYTES);
        let salt = "1".repeat(160);
        let form = format!(
            "challenge_salt={salt}&nonce={}&return_to={encoded}",
            "9".repeat(20)
        );

        assert!(form.len() <= MAX_FORM_BYTES, "{}", form.len());
    }
}
