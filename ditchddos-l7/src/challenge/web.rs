use super::NO_STORE;
use super::clearance::cookie_value;
use crate::i18n::{Locale, PerLocale};
use crate::server::handler::{
    ReqBody, RespBody, empty_response_body, full_response_body, plain_status_response,
};
use crate::server::metadata::RequestContext;
use crate::waf::without_body_for_head;
use bytes::Bytes;
use http::header::{
    ACCEPT_LANGUAGE, ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderMap,
    HeaderValue, LOCATION, SET_COOKIE,
};
use http::uri::PathAndQuery;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use percent_encoding::percent_decode_str;
use std::borrow::Cow;
use std::sync::LazyLock;
use std::time::Duration;

/// Lets a page's own scripts tell a challenge from any other 403 and reload to solve it.
pub(super) const CHALLENGE_HEADER: &str = "x-ditch-challenge";
const MAX_RETURN_PATH_BYTES: usize = 2048;
/// Fits a fully percent-encoded return path next to a 2 KiB Turnstile response.
const MAX_FORM_BYTES: usize = 16 * 1024;
const FORM_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Tells the dispatcher not to advertise HTTP/3 here. Answers are bound to the TLS fingerprint of
/// the connection, which changes with the transport, so a browser that moved to QUIC between
/// loading a page and submitting it would see a correct answer refused.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WithoutAltSvc;

/// Browsers strip tabs and newlines and read `\\` as `/`, so `/\\evil.com` would leave the site.
fn is_local_path(path: &str) -> bool {
    path.len() <= MAX_RETURN_PATH_BYTES
        && path.starts_with('/')
        && !path.starts_with("//")
        && path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
}

pub(super) fn return_path(req: &Request<ReqBody>) -> &str {
    req.uri()
        .path_and_query()
        .map(PathAndQuery::as_str)
        .filter(|path| is_local_path(path))
        .unwrap_or("/")
}

pub(super) fn escape_html(raw: &str) -> Cow<'_, str> {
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

pub(super) fn html_response(html: String, policy: HeaderValue) -> Response<RespBody> {
    let mut resp = Response::new(full_response_body(html));
    *resp.status_mut() = StatusCode::FORBIDDEN;
    resp.extensions_mut().insert(WithoutAltSvc);
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, NO_STORE);
    headers.insert(CONTENT_SECURITY_POLICY, policy);
    headers.insert(CHALLENGE_HEADER, HeaderValue::from_static("required"));
    resp
}

/// Counts the clearances a client was just given. A browser that drops the clearance cookie would
/// otherwise be sent through the challenge again and again.
const ATTEMPT_COOKIE: &str = "__ditch_try";
const ATTEMPT_WINDOW_SECS: u64 = 120;
const MAX_ATTEMPTS: u32 = 3;

/// Whether the client was handed clearances repeatedly and still arrives without one.
pub(super) fn cookies_dropped(headers: &HeaderMap) -> bool {
    cookie_value(headers, ATTEMPT_COOKIE)
        .and_then(|count| count.parse::<u32>().ok())
        .is_some_and(|count| count >= MAX_ATTEMPTS)
}

fn attempt_cookie(headers: &HeaderMap) -> Option<HeaderValue> {
    let count = cookie_value(headers, ATTEMPT_COOKIE)
        .and_then(|count| count.parse::<u32>().ok())
        .unwrap_or(0)
        .saturating_add(1)
        .min(MAX_ATTEMPTS);
    HeaderValue::from_str(&format!(
        "{ATTEMPT_COOKIE}={count}; Path=/; Max-Age={ATTEMPT_WINDOW_SECS}; HttpOnly; Secure; SameSite=Lax"
    ))
    .ok()
}

/// `request` is the form post's headers, which carry the client's attempt count.
pub(super) fn back_to_page(
    location: &str,
    clearance: Option<HeaderValue>,
    request: &HeaderMap,
) -> Response<RespBody> {
    let mut resp = Response::new(empty_response_body());
    *resp.status_mut() = StatusCode::SEE_OTHER;
    resp.extensions_mut().insert(WithoutAltSvc);
    let headers = resp.headers_mut();
    headers.insert(
        LOCATION,
        HeaderValue::from_str(location).unwrap_or(HeaderValue::from_static("/")),
    );
    headers.insert(CACHE_CONTROL, NO_STORE);
    if let Some(clearance) = clearance {
        headers.append(SET_COOKIE, clearance);
        if let Some(attempt) = attempt_cookie(request) {
            headers.append(SET_COOKIE, attempt);
        }
    }
    resp
}

pub(super) fn not_found(req: &Request<ReqBody>) -> Response<RespBody> {
    let refused = plain_status_response(StatusCode::NOT_FOUND, "Not Found\n");
    without_body_for_head(refused, req)
}

pub(super) fn bad_form() -> Response<RespBody> {
    plain_status_response(StatusCode::BAD_REQUEST, "Invalid form\n")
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

pub(super) struct Form(String);

impl Form {
    pub(super) fn field(&self, name: &str) -> Option<&str> {
        form_field(&self.0, name)
    }

    pub(super) fn decoded_field(&self, name: &str) -> Option<Cow<'_, str>> {
        percent_decode_str(self.field(name)?).decode_utf8().ok()
    }
}

pub(super) struct PostForm {
    pub(super) headers: HeaderMap,
    pub(super) form: Form,
    pub(super) return_to: String,
}

pub(super) async fn read_post_form(
    req: Request<ReqBody>,
) -> Result<PostForm, Box<Response<RespBody>>> {
    if *req.method() != Method::POST {
        let mut refused =
            plain_status_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed\n");
        refused
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("POST"));
        return Err(Box::new(without_body_for_head(refused, &req)));
    }

    let (parts, body) = req.into_parts();
    let refuse = || Box::new(bad_form());
    let bytes = read_form(body).await.ok_or_else(refuse)?;
    let form = String::from_utf8(bytes.to_vec()).map_err(|_| refuse())?;
    let form = Form(form);

    let return_to = form
        .decoded_field("return_to")
        .filter(|path| is_local_path(path))
        .map_or_else(|| "/".to_string(), Cow::into_owned);

    Ok(PostForm {
        headers: parts.headers,
        form,
        return_to,
    })
}

/// The domain's page language, else the global one; `auto` follows `Accept-Language`.
pub(crate) fn page_locale(ctx: &RequestContext, headers: &HeaderMap) -> &'static Locale {
    let chosen = ctx
        .domain()
        .and_then(|domain| domain.challenge.page_language.as_deref())
        .unwrap_or(&ctx.config().page_language);
    let accept = headers
        .get(ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok());
    crate::i18n::page_locale(chosen, accept)
}

/// A translation, ready to go between HTML tags; never into an attribute.
pub(super) fn html(l: &Locale, english: &str) -> String {
    l.tr(english)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub(super) fn noscript(l: &Locale) -> String {
    format!(
        "<noscript><p>{}</p></noscript>",
        html(l, "Please enable JavaScript to continue.")
    )
}

static NOTICES: LazyLock<PerLocale<String>> = LazyLock::new(|| {
    PerLocale::new(|l| {
        format!(
            r#"<p class="notice">{}</p>"#,
            html(l, "This site is under heightened protection right now.")
        )
    })
});

/// The line a challenge page shows while the domain is under attack.
pub(super) fn notice(ctx: &RequestContext, l: &Locale) -> &'static str {
    let under_attack = ctx
        .domain()
        .is_some_and(|domain| domain.waf.active_under_attack.is_some());
    if under_attack { NOTICES.get(l) } else { "" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::StreamBody;
    use std::convert::Infallible;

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

    #[test]
    fn a_fully_encoded_return_path_fits_the_form_next_to_a_turnstile_response() {
        let encoded = "%41".repeat(MAX_RETURN_PATH_BYTES);
        let form = format!(
            "challenge_token={}&cf-turnstile-response={}&return_to={encoded}",
            "t".repeat(128),
            "r".repeat(2048)
        );

        assert!(form.len() <= MAX_FORM_BYTES, "{}", form.len());
    }
}
