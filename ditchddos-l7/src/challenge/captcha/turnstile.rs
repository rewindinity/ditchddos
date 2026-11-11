use super::super::web::escape_html;
use super::session::Answer;
use super::{Puzzle, View, script_policy};
use crate::proxy::ProxyError;
use crate::proxy::pool::{ParsedBackendTarget, UpstreamOrigin, UpstreamPool};
use crate::server::handler::{ReqBody, full_response_body};
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Limited};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing::warn;

const TTL_MS: u64 = 300_000;
const CLOUDFLARE_ORIGIN: &str = "https://challenges.cloudflare.com";
const SITEVERIFY_URL: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const API_SCRIPT_URL: &str = "https://challenges.cloudflare.com/turnstile/v0/api.js";
const PAGE_SCRIPT: &str = include_str!("turnstile_page.js");

const MAX_RESPONSE_CHARS: usize = 2048;
const MAX_REPLY_BYTES: usize = 64 * 1024;
const SITEVERIFY_TIMEOUT: Duration = Duration::from_secs(5);
/// Each submission costs an outbound HTTPS call, so an attacker holding valid session tokens must
/// not be able to turn this into an unbounded flood of them or pile up tasks waiting on Cloudflare.
const MAX_CONCURRENT_VERIFICATIONS: usize = 128;

static POLICY: LazyLock<HeaderValue> =
    LazyLock::new(|| script_policy(Some(PAGE_SCRIPT), Some(CLOUDFLARE_ORIGIN)));

pub(super) fn puzzle(site_key: &str, l: &crate::i18n::Locale) -> Puzzle {
    let site_key = escape_html(site_key);

    Puzzle {
        answer: Answer::Widget,
        ttl_ms: TTL_MS,
        view: View {
            heading: l.tr("Security check").to_owned(),
            style: String::new(),
            fields: format!(
                r#"<div class="cf-turnstile" data-sitekey="{site_key}" data-callback="ditchTurnstileSolved"></div><script src="{API_SCRIPT_URL}" async defer></script>{noscript}"#,
                noscript = super::super::web::noscript(l),
            ),
            script: Some(PAGE_SCRIPT),
            policy: POLICY.clone(),
        },
    }
}

#[derive(Deserialize)]
struct SiteverifyReply {
    #[serde(default)]
    success: bool,
}

#[derive(Debug, Clone)]
pub struct TurnstileClient {
    pool: UpstreamPool,
    origin: UpstreamOrigin,
    uri: Uri,
    permits: Arc<Semaphore>,
}

impl Default for TurnstileClient {
    fn default() -> Self {
        Self::with_endpoint(SITEVERIFY_URL).expect("the built-in siteverify URL is valid")
    }
}

impl TurnstileClient {
    pub fn with_endpoint(url: &str) -> Result<Self, ProxyError> {
        let target = ParsedBackendTarget::parse(url)?;
        let uri = url
            .parse()
            .map_err(|source| ProxyError::InvalidTargetUri { source })?;

        Ok(Self {
            pool: UpstreamPool::default(),
            origin: target.origin,
            uri,
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_VERIFICATIONS)),
        })
    }

    /// An unreachable Cloudflare fails closed: the visitor gets a new challenge, never a clearance.
    pub(super) async fn verify(&self, secret: &str, response: &str, client_ip: IpAddr) -> bool {
        if response.is_empty() || response.len() > MAX_RESPONSE_CHARS {
            return false;
        }
        let Ok(_permit) = self.permits.try_acquire() else {
            warn!("Turnstile verification refused: too many calls to Cloudflare are in flight");
            return false;
        };

        let form = format!(
            "secret={}&response={}&remoteip={}",
            utf8_percent_encode(secret, NON_ALPHANUMERIC),
            utf8_percent_encode(response, NON_ALPHANUMERIC),
            client_ip,
        );
        match tokio::time::timeout(SITEVERIFY_TIMEOUT, self.post(&form)).await {
            Ok(Ok(success)) => success,
            Ok(Err(err)) => {
                warn!(%err, "Turnstile verification failed");
                false
            }
            Err(_) => {
                warn!("Turnstile verification timed out");
                false
            }
        }
    }

    fn request(&self, form: &str) -> Option<Request<ReqBody>> {
        let path = self.uri.path_and_query()?.as_str();
        Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(HOST, self.uri.authority()?.as_str())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(CONTENT_LENGTH, form.len())
            .body(full_response_body(form.to_owned()))
            .ok()
    }

    async fn post(&self, form: &str) -> Result<bool, ProxyError> {
        loop {
            let (mut conn, reused) = self
                .pool
                .checkout_or_connect(&self.origin, Some(SITEVERIFY_TIMEOUT))
                .await?;
            let (Some(sender), Some(request)) = (conn.sender_mut(), self.request(form)) else {
                return Ok(false);
            };

            let reply = match sender.send_request(request).await {
                Ok(reply) => reply,
                // An idle socket Cloudflare has just closed says nothing about the answer.
                Err(_) if reused => continue,
                Err(err) => return Err(ProxyError::UpstreamHttp(err)),
            };

            let Ok(body) = Limited::new(reply.into_body(), MAX_REPLY_BYTES)
                .collect()
                .await
            else {
                return Ok(false);
            };
            conn.return_to_pool();

            let reply = serde_json::from_slice::<SiteverifyReply>(&body.to_bytes());
            return Ok(reply.is_ok_and(|reply| reply.success));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_escapes_the_site_key_and_loads_the_official_script() {
        let puzzle = puzzle(r#"0x4A"><script>"#, crate::i18n::source());

        assert!(puzzle.view.fields.contains("0x4A&quot;&gt;&lt;script&gt;"));
        assert!(puzzle.view.fields.contains(API_SCRIPT_URL));
        assert_eq!(puzzle.answer, Answer::Widget);
    }

    #[test]
    fn the_callback_the_widget_calls_is_the_one_the_page_defines() {
        let puzzle = puzzle("0x4A", crate::i18n::source());

        assert!(
            puzzle
                .view
                .fields
                .contains(r#"data-callback="ditchTurnstileSolved""#)
        );
        assert!(PAGE_SCRIPT.contains("function ditchTurnstileSolved()"));
    }

    #[test]
    fn the_default_client_targets_cloudflare_over_https() {
        let client = TurnstileClient::default();

        assert_eq!(client.origin.host, "challenges.cloudflare.com");
        assert_eq!(client.origin.port, 443);
        assert_eq!(client.uri.path(), "/turnstile/v0/siteverify");
    }

    #[tokio::test]
    async fn nothing_is_sent_for_an_empty_or_oversized_response() {
        let client = TurnstileClient::with_endpoint("http://127.0.0.1:1/siteverify").expect("url");
        let ip = "203.0.113.7".parse().expect("ip");

        assert!(!client.verify("secret", "", ip).await);
        assert!(!client.verify("secret", &"r".repeat(2049), ip).await);
        assert_eq!(client.pool.connections_created(), 0);
    }

    #[tokio::test]
    async fn a_saturated_client_refuses_without_calling_out() {
        let client = TurnstileClient::with_endpoint("http://127.0.0.1:1/siteverify").expect("url");
        let ip = "203.0.113.7".parse().expect("ip");
        let _held = client
            .permits
            .try_acquire_many(u32::try_from(MAX_CONCURRENT_VERIFICATIONS).expect("fits"))
            .expect("all permits");

        assert!(!client.verify("secret", "response", ip).await);
        assert_eq!(client.pool.connections_created(), 0);
    }

    #[tokio::test]
    async fn an_unreachable_cloudflare_fails_closed() {
        let client = TurnstileClient::with_endpoint("http://127.0.0.1:1/siteverify").expect("url");
        let ip = "203.0.113.7".parse().expect("ip");

        assert!(!client.verify("secret", "response", ip).await);
    }
}
