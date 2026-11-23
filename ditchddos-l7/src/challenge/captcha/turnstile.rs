use super::super::web::escape_html;
use super::session::Answer;
use super::{Puzzle, View, script_policy};
use crate::proxy::ProxyError;
use crate::proxy::pool::{ParsedBackendTarget, UpstreamOrigin, UpstreamPool};
use crate::server::handler::{ReqBody, full_response_body};
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Limited};
use moka::sync::Cache;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU8, Ordering};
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
/// A person needs one call per clearance. The node-wide permits alone fall to a few tens of
/// addresses replaying junk, because the hard rate limit lets each keep about 30 x RTT calls
/// waiting; a per-client call rate makes that take many thousands.
const CALLS_PER_CLIENT: u8 = 8;
const CLIENT_WINDOW: Duration = Duration::from_secs(60);
/// Eviction under pressure forgets a count or a spent token instead of refusing everyone.
const MAX_TRACKED: u64 = 1 << 16;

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
    calls: Cache<[u8; 16], Arc<AtomicU8>>,
    spent: Cache<u64, ()>,
    token_hasher: std::hash::RandomState,
}

/// IPv6 clients are counted per /64, as the clearance binding does.
fn client_key(ip: IpAddr) -> [u8; 16] {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => {
            let mut key = [0; 16];
            key[..8].copy_from_slice(&ip.octets()[..8]);
            key
        }
    }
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
            calls: Cache::builder()
                .max_capacity(MAX_TRACKED)
                .time_to_live(CLIENT_WINDOW)
                .build(),
            spent: Cache::builder()
                .max_capacity(MAX_TRACKED)
                .time_to_live(Duration::from_millis(TTL_MS))
                .build(),
            token_hasher: std::hash::RandomState::new(),
        })
    }

    /// An unreachable Cloudflare fails closed: the visitor gets a new challenge, never a clearance.
    /// Each session token buys one call, whatever its answer.
    pub(super) async fn verify(
        &self,
        secret: &str,
        response: &str,
        client_ip: IpAddr,
        session_token: &str,
    ) -> bool {
        if response.is_empty() || response.len() > MAX_RESPONSE_CHARS {
            return false;
        }
        let token = self.token_hasher.hash_one(session_token);
        if !self.spent.entry(token).or_insert(()).is_fresh() {
            return false;
        }
        let count = self
            .calls
            .get_with(client_key(client_ip), || Arc::new(AtomicU8::new(0)));
        if count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |calls| {
                (calls < CALLS_PER_CLIENT).then_some(calls + 1)
            })
            .is_err()
        {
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

        assert!(!client.verify("secret", "", ip, "t1").await);
        assert!(!client.verify("secret", &"r".repeat(2049), ip, "t2").await);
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

        assert!(!client.verify("secret", "response", ip, "t1").await);
        assert_eq!(client.pool.connections_created(), 0);
    }

    #[tokio::test]
    async fn an_unreachable_cloudflare_fails_closed() {
        let client = TurnstileClient::with_endpoint("http://127.0.0.1:1/siteverify").expect("url");
        let ip = "203.0.113.7".parse().expect("ip");

        assert!(!client.verify("secret", "response", ip, "t1").await);
    }

    async fn counting_siteverify() -> (TurnstileClient, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "http://{}/siteverify",
            listener.local_addr().expect("address")
        );
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                drop(socket);
            }
        });
        let client = TurnstileClient::with_endpoint(&url).expect("url");
        (client, accepted)
    }

    async fn calls(accepted: &std::sync::atomic::AtomicUsize) -> usize {
        tokio::time::sleep(Duration::from_millis(50)).await;
        accepted.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn a_session_token_buys_one_call() {
        let (client, accepted) = counting_siteverify().await;
        let ip = "203.0.113.7".parse().expect("ip");

        assert!(!client.verify("secret", "junk", ip, "token").await);
        assert_eq!(calls(&accepted).await, 1);
        assert!(!client.verify("secret", "junk", ip, "token").await);
        assert_eq!(calls(&accepted).await, 1);
    }

    #[tokio::test]
    async fn one_client_runs_out_of_calls_and_others_still_reach_cloudflare() {
        let (client, accepted) = counting_siteverify().await;
        let flooder: IpAddr = "2001:db8:1:2::1".parse().expect("ip");
        let neighbour: IpAddr = "2001:db8:1:2::99".parse().expect("ip");
        let visitor: IpAddr = "203.0.113.8".parse().expect("ip");

        for i in 0..CALLS_PER_CLIENT {
            client
                .verify("secret", "junk", flooder, &format!("f{i}"))
                .await;
        }
        assert_eq!(calls(&accepted).await, usize::from(CALLS_PER_CLIENT));
        client.verify("secret", "junk", neighbour, "f-extra").await;
        assert_eq!(calls(&accepted).await, usize::from(CALLS_PER_CLIENT));
        client.verify("secret", "good", visitor, "v").await;
        assert_eq!(calls(&accepted).await, usize::from(CALLS_PER_CLIENT) + 1);
    }
}
