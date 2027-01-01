//! OpenID Connect sign-in: the authorization code flow with PKCE. Everything a sign-in needs to
//! remember travels in signed cookies, so any node that shares `server_secret_key` can finish it.

use super::{CALLBACK_PATH, LOGIN_PATH, LOGOUT_PATH, OIDC_RULE, Refused, locale, page, refusal};
use crate::apiguard::jwt;
use crate::challenge::unix_now;
use crate::config::{DomainConfig, OidcConfig};
use crate::feeds::{FeedUrl, Fetcher};
use crate::server::handler::{ReqBody, RespBody, empty_response_body};
use crate::server::metadata::RequestContext;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use dashmap::DashMap;
use http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, HeaderValue, LOCATION, SET_COOKIE,
};
use http::uri::{Authority, PathAndQuery};
use http::{Method, Request, Response, StatusCode};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use ring::hmac;
use ring::rand::SecureRandom as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

const SESSION_COOKIE: &str = "__Host-ditch-access";
/// Followed by the start of the sign-in's `state`, so that two tabs can sign in at once.
const ATTEMPT_COOKIE: &str = "__Host-ditch-signin-";
const ATTEMPT_SECS: u64 = 600;
const MAX_COOKIE_BYTES: usize = 3800;
const MAX_REPLY_BYTES: usize = 256 * 1024;
const PROVIDER_FRESH: Duration = Duration::from_secs(3600);
const PROVIDER_RETRY: Duration = Duration::from_secs(10);
const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// For everything a finished sign-in asks the provider, its keys included.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);
/// The system's root certificates are read again this often.
const FETCHER_FRESH: Duration = Duration::from_secs(600);
/// Sign-ins under way at once in one browser; more are given up from the oldest on, as their
/// cookies would add up to more than a request may carry.
const MAX_ATTEMPT_COOKIES: usize = 4;

/// Each finished sign-in calls the provider, so junk callbacks must not pile up. The shares keep
/// one client from using up a domain, and one domain with a slow provider from using up the node.
const MAX_CALLS: usize = 128;
const MAX_CALLS_PER_DOMAIN: usize = 32;
const MAX_CALLS_PER_CLIENT: usize = 8;

/// The domain and client of every call to a provider under way, at most [`MAX_CALLS`].
static CALLS: Mutex<Vec<(String, IpAddr)>> = Mutex::new(Vec::new());

struct CallSlot {
    domain: String,
    client: IpAddr,
}

impl CallSlot {
    fn take(domain: &str, client: IpAddr) -> Option<Self> {
        let mut calls = CALLS.lock().unwrap_or_else(PoisonError::into_inner);
        let of_domain = calls.iter().filter(|(name, _)| name == domain);
        let of_client = of_domain.clone().filter(|(_, ip)| *ip == client);
        if calls.len() >= MAX_CALLS
            || of_domain.count() >= MAX_CALLS_PER_DOMAIN
            || of_client.count() >= MAX_CALLS_PER_CLIENT
        {
            return None;
        }
        calls.push((domain.to_owned(), client));
        Some(Self {
            domain: domain.to_owned(),
            client,
        })
    }
}

impl Drop for CallSlot {
    fn drop(&mut self) {
        let mut calls = CALLS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = calls
            .iter()
            .position(|(domain, client)| *domain == self.domain && *client == self.client)
        {
            calls.swap_remove(at);
        }
    }
}

/// Attempts already used, so that a replayed callback cannot make another call.
static SPENT: LazyLock<moka::sync::Cache<String, ()>> = LazyLock::new(|| {
    moka::sync::Cache::builder()
        .max_capacity(1 << 16)
        .time_to_live(Duration::from_secs(ATTEMPT_SECS))
        .build()
});

#[derive(Debug, Clone, Deserialize)]
struct Provider {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// When it was asked, and what it answered.
type Known = Option<(Instant, Result<Arc<Provider>, String>)>;
static PROVIDERS: LazyLock<DashMap<String, Arc<tokio::sync::Mutex<Known>>>> =
    LazyLock::new(DashMap::new);

fn call_url(raw: &str, issuer: &FeedUrl) -> Result<FeedUrl, String> {
    let url = FeedUrl::parse(raw)?;
    if issuer.https && !url.https {
        return Err(format!("`{raw}` is not HTTPS, unlike the issuer"));
    }
    Ok(url)
}

async fn discover(config: &OidcConfig) -> Result<Arc<Provider>, String> {
    let issuer = config.issuer.trim_end_matches('/').to_owned();
    let slot = Arc::clone(&PROVIDERS.entry(issuer.clone()).or_default());
    let mut known = slot.lock().await;
    if let Some((asked, answer)) = &*known {
        let keep = if answer.is_ok() {
            PROVIDER_FRESH
        } else {
            PROVIDER_RETRY
        };
        if asked.elapsed() < keep {
            return answer.clone();
        }
    }
    let fetched = fetch_provider(&issuer).await.map(Arc::new);
    // A provider that is briefly down keeps the settings it gave before.
    if let (Err(err), Some((asked, Ok(old)))) = (&fetched, &mut *known) {
        tracing::warn!(issuer, %err, "Could not refresh the settings of an OpenID provider");
        *asked = Instant::now();
        return Ok(Arc::clone(old));
    }
    *known = Some((Instant::now(), fetched.clone()));
    fetched
}

async fn fetch_provider(issuer: &str) -> Result<Provider, String> {
    let at = FeedUrl::parse(issuer)?;
    let url = FeedUrl::parse(&format!("{issuer}/.well-known/openid-configuration"))?;
    let (status, body) = call(Method::GET, &url, &[], Vec::new()).await?;
    if status != StatusCode::OK {
        return Err(format!("the provider answered {status} to discovery"));
    }
    let provider: Provider = serde_json::from_slice(&body)
        .map_err(|err| format!("the provider's settings are unreadable: {err}"))?;
    if provider.issuer.trim_end_matches('/') != issuer {
        return Err(format!(
            "the provider calls itself `{}`, not `{issuer}`",
            provider.issuer
        ));
    }
    for endpoint in [
        &provider.authorization_endpoint,
        &provider.token_endpoint,
        &provider.jwks_uri,
    ] {
        call_url(endpoint, &at)?;
    }
    Ok(provider)
}

/// Building one reads every root certificate of the system from disk.
fn fetcher() -> Result<Fetcher, String> {
    static SHARED: Mutex<Option<(Instant, Fetcher)>> = Mutex::new(None);
    let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((built, fetcher)) = &*shared
        && built.elapsed() < FETCHER_FRESH
    {
        return Ok(fetcher.clone());
    }
    let fetcher = Fetcher::new()?;
    *shared = Some((Instant::now(), fetcher.clone()));
    Ok(fetcher)
}

async fn call(
    method: Method,
    url: &FeedUrl,
    headers: &[(http::HeaderName, String)],
    body: Vec<u8>,
) -> Result<(StatusCode, Vec<u8>), String> {
    let fetcher = fetcher()?;
    tokio::time::timeout(
        CALL_TIMEOUT,
        fetcher.call(method, url, headers, body.into(), MAX_REPLY_BYTES),
    )
    .await
    .map_err(|_| "the provider did not answer in time".to_string())?
}

/// A signed-in visitor, as the session cookie holds them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Session {
    #[serde(rename = "s")]
    subject: String,
    #[serde(rename = "e", default, skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    /// Only the groups on the domain's list, so that the cookie stays small.
    #[serde(rename = "g", default, skip_serializing_if = "Vec::is_empty")]
    groups: Vec<String>,
    #[serde(rename = "x")]
    expires: u64,
}

impl Session {
    /// Read again on every request, so taking someone off a list ends their access at once.
    fn is_allowed(&self, config: &OidcConfig) -> bool {
        config.allow_any_account
            || self.email.as_deref().is_some_and(|email| {
                config.allowed_emails.iter().any(|entry| {
                    let entry = entry.trim();
                    if entry.starts_with('@') {
                        email
                            .rfind('@')
                            .is_some_and(|at| email[at..].eq_ignore_ascii_case(entry))
                    } else {
                        email.eq_ignore_ascii_case(entry)
                    }
                })
            })
            || self
                .groups
                .iter()
                .any(|group| config.allowed_groups.contains(group))
    }

    fn name(&self) -> &str {
        self.email.as_deref().unwrap_or(&self.subject)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Attempt {
    #[serde(rename = "s")]
    state: String,
    #[serde(rename = "n")]
    nonce: String,
    #[serde(rename = "v")]
    verifier: String,
    #[serde(rename = "r")]
    return_to: String,
    #[serde(rename = "x")]
    expires: u64,
}

/// Signs cookies for one domain and one client of one provider, so none works elsewhere.
struct Seal(hmac::Key);

impl Seal {
    /// `None` with a secret an attacker could know, which leaves the domain closed.
    fn new(ctx: &RequestContext, domain: &DomainConfig, purpose: &str) -> Option<Self> {
        if !ctx.config().has_strong_server_secret() {
            return None;
        }
        let oidc = &domain.access.oidc;
        let mut material = Vec::new();
        for part in [
            "ditchddos access",
            purpose,
            &ctx.config().server_secret_key,
            &domain.domain,
            &oidc.issuer,
            &oidc.client_id,
        ] {
            material.extend_from_slice(&(part.len() as u64).to_be_bytes());
            material.extend_from_slice(part.as_bytes());
        }
        let key = Sha256::digest(&material);
        Some(Self(hmac::Key::new(hmac::HMAC_SHA256, &key)))
    }

    fn write<T: Serialize>(&self, value: &T) -> Option<String> {
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).ok()?);
        let tag = hmac::sign(&self.0, body.as_bytes());
        Some(format!("{body}.{}", URL_SAFE_NO_PAD.encode(tag)))
    }

    fn read<T: serde::de::DeserializeOwned>(&self, raw: &str) -> Option<T> {
        let (body, tag) = raw.split_once('.')?;
        let tag = URL_SAFE_NO_PAD.decode(tag).ok()?;
        hmac::verify(&self.0, body.as_bytes(), &tag).ok()?;
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).ok()?).ok()
    }
}

fn cookie(req: &Request<ReqBody>, name: &str) -> Option<String> {
    crate::waf::cookies(req.headers())
        .find(|(found, _)| found == name)
        .map(|(_, value)| value.into_owned())
}

fn set_cookie(name: &str, value: &str, max_age: u64) -> Option<HeaderValue> {
    (value.len() <= MAX_COOKIE_BYTES)
        .then(|| {
            HeaderValue::from_str(&format!(
                "{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax"
            ))
            .ok()
        })
        .flatten()
}

fn random() -> Option<String> {
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

fn redirect(location: &str, cookies: Vec<HeaderValue>) -> Response<RespBody> {
    let mut response = Response::new(empty_response_body());
    *response.status_mut() = StatusCode::FOUND;
    let headers = response.headers_mut();
    headers.insert(
        LOCATION,
        HeaderValue::from_str(location).unwrap_or(HeaderValue::from_static("/")),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for cookie in cookies {
        headers.append(SET_COOKIE, cookie);
    }
    response
}

/// The host the browser used, with its port, as the provider must send it back there.
fn authority(req: &Request<ReqBody>, ctx: &RequestContext) -> String {
    req.uri()
        .authority()
        .map(ToString::to_string)
        .or_else(|| {
            let host = req.headers().get(HOST)?.to_str().ok()?;
            Some(host.trim().to_owned())
        })
        .unwrap_or_else(|| ctx.host().to_owned())
}

/// The address of this request over HTTPS, or `None` when its `Host` cannot be part of one: a
/// wildcard domain also matches `evil/.example.com`. The port is added only for a client that named
/// one itself, since the ports of a node behind a port mapping are not the ones clients use.
fn https_address(req: &Request<ReqBody>, ctx: &RequestContext) -> Option<String> {
    let port = ctx
        .config()
        .listeners
        .https_bind
        .parse::<std::net::SocketAddr>()
        .map_or(0, |bind| bind.port());
    let named_port = authority(req, ctx)
        .parse::<Authority>()
        .is_ok_and(|authority| authority.port().is_some());
    let authority = match port {
        port if named_port && port != 0 && port != 443 => format!("{}:{port}", ctx.host()),
        _ => ctx.host().to_owned(),
    };
    let path = req.uri().path_and_query().cloned();
    http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path.unwrap_or_else(|| PathAndQuery::from_static("/")))
        .build()
        .ok()
        .map(|uri| uri.to_string())
}

fn is_navigation(req: &Request<ReqBody>) -> bool {
    matches!(*req.method(), Method::GET | Method::HEAD)
        && req
            .headers()
            .get(ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|accept| accept.contains("text/html"))
}

/// Who is signed in, without asking anyone to sign in.
pub(super) fn session(
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    domain: &DomainConfig,
) -> Option<String> {
    session_user(
        req,
        &domain.access.oidc,
        &Seal::new(ctx, domain, "session")?,
    )
}

/// When the session that lets this request in ends.
pub(super) fn session_expiry(
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    domain: &DomainConfig,
) -> Option<u64> {
    let seal = Seal::new(ctx, domain, "session")?;
    live_session(req, &domain.access.oidc, &seal).map(|session| session.expires)
}

fn session_user(req: &Request<ReqBody>, config: &OidcConfig, seal: &Seal) -> Option<String> {
    live_session(req, config, seal).map(|session| session.name().to_owned())
}

fn live_session(req: &Request<ReqBody>, config: &OidcConfig, seal: &Seal) -> Option<Session> {
    let session: Session = seal.read(&cookie(req, SESSION_COOKIE)?)?;
    (session.expires > unix_now() && session.is_allowed(config)).then_some(session)
}

/// A trusted proxy that ends TLS says so in `X-Forwarded-Proto`.
fn used_https(req: &Request<ReqBody>, ctx: &RequestContext) -> bool {
    ctx.connection().is_encrypted()
        || (ctx.client().sender_trusted
            && req
                .headers()
                .get(&crate::proxy::X_FORWARDED_PROTO)
                .is_some_and(|proto| proto.as_bytes().eq_ignore_ascii_case(b"https")))
}

pub(super) async fn user(
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    domain: &DomainConfig,
) -> Result<String, Refused> {
    let l = locale(req, ctx);
    let config = &domain.access.oidc;
    let closed = |text: &str| {
        refusal(
            OIDC_RULE,
            page(
                req,
                StatusCode::SERVICE_UNAVAILABLE,
                l,
                l.tr("Sign-in is not available"),
                text,
                None,
            ),
        )
    };
    let Some(sessions) = Seal::new(ctx, domain, "session") else {
        tracing::error!(domain = %domain.domain, "The access gate stays closed: `server_secret_key` is weak");
        return Err(closed(l.tr("The site's sign-in is not set up correctly.")));
    };
    // A session cookie sent in the clear could be taken over.
    if !used_https(req, ctx) {
        if ctx.client().proxy.is_some() {
            tracing::error!(domain = %domain.domain, "The proxy in front does not say that visitors used HTTPS");
            return Err(closed(l.tr("The site's sign-in is not set up correctly.")));
        }
        let Some(to) = https_address(req, ctx) else {
            return Err(closed(l.tr("The site's sign-in is not set up correctly.")));
        };
        return Err(refusal(OIDC_RULE, redirect(&to, Vec::new())));
    }

    let path = req.uri().path();
    if path == LOGOUT_PATH {
        let mut response = page(
            req,
            StatusCode::OK,
            l,
            l.tr("Signed out"),
            l.tr("You are signed out of this site."),
            Some((LOGIN_PATH, l.tr("Sign in again"))),
        );
        if let Some(gone) = set_cookie(SESSION_COOKIE, "", 0) {
            response.headers_mut().append(SET_COOKIE, gone);
        }
        return Err(Box::new((
            response,
            crate::waf::WafDecision::new(OIDC_RULE, crate::waf::WafVerdict::Challenge(None)),
        )));
    }

    if path != CALLBACK_PATH
        && path != LOGIN_PATH
        && let Some(user) = session_user(req, config, &sessions)
    {
        return Ok(user);
    }

    // The secret is strong, or there would be no `sessions`.
    let Some(attempts) = Seal::new(ctx, domain, "attempt") else {
        return Err(closed(l.tr("The site's sign-in is not set up correctly.")));
    };
    if path == CALLBACK_PATH {
        return Err(match finish(req, ctx, domain, &sessions, &attempts).await {
            Ok(response) => refusal(OIDC_RULE, response),
            Err(Failure::Provider(why)) => {
                tracing::warn!(domain = %domain.domain, %why, "A sign-in at the OpenID provider failed");
                refusal(
                    OIDC_RULE,
                    page(
                        req,
                        StatusCode::BAD_GATEWAY,
                        l,
                        l.tr("Sign-in failed"),
                        l.tr("The sign-in could not be completed. Try again in a moment."),
                        Some((LOGIN_PATH, l.tr("Sign in again"))),
                    ),
                )
            }
            Err(Failure::Expired) => refusal(
                OIDC_RULE,
                page(
                    req,
                    StatusCode::BAD_REQUEST,
                    l,
                    l.tr("Sign-in failed"),
                    l.tr("This sign-in took too long or was already used."),
                    Some((LOGIN_PATH, l.tr("Sign in again"))),
                ),
            ),
            Err(Failure::Denied(who)) => {
                tracing::info!(domain = %domain.domain, user = %who, "An account that is not on the list signed in");
                refusal(
                    OIDC_RULE,
                    page(
                        req,
                        StatusCode::FORBIDDEN,
                        l,
                        l.tr("Access is limited"),
                        &l.trf(
                            "The account {account} may not open this site.",
                            &[("account", &who)],
                        ),
                        Some((LOGIN_PATH, l.tr("Use another account"))),
                    ),
                )
            }
        });
    }

    if !is_navigation(req) {
        return Err(refusal(
            OIDC_RULE,
            page(
                req,
                StatusCode::UNAUTHORIZED,
                l,
                l.tr("Sign in first"),
                l.tr("Sign in to this site first."),
                None,
            ),
        ));
    }
    match start(req, ctx, config, &attempts).await {
        Ok(response) => Err(refusal(OIDC_RULE, response)),
        Err(why) => {
            tracing::warn!(domain = %domain.domain, %why, "Could not start a sign-in");
            Err(closed(l.tr(
                "The sign-in service does not answer. Try again in a moment.",
            )))
        }
    }
}

async fn start(
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    config: &OidcConfig,
    seal: &Seal,
) -> Result<Response<RespBody>, String> {
    let provider = discover(config).await?;
    let (Some(state), Some(nonce), Some(verifier)) = (random(), random(), random()) else {
        return Err("no randomness".to_string());
    };
    let switching = req.uri().path() == LOGIN_PATH;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let encoded = |raw: &str| utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string();
    let endpoint = &provider.authorization_endpoint;
    let separator = if endpoint.contains('?') { '&' } else { '?' };
    let mut location = format!(
        "{endpoint}{separator}response_type=code&client_id={}&redirect_uri={}&scope={}&state={state}\
         &nonce={nonce}&code_challenge={challenge}&code_challenge_method=S256",
        encoded(&config.client_id),
        encoded(&format!("https://{}{CALLBACK_PATH}", authority(req, ctx))),
        encoded(&config.scopes),
    );
    if switching {
        location.push_str("&prompt=select_account");
    }
    let attempt = Attempt {
        return_to: if switching {
            "/".to_owned()
        } else {
            crate::challenge::return_path(req).to_owned()
        },
        expires: unix_now() + ATTEMPT_SECS,
        state,
        nonce,
        verifier,
    };
    let name = format!("{ATTEMPT_COOKIE}{}", &attempt.state[..8]);
    let cookie = seal
        .write(&attempt)
        .and_then(|value| set_cookie(&name, &value, ATTEMPT_SECS))
        .ok_or("the sign-in cookie is too large")?;
    let cookies = std::iter::once(cookie)
        .chain(surplus_attempts(req, seal))
        .collect();
    Ok(redirect(&location, cookies))
}

/// Takes back the cookies of unfinished sign-ins that leave no room for a new one.
fn surplus_attempts(req: &Request<ReqBody>, seal: &Seal) -> Vec<HeaderValue> {
    let mut held: Vec<(u64, String)> = crate::waf::cookies(req.headers())
        .filter(|(name, _)| name.starts_with(ATTEMPT_COOKIE))
        .map(|(name, value)| {
            let expires = seal
                .read::<Attempt>(&value)
                .map_or(0, |attempt| attempt.expires);
            (expires, name.to_string())
        })
        .collect();
    held.sort_unstable_by(|a, b| b.cmp(a));
    held.iter()
        .skip(MAX_ATTEMPT_COOKIES - 1)
        .take(32)
        .filter_map(|(_, name)| set_cookie(name, "", 0))
        .collect()
}

enum Failure {
    /// The attempt's cookie is missing, expired, used or not for this callback.
    Expired,
    Provider(String),
    Denied(String),
}

impl From<String> for Failure {
    fn from(why: String) -> Self {
        Self::Provider(why)
    }
}

async fn finish(
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    domain: &DomainConfig,
    sessions: &Seal,
    attempts: &Seal,
) -> Result<Response<RespBody>, Failure> {
    let config = &domain.access.oidc;
    let query = req.uri().query().unwrap_or("");
    let field = |name: &str| {
        query.split('&').find_map(|pair| {
            let (field, value) = pair.split_once('=')?;
            (field == name).then(|| crate::waf::form_decoded(value))
        })
    };
    let state = field("state").ok_or(Failure::Expired)?;
    let name = state
        .get(..8)
        .map(|start| format!("{ATTEMPT_COOKIE}{start}"))
        .ok_or(Failure::Expired)?;
    let attempt: Attempt = cookie(req, &name)
        .and_then(|raw| attempts.read(&raw))
        .filter(|attempt: &Attempt| attempt.state == state && attempt.expires > unix_now())
        .ok_or(Failure::Expired)?;
    if !SPENT.entry(attempt.state.clone()).or_insert(()).is_fresh() {
        return Err(Failure::Expired);
    }
    if let Some(error) = field("error") {
        let shown: String = error.chars().take(100).collect();
        return Err(Failure::Provider(format!(
            "the provider answered `{shown}`"
        )));
    }
    let code = field("code").ok_or(Failure::Expired)?;

    let client = crate::net::client_bucket(ctx.client_ip());
    let Some(_slot) = CallSlot::take(&domain.domain, client) else {
        return Err(Failure::Provider("too many sign-ins at once".to_string()));
    };
    let redirect_uri = format!("https://{}{CALLBACK_PATH}", authority(req, ctx));
    let session = tokio::time::timeout(EXCHANGE_TIMEOUT, async {
        let provider = discover(config).await?;
        exchange(config, &provider, &attempt, &code, &redirect_uri).await
    })
    .await
    .map_err(|_| "the provider did not answer in time".to_string())??;
    if !session.is_allowed(config) {
        return Err(Failure::Denied(session.name().to_owned()));
    }
    let value = sessions
        .write(&session)
        .and_then(|value| set_cookie(SESSION_COOKIE, &value, config.session_secs))
        .ok_or_else(|| "the session cookie is too large".to_string())?;
    let used = set_cookie(&name, "", 0);
    Ok(redirect(
        &attempt.return_to,
        std::iter::once(value).chain(used).collect(),
    ))
}

#[derive(Deserialize)]
struct Tokens {
    id_token: String,
    #[serde(default)]
    access_token: Option<String>,
}

async fn exchange(
    config: &OidcConfig,
    provider: &Provider,
    attempt: &Attempt,
    code: &str,
    redirect_uri: &str,
) -> Result<Session, String> {
    let issuer = FeedUrl::parse(&config.issuer)?;
    let encoded = |raw: &str| utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string();
    let mut form = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
        encoded(code),
        encoded(redirect_uri),
        attempt.verifier
    );
    let mut headers = vec![(CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned())];
    // `client_secret_basic` is the default where a provider lists nothing.
    let basic = provider
        .token_endpoint_auth_methods_supported
        .as_ref()
        .is_none_or(|methods| methods.iter().any(|m| m == "client_secret_basic"));
    match &config.client_secret {
        Some(secret) if basic => headers.push((
            AUTHORIZATION,
            format!(
                "Basic {}",
                STANDARD.encode(format!(
                    "{}:{}",
                    encoded(&config.client_id),
                    encoded(secret)
                ))
            ),
        )),
        Some(secret) => {
            form.push_str(&format!(
                "&client_id={}&client_secret={}",
                encoded(&config.client_id),
                encoded(secret)
            ));
        }
        None => form.push_str(&format!("&client_id={}", encoded(&config.client_id))),
    }
    let url = call_url(&provider.token_endpoint, &issuer)?;
    let (status, body) = call(Method::POST, &url, &headers, form.into_bytes()).await?;
    if status != StatusCode::OK {
        let said = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|reply| reply.get("error")?.as_str().map(str::to_owned))
            .unwrap_or_default();
        return Err(format!("the token endpoint answered {status} {said}"));
    }
    let tokens: Tokens =
        serde_json::from_slice(&body).map_err(|_| "no ID token in the answer".to_string())?;
    let expect = jwt::Expect {
        hs256_key: None,
        jwks_url: Some(&provider.jwks_uri),
        issuer: Some(&provider.issuer),
        audience: Some(&config.client_id),
        leeway_secs: 60,
        require_exp: true,
    };
    let mut claims = jwt::verify_fetching(&tokens.id_token, &expect, unix_now()).await?;
    if claims.get("nonce").and_then(Value::as_str) != Some(attempt.nonce.as_str()) {
        return Err("the ID token is for another sign-in".to_string());
    }
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|sub| !sub.is_empty())
        .ok_or("the ID token names nobody")?
        .to_owned();

    let wants_groups = !config.allowed_groups.is_empty();
    let missing = claims.get("email").is_none()
        || (wants_groups && claims.get(&config.groups_claim).is_none());
    if missing
        && let (Some(endpoint), Some(token)) = (&provider.userinfo_endpoint, &tokens.access_token)
    {
        let url = call_url(endpoint, &issuer)?;
        let bearer = [(AUTHORIZATION, format!("Bearer {token}"))];
        let (status, body) = call(Method::GET, &url, &bearer, Vec::new()).await?;
        if status == StatusCode::OK
            && let Ok(info) = serde_json::from_slice::<Value>(&body)
            // An answer about someone else must not be mixed in.
            && info.get("sub").and_then(Value::as_str) == Some(subject.as_str())
        {
            for name in ["email", "email_verified", config.groups_claim.as_str()] {
                if claims.get(name).is_none()
                    && let Some(value) = info.get(name)
                {
                    claims[name] = value.clone();
                }
            }
        }
    }
    Ok(Session {
        email: verified_email(&claims),
        groups: groups(&claims, config),
        subject,
        expires: unix_now() + config.session_secs,
    })
}

/// An address the provider says it did not verify could be anyone's.
fn verified_email(claims: &Value) -> Option<String> {
    let unverified = match claims.get("email_verified") {
        Some(Value::Bool(verified)) => !verified,
        Some(Value::String(text)) => !text.eq_ignore_ascii_case("true"),
        _ => false,
    };
    claims
        .get("email")
        .and_then(Value::as_str)
        .filter(|email| !unverified && !email.is_empty() && email.len() <= 320)
        .map(str::to_owned)
}

fn groups(claims: &Value, config: &OidcConfig) -> Vec<String> {
    let named: Vec<&str> = match claims.get(&config.groups_claim) {
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(one)) => vec![one],
        _ => Vec::new(),
    };
    named
        .into_iter()
        .filter(|group| config.allowed_groups.iter().any(|allowed| allowed == group))
        .take(16)
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_to_providers_are_shared_out_between_clients_and_domains() {
        let ip = |last: u8| IpAddr::from([192, 0, 2, last]);
        let mut held: Vec<CallSlot> = (0..MAX_CALLS_PER_CLIENT)
            .map(|_| CallSlot::take("slow.example", ip(1)).expect("slot"))
            .collect();
        assert!(CallSlot::take("slow.example", ip(1)).is_none());
        for client in 2..=4 {
            held.extend(
                (0..MAX_CALLS_PER_CLIENT)
                    .map(|_| CallSlot::take("slow.example", ip(client)).expect("slot")),
            );
        }
        assert!(CallSlot::take("slow.example", ip(5)).is_none());
        assert!(CallSlot::take("other.example", ip(1)).is_some());
        held.pop();
        assert!(CallSlot::take("slow.example", ip(5)).is_some());
    }

    #[test]
    fn only_a_few_unfinished_sign_ins_are_kept() {
        let seal = Seal(hmac::Key::new(hmac::HMAC_SHA256, b"test"));
        let cookies: Vec<String> = (1..=5)
            .map(|expires| {
                let attempt = Attempt {
                    state: String::new(),
                    nonce: String::new(),
                    verifier: String::new(),
                    return_to: String::new(),
                    expires,
                };
                format!(
                    "{ATTEMPT_COOKIE}{expires}={}",
                    seal.write(&attempt).expect("cookie")
                )
            })
            .collect();
        let req = Request::builder()
            .header(http::header::COOKIE, cookies.join("; "))
            .body(empty_response_body())
            .expect("request");
        let gone = surplus_attempts(&req, &seal);
        assert_eq!(gone.len(), 2);
        for (cookie, oldest) in gone.iter().zip(["2", "1"]) {
            let cookie = cookie.to_str().expect("text");
            assert!(
                cookie.starts_with(&format!("{ATTEMPT_COOKIE}{oldest}=;")),
                "{cookie}"
            );
        }
    }
}
