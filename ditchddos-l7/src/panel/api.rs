use super::activity::{ACTOR, TOKEN};
use super::auth::{SESSION_COOKIE, credential};
use super::tokens::TokenGrant;
use super::{Panel, assets};
use crate::cluster::{FileKind, NodeReply, sha256_hex};
use crate::config::{DitchConfig, DomainConfig, DomainMode, normalize_domain};
use crate::config_check::validate_config;
use crate::proxy::validate_upstream;
use crate::server::admin::{ApiResponse, Refusal, read_body, reply};
use crate::tls::is_valid_dns_domain_or_wildcard;
use bytes::Bytes;
use http::header::{
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, ETAG, HOST, HeaderValue, IF_NONE_MATCH, ORIGIN,
    REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::Full;
use hyper::body::Incoming;
use percent_encoding::percent_decode_str;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;

pub(super) const MAX_JSON_BYTES: usize = 2 * 1024 * 1024;
const REQUEST_HEADER: &str = "x-ditch-panel";

/// No inline scripts or styles at all: logs show strings chosen by attackers, so this is the second
/// line of defence behind never building HTML from them.
pub(crate) const CONTENT_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-src 'self'; base-uri 'none'; \
     form-action 'self'; frame-ancestors 'none'";

pub(super) fn host_of(req: &Request<Incoming>) -> Option<String> {
    request_host(req).map(str::to_owned)
}

/// HTTP/2 and HTTP/3 carry the host as `:authority`, which hyper keeps in the URI, not in `Host`.
fn request_host<B>(req: &Request<B>) -> Option<&str> {
    req.headers()
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .or_else(|| req.uri().authority().map(http::uri::Authority::as_str))
}

#[derive(Debug, Serialize)]
pub(super) struct DomainView {
    domain: DomainConfig,
    revision: String,
    turnstile_secret_set: bool,
    oidc_secret_set: bool,
    cache_stats: Vec<crate::metrics::CacheRuleStats>,
    lfi_counts: serde_json::Value,
    /// What each rule in observe mode would have stopped, by rule ID.
    observed: std::collections::BTreeMap<String, u64>,
}

pub(super) const fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub(super) struct NodeOutcome {
    node: String,
    error: Option<String>,
}

pub(super) fn split<T>(result: Result<T, String>) -> (Option<T>, Option<String>) {
    match result {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error)),
    }
}

pub(super) fn outcomes<T>(replies: Vec<NodeReply<T>>) -> Vec<NodeOutcome> {
    replies
        .into_iter()
        .map(|reply| NodeOutcome {
            node: reply.url,
            error: reply.result.err(),
        })
        .collect()
}

pub(super) fn query_param(uri: &Uri, name: &str) -> Option<String> {
    uri.query()?.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| {
            percent_decode_str(&value.replace('+', " "))
                .decode_utf8_lossy()
                .into_owned()
        })
    })
}

pub(super) fn hours_param(uri: &Uri) -> u32 {
    query_param(uri, "hours")
        .and_then(|hours| hours.parse::<u32>().ok())
        .unwrap_or(24)
        .clamp(1, 24 * 90)
}

pub(super) fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

pub(super) enum Signed {
    Admin,
    User(TokenGrant),
}

pub(super) fn session_token(req: &Request<Incoming>) -> Option<&str> {
    req.headers()
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name == SESSION_COOKIE).then_some(value)
        })
}

/// A cross-site page can neither set this header without a preflight that nothing here answers, nor
/// fake `Origin`, so both together rule out request forgery even where `SameSite` does not apply.
fn is_same_origin(req: &Request<Incoming>) -> bool {
    if !req.headers().contains_key(REQUEST_HEADER) {
        return false;
    }
    let Some(origin) = req.headers().get(ORIGIN) else {
        return true;
    };
    let host = request_host(req);
    let origin_host = origin
        .to_str()
        .ok()
        .and_then(|origin| origin.split_once("://"))
        .map(|(_, host)| host);
    origin_host.is_some() && origin_host == host
}

pub(super) fn domain_revision(domain: &DomainConfig) -> Result<String, Refusal> {
    let canonical = serde_json::to_value(domain).map_err(Refusal::internal)?;
    let bytes = serde_json::to_vec(&canonical).map_err(Refusal::internal)?;
    Ok(sha256_hex(&bytes))
}

/// `counters` add up every node; without a report from any, this process's own.
pub(super) fn domain_view(
    domain: &DomainConfig,
    counters: Option<crate::notify::DomainCounters>,
) -> Result<DomainView, Refusal> {
    let mut redacted = domain.clone();
    redacted.challenge.turnstile_secret_key = None;
    if let Some(crate::config::ApiAuth::Jwt { hs256_secret, .. }) = &mut redacted.waf.api.auth {
        *hs256_secret = None;
    }
    redacted.access.oidc.client_secret = None;
    let counters = counters.unwrap_or_else(|| crate::notify::DomainCounters::local(&domain.domain));
    Ok(DomainView {
        revision: domain_revision(domain)?,
        turnstile_secret_set: domain.challenge.turnstile_secret_key.is_some(),
        oidc_secret_set: domain.access.oidc.client_secret.is_some(),
        domain: redacted,
        cache_stats: counters.cache,
        lfi_counts: json!(counters.lfi),
        observed: counters.observed,
    })
}

pub(super) fn find_domain_index(config: &DitchConfig, name: &str) -> Result<usize, Refusal> {
    let wanted = normalize_domain(name);
    config
        .domains
        .iter()
        .position(|domain| normalize_domain(&domain.domain) == wanted)
        .ok_or_else(|| Refusal::not_found(format!("no domain named {name}")))
}

/// A loopback backend on the port of the panel, cluster API or metrics listener would let the
/// domain's clients past the panel's allow list. Names are checked again where the pool dials.
fn names_admin_listener(url: &str, config: &DitchConfig) -> bool {
    let Ok(uri) = url.parse::<http::Uri>() else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let local = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback() || ip.is_unspecified());
    if !local {
        return false;
    }
    let port = uri
        .port_u16()
        .unwrap_or(if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        });
    [
        config.listeners.panel_bind.as_str(),
        config.cluster.api_bind.as_str(),
        config.metrics.bind.as_str(),
    ]
    .iter()
    .filter_map(|bind| bind.parse::<std::net::SocketAddr>().ok())
    .any(|bind| bind.port() == port)
}

pub(super) fn check_domain(
    domain: &DomainConfig,
    config: &DitchConfig,
    replacing: Option<usize>,
) -> Result<(), Refusal> {
    let name = normalize_domain(&domain.domain);
    if !is_valid_dns_domain_or_wildcard(&name) {
        return Err(Refusal::unprocessable(format!(
            "`{}` is not a valid domain name",
            domain.domain
        )));
    }
    let taken =
        config.domains.iter().enumerate().any(|(index, other)| {
            Some(index) != replacing && normalize_domain(&other.domain) == name
        });
    if taken {
        return Err(Refusal::new(
            StatusCode::CONFLICT,
            format!("{name} is already configured"),
        ));
    }

    match &domain.mode {
        DomainMode::Proxy(proxy) => {
            validate_upstream(proxy).map_err(Refusal::unprocessable)?;
            if let Some(url) = proxy
                .members()
                .map(|(url, _, _)| url)
                .find(|url| names_admin_listener(url, config))
            {
                return Err(Refusal::unprocessable(format!(
                    "`{url}` is this node's panel, cluster API or metrics listener"
                )));
            }
        }
        DomainMode::Static { root_dir } => {
            if !root_dir.is_absolute() {
                return Err(Refusal::unprocessable(
                    "the files directory must be an absolute path",
                ));
            }
        }
    }

    super::editors::check_ja4_entries(
        &domain.waf.anti_bot.ja4_tool_fingerprints,
        "waf.anti_bot.ja4_tool_fingerprints",
    )?;
    crate::config::cache::validate_cache(&domain.optimization, &domain.domain)
        .map_err(Refusal::unprocessable)?;

    let protocols = &domain.protocols;
    if !(protocols.http1 || protocols.http2 || protocols.http3) {
        return Err(Refusal::unprocessable("enable at least one HTTP version"));
    }
    if !(protocols.tls12 || protocols.tls13) {
        return Err(Refusal::unprocessable("enable at least one TLS version"));
    }
    if protocols.http3 && !protocols.tls13 {
        return Err(Refusal::unprocessable("HTTP/3 requires TLS 1.3"));
    }
    Ok(())
}

fn segment(raw: &str) -> String {
    percent_decode_str(raw).decode_utf8_lossy().into_owned()
}

pub(crate) fn certificate_file_stem(domain: &str) -> String {
    // `_` is never part of a valid DNS label, so no other domain can share this stem; ACME files
    // use the same marker.
    normalize_domain(domain).replace("*.", "_wildcard_.")
}

/// Matches how the loader names sets, which is what the XDP lists hold.
pub(super) fn set_name(kind: FileKind, file: &str) -> String {
    let stem = crate::ipset::strip_cidr_suffix(file);
    match kind {
        FileKind::Geoip => stem.to_ascii_uppercase(),
        FileKind::Asn => crate::ipset::asn_set_name(stem).unwrap_or_else(|| stem.to_owned()),
        _ => stem.to_owned(),
    }
}

/// ASN lists may spell a group `group:<name>`, so they compare by set name.
pub(super) fn listed(list: &[String], name: &str) -> bool {
    list.iter().any(|entry| {
        entry == name
            || crate::ipset::asn_set_name(entry)
                .is_some_and(|entry| entry.eq_ignore_ascii_case(name))
    })
}

pub(super) fn set_xdp(list: &mut Vec<String>, name: &str, enabled: bool) {
    list.retain(|entry| !listed(std::slice::from_ref(entry), name));
    if enabled {
        list.push(name.to_owned());
    }
}

pub(super) async fn json_body<T: DeserializeOwned>(req: Request<Incoming>) -> Result<T, Refusal> {
    let bytes = read_body(req.into_body(), MAX_JSON_BYTES).await?;
    serde_json::from_slice(&bytes).map_err(Refusal::bad_request)
}

/// For bodies that are configuration, where a misspelt key would otherwise be dropped unseen.
pub(super) async fn config_body<T: DeserializeOwned>(req: Request<Incoming>) -> Result<T, Refusal> {
    let bytes = read_body(req.into_body(), MAX_JSON_BYTES).await?;
    let (body, unknown) =
        crate::config::parse_reporting_unknown(&bytes).map_err(Refusal::bad_request)?;
    refuse_unknown_keys(&unknown)?;
    Ok(body)
}

pub(super) fn refuse_unknown_keys(unknown: &[String]) -> Result<(), Refusal> {
    if unknown.is_empty() {
        return Ok(());
    }
    Err(Refusal::unprocessable(format!(
        "unknown configuration keys: {}",
        unknown.join(", ")
    )))
}

pub(super) fn download(bytes: Vec<u8>, content_type: &'static str, file: &str) -> ApiResponse {
    let mut response = Response::new(Full::new(Bytes::from(bytes)));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{file}\"")) {
        response
            .headers_mut()
            .insert(http::header::CONTENT_DISPOSITION, value);
    }
    response
}

pub(super) fn with_header(
    mut response: ApiResponse,
    name: http::HeaderName,
    value: HeaderValue,
) -> ApiResponse {
    response.headers_mut().insert(name, value);
    response
}

impl Panel {
    pub(super) async fn handle(&self, req: Request<Incoming>, peer: SocketAddr) -> ApiResponse {
        let path = req.uri().path().to_owned();
        let mut response = match path.strip_prefix("/api/") {
            Some(route) => self.api(req, peer, route).await,
            None => Self::asset(&req, &path),
        };

        let headers = response.headers_mut();
        // An error page preview brings its own, stricter policy, which lets this panel frame it.
        if !headers.contains_key(CONTENT_SECURITY_POLICY) {
            headers.insert(
                CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(CONTENT_POLICY),
            );
        }
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        if !headers.contains_key(X_FRAME_OPTIONS) {
            headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        }
        headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        response
    }

    fn asset(req: &Request<Incoming>, path: &str) -> ApiResponse {
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method not allowed",
            )));
        }
        let file = if path == "/" {
            "index.html"
        } else {
            path.trim_start_matches('/')
        };
        let Some(asset) = assets::find(file) else {
            return reply(Err::<(), _>(Refusal::not_found("not found")));
        };

        let etag = HeaderValue::from_str(&asset.etag).ok();
        let unchanged = req
            .headers()
            .get(IF_NONE_MATCH)
            .is_some_and(|presented| Some(presented) == etag.as_ref());
        let mut response = if unchanged {
            let mut response = Response::new(Full::new(Bytes::new()));
            *response.status_mut() = StatusCode::NOT_MODIFIED;
            response
        } else {
            let mut response = Response::new(Full::new(Bytes::from_static(asset.bytes)));
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
            response
        };

        let headers = response.headers_mut();
        headers.insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache"),
        );
        if let Some(etag) = etag {
            headers.insert(ETAG, etag);
        }
        response
    }

    pub(super) fn is_signed_in(&self, req: &Request<Incoming>) -> bool {
        matches!(self.signed(req), Some(Signed::Admin))
    }

    /// Whose live session the request carries, checked against the credentials in force.
    pub(super) fn signed(&self, req: &Request<Incoming>) -> Option<Signed> {
        let (held, user) = self.sessions.holder(session_token(req)?)?;
        let config = self.context.engine.load();
        match user {
            None => (held == credential(&config.panel)).then_some(Signed::Admin),
            Some(id) => {
                let user = config
                    .panel
                    .users
                    .iter()
                    .find(|user| user.id == id && !user.disabled)?;
                (held == super::auth::user_credential(user))
                    .then(|| Signed::User(TokenGrant::for_user(user)))
            }
        }
    }

    async fn api(&self, req: Request<Incoming>, peer: SocketAddr, route: &str) -> ApiResponse {
        let method = req.method().clone();
        let mutating = !matches!(method, Method::GET | Method::HEAD);
        // A browser never attaches a bearer token on its own, so forgery is no concern for one.
        let grant = match super::tokens::presented(&req) {
            Some(token) => {
                let now = super::tokens::unix_now();
                match super::tokens::verify(&self.context.engine.load().panel, token, now) {
                    Some(grant) => Some(grant),
                    None => {
                        return reply(Err::<(), _>(Refusal::new(
                            StatusCode::UNAUTHORIZED,
                            "the API token is unknown, revoked or expired",
                        )));
                    }
                }
            }
            None => match self.signed(&req) {
                Some(Signed::User(grant)) => Some(grant),
                _ => None,
            },
        };
        // A user's grant comes from a browser cookie, which a forged request carries too.
        let from_browser = grant.as_ref().is_none_or(|grant| grant.user().is_some());
        if mutating && from_browser && !is_same_origin(&req) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::FORBIDDEN,
                "cross-site request refused",
            )));
        }

        let segments: Vec<String> = route.split('/').map(segment).collect();
        let parts: Vec<&str> = segments.iter().map(String::as_str).collect();

        let actor = Some(peer.ip().to_canonical());
        if let Some(grant) = &grant {
            if !grant.admits(peer.ip()) {
                return reply(Err::<(), _>(Refusal::new(
                    StatusCode::FORBIDDEN,
                    "this API token is not accepted from your address",
                )));
            }
            if let Some(refused) = super::tokens::refusal(grant, &method, &parts, req.uri()) {
                return reply(Err::<(), _>(refused));
            }
            if grant.user().is_none() {
                self.token_use.record(grant.id());
            }
        }
        let token_name = grant.as_ref().map(TokenGrant::label);
        // One boxed call site: the route future is large, and each inline copy of it costs a
        // debug build its full size in stack.
        let handled = async {
            if grant.is_none() {
                match (&method, parts.as_slice()) {
                    (&Method::POST, ["login"]) => return self.login(req, peer).await,
                    (&Method::POST, ["login", "passkey", "options"]) => {
                        return reply(self.passkey_sign_in_options(&req, peer));
                    }
                    (&Method::POST, ["login", "passkey"]) => {
                        return self.login_with_passkey(req, peer).await;
                    }
                    (&Method::GET, ["session"]) => return reply(Ok(self.session(&req))),
                    _ if !self.is_signed_in(&req) => {
                        return reply(Err::<(), _>(Refusal::new(
                            StatusCode::UNAUTHORIZED,
                            "sign in first",
                        )));
                    }
                    _ => {}
                }
            }
            Box::pin(self.signed_in_route(&method, &parts, req, peer, grant.as_ref())).await
        };
        let mut response = ACTOR.scope(actor, TOKEN.scope(token_name, handled)).await;
        response.headers_mut().insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        response
    }

    async fn signed_in_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        peer: SocketAddr,
        grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["token"]) => reply(self.token_self(grant)),
            (&Method::GET, ["session"]) => reply(Ok(self.session(&req))),
            (_, ["account", "users", ..]) => Box::pin(self.users_route(method, parts, req)).await,
            (_, ["logout" | "password" | "account", ..]) => {
                Box::pin(self.account_route(method, parts, req, peer, grant)).await
            }
            (
                _,
                ["signatures", ..]
                | ["rules", "test" | "tests" | "sample", ..]
                | ["domains", _, "api", ..]
                | ["cluster", "sync" | "preview", ..],
            )
            | (_, ["xdp", "captures" | "firewall" | "protocols", ..]) => {
                Box::pin(self.capability_route(method, parts, req, peer, grant)).await
            }
            (_, ["cluster", ..]) => {
                Box::pin(self.cluster_route(method, parts, req, peer, grant)).await
            }
            (_, ["domains" | "upstreams", ..]) => {
                Box::pin(self.domains_route(method, parts, req, peer, grant)).await
            }
            (_, ["certificates" | "tls", ..]) => {
                Box::pin(self.certificates_route(method, parts, req, peer, grant)).await
            }
            (_, ["under-attack", ..]) => {
                Box::pin(self.under_attack_route(method, parts, req, peer, grant)).await
            }
            (_, ["defense", ..]) => Box::pin(self.defense_route(method, parts, req)).await,
            (_, ["streams", ..]) => Box::pin(self.streams_route(method, parts, req)).await,
            (_, ["xdp", ..]) => Box::pin(self.xdp_route(method, parts, req, peer, grant)).await,
            (_, ["feeds" | "countries" | "asns", ..]) => {
                Box::pin(self.feeds_route(method, parts, req, peer, grant)).await
            }
            (_, ["threats", ..]) => {
                Box::pin(self.threats_route(method, parts, req, peer, grant)).await
            }
            (_, ["agents", ..]) => {
                Box::pin(self.agents_route(method, parts, req, peer, grant)).await
            }
            (_, ["ipsets", ..]) => {
                Box::pin(self.ipsets_route(method, parts, req, peer, grant)).await
            }
            (_, ["bans" | "presets", ..]) => {
                Box::pin(self.bans_route(method, parts, req, peer, grant)).await
            }
            (_, ["metrics", "guide"] | ["overview" | "logs" | "analytics" | "traffic", ..]) => {
                Box::pin(self.stats_route(method, parts, req, peer, grant)).await
            }
            (_, ["reports", ..]) => {
                Box::pin(self.reports_route(method, parts, req, peer, grant)).await
            }
            (_, ["settings", ..]) => {
                Box::pin(self.settings_route(method, parts, req, peer, grant)).await
            }
            (_, ["edge", ..]) => Box::pin(self.edge_route(method, parts, req, peer, grant)).await,
            (_, ["activity", ..]) => {
                Box::pin(self.activity_route(method, parts, req, peer, grant)).await
            }
            (_, ["backup", ..]) => {
                Box::pin(self.backup_route(method, parts, req, peer, grant)).await
            }
            (_, ["templates", ..]) => {
                Box::pin(self.templates_route(method, parts, req, peer, grant)).await
            }
            (_, ["notifications", ..]) => {
                Box::pin(self.notifications_route(method, parts, req, peer, grant)).await
            }
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    pub(super) async fn edit_config(
        &self,
        change: impl FnOnce(&mut DitchConfig) -> Result<(), Refusal>,
    ) -> Result<Arc<DitchConfig>, Refusal> {
        self.edit_config_noted(None, change).await
    }

    /// `note` replaces the summary the activity log would derive from the diff.
    pub(super) async fn edit_config_noted(
        &self,
        note: Option<String>,
        change: impl FnOnce(&mut DitchConfig) -> Result<(), Refusal>,
    ) -> Result<Arc<DitchConfig>, Refusal> {
        let _serialized = self.config_edits.lock().await;
        let edit = self.context.engine.edit().await;

        let before = edit.current();
        // Boxed, as a copy of it in every future up to the router would overflow the stack.
        let mut next = Box::new((*before).clone());
        change(&mut next)?;
        let held = Arc::clone(&before);
        let next = tokio::task::spawn_blocking(move || {
            crate::config_check::check_added_path_rules(&held, &next)?;
            validate_config(&next).map(|()| next)
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::unprocessable)?;
        self.check_managed(&before, &next).await?;

        let applied = edit.save(*next).await.map_err(Refusal::internal)?;
        drop(edit);
        self.activity.record_config(&before, &applied, note);
        if let Some(local) = &self.context.local {
            local.refresh.refresh(Arc::clone(&applied)).await;
        }
        Ok(applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_names_follow_the_loader() {
        assert_eq!(set_name(FileKind::Geoip, "pl.cidr"), "PL");
        assert_eq!(set_name(FileKind::Malicious, "Spamhaus.CIDR"), "Spamhaus");
    }

    #[test]
    fn xdp_lists_never_hold_a_set_twice() {
        let mut list = vec!["PL".to_string()];

        set_xdp(&mut list, "PL", true);
        assert_eq!(list, ["PL"]);

        set_xdp(&mut list, "PL", false);
        assert!(list.is_empty());
    }

    #[test]
    fn wildcards_get_a_file_name_that_is_safe() {
        assert_eq!(
            certificate_file_stem("*.Example.com"),
            "_wildcard_.example.com"
        );
        assert_ne!(
            certificate_file_stem("*.example.com"),
            certificate_file_stem("wildcard.example.com")
        );
    }

    #[test]
    fn blank_filters_count_as_absent() {
        assert_eq!(non_empty(Some("  ".to_string())), None);
        assert_eq!(non_empty(Some(" a ".to_string())).as_deref(), Some("a"));
    }

    #[test]
    fn query_values_are_decoded() {
        let uri: Uri = "/x?path=%2Fadmin+panel&other=1".parse().expect("uri");

        assert_eq!(query_param(&uri, "path").as_deref(), Some("/admin panel"));
        assert_eq!(query_param(&uri, "missing"), None);
    }
}
