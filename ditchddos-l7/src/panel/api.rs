use super::activity::{ACTOR, ActivityKind, TOKEN};
use super::auth::{
    MIN_PASSWORD_CHARS, SESSION_COOKIE, credential, hash_password, same_text, verify_password,
};
use super::stats::{LogFilter, MAX_LOG_ROWS, StatsError};
use super::tokens::TokenGrant;
use super::{INITIAL_PASSWORD_FILE, Panel, assets};
use crate::cluster::files::atomic_write_private;
use crate::cluster::{FileKind, NodeReply, NodeStatus, sha256_hex};
use crate::config::{
    DitchConfig, DomainConfig, DomainMode, TelemetryMode, TlsCertConfig, normalize_domain,
};
use crate::config_check::validate_config;
use crate::ipset::{IpSetCategory, parse_cidr_entry};
use crate::proxy::validate_upstream;
use crate::server::admin::{ApiResponse, Refusal, json_response, read_body, reply};
use crate::tls::{
    RenewalStatus, is_valid_dns_domain_or_wildcard, load_certified_key_from_pem_bytes,
};
use crate::waf::BanPreset;
use crate::xdp::BanList;
use bytes::Bytes;
use http::header::{
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, ETAG, HOST, HeaderValue, IF_NONE_MATCH, ORIGIN,
    REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::Full;
use hyper::body::Incoming;
use percent_encoding::percent_decode_str;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_CERT_BYTES: usize = 256 * 1024;
const REQUEST_HEADER: &str = "x-ditch-panel";
const MAX_RETENTION_HOURS: u32 = 10 * 365 * 24;
const DEFAULT_LOG_ROWS: i64 = 100;
const DEFAULT_BAN_ROWS: usize = 1000;

/// No inline scripts or styles at all: logs show strings chosen by attackers, so this is the second
/// line of defence behind never building HTML from them.
pub(crate) const CONTENT_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-src 'self'; base-uri 'none'; \
     form-action 'self'; frame-ancestors 'none'";

/// A sandbox without scripts: a custom page is the administrator's HTML, shown inside the panel.
const PREVIEW_POLICY: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'; \
     img-src data:; font-src data:; frame-ancestors 'self'";

#[derive(Debug, Deserialize)]
struct Login {
    #[serde(default)]
    username: String,
    password: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    passkey: Option<super::passkeys::AssertionResponse>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordBody {
    password: String,
}

fn user_agent_of(req: &Request<Incoming>) -> String {
    req.headers()
        .get(http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

fn host_of(req: &Request<Incoming>) -> Option<String> {
    request_host(req).map(str::to_owned)
}

/// HTTP/2 and HTTP/3 carry the host as `:authority`, which hyper keeps in the URI, not in `Host`.
fn request_host<B>(req: &Request<B>) -> Option<&str> {
    req.headers()
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .or_else(|| req.uri().authority().map(http::uri::Authority::as_str))
}

#[derive(Debug, Deserialize)]
struct PasswordChange {
    current: String,
    new: String,
    /// Someone who had the old password may have registered a passkey, which signs in without it.
    #[serde(default)]
    end_passkeys: bool,
    #[serde(default)]
    end_tokens: bool,
}

#[derive(Debug, Serialize)]
struct DomainView {
    domain: DomainConfig,
    revision: String,
    turnstile_secret_set: bool,
    cache_stats: Vec<crate::metrics::CacheRuleStats>,
    lfi_counts: serde_json::Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiKeyRequest {
    name: String,
}

#[derive(Debug, Deserialize)]
struct DomainUpdate {
    domain: DomainConfig,
    revision: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CertificateUpload {
    certificate_pem: String,
    private_key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PagesSettings {
    language: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct TelemetrySettings {
    mode: TelemetryMode,
    overall_retention_hours: u32,
    full_retention_hours: u32,
    /// Write-only: it can hold a password, so reads report `database_configured` instead.
    #[serde(default, skip_serializing)]
    postgres_url: Option<String>,
    #[serde(default)]
    database_configured: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct XdpPresets {
    preset_ditchddos: bool,
    preset_ratelimit: bool,
    preset_geoblock: bool,
    preset_malicious: bool,
    preset_anti_amp: bool,
    preset_tls_anomaly: bool,
    preset_quic_anomaly: bool,
    preset_synflood: bool,
    preset_icmp: bool,
    preset_fragment: bool,
    preset_l4_anomaly: bool,
    preset_byte_rate: bool,
    #[serde(default = "default_true")]
    preset_asn: bool,
    /// Left as is when absent, so older clients keep working.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    internal_interfaces: Option<Vec<String>>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
struct IpSetView {
    category: FileKind,
    name: String,
    file: String,
    ipv4_prefixes: usize,
    ipv6_prefixes: usize,
    invalid_lines: usize,
    xdp: Option<bool>,
    /// An ASN set loaded as L3 `pass`.
    #[serde(skip_serializing_if = "Option::is_none")]
    xdp_pass: Option<bool>,
    /// Whether the preset that blocks this kind of set at L3 is on.
    preset_enabled: Option<bool>,
    /// The feed that writes this file, which refuses uploads and deletes while it does.
    feed: Option<String>,
    /// `false` while L7 leaves the set to XDP.
    in_l7: bool,
    /// What the last change of a feed-written set did.
    feed_state: Option<FeedFigures>,
}

#[derive(Debug, Serialize)]
struct FeedFigures {
    entries: u64,
    removed: crate::feeds::Removed,
    last_change: Option<u64>,
    last_change_entries: i64,
    last_success: Option<u64>,
    xdp_only: bool,
}

#[derive(Debug, Deserialize)]
struct XdpSync {
    #[serde(default)]
    enabled: bool,
    /// The L3 `pass` list instead of the drop preset.
    #[serde(default)]
    pass: bool,
    /// `pass`, `drop` or `continue`, which takes the place of `enabled` and `pass`.
    #[serde(default)]
    action: Option<String>,
}

#[derive(Debug, Serialize)]
struct NodeBans {
    node: String,
    list: Option<BanList>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct NodeCertificates {
    node: String,
    certificates: Option<Vec<RenewalStatus>>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct NodeRenewal {
    node: String,
    status: Option<RenewalStatus>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct NodeOutcome {
    node: String,
    error: Option<String>,
}

fn split<T>(result: Result<T, String>) -> (Option<T>, Option<String>) {
    match result {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error)),
    }
}

fn outcomes<T>(replies: Vec<NodeReply<T>>) -> Vec<NodeOutcome> {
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

fn hours_param(uri: &Uri) -> u32 {
    query_param(uri, "hours")
        .and_then(|hours| hours.parse::<u32>().ok())
        .unwrap_or(24)
        .clamp(1, 24 * 90)
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn session_token(req: &Request<Incoming>) -> Option<&str> {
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

fn domain_revision(domain: &DomainConfig) -> Result<String, Refusal> {
    let canonical = serde_json::to_value(domain).map_err(Refusal::internal)?;
    let bytes = serde_json::to_vec(&canonical).map_err(Refusal::internal)?;
    Ok(sha256_hex(&bytes))
}

/// `counters` add up every node; without a report from any, this process's own.
fn domain_view(
    domain: &DomainConfig,
    counters: Option<crate::notify::DomainCounters>,
) -> Result<DomainView, Refusal> {
    let mut redacted = domain.clone();
    redacted.challenge.turnstile_secret_key = None;
    if let Some(crate::config::ApiAuth::Jwt { hs256_secret, .. }) = &mut redacted.waf.api.auth {
        *hs256_secret = None;
    }
    let counters = counters.unwrap_or_else(|| crate::notify::DomainCounters::local(&domain.domain));
    Ok(DomainView {
        revision: domain_revision(domain)?,
        turnstile_secret_set: domain.challenge.turnstile_secret_key.is_some(),
        domain: redacted,
        cache_stats: counters.cache,
        lfi_counts: json!(counters.lfi),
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

fn check_domain(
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

fn certificate_file_stem(domain: &str) -> String {
    // `_` is never part of a valid DNS label, so no other domain can share this stem; ACME files
    // use the same marker.
    normalize_domain(domain).replace("*.", "_wildcard_.")
}

fn category_kind(category: IpSetCategory) -> FileKind {
    match category {
        IpSetCategory::GeoIp => FileKind::Geoip,
        IpSetCategory::Malicious => FileKind::Malicious,
        IpSetCategory::Uptime => FileKind::Uptime,
        IpSetCategory::Proxies => FileKind::Proxies,
        IpSetCategory::Asn => FileKind::Asn,
        IpSetCategory::Bots => FileKind::Bots,
    }
}

fn parse_ipset_kind(raw: &str) -> Result<FileKind, Refusal> {
    match FileKind::parse(raw) {
        Some(kind)
            if !matches!(
                kind,
                FileKind::Template
                    | FileKind::Bans
                    | FileKind::UnderAttack
                    | FileKind::Certificate
                    | FileKind::Agents
            ) =>
        {
            Ok(kind)
        }
        _ => Err(Refusal::not_found("unknown IP set category")),
    }
}

fn xdp_pass_list(config: &mut DitchConfig, kind: FileKind) -> Option<&mut Vec<String>> {
    match kind {
        FileKind::Geoip => Some(&mut config.xdp.xdp_geoblock_pass_sets),
        FileKind::Malicious => Some(&mut config.xdp.xdp_malicious_pass_sets),
        FileKind::Asn => Some(&mut config.xdp.xdp_asn_pass_sets),
        _ => None,
    }
}

fn xdp_list(config: &mut DitchConfig, kind: FileKind) -> Option<&mut Vec<String>> {
    match kind {
        FileKind::Geoip => Some(&mut config.xdp.xdp_geoblock_sets),
        FileKind::Malicious => Some(&mut config.xdp.xdp_malicious_sets),
        FileKind::Asn => Some(&mut config.xdp.xdp_asn_sets),
        FileKind::Uptime
        | FileKind::Proxies
        | FileKind::Bots
        | FileKind::Template
        | FileKind::Bans
        | FileKind::UnderAttack
        | FileKind::Certificate
        | FileKind::AcmeCertificate
        | FileKind::Agents => None,
    }
}

/// Matches how the loader names sets, which is what the XDP lists hold.
fn set_name(kind: FileKind, file: &str) -> String {
    let stem = crate::ipset::strip_cidr_suffix(file);
    match kind {
        FileKind::Geoip => stem.to_ascii_uppercase(),
        FileKind::Asn => crate::ipset::asn_set_name(stem).unwrap_or_else(|| stem.to_owned()),
        _ => stem.to_owned(),
    }
}

/// ASN lists may spell a group `group:<name>`, so they compare by set name.
fn listed(list: &[String], name: &str) -> bool {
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

/// ASN files are stored as `AS<n>.cidr`; `as64500.cidr` or `64500.cidr` names the same set.
fn canonical_set_file<'a>(category: &str, file: &'a str) -> std::borrow::Cow<'a, str> {
    match crate::ipset::asn_set_name(file).filter(|_| category == "asn") {
        Some(set) if file.to_ascii_lowercase().ends_with(".cidr") => {
            std::borrow::Cow::Owned(format!("{set}.cidr"))
        }
        _ => std::borrow::Cow::Borrowed(file),
    }
}

/// A domain's address-checked uptime monitor makes every Uptime set pass XDP for the whole node,
/// so switching that on takes the XDP area, not only the domain.
fn may_trust_monitors(grant: Option<&TokenGrant>) -> bool {
    grant.is_none_or(|grant| {
        grant
            .token
            .allows(crate::config::ApiArea::Xdp, crate::config::ApiAccess::Write)
    })
}

fn refuse_new_monitor_trust(
    before: bool,
    config: &DitchConfig,
    may_trust: bool,
) -> Result<(), Refusal> {
    if before || may_trust || !crate::xdp::monitors_pass_by_address(config) {
        return Ok(());
    }
    Err(Refusal::new(
        StatusCode::FORBIDDEN,
        "an uptime monitor checked by address lets the Uptime sets pass XDP on the whole node; \
         that needs the xdp area with write access",
    ))
}

/// A session, or a token with the certificates area: a domain's certificate files are read from
/// the node's disk.
fn may_set_certificate(grant: Option<&TokenGrant>) -> bool {
    grant.is_none_or(|grant| {
        grant.token.allows(
            crate::config::ApiArea::Certificates,
            crate::config::ApiAccess::Write,
        )
    })
}

/// A custom pair the panel sets must be files uploaded to `certs/custom/`, not any path on the
/// node. A pair already stored as it is may stay.
fn check_certificate_files(
    tls: &crate::config::TlsCertConfig,
    current: Option<&crate::config::TlsCertConfig>,
) -> Result<(), Refusal> {
    if current == Some(tls)
        || !matches!(tls, crate::config::TlsCertConfig::Custom { .. })
        || tls.custom_files().is_some()
    {
        return Ok(());
    }
    Err(Refusal::unprocessable(
        "a custom certificate and key are file names in certs/custom/; upload them first",
    ))
}

fn outside_token(grant: Option<&TokenGrant>, domain: &str) -> Result<(), Refusal> {
    match grant {
        Some(grant) if !grant.covers(domain) => Err(Refusal::new(
            StatusCode::FORBIDDEN,
            format!("this token does not cover {domain}"),
        )),
        _ => Ok(()),
    }
}

async fn json_body<T: DeserializeOwned>(req: Request<Incoming>) -> Result<T, Refusal> {
    let bytes = read_body(req.into_body(), MAX_JSON_BYTES).await?;
    serde_json::from_slice(&bytes).map_err(Refusal::bad_request)
}

/// For bodies that are configuration, where a misspelt key would otherwise be dropped unseen.
async fn config_body<T: DeserializeOwned>(req: Request<Incoming>) -> Result<T, Refusal> {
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

const NODE_SECTIONS: [&str; 8] = [
    "listeners",
    "panel",
    "acme",
    "cache",
    "observability",
    "cluster",
    "ipv6",
    "identity",
];

fn download(bytes: Vec<u8>, content_type: &'static str, file: &str) -> ApiResponse {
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

fn with_header(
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

    fn is_signed_in(&self, req: &Request<Incoming>) -> bool {
        let bound = credential(&self.context.engine.load().panel);
        session_token(req).is_some_and(|token| self.sessions.is_valid(token, &bound))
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
            None => None,
        };
        if mutating && grant.is_none() && !is_same_origin(&req) {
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
            self.token_use.record(grant.id());
        }
        let token_name = grant.as_ref().map(|grant| grant.name().to_owned());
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
            (_, ["logout" | "password" | "account", ..]) => {
                Box::pin(self.account_route(method, parts, req, peer)).await
            }
            (
                _,
                ["simulation" | "signatures", ..]
                | ["domains", _, "api", ..]
                | ["cluster", "sync" | "preview", ..],
            )
            | (_, ["xdp", "captures" | "firewall" | "protocols", ..]) => {
                Box::pin(self.capability_route(method, parts, req, peer, grant)).await
            }
            (
                _,
                [
                    "certificates" | "domains" | "tls" | "under-attack" | "upstreams",
                    ..,
                ],
            ) => Box::pin(self.domain_route(method, parts, req, peer, grant)).await,
            (
                _,
                [
                    "agents" | "asns" | "bans" | "countries" | "feeds" | "ipsets" | "presets"
                    | "threats" | "xdp",
                    ..,
                ],
            ) => Box::pin(self.network_route(method, parts, req, peer, grant)).await,
            (
                _,
                ["metrics", "guide"]
                | [
                    "activity" | "analytics" | "backup" | "edge" | "logs" | "notifications"
                    | "overview" | "reports" | "settings" | "templates" | "traffic",
                    ..,
                ],
            ) => Box::pin(self.admin_route(method, parts, req, peer, grant)).await,
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    /// Boxed apart from `signed_in_route` for the same reason as `account_route`.
    async fn domain_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["domains"]) => reply(self.domains(grant)),
            (&Method::GET, ["domains", name]) => reply(self.domain(name)),
            (&Method::POST, ["domains"]) => reply(self.create_domain(req, grant).await),
            (&Method::PUT, ["domains", name]) => reply(self.update_domain(name, req, grant).await),
            (&Method::DELETE, ["domains", name]) => reply(self.delete_domain(name).await),
            (&Method::POST, ["domains", name, "purge"]) => {
                reply(self.purge(name, req.into_body()).await)
            }
            (&Method::GET, ["domains", name, "cache"]) => {
                reply(self.cache_entries(name, req.uri()).await)
            }
            (&Method::GET, ["domains", name, "error-pages", status]) => {
                self.error_page_preview(name, status).await
            }
            (&Method::POST, ["domains", name, "cache", "test"]) => match json_body(req).await {
                Ok(test_req) => reply(self.test_cache_rule(name, &test_req)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["domains", name, "under-attack"]) => match json_body(req).await {
                Ok(switch) => reply(self.switch_under_attack(Some(name), switch).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["under-attack"]) => reply(Ok::<_, Refusal>(self.under_attack_view())),
            (&Method::POST, ["under-attack"]) => match json_body(req).await {
                Ok(switch) => reply(self.switch_under_attack(None, switch).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["under-attack", "settings"]) => match json_body(req).await {
                Ok(settings) => reply(self.save_under_attack_settings(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["domains", name, "certificate"]) => {
                reply(self.upload_certificate(name, req).await)
            }
            (&Method::POST, ["domains", name, "certificate", "renew"]) => {
                reply(self.renew_certificate(name).await)
            }
            (&Method::GET, ["certificates"]) => reply(Ok(self.certificates().await)),
            (&Method::GET, ["domains", name, "certificate"]) => {
                reply(self.domain_certificate(name))
            }

            (&Method::GET, ["upstreams"]) => reply(Ok::<_, Refusal>(self.upstreams().await)),
            (&Method::GET, ["tls"]) => reply(Ok::<_, Refusal>(self.certificate_overview().await)),
            (&Method::PUT, ["domains", name, "tls"]) => match json_body(req).await {
                Ok(update) => reply(self.update_tls_policy(name, update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    /// Boxed apart from `signed_in_route` for the same reason as `account_route`.
    async fn network_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["xdp"]) => reply(self.xdp().await),
            (&Method::PUT, ["xdp", "limits"]) => match json_body(req).await {
                Ok(update) => reply(self.update_limits(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["xdp", "node-limits"]) => match json_body(req).await {
                Ok(update) => reply(self.update_node_limits(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["xdp", "synproxy"]) => match json_body(req).await {
                Ok(synproxy) => reply(self.update_synproxy(synproxy).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["xdp", "quic"]) => match json_body(req).await {
                Ok(quic) => reply(self.update_quic(quic).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["xdp", "trusted"]) => match json_body(req).await {
                Ok(update) => reply(self.update_trusted(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["xdp", "drops"]) => reply(Ok(self.drop_series(hours_param(req.uri())))),

            (&Method::GET, ["feeds"]) => reply(Ok::<_, Refusal>(self.feeds_view().await)),
            (&Method::PUT, ["feeds"]) => match json_body(req).await {
                Ok(save) => reply(self.save_feeds(save).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["feeds", "schedule-preview"]) => match json_body(req).await {
                Ok(preview) => reply(super::feeds::schedule_preview(&preview)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["feeds", name, "update"]) => reply(self.update_feed(name).await),
            (&Method::POST, ["feeds", name, "apply-held"]) => {
                reply(self.apply_held_feed(name).await)
            }
            (&Method::GET, ["feeds", name, "history"]) => {
                reply(self.feed_history(name, req.uri()).await)
            }

            (&Method::GET, ["countries"]) => reply(Ok::<_, Refusal>(self.countries_view().await)),
            (&Method::PUT, ["countries"]) => match json_body(req).await {
                Ok(settings) => reply(self.save_countries(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["countries", "update"]) => {
                let body = match read_body(req.into_body(), MAX_JSON_BYTES).await {
                    Ok(body) => body,
                    Err(refused) => return reply(Err::<(), _>(refused)),
                };
                let update = if body.is_empty() {
                    Ok(super::feeds::CountriesUpdate::default())
                } else {
                    serde_json::from_slice(&body).map_err(Refusal::bad_request)
                };
                match update {
                    Ok(update) => reply(self.update_countries(update).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["countries", "import"]) => {
                let uri = req.uri().clone();
                match read_body(req.into_body(), super::backup::MAX_IMPORT_BYTES).await {
                    Ok(body) => reply(self.import_countries(&uri, body.to_vec()).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["countries", iso, "apply-held"]) => {
                reply(self.apply_held_country(iso).await)
            }
            (&Method::GET, ["countries", iso, "history"]) => reply(self.country_history(iso)),

            (&Method::GET, ["asns"]) => reply(Ok::<_, Refusal>(self.asns_view().await)),
            (&Method::PUT, ["asns"]) => match json_body(req).await {
                Ok(settings) => reply(self.save_asns(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["asns"]) => match json_body(req).await {
                Ok(add) => reply(self.add_asn(add).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["asns", "update"]) => {
                let body = match read_body(req.into_body(), MAX_JSON_BYTES).await {
                    Ok(body) => body,
                    Err(refused) => return reply(Err::<(), _>(refused)),
                };
                let update = if body.is_empty() {
                    Ok(super::feeds::AsnsUpdate::default())
                } else {
                    serde_json::from_slice(&body).map_err(Refusal::bad_request)
                };
                match update {
                    Ok(update) => reply(self.update_asns(update).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::GET, ["asns", "lookup"]) => reply(self.asn_lookup(req.uri()).await),
            (&Method::POST, ["asns", name, "apply-held"]) => reply(self.apply_held_asn(name).await),
            (&Method::GET, ["asns", name, "history"]) => reply(self.asn_history(name)),
            (&Method::GET, ["threats"]) => reply(Ok::<_, Refusal>(self.threats(req.uri()))),
            (&Method::POST, ["threats", "promote"]) => match json_body(req).await {
                Ok(selection) => reply(self.promote_threats(selection).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["threats", "forget"]) => match json_body(req).await {
                Ok(selection) => reply(self.forget_threats(&selection)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["agents"]) => reply(Ok(self.agents_view())),
            (&Method::PUT, ["agents", "sources"]) => match json_body(req).await {
                Ok(settings) => reply(self.save_agent_sources(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["agents", "test"]) => match json_body(req).await {
                Ok(test) => reply(self.test_agent(&test)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["agents", category, file]) => {
                reply(self.upload_agent_set(category, file, req).await)
            }
            (&Method::DELETE, ["agents", category, file]) => {
                reply(self.delete_agent_set(category, file).await)
            }
            (&Method::GET, ["ipsets"]) => reply(Ok(self.ip_sets())),
            (&Method::PUT, ["ipsets", category, file]) => {
                reply(self.upload_ip_set(category, file, req).await)
            }
            (&Method::DELETE, ["ipsets", category, file]) => {
                let file = canonical_set_file(category, file);
                reply(self.delete_ip_set(category, &file).await)
            }
            (&Method::PUT, ["ipsets", category, file, "xdp"]) => {
                let file = canonical_set_file(category, file);
                reply(self.set_ip_set_xdp(category, &file, req).await)
            }

            (&Method::GET, ["bans"]) => reply(Ok(self.bans(req.uri()).await)),
            (&Method::GET, ["bans", "manual"]) => reply(Ok(self.manual_bans())),
            (&Method::POST, ["bans"]) => match json_body(req).await {
                Ok(ban) => reply(self.add_ban(ban, peer.ip().to_canonical()).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            // A subnet's slash may arrive encoded or as a separator.
            (&Method::PATCH, ["bans", target @ ..]) if matches!(target.len(), 1 | 2) => {
                let target = target.join("/");
                match json_body(req).await {
                    Ok(change) => reply(self.change_ban(&target, change).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::DELETE, ["bans", target @ ..]) if matches!(target.len(), 1 | 2) => {
                reply(self.remove_ban(&target.join("/")).await)
            }
            (&Method::DELETE, ["presets", "manual"]) => reply(self.flush_manual().await),
            (&Method::DELETE, ["presets", preset]) => reply(self.flush_preset(preset).await),

            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    /// Boxed apart from `signed_in_route` for the same reason as `account_route`.
    async fn admin_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        peer: SocketAddr,
        grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["metrics", "guide"]) => reply(Ok::<_, Refusal>(self.metrics_guide())),
            (&Method::GET, ["reports"]) => reply(Ok::<_, Refusal>(self.reports())),
            (&Method::PUT, ["reports", "settings"]) => match json_body(req).await {
                Ok(settings) => reply(self.update_report_settings(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["reports", id]) => reply(self.report(id).await),
            (&Method::DELETE, ["reports", id]) => reply(self.delete_report(id)),

            (&Method::GET, ["overview"]) => reply(Ok(self.overview(req.uri()).await)),
            (&Method::GET, ["logs"]) => reply(self.logs(req.uri()).await),
            (&Method::GET, ["analytics"]) => {
                let node_wide = grant.is_none_or(|grant| !grant.is_limited());
                reply(Ok::<_, Refusal>(self.analytics(req.uri(), node_wide).await))
            }
            (&Method::GET, ["traffic", "domains"]) => {
                reply(Ok::<_, Refusal>(self.traffic_by_domain().await))
            }

            (&Method::GET, ["settings"]) => reply(Ok(self.settings())),
            (&Method::PUT, ["settings", "telemetry"]) => {
                reply(self.update_telemetry(req, grant).await)
            }
            (&Method::PUT, ["settings", "xdp"]) => reply(self.update_presets(req).await),

            (&Method::POST, ["edge", "check"]) => match json_body(req).await {
                Ok(check) => reply(Self::check_edge(check)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["settings", "ja4"]) => match json_body(req).await {
                Ok(update) => reply(self.update_ja4(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },

            (&Method::GET, ["settings", "node"]) => reply(Ok::<_, Refusal>(self.node_settings())),
            (&Method::PUT, ["settings", section]) if NODE_SECTIONS.contains(section) => {
                self.update_node_section(section, req, peer).await
            }
            (&Method::POST, ["settings", "cluster", "rotate-key"]) => {
                reply(self.rotate_api_key().await)
            }
            (&Method::GET, ["activity"]) => reply(self.activity_page(req.uri()).await),
            (&Method::GET, ["backup", "config"]) => {
                let redacted = query_param(req.uri(), "redact").as_deref() != Some("false");
                match self.export_config(redacted) {
                    Ok(bytes) => download(bytes, "application/json", "ditchddos-config.json"),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::GET, ["backup", "archive"]) => {
                let flag = |name| query_param(req.uri(), name).as_deref() != Some("false");
                let (redacted, sets, templates) = (flag("redact"), flag("sets"), flag("templates"));
                match self.export_archive(redacted, sets, templates).await {
                    Ok(bytes) => download(bytes, "application/gzip", "ditchddos-backup.tar.gz"),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::GET, ["backup", "points"]) => reply(Ok::<_, Refusal>(self.restore_points())),
            (&Method::POST, ["backup", "points"]) => reply(
                self.create_restore_point(super::restore_points::Origin::Manual)
                    .await
                    .map(|_| self.restore_points()),
            ),
            (&Method::PUT, ["backup", "schedule"]) => match json_body(req).await {
                Ok(schedule) => reply(self.save_backup_schedule(schedule).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["backup", "points", name]) => match self.read_restore_point(name).await
            {
                Ok(bytes) => download(bytes, "application/gzip", "ditchddos-restore-point.tar.gz"),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::DELETE, ["backup", "points", name]) => {
                reply(self.delete_restore_point(name).await)
            }
            (&Method::POST, ["backup", "points", name, action @ ("preview" | "apply")]) => {
                let keep_node = query_param(req.uri(), "keep_node").as_deref() != Some("false");
                match self.read_restore_point(name).await {
                    Ok(body) if *action == "preview" => {
                        reply(self.preview_import(body.into(), keep_node).await)
                    }
                    Ok(body) => reply(self.apply_import(body.into(), keep_node).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["backup", action @ ("preview" | "apply")]) => {
                let keep_node = query_param(req.uri(), "keep_node").as_deref() != Some("false");
                let body = match read_body(req.into_body(), super::backup::MAX_IMPORT_BYTES).await {
                    Ok(body) => body,
                    Err(refused) => return reply(Err::<(), _>(refused)),
                };
                if *action == "preview" {
                    reply(self.preview_import(body, keep_node).await)
                } else {
                    reply(self.apply_import(body, keep_node).await)
                }
            }

            (&Method::PUT, ["settings", "scan"]) => {
                match json_body::<crate::config::ScanProtectionConfig>(req).await {
                    Ok(update) => reply(self.update_scan_protection(update).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::PUT, ["settings", "pages"]) => match json_body::<PagesSettings>(req).await {
                Ok(update) => reply(self.update_pages(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["settings", "threats"]) => match json_body(req).await {
                Ok(update) => reply(self.update_threat_settings(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["templates", name @ ..]) => reply(self.read_template(name).await),
            (&Method::PUT, ["templates", name @ ..]) => reply(self.write_template(name, req).await),

            (&Method::GET, ["notifications"]) => reply(Ok(self.notifications())),
            (&Method::PUT, ["notifications"]) => match json_body(req).await {
                Ok(update) => reply(self.update_notifications(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["notifications", "test"]) => {
                let request = match read_body(req.into_body(), MAX_JSON_BYTES).await {
                    Ok(bytes) if bytes.is_empty() => {
                        Ok(super::notifications::TestRequest::default())
                    }
                    Ok(bytes) => serde_json::from_slice(&bytes).map_err(Refusal::bad_request),
                    Err(refused) => Err(refused),
                };
                match request {
                    Ok(request) => reply(self.test_notifications(request).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }

            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    /// Boxed apart from `signed_in_route` for the same reason as `account_route`.
    async fn capability_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        peer: SocketAddr,
        grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::POST, ["domains", name, "api", "openapi"]) => {
                match json_body::<serde_json::Value>(req).await {
                    Ok(document) => reply(self.import_openapi(name, &document, grant).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["domains", name, "api", "keys"]) => match json_body(req).await {
                Ok(request) => reply(self.create_api_key(name, request, grant).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["simulation"]) => reply(self.simulation_view(req.uri()).await),
            (&Method::POST, ["simulation"]) => match json_body(req).await {
                Ok(start) => reply(self.start_simulation(start).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["simulation", "abort"]) => match json_body(req).await {
                Ok(abort) => reply(self.abort_simulation(abort).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["signatures"]) => reply(Ok::<_, Refusal>(
                crate::waf::signatures::global()
                    .list()
                    .into_iter()
                    .filter(|entry| grant.is_none_or(|grant| grant.covers(&entry.domain)))
                    .collect::<Vec<_>>(),
            )),
            (&Method::POST, ["signatures", domain, id, "enforce"]) => reply(self.signature_change(
                grant,
                domain,
                id,
                crate::waf::signatures::Signatures::enforce,
            )),
            (&Method::DELETE, ["signatures", domain, id]) => reply(self.signature_change(
                grant,
                domain,
                id,
                crate::waf::signatures::Signatures::remove,
            )),
            (&Method::GET, ["cluster", "sync"]) => reply(self.sync_view().await),
            (&Method::POST, ["cluster", "sync", "promote"]) => reply(self.promote(true).await),
            (&Method::POST, ["cluster", "sync", "demote"]) => reply(self.promote(false).await),
            (&Method::POST, ["cluster", "sync", "held"]) => match json_body(req).await {
                Ok(accept) => reply(self.accept_held(accept).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::DELETE, ["cluster", "sync", "held"]) => reply(self.discard_held().await),
            (&Method::GET, ["cluster", "preview"]) => {
                let node = query_param(req.uri(), "node").unwrap_or_default();
                reply(self.sync_preview(&node))
            }
            (&Method::GET, ["xdp", "captures"]) => reply(Ok::<_, Refusal>(self.capture_view())),
            (&Method::POST, ["xdp", "captures"]) => match json_body(req).await {
                Ok(request) => reply(self.start_capture(request)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["xdp", "captures", name]) => match self.capture_file(name).await {
                Ok(bytes) => download(bytes, "application/vnd.tcpdump.pcap", name),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::DELETE, ["xdp", "captures", name]) => reply(self.delete_capture(name)),
            (&Method::GET, ["xdp", "firewall"]) => reply(self.firewall_view().await),
            (&Method::PUT, ["xdp", "firewall"]) => match json_body(req).await {
                Ok(update) => reply(self.update_firewall(update, peer.ip()).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["xdp", "firewall", "confirm"]) => reply(self.confirm_firewall().await),
            (&Method::PUT, ["xdp", "protocols"]) => match json_body(req).await {
                Ok(update) => reply(self.update_protocols(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    /// Boxed apart from `signed_in_route`: a debug build gives one `match` a poll frame holding every
    /// arm's temporaries, and together they overflow the 2 MiB stack of a test thread.
    async fn account_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::POST, ["logout"]) => self.logout(&req),
            (&Method::POST, ["password"]) => reply(self.change_password(req).await),
            (&Method::GET, ["account"]) => reply(Ok(self.account())),
            (&Method::PUT, ["account", "username"]) => match json_body(req).await {
                Ok(change) => reply(self.change_username(change).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["account", "tokens"]) => reply(Ok::<_, Refusal>(self.api_tokens())),
            (&Method::POST, ["account", "tokens"]) => match json_body(req).await {
                Ok(request) => reply(self.create_api_token(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["account", "tokens", id]) => match json_body(req).await {
                Ok(change) => reply(self.change_api_token(id, change).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::DELETE, ["account", "tokens", id]) => reply(self.revoke_api_token(id).await),
            (&Method::PUT, ["account", "appearance"]) => match json_body(req).await {
                Ok(appearance) => reply(self.save_appearance(appearance).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["account", "totp", "setup"]) => match json_body(req).await {
                Ok(request) => reply(self.begin_totp(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["account", "totp", "enable"]) => match json_body(req).await {
                Ok(request) => reply(self.enable_totp(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["account", "totp", "disable"]) => match json_body(req).await {
                Ok(request) => reply(self.disable_totp(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["account", "totp", "recovery-codes"]) => match json_body(req).await {
                Ok(request) => reply(self.regenerate_recovery_codes(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["account", "passkeys", "options"]) => {
                let host = host_of(&req);
                match json_body::<PasswordBody>(req).await {
                    Ok(body) => reply(
                        self.passkey_creation_options(
                            body.password,
                            host.as_deref(),
                            peer.ip().to_canonical(),
                        )
                        .await,
                    ),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["account", "passkeys"]) => {
                let host = host_of(&req);
                match json_body(req).await {
                    Ok(registration) => {
                        reply(self.register_passkey(registration, host.as_deref()).await)
                    }
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["account", "passkeys", id, "remove"]) => {
                let id = (*id).to_owned();
                match json_body::<PasswordBody>(req).await {
                    Ok(body) => reply(self.remove_passkey(&id, body.password).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::GET, ["account", "sessions"]) => {
                let current = session_token(&req).map(str::to_owned);
                reply(Ok::<_, Refusal>(self.account_sessions(current.as_deref())))
            }
            (&Method::DELETE, ["account", "sessions", id]) => reply(self.end_session(id)),
            (&Method::POST, ["account", "sessions", "end-all"]) => {
                reply(Ok::<_, Refusal>(self.end_all_sessions()))
            }
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    async fn update_node_section(
        &self,
        section: &str,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> ApiResponse {
        macro_rules! apply {
            ($method:ident) => {
                match config_body(req).await {
                    Ok(body) => reply(self.$method(body).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            };
        }
        match section {
            "listeners" => apply!(update_listeners),
            "panel" => match config_body(req).await {
                Ok(body) => reply(self.update_panel_settings(body, peer.ip()).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            "acme" => apply!(update_acme),
            "cache" => apply!(update_cache),
            "observability" => apply!(update_observability),
            "ipv6" => apply!(update_ipv6),
            "identity" => apply!(update_identity),
            _ => apply!(update_cluster),
        }
    }

    fn account_sessions(&self, current: Option<&str>) -> serde_json::Value {
        let bound = credential(&self.context.engine.load().panel);
        json!({ "sessions": self.sessions.list(current, &bound) })
    }

    fn end_session(&self, id: &str) -> Result<serde_json::Value, Refusal> {
        if !self.sessions.end_by_id(id) {
            return Err(Refusal::not_found("no such session"));
        }
        self.activity
            .record(ActivityKind::Sessions, "Signed out one session", Vec::new());
        Ok(json!({}))
    }

    fn end_all_sessions(&self) -> serde_json::Value {
        self.sessions.end_all();
        self.activity.record(
            ActivityKind::Sessions,
            "Signed out every session",
            Vec::new(),
        );
        json!({})
    }

    async fn activity_page(&self, uri: &Uri) -> Result<serde_json::Value, Refusal> {
        let before = query_param(uri, "before").and_then(|id| id.parse().ok());
        let limit = query_param(uri, "limit")
            .and_then(|limit| limit.parse().ok())
            .unwrap_or(100);
        let entries = self
            .activity
            .list(before, limit)
            .await
            .map_err(|err| Refusal::new(StatusCode::BAD_GATEWAY, err))?;
        Ok(json!({ "entries": entries }))
    }

    fn session(&self, req: &Request<Incoming>) -> serde_json::Value {
        let config = self.context.engine.load();
        let signed_in = self.is_signed_in(req);
        json!({
            "signed_in": signed_in,
            "node_id": config.node_id,
            "mode": self.context.mode,
            "username": signed_in.then(|| config.panel.admin_username.clone()),
        })
    }

    pub(super) async fn verify(&self, password: String) -> Result<bool, Refusal> {
        let stored = self.context.engine.load().panel.password_hash.clone();
        self.verify_against(&self.step_up_hashing, stored, password)
            .await
    }

    async fn verify_against(
        &self,
        hashing: &tokio::sync::Semaphore,
        stored: Option<String>,
        password: String,
    ) -> Result<bool, Refusal> {
        let Some(stored) = stored else {
            return Ok(false);
        };
        let Ok(_permit) = hashing.try_acquire() else {
            return Err(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many sign-in attempts at once; try again shortly",
            ));
        };
        tokio::task::spawn_blocking(move || verify_password(&stored, &password))
            .await
            .map_err(Refusal::internal)
    }

    async fn login(&self, req: Request<Incoming>, peer: SocketAddr) -> ApiResponse {
        let client = peer.ip().to_canonical();
        let now = Instant::now();
        if self.throttle.is_blocked(client, now) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed attempts; wait a minute and try again",
            )));
        }

        let user_agent = user_agent_of(&req);
        let host = host_of(&req);
        let login: Login = match json_body(req).await {
            Ok(login) => login,
            Err(refusal) => return reply(Err::<(), _>(refusal)),
        };
        // One snapshot for the check and the session, so a credential change while the hash runs
        // leaves this sign-in bound to the credential it proved, which is then refused.
        let proved = self.context.engine.snapshot();
        let bound = credential(&proved.panel);
        // The password is checked whatever the username, so the time taken does not tell them apart.
        let username_matches = same_text(login.username.trim(), &proved.panel.admin_username);
        match self
            .verify_against(
                &self.hashing,
                proved.panel.password_hash.clone(),
                login.password,
            )
            .await
        {
            Ok(true) if username_matches => {}
            Ok(_) => {
                self.throttle.record_failure(client, now);
                self.activity.record(
                    ActivityKind::SignInFailed,
                    "Wrong username or password",
                    Vec::new(),
                );
                return reply(Err::<(), _>(Refusal::new(
                    StatusCode::UNAUTHORIZED,
                    "wrong username or password",
                )));
            }
            Err(refusal) => return reply(Err::<(), _>(refusal)),
        }

        let (totp, passkeys) = {
            let panel = &self.context.engine.load().panel;
            (panel.totp_secret.is_some(), !panel.passkeys.is_empty())
        };
        // The JSON says which second factors there are, so the page offers the right ones.
        let needed = |error: &str| {
            json_response(
                StatusCode::UNAUTHORIZED,
                &json!({
                    "error": error,
                    "totp_required": true,
                    "totp": totp,
                    "passkey": passkeys,
                }),
            )
        };
        if totp || passkeys {
            let passed = match (
                &login.passkey,
                login.code.filter(|code| !code.trim().is_empty()),
            ) {
                (Some(assertion), _) => {
                    match self
                        .check_assertion(assertion, host.as_deref(), false)
                        .await
                    {
                        Ok(()) => true,
                        Err(refusal) if refusal.0 == StatusCode::UNAUTHORIZED => false,
                        Err(refusal) => return reply(Err::<(), _>(refusal)),
                    }
                }
                (None, Some(code)) if totp => match self.second_factor(&code).await {
                    Ok(passed) => passed,
                    Err(refusal) => return reply(Err::<(), _>(refusal)),
                },
                // The password alone proves nothing here; counted so that it cannot repeat freely.
                _ => {
                    self.throttle.record_failure(client, now);
                    return needed(if totp {
                        "enter the code from your authenticator app"
                    } else {
                        "confirm with your passkey"
                    });
                }
            };
            if !passed {
                self.throttle.record_failure(client, now);
                self.activity.record(
                    ActivityKind::SignInFailed,
                    "Wrong second factor",
                    Vec::new(),
                );
                return needed("the second factor was not accepted");
            }
        }

        self.throttle.clear(client);
        let username = &proved.panel.admin_username;
        self.begin_session(
            client,
            &user_agent,
            &bound,
            format!("Signed in as {username}"),
        )
    }

    fn passkey_sign_in_options(
        &self,
        req: &Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<serde_json::Value, Refusal> {
        let client = peer.ip().to_canonical();
        if self.throttle.is_blocked(client, Instant::now()) {
            return Err(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed attempts; wait a minute and try again",
            ));
        }
        self.passkey_request_options(host_of(req).as_deref(), client)
    }

    /// Without the password, so only a passkey that checked a PIN or biometric itself will do.
    async fn login_with_passkey(&self, req: Request<Incoming>, peer: SocketAddr) -> ApiResponse {
        let client = peer.ip().to_canonical();
        let now = Instant::now();
        if self.throttle.is_blocked(client, now) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed attempts; wait a minute and try again",
            )));
        }
        let user_agent = user_agent_of(&req);
        let host = host_of(&req);
        let assertion: super::passkeys::AssertionResponse = match json_body(req).await {
            Ok(assertion) => assertion,
            Err(refusal) => return reply(Err::<(), _>(refusal)),
        };
        let proved = self.context.engine.snapshot();
        let bound = credential(&proved.panel);
        if let Err(refusal) = self
            .check_assertion(&assertion, host.as_deref(), true)
            .await
        {
            if refusal.0 == StatusCode::UNAUTHORIZED {
                self.throttle.record_failure(client, now);
                self.activity.record(
                    ActivityKind::SignInFailed,
                    "Passkey not accepted",
                    Vec::new(),
                );
            }
            return reply(Err::<(), _>(refusal));
        }
        self.throttle.clear(client);
        let username = &proved.panel.admin_username;
        self.begin_session(
            client,
            &user_agent,
            &bound,
            format!("Signed in as {username} with a passkey"),
        )
    }

    /// `bound` is the credential the sign-in proved, read before its checks began.
    fn begin_session(
        &self,
        client: IpAddr,
        user_agent: &str,
        bound: &[u8],
        summary: String,
    ) -> ApiResponse {
        let config = self.context.engine.load();
        if credential(&config.panel) != bound {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::UNAUTHORIZED,
                "the username or password changed while signing in",
            )));
        }
        self.activity
            .record(ActivityKind::SignIn, summary, Vec::new());
        let ttl = Duration::from_secs(config.panel.session_ttl_secs.max(60));
        let Some(token) = self
            .sessions
            .create_for(ttl, bound, Some(client), user_agent)
        else {
            return reply(Err::<(), _>(Refusal::internal("no randomness available")));
        };

        let secure = if self.secure_cookies { "; Secure" } else { "" };
        let cookie = format!(
            "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure}",
            ttl.as_secs()
        );
        match HeaderValue::from_str(&cookie) {
            Ok(cookie) => with_header(
                json_response(StatusCode::OK, &json!({})),
                SET_COOKIE,
                cookie,
            ),
            Err(err) => reply(Err::<(), _>(Refusal::internal(err))),
        }
    }

    fn logout(&self, req: &Request<Incoming>) -> ApiResponse {
        if let Some(token) = session_token(req) {
            self.sessions.end(token);
        }
        self.activity
            .record(ActivityKind::SignOut, "Signed out", Vec::new());
        with_header(
            json_response(StatusCode::OK, &json!({})),
            SET_COOKIE,
            HeaderValue::from_static("ditch_panel=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
        )
    }

    async fn change_password(&self, req: Request<Incoming>) -> Result<serde_json::Value, Refusal> {
        let change: PasswordChange = json_body(req).await?;
        if change.new.chars().count() < MIN_PASSWORD_CHARS {
            return Err(Refusal::unprocessable(format!(
                "use at least {MIN_PASSWORD_CHARS} characters"
            )));
        }
        if !self.verify(change.current).await? {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "the current password is wrong",
            ));
        }

        let (end_passkeys, end_tokens) = (change.end_passkeys, change.end_tokens);
        let hash = tokio::task::spawn_blocking(move || hash_password(&change.new))
            .await
            .map_err(Refusal::internal)?
            .ok_or_else(|| Refusal::internal("no randomness available"))?;
        self.edit_config(move |config| {
            config.panel.password_hash = Some(hash);
            if end_passkeys {
                config.panel.passkeys.clear();
            }
            if end_tokens {
                config.panel.api_tokens.clear();
            }
            Ok(())
        })
        .await?;

        // Anyone holding the old password may hold a session too.
        self.sessions.end_all();
        let _ = std::fs::remove_file(self.context.layout.base_dir().join(INITIAL_PASSWORD_FILE));
        Ok(json!({}))
    }

    async fn import_openapi(
        &self,
        name: &str,
        document: &serde_json::Value,
        grant: Option<&TokenGrant>,
    ) -> Result<serde_json::Value, Refusal> {
        if grant.is_some_and(|grant| !grant.covers(name)) {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "this token does not cover the domain",
            ));
        }
        let bytes = serde_json::to_vec(document).map_err(Refusal::internal)?;
        let endpoints = crate::apiguard::openapi::import(&bytes).map_err(Refusal::unprocessable)?;
        let count = endpoints.len();
        let name = name.to_owned();
        self.edit_config_noted(
            Some(format!("Imported {count} API operations for {name}")),
            move |config| {
                let index = find_domain_index(config, &name)?;
                config.domains[index].waf.api.endpoints = endpoints;
                Ok(())
            },
        )
        .await?;
        Ok(json!({ "endpoints": count }))
    }

    /// Makes a key, stores only its digest, and shows it this once.
    async fn create_api_key(
        &self,
        name: &str,
        request: ApiKeyRequest,
        grant: Option<&TokenGrant>,
    ) -> Result<serde_json::Value, Refusal> {
        if grant.is_some_and(|grant| !grant.covers(name)) {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "this token does not cover the domain",
            ));
        }
        let label = request.name.trim().to_owned();
        if label.is_empty() || label.len() > 64 {
            return Err(Refusal::unprocessable(
                "a key needs a name of 1 to 64 characters",
            ));
        }
        let mut raw = [0u8; 32];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw)
            .map_err(|_| Refusal::internal("no randomness"))?;
        let key = format!(
            "dk_{}",
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, raw)
        );
        let entry = crate::config::ApiKeyEntry {
            name: label.clone(),
            sha256: crate::cluster::sha256_hex(key.as_bytes()),
        };
        let domain = name.to_owned();
        self.edit_config_noted(
            Some(format!("Created API key {label} for {domain}")),
            move |config| {
                let index = find_domain_index(config, &domain)?;
                let auth = &mut config.domains[index].waf.api.auth;
                match auth {
                    Some(crate::config::ApiAuth::ApiKey { keys, .. }) => {
                        keys.retain(|existing| existing.name != entry.name);
                        keys.push(entry);
                    }
                    _ => {
                        *auth = Some(crate::config::ApiAuth::ApiKey {
                            header: "x-api-key".to_string(),
                            keys: vec![entry],
                        });
                    }
                }
                Ok(())
            },
        )
        .await?;
        Ok(json!({ "name": label, "key": key }))
    }

    fn signature_change(
        &self,
        grant: Option<&TokenGrant>,
        domain: &str,
        id: &str,
        change: fn(&crate::waf::signatures::Signatures, &str, &str) -> bool,
    ) -> Result<serde_json::Value, Refusal> {
        if grant.is_some_and(|grant| !grant.covers(domain)) {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "this token does not cover the domain",
            ));
        }
        if !change(crate::waf::signatures::global(), domain, id) {
            return Err(Refusal::not_found("no such signature"));
        }
        self.activity.record(
            super::activity::ActivityKind::Config,
            format!("Changed attack signature {id} of {domain}"),
            Vec::new(),
        );
        Ok(serde_json::json!({ "domain": domain, "id": id }))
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

        let before = self.context.engine.snapshot();
        let mut next = (*before).clone();
        change(&mut next)?;
        validate_config(&next).map_err(Refusal::unprocessable)?;
        self.check_managed(&before, &next)?;
        self.activity.record_config(&before, &next, note);

        let applied = self
            .context
            .engine
            .save(next)
            .await
            .map_err(Refusal::internal)?;
        if let Some(local) = &self.context.local {
            local.refresh.refresh(Arc::clone(&applied)).await;
        }
        Ok(applied)
    }

    fn domains(&self, grant: Option<&TokenGrant>) -> Result<Vec<DomainView>, Refusal> {
        self.context
            .engine
            .load()
            .domains
            .iter()
            .filter(|domain| grant.is_none_or(|grant| grant.covers(&domain.domain)))
            .map(|domain| domain_view(domain, self.notifier.domain_counters(&domain.domain)))
            .collect()
    }

    fn domain(&self, name: &str) -> Result<DomainView, Refusal> {
        let config = self.context.engine.load();
        let domain = &config.domains[find_domain_index(&config, name)?];
        domain_view(domain, self.notifier.domain_counters(&domain.domain))
    }

    async fn create_domain(
        &self,
        req: Request<Incoming>,
        grant: Option<&TokenGrant>,
    ) -> Result<DomainView, Refusal> {
        let update: DomainUpdate = config_body(req).await?;
        let mut domain = update.domain;
        domain.domain = normalize_domain(&domain.domain).into_owned();
        outside_token(grant, &domain.domain)?;
        domain.challenge.turnstile_secret_key = domain
            .challenge
            .turnstile_secret_key
            .filter(|key| !key.is_empty());

        if !may_set_certificate(grant) {
            domain.tls = crate::config::TlsCertConfig::default();
        }
        check_certificate_files(&domain.tls, None)?;
        let may_trust = may_trust_monitors(grant);

        let created = domain.clone();
        self.edit_config(move |config| {
            check_domain(&domain, config, None)?;
            let trusted_before = crate::xdp::monitors_pass_by_address(config);
            config.domains.push(domain);
            refuse_new_monitor_trust(trusted_before, config, may_trust)?;
            Ok(())
        })
        .await?;
        domain_view(&created, None)
    }

    async fn update_domain(
        &self,
        name: &str,
        req: Request<Incoming>,
        grant: Option<&TokenGrant>,
    ) -> Result<DomainView, Refusal> {
        let update: DomainUpdate = config_body(req).await?;
        let mut replacement = update.domain;
        replacement.domain = normalize_domain(&replacement.domain).into_owned();
        outside_token(grant, &replacement.domain)?;

        let may_set_certificate = may_set_certificate(grant);
        let may_trust = may_trust_monitors(grant);
        let mut stored = None;
        let result = &mut stored;
        self.edit_config(move |config| {
            let index = find_domain_index(config, name)?;
            let current = &config.domains[index];
            if !may_set_certificate {
                replacement.tls = current.tls.clone();
            }
            check_certificate_files(&replacement.tls, Some(&current.tls))?;
            if let Some(revision) = &update.revision
                && *revision != domain_revision(current)?
            {
                return Err(Refusal::new(
                    StatusCode::CONFLICT,
                    "someone else changed this domain; reload it and try again",
                ));
            }

            // The secret never leaves the server, so a form cannot send it back.
            replacement.challenge.turnstile_secret_key =
                match replacement.challenge.turnstile_secret_key.take() {
                    None => current.challenge.turnstile_secret_key.clone(),
                    Some(key) if key.is_empty() => None,
                    some => some,
                };

            if let (
                Some(crate::config::ApiAuth::Jwt { hs256_secret, .. }),
                Some(crate::config::ApiAuth::Jwt {
                    hs256_secret: stored,
                    ..
                }),
            ) = (&mut replacement.waf.api.auth, &current.waf.api.auth)
            {
                match hs256_secret.as_deref() {
                    None => hs256_secret.clone_from(stored),
                    Some("") => *hs256_secret = None,
                    Some(_) => {}
                }
            }

            check_domain(&replacement, config, Some(index))?;
            let trusted_before = crate::xdp::monitors_pass_by_address(config);
            config.domains[index] = replacement.clone();
            refuse_new_monitor_trust(trusted_before, config, may_trust)?;
            *result = Some(replacement);
            Ok(())
        })
        .await?;

        let stored = stored.ok_or_else(|| Refusal::internal("domain was not stored"))?;
        let counters = self.notifier.domain_counters(&stored.domain);
        domain_view(&stored, counters)
    }

    async fn delete_domain(&self, name: &str) -> Result<serde_json::Value, Refusal> {
        self.edit_config(|config| {
            let index = find_domain_index(config, name)?;
            config.domains.remove(index);
            Ok(())
        })
        .await?;
        Ok(json!({}))
    }

    async fn purge(&self, name: &str, body: Incoming) -> Result<Vec<NodeOutcome>, Refusal> {
        let bytes = read_body(body, MAX_JSON_BYTES).await?;
        let target: crate::optimization::PurgeRequest = if bytes.is_empty() {
            crate::optimization::PurgeRequest::default()
        } else {
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?
        };

        let config = self.context.engine.snapshot();
        let domain = &config.domains[find_domain_index(&config, name)?].domain;

        if let Some(local) = &self.context.local {
            local.cache.purge_off_reactor(domain, &target).await;
        }
        Ok(outcomes(
            self.context
                .manager
                .purge_cache_matching(domain, &target)
                .await,
        ))
    }

    /// This node first, then every worker, each with what it holds for the domain.
    async fn cache_entries(&self, name: &str, uri: &Uri) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.snapshot();
        let domain = config.domains[find_domain_index(&config, name)?]
            .domain
            .clone();
        let search = query_param(uri, "search").unwrap_or_default();
        let mut nodes = Vec::new();
        if let Some(local) = &self.context.local {
            nodes.push(json!({
                "node": config.node_id,
                "listing": local
                    .cache
                    .entries_off_reactor(&domain, &search, crate::optimization::MAX_CACHE_LISTING)
                    .await,
            }));
        }
        for reply in self.context.manager.cache_entries(&domain, &search).await {
            nodes.push(match reply.result {
                Ok(listing) => json!({ "node": reply.url, "listing": listing }),
                Err(error) => json!({ "node": reply.url, "error": error }),
            });
        }
        Ok(json!({ "domain": domain, "nodes": nodes }))
    }

    async fn error_page_preview(&self, name: &str, status: &str) -> ApiResponse {
        let page = async {
            let status = status
                .parse::<u16>()
                .ok()
                .and_then(|code| StatusCode::from_u16(code).ok())
                .filter(|status| status.is_client_error() || status.is_server_error())
                .ok_or_else(|| Refusal::not_found("no error page for that status"))?;
            let config = self.context.engine.snapshot();
            let domain = &config.domains[find_domain_index(&config, name)?];
            let html = match &domain.error_pages {
                crate::config::ErrorPageConfig::EmptyBody => String::new(),
                crate::config::ErrorPageConfig::DefaultTemplate { show_client_ip } => {
                    crate::error_pages::preview(None, *show_client_ip, status)
                }
                crate::config::ErrorPageConfig::CustomHtml { templates } => {
                    let source = match templates.get(&status.as_u16()) {
                        Some(path) => {
                            let path = path.to_string_lossy().into_owned();
                            self.on_files(move |files| files.read(FileKind::Template, &path))
                                .await
                                .ok()
                                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                        }
                        None => None,
                    };
                    crate::error_pages::preview(source.as_deref(), false, status)
                }
            };
            Ok::<_, Refusal>(html)
        };
        match page.await {
            Ok(html) => {
                let mut response = Response::new(Full::new(Bytes::from(html)));
                let headers = response.headers_mut();
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                headers.insert(
                    CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static(PREVIEW_POLICY),
                );
                headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
                response
            }
            Err(refused) => reply(Err::<(), _>(refused)),
        }
    }

    fn test_cache_rule(
        &self,
        name: &str,
        test_req: &crate::optimization::CacheTestRequest,
    ) -> Result<crate::optimization::CacheTestResult, Refusal> {
        let config = self.context.engine.snapshot();
        let domain = &config.domains[find_domain_index(&config, name)?];
        Ok(crate::optimization::evaluate_request_for_test(
            domain, test_req,
        ))
    }

    fn local_acme(&self) -> Option<&Arc<crate::tls::AcmeManager>> {
        self.context.local.as_ref()?.refresh.acme.as_ref()
    }

    /// This node first, where it orders certificates, then every worker.
    async fn certificates(&self) -> Vec<NodeCertificates> {
        let local = self.local_acme().map(|acme| NodeCertificates {
            node: self.context.engine.load().node_id.clone(),
            certificates: Some(acme.renewal_statuses()),
            error: None,
        });
        let workers = self.context.manager.certificates().await;
        local
            .into_iter()
            .chain(workers.into_iter().map(|reply| {
                let (certificates, error) = split(reply.result);
                NodeCertificates {
                    node: reply.url,
                    certificates,
                    error,
                }
            }))
            .collect()
    }

    async fn renew_certificate(&self, name: &str) -> Result<Vec<NodeRenewal>, Refusal> {
        let config = self.context.engine.snapshot();
        let configured = &config.domains[find_domain_index(&config, name)?];
        if config.acme.policy_for(&configured.tls).is_none() {
            return Err(Refusal::unprocessable(format!(
                "{} uses a custom certificate",
                configured.domain
            )));
        }
        let domain = normalize_domain(&configured.domain).into_owned();

        let local = async {
            match self.local_acme() {
                Some(acme) => Some(acme.renew_now(&domain).await),
                None => None,
            }
        };
        let (local, workers) = tokio::join!(local, self.context.manager.renew_certificate(&domain));
        let local = local.map(|renewed| {
            let (status, error) = split(renewed.map_err(|err| err.to_string()));
            NodeRenewal {
                node: config.node_id.clone(),
                status,
                error,
            }
        });
        Ok(local
            .into_iter()
            .chain(workers.into_iter().map(|reply| {
                let (status, error) = split(reply.result);
                NodeRenewal {
                    node: reply.url,
                    status,
                    error,
                }
            }))
            .collect())
    }

    async fn upload_certificate(
        &self,
        name: &str,
        req: Request<Incoming>,
    ) -> Result<DomainView, Refusal> {
        let bytes = read_body(req.into_body(), MAX_CERT_BYTES).await?;
        let upload: CertificateUpload =
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        load_certified_key_from_pem_bytes(
            upload.certificate_pem.as_bytes(),
            upload.private_key_pem.as_bytes(),
            name,
        )
        .map_err(Refusal::unprocessable)?;

        let config = self.context.engine.snapshot();
        let index = find_domain_index(&config, name)?;
        let stem = certificate_file_stem(&config.domains[index].domain);
        let (cert_file, key_file) = (format!("{stem}.pem"), format!("{stem}.key"));
        let dir = self.context.layout.certs_custom_dir();
        // Configs written before the stem changed may still point another domain at these names.
        let targets = [dir.join(&cert_file), dir.join(&key_file)];
        let shared = config.domains.iter().enumerate().any(|(other, domain)| {
            let TlsCertConfig::Custom {
                cert_path,
                key_path,
                ..
            } = &domain.tls
            else {
                return false;
            };
            other != index
                && [cert_path, key_path]
                    .into_iter()
                    .any(|path| targets.contains(&dir.join(path)))
        });
        if shared {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                format!("{cert_file} belongs to another domain"),
            ));
        }
        atomic_write_private(&dir.join(&cert_file), upload.certificate_pem.as_bytes())
            .map_err(Refusal::internal)?;
        atomic_write_private(&dir.join(&key_file), upload.private_key_pem.as_bytes())
            .map_err(Refusal::internal)?;

        let applied = self
            .edit_config(|config| {
                let index = find_domain_index(config, name)?;
                let sync_to_workers = matches!(
                    config.domains[index].tls,
                    TlsCertConfig::Custom {
                        sync_to_workers: true,
                        ..
                    }
                );
                config.domains[index].tls = TlsCertConfig::Custom {
                    cert_path: cert_file.into(),
                    key_path: key_file.into(),
                    sync_to_workers,
                };
                Ok(())
            })
            .await?;
        let domain = &applied.domains[find_domain_index(&applied, name)?];
        domain_view(domain, self.notifier.domain_counters(&domain.domain))
    }

    async fn update_pages(&self, update: PagesSettings) -> Result<PagesSettings, Refusal> {
        crate::i18n::check_page_language(&update.language, "language")
            .map_err(Refusal::unprocessable)?;
        let language = update.language.clone();
        self.edit_config(move |config| {
            config.page_language = language;
            Ok(())
        })
        .await?;
        Ok(update)
    }

    pub(super) fn settings(&self) -> serde_json::Value {
        let config = self.context.engine.load();
        let xdp = &config.xdp;
        json!({
            "telemetry": TelemetrySettings {
                mode: config.telemetry.mode,
                overall_retention_hours: config.telemetry.overall_retention_hours,
                full_retention_hours: config.telemetry.full_retention_hours,
                postgres_url: None,
                database_configured: config.telemetry_postgres_url().is_some(),
            },
            "xdp": XdpPresets {
                preset_ditchddos: xdp.preset_ditchddos,
                preset_ratelimit: xdp.preset_ratelimit,
                preset_geoblock: xdp.preset_geoblock,
                preset_malicious: xdp.preset_malicious,
                preset_anti_amp: xdp.preset_anti_amp,
                preset_tls_anomaly: xdp.preset_tls_anomaly,
                preset_quic_anomaly: xdp.preset_quic_anomaly,
                preset_synflood: xdp.preset_synflood,
                preset_icmp: xdp.preset_icmp,
                preset_fragment: xdp.preset_fragment,
                preset_l4_anomaly: xdp.preset_l4_anomaly,
                preset_byte_rate: xdp.preset_byte_rate,
                preset_asn: xdp.preset_asn,
                internal_interfaces: Some(xdp.internal_interfaces.clone()),
            },
            "trusted_proxies": !config.listeners.trusted_proxies.is_empty(),
            "ja4_tool_fingerprints": config.ja4_tool_fingerprints,
            "threats": super::threats::settings_view(&config.threats),
            "scan_protection": config.scan_protection,
            "pages": PagesSettings { language: config.page_language.clone() },
        })
    }

    async fn update_telemetry(
        &self,
        req: Request<Incoming>,
        grant: Option<&TokenGrant>,
    ) -> Result<serde_json::Value, Refusal> {
        let update: TelemetrySettings = json_body(req).await?;
        // The database receives every domain's request log and the panel's activity log, so
        // choosing it is a system setting, not a statistics one.
        let moves_database = update.postgres_url.as_deref().is_some_and(|url| {
            !url.trim().is_empty()
                && self.context.engine.load().telemetry.postgres_url.as_deref() != Some(url)
        });
        if moves_database
            && grant.is_some_and(|grant| {
                !grant.token.allows(
                    crate::config::ApiArea::System,
                    crate::config::ApiAccess::Write,
                )
            })
        {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "changing the telemetry database needs the system area with write access",
            ));
        }
        if update.overall_retention_hours > MAX_RETENTION_HOURS
            || update.full_retention_hours > MAX_RETENTION_HOURS
        {
            return Err(Refusal::unprocessable("keep retention under ten years"));
        }

        self.edit_config(move |config| {
            config.telemetry.mode = update.mode;
            config.telemetry.overall_retention_hours = update.overall_retention_hours;
            config.telemetry.full_retention_hours = update.full_retention_hours;
            if let Some(url) = non_empty(update.postgres_url) {
                config.telemetry.postgres_url = Some(url);
            }
            if update.mode != TelemetryMode::Off && config.telemetry_postgres_url().is_none() {
                return Err(Refusal::unprocessable(
                    "add a database address before turning statistics on",
                ));
            }
            Ok(())
        })
        .await?;
        Ok(self.settings())
    }

    async fn update_presets(&self, req: Request<Incoming>) -> Result<serde_json::Value, Refusal> {
        let update: XdpPresets = json_body(req).await?;
        self.edit_config(move |config| {
            let xdp = &mut config.xdp;
            xdp.preset_ditchddos = update.preset_ditchddos;
            xdp.preset_ratelimit = update.preset_ratelimit;
            xdp.preset_geoblock = update.preset_geoblock;
            xdp.preset_malicious = update.preset_malicious;
            xdp.preset_anti_amp = update.preset_anti_amp;
            xdp.preset_tls_anomaly = update.preset_tls_anomaly;
            xdp.preset_quic_anomaly = update.preset_quic_anomaly;
            xdp.preset_synflood = update.preset_synflood;
            xdp.preset_icmp = update.preset_icmp;
            xdp.preset_fragment = update.preset_fragment;
            xdp.preset_l4_anomaly = update.preset_l4_anomaly;
            xdp.preset_byte_rate = update.preset_byte_rate;
            xdp.preset_asn = update.preset_asn;
            if let Some(internal) = update.internal_interfaces {
                xdp.internal_interfaces = crate::config::clean_interface_patterns(internal)
                    .map_err(Refusal::unprocessable)?;
            }
            Ok(())
        })
        .await?;
        Ok(self.settings())
    }

    fn ip_sets(&self) -> Vec<IpSetView> {
        let config = self.context.engine.load();
        let snapshot = self.context.ip_sets.load();
        let mut figures = HashMap::new();
        if let Some(feeds) = &self.context.feeds {
            for feed in feeds.report().feeds {
                figures.insert(feed.file.to_ascii_lowercase(), (feed.state, feed.xdp_only));
            }
            for country in feeds.countries_report().countries {
                figures.insert(
                    format!("geoip/{}.cidr", country.iso.to_ascii_lowercase()),
                    (country.state, false),
                );
            }
        }
        snapshot
            .sets()
            .iter()
            .map(|set| {
                let category = category_kind(set.category);
                let mut xdp_pass = None;
                let (xdp, preset_enabled) = match category {
                    FileKind::Geoip => {
                        xdp_pass = Some(listed(&config.xdp.xdp_geoblock_pass_sets, &set.name));
                        (
                            Some(config.xdp.xdp_geoblock_sets.contains(&set.name)),
                            Some(config.xdp.preset_geoblock),
                        )
                    }
                    FileKind::Malicious => {
                        xdp_pass = Some(listed(&config.xdp.xdp_malicious_pass_sets, &set.name));
                        (
                            Some(config.xdp.xdp_malicious_sets.contains(&set.name)),
                            Some(config.xdp.preset_malicious),
                        )
                    }
                    FileKind::Asn => {
                        xdp_pass = Some(listed(&config.xdp.xdp_asn_pass_sets, &set.name));
                        (
                            Some(listed(&config.xdp.xdp_asn_sets, &set.name)),
                            Some(config.xdp.preset_asn),
                        )
                    }
                    FileKind::Uptime
                    | FileKind::Proxies
                    | FileKind::Bots
                    | FileKind::Template
                    | FileKind::Bans
                    | FileKind::UnderAttack
                    | FileKind::Certificate
                    | FileKind::AcmeCertificate
                    | FileKind::Agents => (None, None),
                };
                let file = set
                    .path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let feed = crate::feeds::owner_of(&config.feeds, category, &file);
                let feed_state = feed
                    .as_ref()
                    .and(figures.get(&format!("{}/{file}", category.as_str()).to_ascii_lowercase()))
                    .filter(|(state, _)| state.digest.is_some() || state.last_change.is_some())
                    .map(|(state, xdp_only)| FeedFigures {
                        entries: state.entries,
                        removed: state.removed,
                        last_change: state.last_change,
                        last_change_entries: state.last_change_entries,
                        last_success: state.last_success,
                        xdp_only: *xdp_only,
                    });
                let (ipv4_prefixes, ipv6_prefixes) = match (&feed_state, set.in_l7) {
                    (Some(_), false) => figures
                        .get(&format!("{}/{file}", category.as_str()).to_ascii_lowercase())
                        .map_or((0, 0), |(state, _)| {
                            (
                                usize::try_from(state.prefixes_v4).unwrap_or(usize::MAX),
                                usize::try_from(state.prefixes_v6).unwrap_or(usize::MAX),
                            )
                        }),
                    _ => (set.ipv4_prefixes, set.ipv6_prefixes),
                };
                IpSetView {
                    category,
                    name: set.name.clone(),
                    feed,
                    file,
                    ipv4_prefixes,
                    ipv6_prefixes,
                    invalid_lines: set.invalid_lines,
                    xdp,
                    xdp_pass,
                    preset_enabled,
                    in_l7: set.in_l7,
                    feed_state,
                }
            })
            .collect()
    }

    pub(super) async fn on_files<T: Send + 'static>(
        &self,
        task: impl FnOnce(crate::cluster::SyncedFiles) -> Result<T, crate::cluster::SyncedFileError>
        + Send
        + 'static,
    ) -> Result<T, Refusal> {
        let files = self.files.clone();
        match tokio::task::spawn_blocking(move || task(files)).await {
            Ok(outcome) => Ok(outcome?),
            Err(err) => Err(Refusal::internal(err)),
        }
    }

    pub(super) async fn reload_ip_sets(&self) -> Result<(), Refusal> {
        self.context
            .ip_sets
            .reload()
            .await
            .map_err(Refusal::unprocessable)?;
        self.context.manager.request_sync();
        Ok(())
    }

    async fn upload_ip_set(
        &self,
        category: &str,
        file: &str,
        req: Request<Incoming>,
    ) -> Result<Vec<IpSetView>, Refusal> {
        let kind = parse_ipset_kind(category)?;
        // A list in another format is rewritten as `.cidr`, so that every node reads one grammar.
        let format = query_param(req.uri(), "format")
            .filter(|format| !format.is_empty() && format != "auto")
            .or_else(|| {
                file.rsplit_once('.')
                    .map(|(_, extension)| extension.to_ascii_lowercase())
                    .filter(|extension| {
                        matches!(extension.as_str(), "txt" | "csv" | "tsv" | "json" | "list")
                    })
            });
        if let Some(format) = &format
            && !matches!(
                format.as_str(),
                "cidr" | "txt" | "csv" | "tsv" | "json" | "list"
            )
        {
            return Err(Refusal::unprocessable("format is cidr, txt, csv or json"));
        }
        let normalize_as = format.filter(|format| format != "cidr");
        let renamed;
        let file = match (file.rsplit_once('.'), &normalize_as) {
            (Some((stem, _)), Some(_)) => {
                renamed = format!("{stem}.cidr");
                renamed.as_str()
            }
            (None, Some(_)) => {
                renamed = format!("{file}.cidr");
                renamed.as_str()
            }
            _ => file,
        };
        let canonical;
        let file = match crate::ipset::asn_set_name(file).filter(|_| kind == FileKind::Asn) {
            Some(set) => {
                canonical = format!("{set}.cidr");
                canonical.as_str()
            }
            None => file,
        };
        self.refuse_feed_file(kind, file)?;
        if !kind.accepts_name(file) {
            return Err(Refusal::unprocessable(
                "use a name like PL.cidr: letters, digits, dots, dashes and underscores",
            ));
        }

        // Set names match without case, so `pl.cidr` beside `PL.cidr` would stop every later
        // reload.
        let wanted = set_name(kind, file).to_ascii_lowercase();
        let existing = self.ip_sets().into_iter().find(|set| {
            set.category == kind
                && set_name(kind, &set.file).to_ascii_lowercase() == wanted
                && set.file != file
        });
        if let Some(existing) = existing {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                format!("{} already exists under that name", existing.file),
            ));
        }

        let wants_xdp = query_param(req.uri(), "xdp").as_deref() == Some("true");
        let mut bytes = read_body(req.into_body(), kind.max_bytes()).await?;
        if let Some(format) = normalize_as {
            let json = format == "json";
            let normalized = tokio::task::spawn_blocking(move || {
                crate::feeds::normalize_ip_upload(&bytes, json)
            })
            .await
            .map_err(Refusal::internal)?;
            if normalized.entries == 0 {
                return Err(Refusal::unprocessable(match normalized.first_invalid {
                    Some(sample) => format!(
                        "no address or network in the list; {} lines did not parse, the first being {sample:?}",
                        normalized.invalid_lines
                    ),
                    None => "no address or network in the list".to_string(),
                }));
            }
            let header = format!(
                "# Uploaded as {format}: {} entries, {} unreadable lines, {} too broad.\n",
                normalized.entries, normalized.invalid_lines, normalized.too_broad
            );
            bytes = bytes::Bytes::from(header + &normalized.text);
        }
        let name = file.to_owned();
        let previous = self
            .on_files(move |files| {
                let previous = files.read(kind, &name).ok();
                files.write(kind, &name, &bytes).map(|()| previous)
            })
            .await?;
        if let Err(refusal) = self.reload_ip_sets().await {
            // A file the node cannot load would fail every later reload and the next start too.
            let name = file.to_owned();
            let _ = self
                .on_files(move |files| match previous {
                    Some(previous) => files.write(kind, &name, &previous),
                    None => files.remove(kind, &name).map(drop),
                })
                .await;
            return Err(refusal);
        }

        if wants_xdp {
            let set = set_name(kind, file);
            self.edit_config(move |config| {
                if let Some(list) = xdp_list(config, kind) {
                    set_xdp(list, &set, true);
                }
                Ok(())
            })
            .await?;
        }
        Ok(self.ip_sets())
    }

    fn refuse_feed_file(&self, kind: FileKind, file: &str) -> Result<(), Refusal> {
        match crate::feeds::owner_of(&self.context.engine.load().feeds, kind, file) {
            Some(job) if job == crate::feeds::COUNTRIES_JOB => Err(Refusal::new(
                StatusCode::CONFLICT,
                format!(
                    "{file} is filled from RIPEstat; set its provider to upload under feeds.countries first"
                ),
            )),
            Some(job) if job == crate::feeds::ASNS_JOB => Err(Refusal::new(
                StatusCode::CONFLICT,
                format!("{file} is filled from RIPEstat; remove it from feeds.asns first"),
            )),
            Some(feed) => Err(Refusal::new(
                StatusCode::CONFLICT,
                format!("{file} is written by the feed {feed}; remove the feed first"),
            )),
            None => Ok(()),
        }
    }

    async fn delete_ip_set(&self, category: &str, file: &str) -> Result<Vec<IpSetView>, Refusal> {
        let kind = parse_ipset_kind(category)?;
        self.refuse_feed_file(kind, file)?;
        let name = file.to_owned();
        let removed = self
            .on_files(move |files| files.remove(kind, &name))
            .await?;
        if !removed {
            return Err(Refusal::not_found(format!("no set named {file}")));
        }
        self.reload_ip_sets().await?;

        let set = set_name(kind, file);
        self.edit_config(move |config| {
            if let Some(list) = xdp_list(config, kind) {
                set_xdp(list, &set, false);
            }
            if let Some(list) = xdp_pass_list(config, kind) {
                set_xdp(list, &set, false);
            }
            Ok(())
        })
        .await?;
        Ok(self.ip_sets())
    }

    async fn set_ip_set_xdp(
        &self,
        category: &str,
        file: &str,
        req: Request<Incoming>,
    ) -> Result<Vec<IpSetView>, Refusal> {
        let kind = parse_ipset_kind(category)?;
        let sync: XdpSync = json_body(req).await?;
        let action = match sync.action.as_deref() {
            Some(action @ ("pass" | "drop" | "continue")) => action.to_owned(),
            Some(_) => {
                return Err(Refusal::unprocessable("action is pass, drop or continue"));
            }
            None if sync.pass && sync.enabled => "pass".to_owned(),
            None if sync.pass => "continue".to_owned(),
            None if sync.enabled => "drop".to_owned(),
            None => "continue".to_owned(),
        };
        let set = set_name(kind, file);
        self.edit_config(move |config| {
            if xdp_list(config, kind).is_none() {
                return Err(Refusal::unprocessable("this kind of set never goes to XDP"));
            }
            // A set has one action, so choosing one clears the other list.
            if let Some(list) = xdp_list(config, kind) {
                set_xdp(list, &set, action == "drop");
            }
            if let Some(list) = xdp_pass_list(config, kind) {
                set_xdp(list, &set, action == "pass");
            }
            Ok(())
        })
        .await?;
        Ok(self.ip_sets())
    }

    async fn read_template(&self, name: &[&str]) -> Result<serde_json::Value, Refusal> {
        let name = name.join("/");
        let shown = name.clone();
        let bytes = self
            .on_files(move |files| files.read(FileKind::Template, &name))
            .await
            .map_err(|_| Refusal::not_found(format!("no template named {shown}")))?;
        Ok(json!({ "html": String::from_utf8_lossy(&bytes) }))
    }

    async fn write_template(
        &self,
        name: &[&str],
        req: Request<Incoming>,
    ) -> Result<serde_json::Value, Refusal> {
        let name = name.join("/");
        let bytes = read_body(req.into_body(), FileKind::Template.max_bytes()).await?;
        self.on_files(move |files| files.write(FileKind::Template, &name, &bytes))
            .await?;

        if let Some(local) = &self.context.local {
            local
                .refresh
                .error_pages
                .reload(self.context.engine.snapshot())
                .await;
        }
        self.context.manager.request_sync();
        Ok(json!({}))
    }

    async fn bans(&self, uri: &Uri) -> Vec<NodeBans> {
        let limit = query_param(uri, "limit")
            .and_then(|limit| limit.parse().ok())
            .unwrap_or(DEFAULT_BAN_ROWS);
        self.bans_listed(limit).await
    }

    /// A limit of 0 asks each node for counts only, which it serves from a cached walk.
    async fn bans_listed(&self, limit: usize) -> Vec<NodeBans> {
        let mut nodes = Vec::new();
        if let Some(local) = &self.context.local {
            let xdp = Arc::clone(&local.xdp);
            let (list, error) = match tokio::task::spawn_blocking(move || xdp.bans(limit)).await {
                Ok(list) => (Some(list), None),
                Err(err) => (None, Some(err.to_string())),
            };
            nodes.push(NodeBans {
                node: self.context.engine.load().node_id.clone(),
                list,
                error,
            });
        }
        for reply in self.context.manager.bans(limit).await {
            let (list, error) = match reply.result {
                Ok(list) => (Some(list), None),
                Err(error) => (None, Some(error)),
            };
            nodes.push(NodeBans {
                node: reply.url,
                list,
                error,
            });
        }
        nodes
    }

    pub(super) async fn unban(&self, ip: IpAddr) -> serde_json::Value {
        let ip = ip.to_canonical();

        let removed_here = self
            .context
            .local
            .as_ref()
            .is_some_and(|local| local.xdp.unban(ip));
        let replies = self.context.manager.unban(ip).await;
        let removed_there = replies
            .iter()
            .any(|reply| reply.result.as_ref().is_ok_and(|reply| reply.removed));

        self.activity
            .record(ActivityKind::Unban, format!("Unbanned {ip}"), Vec::new());
        json!({
            "removed": removed_here || removed_there,
            "nodes": outcomes(replies),
        })
    }

    async fn flush_preset(&self, preset: &str) -> Result<serde_json::Value, Refusal> {
        let preset: BanPreset = serde_json::from_value(preset.into())
            .map_err(|_| Refusal::not_found("unknown preset"))?;
        Ok(self.flush(preset).await)
    }

    pub(super) async fn flush(&self, preset: BanPreset) -> serde_json::Value {
        let mut removed = self
            .context
            .local
            .as_ref()
            .map_or(0, |local| local.xdp.flush_preset(preset));
        let replies = self.context.manager.flush_preset(preset).await;
        removed += replies
            .iter()
            .filter_map(|reply| reply.result.as_ref().ok())
            .map(|reply| reply.removed)
            .sum::<u64>();

        self.activity.record(
            ActivityKind::Flush,
            format!("Flushed {removed} {} bans", preset.as_str()),
            Vec::new(),
        );
        json!({ "removed": removed, "nodes": outcomes(replies) })
    }

    fn node_statuses(&self) -> Vec<NodeStatus> {
        self.context.manager.statuses()
    }

    async fn overview(&self, uri: &Uri) -> serde_json::Value {
        let hours = hours_param(uri);

        let bans = self.bans_listed(0).await;
        let lists = || bans.iter().filter_map(|node| node.list.as_ref());
        let dropped_packets: u64 = lists().map(|list| list.dropped_total).sum();

        let (mode, database_configured) = {
            let config = self.context.engine.load();
            (
                config.telemetry.mode,
                config.telemetry_postgres_url().is_some(),
            )
        };
        let domain = non_empty(query_param(uri, "domain"));
        let (summary, series, store) = match self.stats.overview(hours, domain.as_deref()).await {
            Ok((summary, series)) => (Some(summary), series, json!({ "state": "connected" })),
            Err(StatsError::NoDatabase) => (None, Vec::new(), json!({ "state": "none" })),
            Err(err) => (
                None,
                Vec::new(),
                json!({ "state": "unreachable", "error": err.to_string() }),
            ),
        };

        json!({
            "hours": hours,
            "bucket_secs": super::stats::BUCKET_SECS,
            "telemetry": { "mode": mode, "database_configured": database_configured, "store": store },
            "summary": summary,
            "series": series,
            "xdp": {
                "enforced": lists().any(|list| list.enforced),
                "active": self.context.local.as_ref().map(|local| local.xdp_active),
                "interfaces": lists().flat_map(|list| list.interfaces.iter()).collect::<std::collections::BTreeSet<_>>(),
                "uncovered": lists().flat_map(|list| list.uncovered.iter()).collect::<std::collections::BTreeSet<_>>(),
                "stale_maps": lists().any(|list| list.stale_maps),
                "banned": lists().map(|list| list.total).sum::<u64>(),
                "dropped_packets": dropped_packets,
                "drops": self.drop_series(hours),
            },
            "nodes": self.node_statuses(),
            "local_node": self.context.local.is_some().then(|| self.context.engine.load().node_id.clone()),
        })
    }

    fn store_state(err: &StatsError) -> serde_json::Value {
        match err {
            StatsError::NoDatabase => json!({ "state": "none" }),
            err => json!({ "state": "unreachable", "error": err.to_string() }),
        }
    }

    /// `drops` counts XDP on the whole node, so a domain-limited token is not shown it.
    async fn analytics(&self, uri: &Uri, node_wide: bool) -> serde_json::Value {
        let hours = hours_param(uri);
        let domain = non_empty(query_param(uri, "domain"));
        let mode = self.context.engine.load().telemetry.mode;
        let (analytics, store) = match self.stats.analytics(hours, domain.as_deref()).await {
            Ok(analytics) => (Some(analytics), json!({ "state": "connected" })),
            Err(err) => (None, Self::store_state(&err)),
        };
        json!({
            "hours": hours,
            "domain": domain,
            "telemetry": { "mode": mode, "store": store },
            "analytics": analytics,
            "drops": node_wide.then(|| self.drop_series(hours)),
        })
    }

    async fn traffic_by_domain(&self) -> serde_json::Value {
        match self.stats.domain_series().await {
            Ok(domains) => json!({
                "bucket_secs": super::stats::BUCKET_SECS,
                "store": { "state": "connected" },
                "domains": domains,
            }),
            Err(err) => json!({
                "bucket_secs": super::stats::BUCKET_SECS,
                "store": Self::store_state(&err),
                "domains": [],
            }),
        }
    }

    async fn logs(&self, uri: &Uri) -> Result<serde_json::Value, Refusal> {
        let client = non_empty(query_param(uri, "ip"));
        if let Some(client) = &client
            && parse_cidr_entry(client).is_none()
        {
            return Err(Refusal::unprocessable(
                "enter an IP address or a subnet such as 192.0.2.0/24",
            ));
        }
        let action = non_empty(query_param(uri, "action"));

        let filter = LogFilter {
            domain: non_empty(query_param(uri, "domain")),
            client,
            path: non_empty(query_param(uri, "path")),
            country: non_empty(query_param(uri, "country")).map(|code| code.to_ascii_uppercase()),
            asn: non_empty(query_param(uri, "asn")).map(|raw| {
                crate::ipset::asn_number(&raw).map_or(raw, |number| format!("AS{number}"))
            }),
            action,
            rule: non_empty(query_param(uri, "rule")),
            before_id: query_param(uri, "before").and_then(|id| id.parse().ok()),
            limit: query_param(uri, "limit")
                .and_then(|limit| limit.parse().ok())
                .unwrap_or(DEFAULT_LOG_ROWS)
                .clamp(1, MAX_LOG_ROWS),
        };

        match self.stats.logs(&filter).await {
            Ok(rows) => Ok(json!({ "rows": rows })),
            Err(StatsError::NoDatabase) => Err(Refusal::new(
                StatusCode::CONFLICT,
                "no statistics database is configured",
            )),
            Err(err) => Err(Refusal::new(StatusCode::BAD_GATEWAY, err.to_string())),
        }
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
