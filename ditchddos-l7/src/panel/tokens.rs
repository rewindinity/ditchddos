use super::Panel;
use super::api::query_param;
use super::auth::{random_hex, same_text};
use crate::cluster::sha256_hex;
use crate::config::{
    ApiAccess, ApiArea, ApiPermissions, ApiTokenConfig, MAX_API_TOKENS, PanelConfig,
    normalize_domain,
};
use crate::server::admin::Refusal;
use http::header::AUTHORIZATION;
use http::{Method, Request, StatusCode, Uri};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const PREFIX: &str = "ddp_";
const ID_BYTES: usize = 6;
const SECRET_BYTES: usize = 32;
const MAX_NAME_CHARS: usize = 64;
const MAX_LIFETIME_DAYS: u64 = 3650;

/// Routes no token reaches: with them a stolen token could mint more tokens or lock the owner out.
const ACCOUNT_ROUTES: &[&str] = &["account", "password", "login", "logout", "session"];

pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// What a request presented in `Authorization`, before anything is checked.
pub(super) fn presented<B>(req: &Request<B>) -> Option<&str> {
    let value = req.headers().get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|token| token.starts_with(PREFIX))
}

fn split(token: &str) -> Option<(&str, &str)> {
    token.strip_prefix(PREFIX)?.split_once('.')
}

#[derive(Debug, Clone)]
pub(super) struct TokenGrant {
    pub(super) token: Arc<ApiTokenConfig>,
    networks: Arc<[ip_network::IpNetwork]>,
}

/// Each token's configuration and parsed networks, rebuilt only when that token changes, so a
/// request with a token neither copies its settings nor parses its networks.
fn compiled(token: &ApiTokenConfig) -> TokenGrant {
    static COMPILED: Mutex<Option<HashMap<String, TokenGrant>>> = Mutex::new(None);
    let mut cache = COMPILED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cache = cache.get_or_insert_with(HashMap::new);
    if let Some(grant) = cache.get(&token.id)
        && *grant.token == *token
    {
        return grant.clone();
    }
    if cache.len() >= 1024 {
        cache.clear();
    }
    let grant = TokenGrant::new(token.clone());
    cache.insert(token.id.clone(), grant.clone());
    grant
}

impl TokenGrant {
    fn new(token: ApiTokenConfig) -> Self {
        let networks = token
            .networks
            .iter()
            .filter_map(|network| crate::ipset::parse_cidr_entry(network))
            .collect();
        Self {
            token: Arc::new(token),
            networks,
        }
    }

    pub(super) fn name(&self) -> &str {
        &self.token.name
    }

    pub(super) fn id(&self) -> &str {
        &self.token.id
    }

    pub(super) fn is_limited(&self) -> bool {
        !self.token.domains.is_empty()
    }

    pub(super) fn covers(&self, domain: &str) -> bool {
        let domain = normalize_domain(domain);
        !self.is_limited() || self.token.domains.iter().any(|own| *own == domain)
    }

    pub(super) fn admits(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.token.networks.is_empty()
            || self
                .networks
                .iter()
                .any(|network| network.contains(address))
    }
}

/// Every stored digest is compared, so the time taken says nothing about which id exists.
pub(super) fn verify(panel: &PanelConfig, token: &str, now: u64) -> Option<TokenGrant> {
    let (id, secret) = split(token)?;
    let digest = sha256_hex(secret.as_bytes());
    let mut granted = None;
    for stored in &panel.api_tokens {
        let matches = same_text(&digest, &stored.digest) & same_text(id, &stored.id);
        if matches && stored.expires.is_none_or(|expires| now < expires) {
            granted = Some(stored);
        }
    }
    granted.map(compiled)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Requirement {
    /// Any valid token.
    Token,
    Needs(ApiArea, ApiAccess),
    /// Sign-in and account routes, which only a browser session reaches.
    Account,
    Unknown,
}

/// The one place a route is tied to a permission; a route missing here is closed to tokens.
pub(super) fn requirement(method: &Method, parts: &[&str], uri: &Uri) -> Requirement {
    use ApiAccess::{Read, Write};
    use ApiArea::*;
    use Requirement::{Needs, Token};

    if parts
        .first()
        .is_some_and(|first| ACCOUNT_ROUTES.contains(first))
    {
        return Requirement::Account;
    }
    let unredacted = || query_param(uri, "redact").as_deref() == Some("false");
    match (method.as_str(), parts) {
        ("GET", ["token"]) => Token,

        (
            "GET",
            ["overview" | "logs" | "analytics"] | ["traffic", "domains"] | ["metrics", "guide"],
        ) => Needs(Stats, Read),

        ("GET", ["reports"] | ["reports", _]) => Needs(Reports, Read),
        ("PUT", ["reports", "settings"]) | ("DELETE", ["reports", _]) => Needs(Reports, Write),

        ("GET", ["activity"]) => Needs(Activity, Read),

        (
            "GET",
            ["domains"] | ["domains", _] | ["domains", _, "error-pages", _] | ["upstreams"],
        )
        | ("POST", ["edge", "check"]) => Needs(Domains, Read),
        ("POST", ["domains"] | ["domains", _, "api", "openapi" | "keys"])
        | ("PUT" | "DELETE", ["domains", _]) => Needs(Domains, Write),

        ("GET", ["domains", _, "cache"]) | ("POST", ["domains", _, "cache", "test"]) => {
            Needs(Cache, Read)
        }
        ("POST", ["domains", _, "purge"]) => Needs(Cache, Write),

        ("GET", ["certificates"] | ["tls"] | ["domains", _, "certificate"]) => {
            Needs(Certificates, Read)
        }
        ("PUT", ["domains", _, "certificate" | "tls"])
        | ("POST", ["domains", _, "certificate", "renew"]) => Needs(Certificates, Write),

        ("GET", ["under-attack"] | ["signatures"]) => Needs(UnderAttack, Read),
        ("POST", ["signatures", _, _, "enforce"]) | ("DELETE", ["signatures", _, _]) => {
            Needs(UnderAttack, Write)
        }
        ("POST", ["under-attack"] | ["domains", _, "under-attack"])
        | ("PUT", ["under-attack", "settings"]) => Needs(UnderAttack, Write),

        ("GET", ["bans"] | ["bans", "manual"]) => Needs(Bans, Read),
        ("POST", ["bans"]) | ("DELETE", ["presets", _]) => Needs(Bans, Write),
        ("PATCH" | "DELETE", ["bans", target @ ..]) if matches!(target.len(), 1 | 2) => {
            Needs(Bans, Write)
        }

        ("GET", ["threats"]) => Needs(Threats, Read),
        ("POST", ["threats", "promote" | "forget"]) | ("PUT", ["settings", "threats"]) => {
            Needs(Threats, Write)
        }

        ("GET", ["xdp"] | ["xdp", "drops" | "firewall"]) => Needs(Xdp, Read),
        ("GET", ["xdp", "captures", ..]) => Needs(Captures, Read),
        ("GET", ["simulation"]) => Needs(Simulation, Read),
        ("POST", ["simulation"] | ["simulation", "abort"]) => Needs(Simulation, Write),
        ("POST", ["xdp", "captures"]) | ("DELETE", ["xdp", "captures", _]) => {
            Needs(Captures, Write)
        }
        (
            "PUT",
            [
                "xdp",
                "limits" | "node-limits" | "synproxy" | "quic" | "trusted" | "firewall"
                | "protocols",
            ],
        )
        | ("POST", ["xdp", "firewall", "confirm"])
        | ("PUT", ["settings", "xdp"]) => Needs(Xdp, Write),

        (
            "GET",
            ["feeds" | "countries" | "asns" | "ipsets" | "agents"]
            | ["feeds" | "countries" | "asns", _, "history"]
            | ["asns", "lookup"],
        )
        | ("POST", ["feeds", "schedule-preview"] | ["agents", "test"]) => Needs(Datasets, Read),
        ("PUT", ["feeds" | "countries" | "asns"] | ["agents", "sources"])
        | ("POST", ["asns"] | ["countries" | "asns", "update"] | ["countries", "import"])
        | ("POST", ["feeds", _, "update"] | ["feeds" | "countries" | "asns", _, "apply-held"])
        | ("PUT" | "DELETE", ["agents" | "ipsets", _, _])
        | ("PUT", ["ipsets", _, _, "xdp"]) => Needs(Datasets, Write),

        ("GET", ["notifications"]) => Needs(Notifications, Read),
        ("PUT", ["notifications"]) | ("POST", ["notifications", "test"]) => {
            Needs(Notifications, Write)
        }

        ("GET", ["settings"] | ["settings", "node"] | ["templates", ..]) => Needs(Settings, Read),
        (
            "PUT",
            [
                "settings",
                "telemetry" | "ja4" | "scan" | "pages" | "listeners" | "acme" | "cache"
                | "observability" | "ipv6",
            ]
            | ["templates", ..],
        ) => Needs(Settings, Write),
        ("PUT", ["settings", "panel" | "cluster" | "identity"])
        | ("POST", ["settings", "cluster", "rotate-key"])
        | ("POST", ["cluster", "sync", "promote" | "demote" | "held"])
        | ("DELETE", ["cluster", "sync", "held"]) => Needs(System, Write),
        ("GET", ["cluster", "sync" | "preview"]) => Needs(System, Read),

        // Restore points and unredacted exports carry every secret of the node.
        ("GET", ["backup", "config" | "archive"]) if unredacted() => Needs(Backup, Write),
        ("GET", ["backup", "config" | "archive" | "points"]) => Needs(Backup, Read),
        ("GET", ["backup", "points", _])
        | ("POST", ["backup", "points"] | ["backup", "preview" | "apply"])
        | ("POST", ["backup", "points", _, "preview" | "apply"])
        | ("PUT", ["backup", "schedule"])
        | ("DELETE", ["backup", "points", _]) => Needs(Backup, Write),

        _ => Requirement::Unknown,
    }
}

fn forbidden(message: impl Into<String>) -> Refusal {
    Refusal::new(StatusCode::FORBIDDEN, message)
}

/// Why a valid token may still not make this request, if it may not.
pub(super) fn refusal(
    grant: &TokenGrant,
    method: &Method,
    parts: &[&str],
    uri: &Uri,
) -> Option<Refusal> {
    match requirement(method, parts, uri) {
        Requirement::Account => {
            return Some(forbidden(
                "API tokens cannot use account routes; sign in to the panel instead",
            ));
        }
        Requirement::Unknown => return Some(Refusal::not_found("unknown route")),
        Requirement::Needs(area, access) if !grant.token.allows(area, access) => {
            let level = match access {
                ApiAccess::Read => "read",
                ApiAccess::Write => "write",
            };
            return Some(forbidden(format!(
                "this token lacks {level} access to `{}`",
                area.as_str()
            )));
        }
        Requirement::Token | Requirement::Needs(..) => {}
    }
    if grant.is_limited() {
        return domain_refusal(grant, method, parts, uri);
    }
    None
}

fn domain_refusal(
    grant: &TokenGrant,
    method: &Method,
    parts: &[&str],
    uri: &Uri,
) -> Option<Refusal> {
    let outside = |domain: &str| forbidden(format!("this token does not cover {domain}"));
    match (method.as_str(), parts) {
        ("GET", ["token"]) | ("GET" | "POST", ["domains"]) => None,
        (_, ["domains", name, ..]) => (!grant.covers(name)).then(|| outside(name)),
        ("GET", ["analytics" | "logs"]) => {
            match query_param(uri, "domain").filter(|domain| !domain.is_empty()) {
                Some(domain) => (!grant.covers(&domain)).then(|| outside(&domain)),
                None => Some(forbidden(
                    "this token is limited to some domains; add ?domain= with one of them",
                )),
            }
        }
        _ => Some(forbidden(
            "this token is limited to some domains, and this route is not tied to one",
        )),
    }
}

#[derive(Default)]
pub(super) struct TokenUse {
    last_used: Mutex<HashMap<String, u64>>,
}

impl TokenUse {
    pub(super) fn record(&self, id: &str) {
        if let Ok(mut used) = self.last_used.lock() {
            used.insert(id.to_owned(), unix_now());
        }
    }

    fn last(&self, id: &str) -> Option<u64> {
        self.last_used.lock().ok()?.get(id).copied()
    }

    fn forget(&self, id: &str) {
        if let Ok(mut used) = self.last_used.lock() {
            used.remove(id);
        }
    }
}

#[derive(Debug, Serialize)]
pub(super) struct TokenView {
    id: String,
    name: String,
    permissions: ApiPermissions,
    domains: Vec<String>,
    networks: Vec<String>,
    created: u64,
    expires: Option<u64>,
    expired: bool,
    /// Since this process started, as uses are not written to disk.
    last_used: Option<u64>,
}

impl TokenView {
    fn of(token: &ApiTokenConfig, last_used: Option<u64>, now: u64) -> Self {
        Self {
            id: token.id.clone(),
            name: token.name.clone(),
            permissions: token.permissions.clone(),
            domains: token.domains.clone(),
            networks: token.networks.clone(),
            created: token.created,
            expires: token.expires,
            expired: token.expires.is_some_and(|expires| now >= expires),
            last_used,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewToken {
    name: String,
    permissions: ApiPermissions,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    networks: Vec<String>,
    /// `None` never expires.
    #[serde(default)]
    expires_in_days: Option<u64>,
    password: String,
}

/// Replaces what a token may do; its secret and expiry stay.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TokenChange {
    name: String,
    permissions: ApiPermissions,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    networks: Vec<String>,
    password: String,
}

struct Shape {
    name: String,
    domains: Vec<String>,
    networks: Vec<String>,
}

fn shape(
    name: &str,
    permissions: &ApiPermissions,
    domains: Vec<String>,
    networks: Vec<String>,
) -> Result<Shape, Refusal> {
    let name = name.trim().to_owned();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err(Refusal::unprocessable(format!(
            "name the token in 1 to {MAX_NAME_CHARS} characters"
        )));
    }
    if permissions.is_empty() {
        return Err(Refusal::unprocessable(
            "grant the token read or write access to at least one area",
        ));
    }
    let mut domains: Vec<String> = domains
        .iter()
        .map(|domain| normalize_domain(domain).into_owned())
        .collect();
    domains.sort();
    domains.dedup();
    let mut networks: Vec<String> = networks
        .iter()
        .map(|network| network.trim().to_owned())
        .collect();
    networks.dedup();
    ApiTokenConfig::check_limits(&domains, &networks).map_err(Refusal::unprocessable)?;
    Ok(Shape {
        name,
        domains,
        networks,
    })
}

impl Panel {
    pub(super) fn api_tokens(&self) -> Vec<TokenView> {
        let now = unix_now();
        self.context
            .engine
            .load()
            .panel
            .api_tokens
            .iter()
            .map(|token| TokenView::of(token, self.token_use.last(&token.id), now))
            .collect()
    }

    pub(super) fn token_self(&self, grant: Option<&TokenGrant>) -> Result<TokenView, Refusal> {
        let grant = grant.ok_or_else(|| {
            Refusal::not_found("this route describes the API token a request comes with")
        })?;
        Ok(TokenView::of(
            &grant.token,
            self.token_use.last(grant.id()),
            unix_now(),
        ))
    }

    pub(super) async fn create_api_token(
        &self,
        request: NewToken,
    ) -> Result<serde_json::Value, Refusal> {
        self.require_password(request.password).await?;
        let Shape {
            name,
            domains,
            networks,
        } = shape(
            &request.name,
            &request.permissions,
            request.domains,
            request.networks,
        )?;
        let created = unix_now();
        let expires = match request.expires_in_days {
            None => None,
            Some(days @ 1..=MAX_LIFETIME_DAYS) => Some(created + days * 86_400),
            Some(_) => {
                return Err(Refusal::unprocessable(format!(
                    "a token lasts 1 to {MAX_LIFETIME_DAYS} days, or never expires"
                )));
            }
        };
        let (Some(id), Some(secret)) = (random_hex(ID_BYTES), random_hex(SECRET_BYTES)) else {
            return Err(Refusal::internal("no randomness available"));
        };
        let stored = ApiTokenConfig {
            id: id.clone(),
            name,
            digest: sha256_hex(secret.as_bytes()),
            permissions: request.permissions,
            domains,
            networks,
            created,
            expires,
        };
        self.edit_config_noted(
            Some(format!("Created API token {}", stored.name)),
            move |config| {
                if config.panel.api_tokens.len() >= MAX_API_TOKENS {
                    return Err(Refusal::new(
                        StatusCode::CONFLICT,
                        format!("there are already {MAX_API_TOKENS} tokens; revoke one first"),
                    ));
                }
                config.panel.api_tokens.push(stored);
                Ok(())
            },
        )
        .await?;
        Ok(json!({
            "token": format!("{PREFIX}{id}.{secret}"),
            "tokens": self.api_tokens(),
        }))
    }

    pub(super) async fn change_api_token(
        &self,
        id: &str,
        change: TokenChange,
    ) -> Result<serde_json::Value, Refusal> {
        self.require_password(change.password).await?;
        let Shape {
            name,
            domains,
            networks,
        } = shape(
            &change.name,
            &change.permissions,
            change.domains,
            change.networks,
        )?;
        let target = id.to_owned();
        let permissions = change.permissions;
        self.edit_config_noted(Some(format!("Changed API token {name}")), move |config| {
            let token = config
                .panel
                .api_tokens
                .iter_mut()
                .find(|token| token.id == target)
                .ok_or_else(|| Refusal::not_found("no token with that id"))?;
            token.name = name;
            token.permissions = permissions;
            token.domains = domains;
            token.networks = networks;
            Ok(())
        })
        .await?;
        Ok(json!({ "tokens": self.api_tokens() }))
    }

    pub(super) async fn revoke_api_token(&self, id: &str) -> Result<serde_json::Value, Refusal> {
        let target = id.to_owned();
        let name = self
            .context
            .engine
            .load()
            .panel
            .api_tokens
            .iter()
            .find(|token| token.id == target)
            .map(|token| token.name.clone())
            .ok_or_else(|| Refusal::not_found("no token with that id"))?;
        self.edit_config_noted(Some(format!("Revoked API token {name}")), move |config| {
            config.panel.api_tokens.retain(|token| token.id != target);
            Ok(())
        })
        .await?;
        self.token_use.forget(id);
        Ok(json!({ "tokens": self.api_tokens() }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ApiAccess::{Read, Write};

    fn token(
        permissions: ApiPermissions,
        domains: &[&str],
        expires: Option<u64>,
    ) -> ApiTokenConfig {
        ApiTokenConfig {
            id: "a1b2c3".to_string(),
            name: "ci".to_string(),
            digest: sha256_hex(b"secret"),
            permissions,
            domains: domains.iter().map(|domain| (*domain).to_string()).collect(),
            networks: Vec::new(),
            created: 1,
            expires,
        }
    }

    fn grant(permissions: &[(ApiArea, ApiAccess)], domains: &[&str]) -> TokenGrant {
        TokenGrant::new(token(permissions.iter().copied().collect(), domains, None))
    }

    fn uri(path: &str) -> Uri {
        path.parse().expect("uri")
    }

    fn refused(grant: &TokenGrant, method: Method, path: &str) -> Option<StatusCode> {
        let uri = uri(path);
        let route = uri.path().trim_start_matches("/api/").to_owned();
        let parts: Vec<&str> = route.split('/').collect();
        refusal(grant, &method, &parts, &uri).map(|refusal| refusal.0)
    }

    #[test]
    fn only_the_exact_token_is_accepted() {
        let panel = PanelConfig {
            api_tokens: vec![token(ApiTokenConfig::everything(Read), &[], None)],
            ..PanelConfig::default()
        };

        assert!(verify(&panel, "ddp_a1b2c3.secret", 10).is_some());
        assert!(verify(&panel, "ddp_a1b2c3.secreT", 10).is_none());
        assert!(verify(&panel, "ddp_ffffff.secret", 10).is_none());
        assert!(verify(&panel, "a1b2c3.secret", 10).is_none());
        assert!(verify(&panel, "ddp_a1b2c3", 10).is_none());
    }

    #[test]
    fn an_expired_token_stops_working() {
        let panel = PanelConfig {
            api_tokens: vec![token(ApiTokenConfig::everything(Write), &[], Some(100))],
            ..PanelConfig::default()
        };

        assert!(verify(&panel, "ddp_a1b2c3.secret", 99).is_some());
        assert!(verify(&panel, "ddp_a1b2c3.secret", 100).is_none());
    }

    #[test]
    fn each_area_grants_only_its_own_routes() {
        let reader = grant(&[(ApiArea::Stats, Read), (ApiArea::Cache, Write)], &[]);

        assert_eq!(refused(&reader, Method::GET, "/api/overview"), None);
        assert_eq!(refused(&reader, Method::GET, "/api/logs?limit=5"), None);
        assert_eq!(
            refused(&reader, Method::POST, "/api/domains/a.example/purge"),
            None
        );
        assert_eq!(
            refused(&reader, Method::GET, "/api/domains"),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            refused(&reader, Method::PUT, "/api/reports/settings"),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(refused(&reader, Method::GET, "/api/token"), None);
        assert_eq!(
            refused(&reader, Method::GET, "/api/nothing-here"),
            Some(StatusCode::NOT_FOUND)
        );
    }

    #[test]
    fn no_token_touches_the_account() {
        let admin = TokenGrant::new(token(ApiTokenConfig::everything(Write), &[], None));
        for (method, path) in [
            (Method::POST, "/api/account/tokens"),
            (Method::GET, "/api/account"),
            (Method::POST, "/api/password"),
            (Method::GET, "/api/session"),
            (Method::POST, "/api/logout"),
        ] {
            assert_eq!(
                refused(&admin, method, path),
                Some(StatusCode::FORBIDDEN),
                "{path}"
            );
        }
    }

    #[test]
    fn secrets_leave_only_with_backup_write() {
        let reader = grant(&[(ApiArea::Backup, Read)], &[]);
        let writer = grant(&[(ApiArea::Backup, Write)], &[]);

        assert_eq!(refused(&reader, Method::GET, "/api/backup/config"), None);
        for path in [
            "/api/backup/config?redact=false",
            "/api/backup/archive?redact=false&sets=false",
            "/api/backup/points/2026-01-01T00-00-00Z-manual",
        ] {
            assert_eq!(
                refused(&reader, Method::GET, path),
                Some(StatusCode::FORBIDDEN),
                "{path}"
            );
            assert_eq!(refused(&writer, Method::GET, path), None, "{path}");
        }
    }

    #[test]
    fn a_domain_limited_token_reaches_only_its_domains() {
        let shop = grant(
            &[
                (ApiArea::Domains, Write),
                (ApiArea::Stats, Read),
                (ApiArea::Cache, Write),
                (ApiArea::Bans, Write),
            ],
            &["shop.example"],
        );

        assert_eq!(refused(&shop, Method::GET, "/api/domains"), None);
        assert_eq!(
            refused(&shop, Method::GET, "/api/domains/Shop.Example"),
            None
        );
        assert_eq!(
            refused(&shop, Method::POST, "/api/domains/shop.example/purge"),
            None
        );
        assert_eq!(
            refused(&shop, Method::POST, "/api/domains/other.example/purge"),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            refused(&shop, Method::GET, "/api/logs?domain=shop.example"),
            None
        );
        assert_eq!(
            refused(&shop, Method::GET, "/api/logs"),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            refused(&shop, Method::GET, "/api/overview?domain=shop.example"),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            refused(&shop, Method::POST, "/api/bans"),
            Some(StatusCode::FORBIDDEN)
        );
    }

    #[test]
    fn every_route_of_the_router_has_a_requirement() {
        let routes: &[(Method, &str)] = &[
            (Method::GET, "metrics/guide"),
            (Method::GET, "reports"),
            (Method::PUT, "reports/settings"),
            (Method::GET, "reports/r1"),
            (Method::DELETE, "reports/r1"),
            (Method::GET, "overview"),
            (Method::GET, "logs"),
            (Method::GET, "analytics"),
            (Method::GET, "traffic/domains"),
            (Method::GET, "domains"),
            (Method::POST, "domains"),
            (Method::GET, "domains/a"),
            (Method::PUT, "domains/a"),
            (Method::DELETE, "domains/a"),
            (Method::POST, "domains/a/purge"),
            (Method::GET, "domains/a/cache"),
            (Method::GET, "domains/a/error-pages/502"),
            (Method::POST, "domains/a/cache/test"),
            (Method::POST, "domains/a/under-attack"),
            (Method::GET, "under-attack"),
            (Method::GET, "signatures"),
            (Method::GET, "simulation"),
            (Method::POST, "simulation"),
            (Method::POST, "simulation/abort"),
            (Method::POST, "domains/a/api/openapi"),
            (Method::POST, "domains/a/api/keys"),
            (Method::POST, "signatures/a/s/enforce"),
            (Method::DELETE, "signatures/a/s"),
            (Method::POST, "under-attack"),
            (Method::PUT, "under-attack/settings"),
            (Method::GET, "domains/a/certificate"),
            (Method::PUT, "domains/a/certificate"),
            (Method::POST, "domains/a/certificate/renew"),
            (Method::GET, "certificates"),
            (Method::GET, "settings"),
            (Method::PUT, "settings/telemetry"),
            (Method::PUT, "settings/xdp"),
            (Method::GET, "upstreams"),
            (Method::POST, "edge/check"),
            (Method::PUT, "settings/ja4"),
            (Method::GET, "settings/node"),
            (Method::PUT, "settings/listeners"),
            (Method::PUT, "settings/panel"),
            (Method::PUT, "settings/acme"),
            (Method::PUT, "settings/cache"),
            (Method::PUT, "settings/observability"),
            (Method::PUT, "settings/cluster"),
            (Method::PUT, "settings/ipv6"),
            (Method::PUT, "settings/identity"),
            (Method::POST, "settings/cluster/rotate-key"),
            (Method::GET, "tls"),
            (Method::PUT, "domains/a/tls"),
            (Method::GET, "activity"),
            (Method::GET, "backup/config"),
            (Method::GET, "backup/archive"),
            (Method::GET, "backup/points"),
            (Method::POST, "backup/points"),
            (Method::PUT, "backup/schedule"),
            (Method::GET, "backup/points/p"),
            (Method::DELETE, "backup/points/p"),
            (Method::POST, "backup/points/p/preview"),
            (Method::POST, "backup/points/p/apply"),
            (Method::POST, "backup/preview"),
            (Method::POST, "backup/apply"),
            (Method::GET, "xdp"),
            (Method::PUT, "xdp/limits"),
            (Method::PUT, "xdp/node-limits"),
            (Method::PUT, "xdp/synproxy"),
            (Method::PUT, "xdp/quic"),
            (Method::PUT, "xdp/trusted"),
            (Method::GET, "xdp/drops"),
            (Method::GET, "xdp/captures"),
            (Method::POST, "xdp/captures"),
            (Method::GET, "xdp/captures/c"),
            (Method::DELETE, "xdp/captures/c"),
            (Method::GET, "cluster/sync"),
            (Method::POST, "cluster/sync/promote"),
            (Method::POST, "cluster/sync/demote"),
            (Method::POST, "cluster/sync/held"),
            (Method::DELETE, "cluster/sync/held"),
            (Method::GET, "cluster/preview"),
            (Method::GET, "xdp/firewall"),
            (Method::PUT, "xdp/firewall"),
            (Method::POST, "xdp/firewall/confirm"),
            (Method::PUT, "xdp/protocols"),
            (Method::GET, "feeds"),
            (Method::PUT, "feeds"),
            (Method::POST, "feeds/schedule-preview"),
            (Method::POST, "feeds/f/update"),
            (Method::POST, "feeds/f/apply-held"),
            (Method::GET, "feeds/f/history"),
            (Method::GET, "countries"),
            (Method::PUT, "countries"),
            (Method::POST, "countries/update"),
            (Method::POST, "countries/import"),
            (Method::POST, "countries/de/apply-held"),
            (Method::GET, "countries/de/history"),
            (Method::GET, "asns"),
            (Method::PUT, "asns"),
            (Method::POST, "asns"),
            (Method::POST, "asns/update"),
            (Method::GET, "asns/lookup"),
            (Method::POST, "asns/a/apply-held"),
            (Method::GET, "asns/a/history"),
            (Method::GET, "threats"),
            (Method::POST, "threats/promote"),
            (Method::POST, "threats/forget"),
            (Method::PUT, "settings/scan"),
            (Method::PUT, "settings/pages"),
            (Method::PUT, "settings/threats"),
            (Method::GET, "agents"),
            (Method::PUT, "agents/sources"),
            (Method::POST, "agents/test"),
            (Method::PUT, "agents/bots/list.txt"),
            (Method::DELETE, "agents/bots/list.txt"),
            (Method::GET, "ipsets"),
            (Method::PUT, "ipsets/malicious/list.txt"),
            (Method::DELETE, "ipsets/malicious/list.txt"),
            (Method::PUT, "ipsets/malicious/list.txt/xdp"),
            (Method::GET, "templates/errors/502.html"),
            (Method::PUT, "templates/errors/502.html"),
            (Method::GET, "bans"),
            (Method::GET, "bans/manual"),
            (Method::POST, "bans"),
            (Method::PATCH, "bans/203.0.113.0/24"),
            (Method::DELETE, "bans/203.0.113.7"),
            (Method::GET, "notifications"),
            (Method::PUT, "notifications"),
            (Method::POST, "notifications/test"),
            (Method::DELETE, "presets/manual"),
            (Method::DELETE, "presets/ratelimit"),
        ];
        let blank = uri("/");
        for (method, path) in routes {
            let parts: Vec<&str> = path.split('/').collect();
            assert!(
                matches!(requirement(method, &parts, &blank), Requirement::Needs(..)),
                "{method} /api/{path}"
            );
        }
    }

    #[test]
    fn only_listed_networks_may_present_a_limited_token() {
        let open = grant(&[(ApiArea::Stats, Read)], &[]);
        assert!(open.admits("198.51.100.9".parse().expect("ip")));

        let mut config = token([(ApiArea::Stats, Read)].into_iter().collect(), &[], None);
        config.networks = vec!["203.0.113.0/24".to_string(), "2001:db8::/32".to_string()];
        let limited = TokenGrant::new(config);
        assert!(limited.admits("203.0.113.40".parse().expect("ip")));
        assert!(limited.admits("::ffff:203.0.113.40".parse().expect("ip")));
        assert!(limited.admits("2001:db8::5".parse().expect("ip")));
        assert!(!limited.admits("198.51.100.9".parse().expect("ip")));
    }

    #[test]
    fn only_bearer_tokens_with_the_prefix_count() {
        let request = |value: &str| {
            Request::builder()
                .header(AUTHORIZATION, value)
                .body(())
                .expect("request")
        };

        assert_eq!(presented(&request("Bearer ddp_x.y")), Some("ddp_x.y"));
        assert_eq!(presented(&request("bearer ddp_x.y")), Some("ddp_x.y"));
        assert_eq!(presented(&request("Bearer other")), None);
        assert_eq!(presented(&request("Basic ddp_x.y")), None);
    }
}
