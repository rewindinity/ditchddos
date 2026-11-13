use super::{OptimizationConfig, PathMatchType};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_COLLAPSE_MAX_BYTES: u64 = 8 * 1024 * 1024;
pub const DEFAULT_COLLAPSE_WAIT_MS: u64 = 5000;
pub const MAX_CACHE_RULES: usize = 128;
const MAX_OBJECT_BYTES_CEILING: u64 = 1024 * 1024 * 1024;
const MAX_COLLAPSE_WAIT_MS: u64 = 60_000;
const MAX_RULE_ID_CHARS: usize = 64;
pub const LEGACY_RULE_ID: &str = "legacy";
pub const UNDER_ATTACK_HTML_RULE_ID: &str = "under-attack-html";

/// `rules` are tried in order and the first match decides. Without them, the domain's legacy
/// `cache_*` settings act as one rule named `legacy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CacheConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<CacheRule>>,
    pub serve_stale: ServeStale,
    pub collapse_misses: bool,
    pub max_object_bytes: u64,
    pub collapse_max_bytes: u64,
    pub collapse_wait_ms: u64,
    /// Set only in the request path's configuration while Under Attack is on. Never in a file.
    #[serde(skip)]
    pub under_attack: Option<UnderAttackCaching>,
}

/// What Under Attack mode adds to a domain's caching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnderAttackCaching {
    pub anonymous_html_secs: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            rules: None,
            serve_stale: ServeStale::default(),
            collapse_misses: true,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            collapse_max_bytes: DEFAULT_COLLAPSE_MAX_BYTES,
            collapse_wait_ms: DEFAULT_COLLAPSE_WAIT_MS,
            under_attack: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServeStale {
    /// An expired entry is served while one background request refreshes it.
    pub while_revalidate_secs: u64,
    /// An expired entry is served when the backend fails, times out or answers `5xx`.
    pub if_error_secs: u64,
}

impl ServeStale {
    /// Under Attack keeps every cacheable answer servable through a refresh and an outage.
    pub const UNDER_ATTACK: Self = Self {
        while_revalidate_secs: 60,
        if_error_secs: 86_400,
    };

    #[must_use]
    pub fn widened(self, other: Self) -> Self {
        Self {
            while_revalidate_secs: self.while_revalidate_secs.max(other.while_revalidate_secs),
            if_error_secs: self.if_error_secs.max(other.if_error_secs),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheAction {
    Bypass,
    Cache,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheRule {
    pub id: String,
    #[serde(default)]
    pub when: CacheCondition,
    pub action: CacheAction,
    #[serde(default)]
    pub edge_ttl: EdgeTtl,
    #[serde(default)]
    pub browser_ttl: BrowserTtl,
    /// Keyed by a status code or a class such as `5xx`. Overrides `edge_ttl`; `0` never stores.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub status_ttl: BTreeMap<String, u64>,
    #[serde(default)]
    pub key: CacheKeyConfig,
    /// Requests carrying one of these cookies go to the backend. A trailing `*` matches a prefix.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_on_cookies: Vec<String>,
    /// Stores a response that sets cookies, without them. DitchDDoS's own cookies are never stored.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strip_set_cookie: bool,
    /// Stores a response whose `Vary` names headers outside the key.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ignore_vary: bool,
    /// Stores a `Cache-Control: private` response under an `override` edge TTL.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cache_private: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheCondition {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_type: Option<PathMatchType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    /// Empty means `GET` and `HEAD`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<Presence>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<CacheHeaderCondition>,
    /// Cookies that must be present.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cookies: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    Present,
    Absent,
}

/// Present, or equal to `equals` when it is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheHeaderCondition {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum EdgeTtl {
    /// Honours `Cache-Control` and `Expires`, falling back to `default_secs`.
    RespectOrigin {
        #[serde(default)]
        default_secs: u64,
    },
    Override {
        secs: u64,
    },
}

impl Default for EdgeTtl {
    fn default() -> Self {
        Self::RespectOrigin { default_secs: 0 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrowserTtl {
    #[default]
    Respect,
    /// Rewrites `Cache-Control` towards the client.
    Override { secs: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheKeyConfig {
    pub query: QueryKey,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cookies: Vec<String>,
}

/// `"include"` (sorted and normalized), `"ignore"`, `{ "only": [...] }` or `{ "except": [...] }`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(try_from = "QueryKeyRepr", into = "QueryKeyRepr")]
pub enum QueryKey {
    #[default]
    Include,
    Ignore,
    Only(Vec<String>),
    Except(Vec<String>),
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum QueryKeyRepr {
    Word(String),
    Only { only: Vec<String> },
    Except { except: Vec<String> },
}

impl TryFrom<QueryKeyRepr> for QueryKey {
    type Error = String;

    fn try_from(repr: QueryKeyRepr) -> Result<Self, String> {
        match repr {
            QueryKeyRepr::Word(word) if word == "include" => Ok(Self::Include),
            QueryKeyRepr::Word(word) if word == "ignore" => Ok(Self::Ignore),
            QueryKeyRepr::Word(word) => Err(format!(
                "a query key is `include`, `ignore`, `{{\"only\": [...]}}` or `{{\"except\": [...]}}`, not `{word}`"
            )),
            QueryKeyRepr::Only { only } => Ok(Self::Only(only)),
            QueryKeyRepr::Except { except } => Ok(Self::Except(except)),
        }
    }
}

impl From<QueryKey> for QueryKeyRepr {
    fn from(key: QueryKey) -> Self {
        match key {
            QueryKey::Include => Self::Word("include".to_string()),
            QueryKey::Ignore => Self::Word("ignore".to_string()),
            QueryKey::Only(only) => Self::Only { only },
            QueryKey::Except(except) => Self::Except { except },
        }
    }
}

impl OptimizationConfig {
    /// The rules in force: none with `cache_enabled` off, the configured ones, or the legacy
    /// settings as one rule.
    #[must_use]
    pub fn cache_rules(&self) -> Vec<CacheRule> {
        if !self.cache_enabled {
            return Vec::new();
        }
        if let Some(rules) = &self.cache.rules {
            return rules.clone();
        }
        let ttl = self.cache_ttl_secs;
        let (edge_ttl, browser_ttl) = if self.override_cache_control {
            (
                EdgeTtl::Override { secs: ttl },
                BrowserTtl::Override { secs: ttl },
            )
        } else {
            (
                EdgeTtl::RespectOrigin { default_secs: ttl },
                BrowserTtl::Respect,
            )
        };
        vec![CacheRule {
            id: LEGACY_RULE_ID.to_string(),
            when: CacheCondition {
                extensions: self.cached_extensions.clone(),
                ..CacheCondition::default()
            },
            action: CacheAction::Cache,
            edge_ttl,
            browser_ttl,
            status_ttl: BTreeMap::new(),
            key: CacheKeyConfig::default(),
            bypass_on_cookies: Vec::new(),
            strip_set_cookie: false,
            ignore_vary: false,
            cache_private: false,
        }]
    }
}

/// A status code such as `404`, or a class such as `5xx`.
#[must_use]
pub fn parse_status_key(key: &str) -> Option<(u16, bool)> {
    match key.as_bytes() {
        [class @ b'1'..=b'5', b'x' | b'X', b'x' | b'X'] => Some((u16::from(class - b'0'), true)),
        _ => key
            .parse::<u16>()
            .ok()
            .filter(|code| (100..600).contains(code))
            .map(|code| (code, false)),
    }
}

/// The node's own cache settings. Never pushed by the panel, since a path is per machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NodeCacheConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<DiskCacheConfig>,
}

/// Objects larger than `ram_max_object_bytes` are kept in files under `path` instead of memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskCacheConfig {
    pub path: std::path::PathBuf,
    pub max_bytes: u64,
    #[serde(default = "default_ram_max_object_bytes")]
    pub ram_max_object_bytes: u64,
}

pub const DEFAULT_RAM_MAX_OBJECT_BYTES: u64 = 1024 * 1024;
const MIN_DISK_BYTES: u64 = 16 * 1024 * 1024;

const fn default_ram_max_object_bytes() -> u64 {
    DEFAULT_RAM_MAX_OBJECT_BYTES
}

pub fn validate_node_cache(cache: &NodeCacheConfig) -> Result<(), String> {
    let Some(disk) = &cache.disk else {
        return Ok(());
    };
    if !disk.path.is_absolute() {
        return Err(format!(
            "cache.disk.path `{}` is not absolute",
            disk.path.display()
        ));
    }
    if disk.max_bytes < MIN_DISK_BYTES {
        return Err(format!("cache.disk.max_bytes is at least {MIN_DISK_BYTES}"));
    }
    if disk.ram_max_object_bytes > MAX_OBJECT_BYTES_CEILING {
        return Err(format!(
            "cache.disk.ram_max_object_bytes is at most {MAX_OBJECT_BYTES_CEILING}"
        ));
    }
    Ok(())
}

pub fn validate_cache(optimization: &OptimizationConfig, domain: &str) -> Result<(), String> {
    let cache = &optimization.cache;
    let name = format!("domain `{domain}` optimization.cache");
    if cache.max_object_bytes == 0 || cache.max_object_bytes > MAX_OBJECT_BYTES_CEILING {
        return Err(format!(
            "{name}.max_object_bytes is between 1 and {MAX_OBJECT_BYTES_CEILING}"
        ));
    }
    if cache.collapse_max_bytes > cache.max_object_bytes {
        return Err(format!(
            "{name}.collapse_max_bytes is at most max_object_bytes"
        ));
    }
    if cache.collapse_wait_ms > MAX_COLLAPSE_WAIT_MS {
        return Err(format!(
            "{name}.collapse_wait_ms is at most {MAX_COLLAPSE_WAIT_MS}"
        ));
    }
    let Some(rules) = &cache.rules else {
        return Ok(());
    };
    if rules.len() > MAX_CACHE_RULES {
        return Err(format!("{name} has more than {MAX_CACHE_RULES} rules"));
    }
    let mut ids = HashSet::new();
    for rule in rules {
        let rule_name = format!("{name} rule `{}`", rule.id);
        let id_ok = !rule.id.is_empty()
            && rule.id.len() <= MAX_RULE_ID_CHARS
            && rule
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        if !id_ok {
            return Err(format!(
                "{name}: a rule ID is 1 to {MAX_RULE_ID_CHARS} letters, digits, `-`, `_` or `.`, not `{}`",
                rule.id
            ));
        }
        if !ids.insert(rule.id.as_str())
            || [LEGACY_RULE_ID, UNDER_ATTACK_HTML_RULE_ID].contains(&rule.id.as_str())
        {
            return Err(format!("{rule_name} is used twice or is reserved"));
        }
        let when = &rule.when;
        if when.match_type.is_some() != when.pattern.is_some() {
            return Err(format!(
                "{rule_name} names a match type without a pattern, or the reverse"
            ));
        }
        if when.match_type == Some(PathMatchType::Regex)
            && let Some(pattern) = &when.pattern
        {
            regex::Regex::new(pattern)
                .map_err(|err| format!("{rule_name}: invalid regex `{pattern}`: {err}"))?;
        }
        for method in &when.methods {
            let parsed = http::Method::from_bytes(method.as_bytes())
                .map_err(|_| format!("{rule_name}: `{method}` is no HTTP method"))?;
            if rule.action == CacheAction::Cache
                && parsed != http::Method::GET
                && parsed != http::Method::HEAD
            {
                return Err(format!(
                    "{rule_name} caches only GET and HEAD, not `{method}`"
                ));
            }
        }
        let names = when
            .headers
            .iter()
            .map(|header| &header.name)
            .chain(&rule.key.headers);
        for header in names {
            http::HeaderName::from_bytes(header.as_bytes())
                .map_err(|_| format!("{rule_name}: `{header}` is no header name"))?;
        }
        for key in rule.status_ttl.keys() {
            if parse_status_key(key).is_none() {
                return Err(format!(
                    "{rule_name}: status_ttl key `{key}` is neither a status code nor a class such as `5xx`"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_plan_example_parses_and_round_trips() {
        let json = serde_json::json!({
            "rules": [
                { "id": "api", "when": { "match_type": "prefix", "pattern": "/api/" }, "action": "bypass" },
                { "id": "static", "when": { "extensions": [".css", ".js", ".png", ".woff2", ".mp4"] },
                  "action": "cache", "edge_ttl": { "mode": "override", "secs": 86400 },
                  "browser_ttl": { "mode": "override", "secs": 3600 }, "key": { "query": "ignore" } },
                { "id": "blog", "when": { "match_type": "prefix", "pattern": "/blog/", "methods": ["GET", "HEAD"] },
                  "action": "cache", "edge_ttl": { "mode": "respect_origin", "default_secs": 300 },
                  "bypass_on_cookies": ["session", "wordpress_logged_in_*"],
                  "status_ttl": { "200": 300, "301": 3600, "404": 60 } }
            ],
            "serve_stale": { "while_revalidate_secs": 60, "if_error_secs": 86400 },
            "collapse_misses": true,
            "max_object_bytes": 67_108_864
        });
        let cache: CacheConfig = serde_json::from_value(json).expect("parses");
        let rules = cache.rules.as_ref().expect("rules");
        assert_eq!(rules[1].key.query, QueryKey::Ignore);
        assert_eq!(
            rules[2].edge_ttl,
            EdgeTtl::RespectOrigin { default_secs: 300 }
        );
        let again: CacheConfig =
            serde_json::from_value(serde_json::to_value(&cache).expect("json")).expect("again");
        assert_eq!(again, cache);

        let only: CacheKeyConfig =
            serde_json::from_str(r#"{ "query": { "only": ["page"] } }"#).expect("only");
        assert_eq!(only.query, QueryKey::Only(vec!["page".to_string()]));
        assert!(serde_json::from_str::<CacheKeyConfig>(r#"{ "query": "sorted" }"#).is_err());
    }

    #[test]
    fn legacy_settings_become_one_rule() {
        let mut optimization = OptimizationConfig::default();
        let legacy = optimization.cache_rules();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].id, LEGACY_RULE_ID);
        assert_eq!(
            legacy[0].edge_ttl,
            EdgeTtl::RespectOrigin { default_secs: 3600 }
        );
        assert_eq!(legacy[0].when.extensions, optimization.cached_extensions);

        optimization.override_cache_control = true;
        assert_eq!(
            optimization.cache_rules()[0].browser_ttl,
            BrowserTtl::Override { secs: 3600 }
        );
        optimization.cache.rules = Some(Vec::new());
        assert!(optimization.cache_rules().is_empty());
        optimization.cache.rules = None;
        optimization.cache_enabled = false;
        assert!(optimization.cache_rules().is_empty());
    }

    #[test]
    fn status_keys_take_codes_and_classes() {
        assert_eq!(parse_status_key("404"), Some((404, false)));
        assert_eq!(parse_status_key("5xx"), Some((5, true)));
        assert_eq!(parse_status_key("6xx"), None);
        assert_eq!(parse_status_key("99"), None);
        assert_eq!(parse_status_key("2xxx"), None);
    }

    #[test]
    fn validation_names_the_rule_at_fault() {
        let check = |rules: serde_json::Value| {
            let mut optimization = OptimizationConfig::default();
            optimization.cache.rules = Some(serde_json::from_value(rules).expect("rules"));
            validate_cache(&optimization, "a.example")
        };
        assert!(check(serde_json::json!([{ "id": "ok", "action": "cache" }])).is_ok());
        for bad in [
            serde_json::json!([{ "id": "x", "action": "cache" }, { "id": "x", "action": "bypass" }]),
            serde_json::json!([{ "id": "legacy", "action": "cache" }]),
            serde_json::json!([{ "id": "bad id", "action": "cache" }]),
            serde_json::json!([{ "id": "p", "action": "cache", "when": { "methods": ["POST"] } }]),
            serde_json::json!([{ "id": "s", "action": "cache", "status_ttl": { "2xxx": 1 } }]),
            serde_json::json!([{ "id": "h", "action": "cache", "key": { "headers": ["bad header"] } }]),
            serde_json::json!([{ "id": "m", "action": "cache", "when": { "pattern": "/x" } }]),
        ] {
            assert!(check(bad.clone()).is_err(), "{bad}");
        }
    }
}
