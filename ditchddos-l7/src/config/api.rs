use serde::{Deserialize, Serialize};
use std::fmt;

pub const MAX_API_ENDPOINTS: usize = 2_000;
pub const MAX_API_KEYS: usize = 1_000;
pub const MAX_API_PATHS: usize = 32;
pub const DEFAULT_API_BODY_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiMode {
    Off,
    /// Logs what `enforce` would refuse and lets it through.
    #[default]
    Log,
    Enforce,
}

/// A subset of JSON Schema: types, required properties, enums, lengths, ranges and nesting.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BodySchema {
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub properties: std::collections::BTreeMap<String, BodySchema>,
    /// `false` refuses properties not named in `properties`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additional_properties: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Box<BodySchema>>,
    #[serde(rename = "enum", skip_serializing_if = "Vec::is_empty")]
    pub enumeration: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum: Option<serde_json::Number>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum: Option<serde_json::Number>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiEndpoint {
    /// `/users/{id}`: a `{name}` segment matches any one segment.
    pub path: String,
    pub methods: Vec<String>,
    /// Query parameters a request must carry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_query: Vec<String>,
    /// Checked for a JSON body; `None` takes any body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<BodySchema>,
}

/// A key presented in `header`, stored as the SHA-256 of its value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyEntry {
    pub name: String,
    pub sha256: String,
}

impl fmt::Debug for ApiKeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyEntry")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApiAuth {
    ApiKey {
        #[serde(default = "default_key_header")]
        header: String,
        keys: Vec<ApiKeyEntry>,
    },
    /// `Authorization: Bearer <jwt>` signed with HS256 under `hs256_secret`, or RS256 or ES256
    /// under a key of `jwks_url`.
    Jwt {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hs256_secret: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issuer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audience: Option<String>,
        #[serde(default = "default_leeway")]
        leeway_secs: u64,
        /// Refuses tokens without `exp`, which would otherwise stay valid for ever.
        #[serde(default = "default_require_exp")]
        require_exp: bool,
    },
}

fn default_key_header() -> String {
    "x-api-key".to_string()
}

const fn default_leeway() -> u64 {
    60
}

const fn default_require_exp() -> bool {
    true
}

impl fmt::Debug for ApiAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApiKey { header, keys } => f
                .debug_struct("ApiKey")
                .field("header", header)
                .field("keys", &keys.len())
                .finish(),
            Self::Jwt {
                hs256_secret,
                jwks_url,
                issuer,
                audience,
                leeway_secs,
                require_exp,
            } => f
                .debug_struct("Jwt")
                .field("hs256_secret", &hs256_secret.as_ref().map(|_| "<redacted>"))
                .field("jwks_url", jwks_url)
                .field("issuer", issuer)
                .field("audience", audience)
                .field("leeway_secs", leeway_secs)
                .field("require_exp", require_exp)
                .finish(),
        }
    }
}

/// Requests per window for each API key or JWT subject, whatever address it comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectLimit {
    pub requests: u64,
    pub window_secs: u64,
    /// Subjects tracked at once; past it the least recent are forgotten.
    #[serde(default = "default_subjects")]
    pub max_subjects: usize,
}

const fn default_subjects() -> usize {
    100_000
}

/// API protection of one domain: which paths are its API, their contract and who may call them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    pub mode: ApiMode,
    /// Path prefixes, such as `/api/`. Under Attack never shows a challenge page on them.
    pub paths: Vec<String>,
    /// From an imported OpenAPI 3 document, or written by hand. Empty checks no contract.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<ApiEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<ApiAuth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<SubjectLimit>,
    /// The largest JSON body read for a schema check.
    pub max_body_bytes: u64,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            mode: ApiMode::Log,
            paths: Vec::new(),
            endpoints: Vec::new(),
            auth: None,
            limit: None,
            max_body_bytes: DEFAULT_API_BODY_BYTES,
        }
    }
}

impl ApiConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the request belongs to the API, by its path as sent or as `normalized`
    /// ([`crate::waf::RequestPath`]): backends differ in which of the two they serve, so an API
    /// path must not lose its protection through another spelling.
    #[must_use]
    pub fn covers(&self, raw: &str, normalized: &str) -> bool {
        self.mode != ApiMode::Off
            && self.paths.iter().any(|prefix| {
                let prefix = prefix.trim_end_matches('*');
                crate::waf::prefix_matches(prefix, normalized)
                    || crate::waf::prefix_matches(prefix, raw)
            })
    }
}

/// # Errors
/// Too many entries, a path or prefix that does not start with `/`, an unknown method, a key
/// digest that is not 64 hex digits, or a JWT setting without a key source.
pub fn validate_api(config: &ApiConfig, domain: &str) -> Result<(), String> {
    let name = format!("{domain}: api");
    if config.paths.len() > MAX_API_PATHS || config.paths.iter().any(|path| !path.starts_with('/'))
    {
        return Err(format!(
            "{name}.paths: at most {MAX_API_PATHS} prefixes, each starting with /"
        ));
    }
    if config.endpoints.len() > MAX_API_ENDPOINTS {
        return Err(format!(
            "{name}.endpoints holds more than {MAX_API_ENDPOINTS} entries"
        ));
    }
    for endpoint in &config.endpoints {
        if !endpoint.path.starts_with('/') || endpoint.methods.is_empty() {
            return Err(format!(
                "{name}: endpoint `{}` needs a path from / and a method",
                endpoint.path
            ));
        }
        if let Some(method) = endpoint
            .methods
            .iter()
            .find(|method| http::Method::from_bytes(method.as_bytes()).is_err())
        {
            return Err(format!("{name}: `{method}` is no HTTP method"));
        }
    }
    match &config.auth {
        Some(ApiAuth::ApiKey { header, keys }) => {
            if http::HeaderName::from_bytes(header.as_bytes()).is_err() || keys.len() > MAX_API_KEYS
            {
                return Err(format!(
                    "{name}.auth: a valid header and at most {MAX_API_KEYS} keys"
                ));
            }
            if keys.iter().any(|key| {
                key.sha256.len() != 64 || !key.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            }) {
                return Err(format!(
                    "{name}.auth: each key is stored as 64 hex digits of SHA-256"
                ));
            }
        }
        Some(ApiAuth::Jwt {
            hs256_secret,
            jwks_url,
            ..
        }) => {
            if hs256_secret.is_none() && jwks_url.is_none() {
                return Err(format!(
                    "{name}.auth: a JWT check needs hs256_secret or jwks_url"
                ));
            }
            if hs256_secret
                .as_ref()
                .is_some_and(|secret| secret.len() < 32)
            {
                return Err(format!(
                    "{name}.auth: hs256_secret must be at least 32 bytes"
                ));
            }
            if jwks_url
                .as_ref()
                .is_some_and(|url| !url.starts_with("https://") && !url.starts_with("http://"))
            {
                return Err(format!(
                    "{name}.auth: jwks_url must be an http:// or https:// address"
                ));
            }
        }
        None => {}
    }
    if let Some(limit) = config.limit
        && (limit.requests == 0 || limit.window_secs == 0 || limit.max_subjects == 0)
    {
        return Err(format!(
            "{name}.limit: requests, window_secs and max_subjects must be at least 1"
        ));
    }
    Ok(())
}
