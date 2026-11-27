use super::PathMatchType;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CorsMode {
    /// The backend's headers pass untouched.
    #[default]
    Off,
    /// DitchDDoS answers preflights and writes every `Access-Control-*` header itself.
    Edge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RejectedOrigin {
    /// Answers without CORS headers, so the browser blocks the response.
    #[default]
    OmitHeaders,
    /// Answers `403` at the edge, before the backend.
    Forbid,
}

/// A cross-origin `fetch` cannot solve a challenge page, so paths it calls should not rely on
/// `challenge` actions: with `cors_on_errors` the script at least reads the `403`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CorsConfig {
    pub mode: CorsMode,
    /// `https://app.example.com`, `https://*.example.com`, `null`, or `*` without credentials.
    pub allowed_origins: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub allowed_headers: Vec<String>,
    pub expose_headers: Vec<String>,
    pub allow_credentials: bool,
    pub max_age_secs: u64,
    pub allow_private_network: bool,
    pub rejected_origin: RejectedOrigin,
    /// DitchDDoS's own rejections and challenge pages carry the CORS headers too, so that a script
    /// reads their status instead of an opaque network error.
    pub cors_on_errors: bool,
    /// The first match replaces the fields it sets.
    pub paths: Vec<CorsPathRule>,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            mode: CorsMode::Off,
            allowed_origins: Vec::new(),
            allowed_methods: vec!["GET".into(), "HEAD".into(), "POST".into()],
            allowed_headers: Vec::new(),
            expose_headers: Vec::new(),
            allow_credentials: false,
            max_age_secs: 600,
            allow_private_network: false,
            rejected_origin: RejectedOrigin::OmitHeaders,
            cors_on_errors: true,
            paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorsPathRule {
    pub match_type: PathMatchType,
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_origins: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_headers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expose_headers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_credentials: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_private_network: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SecurityPreset {
    #[default]
    Off,
    /// `X-Content-Type-Options`, `Referrer-Policy` and `X-Frame-Options`.
    Basic,
    /// `basic` plus HSTS over TLS and `Cross-Origin-Opener-Policy`.
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderOp {
    Set,
    Append,
    SetIfAbsent,
    /// Takes an exact name, or a prefix ending in `*`.
    Remove,
}

/// Values may hold `{client_ip}`, `{country}`, `{ray_id}`, `{ja4}`, `{scheme}`, `{host}` and
/// `{domain}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderRule {
    pub op: HeaderOp,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<HeaderCondition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HeaderCondition {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_type: Option<PathMatchType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Response rules only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusRange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HeadersConfig {
    /// Adds its headers only where the backend sent none and no explicit rule names them.
    pub security_preset: SecurityPreset,
    /// Also applies response rules and the preset to DitchDDoS's own error responses. Challenge
    /// pages never get them, because their CSP and cookies are DitchDDoS's own.
    pub apply_to_errors: bool,
    /// Applied after `X-Forwarded-*` and `X-Real-IP`, which they cannot change.
    pub request: Vec<HeaderRule>,
    /// Applied when a response is served, so they never reach the cache.
    pub response: Vec<HeaderRule>,
}

/// Written as `"404"`, `"5xx"` or `"500-504"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusRange {
    pub min: u16,
    pub max: u16,
}

impl StatusRange {
    #[must_use]
    pub const fn contains(self, status: u16) -> bool {
        self.min <= status && status <= self.max
    }

    fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        let code = |text: &str| {
            text.trim()
                .parse::<u16>()
                .ok()
                .filter(|code| (100..=599).contains(code))
                .ok_or_else(|| format!("`{raw}` is not a status between 100 and 599"))
        };

        let range = if let Some(class) = raw.strip_suffix("xx").or_else(|| raw.strip_suffix("XX")) {
            let class = code(&format!("{class}00"))?;
            Self {
                min: class,
                max: class + 99,
            }
        } else if let Some((min, max)) = raw.split_once('-') {
            Self {
                min: code(min)?,
                max: code(max)?,
            }
        } else {
            let status = code(raw)?;
            Self {
                min: status,
                max: status,
            }
        };

        if range.min > range.max {
            return Err(format!("status range `{raw}` ends before it starts"));
        }
        Ok(range)
    }
}

impl fmt::Display for StatusRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.min == self.max {
            write!(f, "{}", self.min)
        } else if self.min.is_multiple_of(100) && self.max == self.min + 99 {
            write!(f, "{}xx", self.min / 100)
        } else {
            write!(f, "{}-{}", self.min, self.max)
        }
    }
}

impl Serialize for StatusRange {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for StatusRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Code(u16),
            Text(String),
        }

        let text = match Repr::deserialize(deserializer)? {
            Repr::Code(code) => code.to_string(),
            Repr::Text(text) => text,
        };
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(json: &str) -> Result<StatusRange, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn status_ranges_parse_in_every_form_and_save_in_the_shortest() {
        for (json, min, max, saved) in [
            (r#""404""#, 404, 404, "404"),
            ("404", 404, 404, "404"),
            (r#""5xx""#, 500, 599, "5xx"),
            (r#""2XX""#, 200, 299, "2xx"),
            (r#""500-504""#, 500, 504, "500-504"),
            (r#""400-499""#, 400, 499, "4xx"),
        ] {
            let parsed = range(json).expect(json);
            assert_eq!((parsed.min, parsed.max), (min, max), "{json}");
            assert_eq!(parsed.to_string(), saved);
            assert_eq!(range(&format!("\"{saved}\"")).expect(saved), parsed);
        }

        for broken in [
            r#""6xx""#,
            r#""99""#,
            r#""504-500""#,
            r#""abc""#,
            r#""4x""#,
            "700",
        ] {
            assert!(range(broken).is_err(), "{broken}");
        }
    }

    #[test]
    fn the_plan_example_parses_and_typos_are_refused() {
        let headers: HeadersConfig = serde_json::from_value(serde_json::json!({
            "security_preset": "basic",
            "request": [
                { "op": "set", "name": "X-Edge", "value": "ditchddos" },
                { "op": "remove", "name": "X-Debug-*" }
            ],
            "response": [
                { "op": "set_if_absent", "name": "Cache-Control", "value": "no-store",
                  "when": { "match_type": "prefix", "pattern": "/api/", "status": "2xx" } }
            ]
        }))
        .expect("headers");
        assert_eq!(headers.security_preset, SecurityPreset::Basic);
        assert_eq!(headers.response[0].op, HeaderOp::SetIfAbsent);

        let cors: CorsConfig = serde_json::from_value(serde_json::json!({
            "mode": "edge",
            "allowed_origins": ["https://app.example.com"],
            "rejected_origin": "forbid",
            "paths": [{ "match_type": "prefix", "pattern": "/public/", "allowed_origins": ["*"] }]
        }))
        .expect("cors");
        assert_eq!(cors.mode, CorsMode::Edge);
        assert!(cors.cors_on_errors);
        assert_eq!(cors.paths[0].allow_credentials, None);

        assert!(
            serde_json::from_value::<CorsConfig>(serde_json::json!({ "allowed_origin": [] }))
                .is_err()
        );
        assert!(
            serde_json::from_value::<HeaderRule>(
                serde_json::json!({ "op": "set", "name": "a", "vaule": "b" })
            )
            .is_err()
        );
    }
}
