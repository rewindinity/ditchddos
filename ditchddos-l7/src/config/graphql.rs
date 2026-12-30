use super::ApiMode;
use serde::{Deserialize, Serialize};

pub const MAX_GRAPHQL_PATHS: usize = 32;
const MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;

/// Limits on what one GraphQL request may ask for, read from the query before the backend runs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GraphqlConfig {
    pub mode: ApiMode,
    /// Path prefixes, such as `/graphql`.
    pub paths: Vec<String>,
    /// Fields inside fields.
    pub max_depth: u32,
    /// Fields an answer may hold: each counts as one, times the `first`, `last` or `limit` of every
    /// list around it.
    pub max_cost: u64,
    pub max_aliases: u32,
    /// Operations in one request.
    pub max_batch: u32,
    /// Whether anyone may ask for the schema (`__schema` and `__type`).
    pub allow_introspection: bool,
    pub max_query_bytes: u32,
    /// The query with its variables.
    pub max_body_bytes: u64,
}

impl Default for GraphqlConfig {
    fn default() -> Self {
        Self {
            mode: ApiMode::Off,
            paths: Vec::new(),
            max_depth: 12,
            max_cost: 5_000,
            max_aliases: 30,
            max_batch: 10,
            allow_introspection: false,
            max_query_bytes: 32 * 1024,
            max_body_bytes: 1024 * 1024,
        }
    }
}

impl GraphqlConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// By the path as sent or as `normalized`, since backends differ in which of the two they serve.
    #[must_use]
    pub fn covers(&self, raw: &str, normalized: &str) -> bool {
        self.mode != ApiMode::Off
            && self.paths.iter().any(|prefix| {
                crate::waf::prefix_matches(prefix, normalized)
                    || crate::waf::prefix_matches(prefix, raw)
            })
    }

    /// # Errors
    /// Says which setting of `domain` is out of range.
    pub fn validate(&self, domain: &str) -> Result<(), String> {
        let name = format!("{domain}: waf.graphql");
        if self.paths.len() > MAX_GRAPHQL_PATHS
            || self.paths.iter().any(|path| !path.starts_with('/'))
        {
            return Err(format!(
                "{name}.paths: at most {MAX_GRAPHQL_PATHS} prefixes, each starting with /"
            ));
        }
        if self.mode != ApiMode::Off && self.paths.is_empty() {
            return Err(format!("{name}.paths names no path, such as /graphql"));
        }
        for (key, value, max) in [
            (
                "max_depth",
                u64::from(self.max_depth),
                crate::graphql::MAX_NESTING as u64,
            ),
            ("max_cost", self.max_cost, u64::MAX),
            ("max_batch", u64::from(self.max_batch), 1_000),
            (
                "max_query_bytes",
                u64::from(self.max_query_bytes),
                1024 * 1024,
            ),
            ("max_body_bytes", self.max_body_bytes, MAX_BODY_BYTES),
        ] {
            if value == 0 || value > max {
                return Err(format!("{name}.{key} must be 1 to {max}"));
            }
        }
        Ok(())
    }
}
