use super::{FeedSchedule, Ratio};
use crate::agents::{AgentFormat, AgentSyntax, KeepWhere};
use serde::{Deserialize, Serialize};

/// User-Agent sets downloaded on a schedule into `agents/<category>/<name>.txt`. They run in the
/// feed engine, on the nodes `feeds.fetch_on` names, and share its names, state and history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AgentsConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<AgentSourceConfig>,
}

/// Every field but `name` may come from `preset`; a field given here wins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSourceConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// A built-in category to extend, or a custom one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<AgentFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syntax: Option<AgentSyntax>,
    /// The CSV column, by header name or 1-based number, or the JSON field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<KeepWhere>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<FeedSchedule>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_insecure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_entries: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_shrink_ratio: Option<Ratio>,
}

impl AgentsConfig {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}

impl AgentSourceConfig {
    #[must_use]
    pub fn from_preset(name: &str, preset: &str) -> Self {
        Self {
            name: name.to_owned(),
            preset: Some(preset.to_owned()),
            category: None,
            url: None,
            format: None,
            syntax: None,
            column: None,
            keep: None,
            schedule: None,
            allow_insecure: false,
            max_bytes: None,
            min_entries: None,
            max_shrink_ratio: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_source_reads_its_options_and_refuses_unknown_ones() {
        let config: AgentsConfig = serde_json::from_value(json!({ "sources": [{
            "name": "fp-low",
            "category": "malicious",
            "url": "https://example.com/agents.csv",
            "format": "csv",
            "syntax": "glob",
            "column": "http_user_agent",
            "keep": { "column": "metadata_fp_risk", "values": ["none", "low"] },
            "schedule": { "every": "24h" }
        }] }))
        .expect("config");
        let source = &config.sources[0];
        assert_eq!(source.format, Some(AgentFormat::Csv));
        assert_eq!(source.syntax, Some(AgentSyntax::Glob));
        assert_eq!(source.keep.as_ref().expect("keep").values.len(), 2);
        assert!(
            serde_json::from_value::<AgentsConfig>(
                json!({ "sources": [{ "name": "x", "bogus": 1 }] })
            )
            .is_err()
        );
        assert_eq!(
            serde_json::to_value(AgentsConfig::default()).expect("json"),
            json!({})
        );
    }
}
