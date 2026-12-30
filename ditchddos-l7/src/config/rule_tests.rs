use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const MAX_RULE_TESTS: usize = 100;

/// The sample of recent requests that shows what a change of the rules would do. Off unless asked
/// for, since it keeps addresses and paths of visitors in memory for a day.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrafficSampleConfig {
    pub enabled: bool,
}

impl TrafficSampleConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// What a request must meet. `pass` includes one that a rule lets past the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedAnswer {
    Pass,
    Challenge,
    /// Refused, with a ban or without.
    Block,
}

/// "Googlebot gets through", "nobody opens /admin from abroad": kept with the domain so that a
/// change of its rules cannot break it unnoticed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTestCase {
    pub name: String,
    pub expect: ExpectedAnswer,
    pub client_ip: IpAddr,
    /// With its query, such as `/search?q=x`.
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
}

/// # Errors
/// Too many cases, or one without a name or with a path that does not start with `/`.
pub fn validate_rule_tests(cases: &[RuleTestCase], domain: &str) -> Result<(), String> {
    if cases.len() > MAX_RULE_TESTS {
        return Err(format!(
            "{domain}: rule_tests holds more than {MAX_RULE_TESTS} entries"
        ));
    }
    for case in cases {
        let name = &case.name;
        if name.trim().is_empty() || name.chars().count() > 100 {
            return Err(format!(
                "{domain}: a rule test needs a name of at most 100 characters"
            ));
        }
        if !case.path.starts_with('/') || case.path.len() > 4096 {
            return Err(format!(
                "{domain}: the path of rule test `{name}` starts with / and is at most 4096 bytes"
            ));
        }
        if case.body.len() > 8 * 1024
            || case.headers.len() > 32
            || case
                .headers
                .iter()
                .map(|(name, value)| name.len() + value.len())
                .sum::<usize>()
                > 8 * 1024
        {
            return Err(format!(
                "{domain}: rule test `{name}` holds more than 8 KiB of headers or body"
            ));
        }
    }
    Ok(())
}
