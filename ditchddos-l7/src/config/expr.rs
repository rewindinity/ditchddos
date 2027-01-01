use serde::{Deserialize, Serialize};

pub const MAX_EXPRESSION_RULES: usize = 100;
pub const MAX_CONDITION_NODES: usize = 64;
pub const MAX_CONDITION_DEPTH: usize = 6;
pub const MAX_RULE_NAME_CHARS: usize = 64;

/// Basic keeps the matrix of switches; advanced runs the ordered expression rules in place of the
/// network, geo and bot rules, and leaves request inspection and rate limits as configured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    #[default]
    Basic,
    Advanced,
}

impl WafMode {
    #[must_use]
    pub const fn is_basic(&self) -> bool {
        matches!(self, Self::Basic)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExprAction {
    /// Stops every later rule and lets the request through.
    Pass,
    /// Ends the expression rules only: the path filter, rate limits and Under Attack still judge
    /// the request.
    Allow,
    Block,
    Challenge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExprField {
    ClientIp,
    /// A loaded IP set of any category, by name.
    IpSet,
    Asn,
    Country,
    /// Where the client comes from or what it claims to be: see [`SOURCES`].
    Source,
    /// A User-Agent category, built-in or custom, by name.
    AgentSet,
    UserAgent,
    UriPath,
    /// The whole `Referer` header, empty without one.
    Referer,
    /// The host of the `Origin` header, or of `Referer` where there is no `Origin` or it is
    /// `null`; lowercase, without port or credentials, and empty without either header.
    RefererHost,
    /// `suspect_path`, `lfi`, `sqli`, `xss` or `any`.
    Suspect,
    /// The request method, such as `POST`.
    Method,
    /// The requested host, lowercase and without the port.
    Host,
    /// `1.0`, `1.1`, `2` or `3`.
    HttpVersion,
    /// The header in `name`; several of one name are joined with `, `.
    Header,
    /// The cookie in `name`. Any cookie of that name may match.
    Cookie,
    /// The query parameter in `name`, decoded, or the whole raw query without a `name`. Any
    /// parameter of that name may match.
    Query,
    /// The JA4 TLS fingerprint; empty without TLS.
    Ja4,
    /// The HTTP/2 fingerprint `settings|window_update|priority|pseudo_headers`; empty outside
    /// HTTP/2 over TCP.
    Http2Fingerprint,
}

impl ExprField {
    /// Whether [`Predicate::name`] must, may or may not be set.
    #[must_use]
    pub const fn takes_name(self) -> Option<bool> {
        match self {
            Self::Header | Self::Cookie => Some(true),
            Self::Query => Some(false),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExprOp {
    Eq,
    Ne,
    In,
    NotIn,
    Contains,
    StartsWith,
    EndsWith,
    Matches,
}

pub const SOURCES: [&str; 10] = [
    "bad_network",
    "uptime_monitor",
    "verified_bot",
    "known_bot",
    "seo_bot",
    "search_crawler",
    "ai_scraper",
    "scanner",
    "cli_tool",
    "other_bot",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Predicate {
    pub field: ExprField,
    /// Which header, cookie or query parameter.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub op: ExprOp,
    /// For `eq`, `ne` and the text operators.
    #[serde(default)]
    pub value: String,
    /// For `in` and `not_in`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Condition {
    All { of: Vec<Condition> },
    Any { of: Vec<Condition> },
    Not { of: Box<Condition> },
    Match(Predicate),
}

impl Condition {
    #[must_use]
    pub fn size(&self) -> usize {
        match self {
            Self::All { of } | Self::Any { of } => 1 + of.iter().map(Self::size).sum::<usize>(),
            Self::Not { of } => 1 + of.size(),
            Self::Match(_) => 1,
        }
    }

    #[must_use]
    pub fn depth(&self) -> usize {
        match self {
            Self::All { of } | Self::Any { of } => {
                1 + of.iter().map(Self::depth).max().unwrap_or(0)
            }
            Self::Not { of } => 1 + of.depth(),
            Self::Match(_) => 1,
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

fn enabled() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpressionRule {
    pub name: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// Counts what the rule would stop and leaves the request to the next rule.
    #[serde(default, skip_serializing_if = "is_false")]
    pub observe: bool,
    pub when: Condition,
    pub then: ExprAction,
    /// What happens when the condition does not hold. Without it, the next rule decides.
    #[serde(default, rename = "else", skip_serializing_if = "Option::is_none")]
    pub otherwise: Option<ExprAction>,
}

pub fn validate_expressions(rules: &[ExpressionRule], scope: &str) -> Result<(), String> {
    if rules.len() > MAX_EXPRESSION_RULES {
        return Err(format!(
            "{scope}: at most {MAX_EXPRESSION_RULES} expression rules"
        ));
    }
    for (index, rule) in rules.iter().enumerate() {
        let name = rule.name.trim();
        if name.is_empty()
            || name.chars().count() > MAX_RULE_NAME_CHARS
            || name.chars().any(char::is_control)
        {
            return Err(format!(
                "{scope}: rule {} needs a name of 1 to {MAX_RULE_NAME_CHARS} characters",
                index + 1
            ));
        }
        if rules[..index].iter().any(|other| other.name.trim() == name) {
            return Err(format!("{scope}: the rule name `{name}` is used twice"));
        }
        if rule.when.size() > MAX_CONDITION_NODES || rule.when.depth() > MAX_CONDITION_DEPTH {
            return Err(format!("{scope}: rule `{name}` has too large a condition"));
        }
    }
    Ok(())
}
