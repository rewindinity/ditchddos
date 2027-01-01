use super::{PathMatchType, RuleAction, WafAction};
use serde::{Deserialize, Serialize};

pub const MAX_LOGIN_ENDPOINTS: usize = 16;
pub const MAX_ACCOUNT_FIELD_CHARS: usize = 128;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginMode {
    #[default]
    Off,
    /// Counts and reports what would be refused.
    Observe,
    On,
}

/// Where the account name of a sign-in is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountSource {
    /// A field of the form or JSON body, by its content type.
    #[default]
    Body,
    /// The user name of HTTP Basic authentication.
    Basic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginEndpoint {
    pub path: String,
    #[serde(default = "exact")]
    pub match_type: PathMatchType,
    /// Requests with another method are not sign-ins.
    #[serde(default = "post")]
    pub method: String,
    #[serde(default)]
    pub account_from: AccountSource,
    /// The body field that holds the account; dots go into JSON objects, as in `user.email`.
    #[serde(default)]
    pub account_field: String,
    /// Backend answers that mean a failed sign-in.
    #[serde(default = "failure_statuses")]
    pub failure_statuses: Vec<u16>,
    /// A redirect whose `Location` contains this text is a failed sign-in too.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub failure_location: String,
}

const fn exact() -> PathMatchType {
    PathMatchType::Exact
}

fn post() -> String {
    "POST".to_owned()
}

fn failure_statuses() -> Vec<u16> {
    vec![401, 403]
}

/// Counts failed sign-ins by what the backend answers. Off until endpoints are named.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoginConfig {
    pub mode: LoginMode,
    pub endpoints: Vec<LoginEndpoint>,
    pub window_secs: u64,
    /// Failures of one account, from any address, before `account_action`. `0` is off.
    pub account_failures: u64,
    /// `challenge` by default: a refusal would let anyone lock an account out by failing on it.
    pub account_action: RuleAction,
    /// Failures of one client, on any account, before `client_action`. `0` is off.
    pub client_failures: u64,
    pub client_action: RuleAction,
}

impl Default for LoginConfig {
    fn default() -> Self {
        Self {
            mode: LoginMode::Off,
            endpoints: Vec::new(),
            window_secs: 900,
            account_failures: 10,
            account_action: WafAction::Challenge.into(),
            client_failures: 20,
            client_action: WafAction::Drop.into(),
        }
    }
}

impl LoginConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// # Errors
/// Too many endpoints, a path or method that cannot match, a status outside 100–599, an account
/// field that is missing or too long, or a window of zero or more than a day.
pub fn validate_login(config: &LoginConfig, domain: &str) -> Result<(), String> {
    let name = format!("{domain}: login");
    if config.endpoints.len() > MAX_LOGIN_ENDPOINTS {
        return Err(format!("{name}: at most {MAX_LOGIN_ENDPOINTS} endpoints"));
    }
    if !(1..=86_400).contains(&config.window_secs) {
        return Err(format!("{name}.window_secs must be 1 to 86400"));
    }
    if config.mode != LoginMode::Off && config.endpoints.is_empty() {
        return Err(format!("{name}: name at least one sign-in path"));
    }
    for endpoint in &config.endpoints {
        let name = format!("{name}: `{}`", endpoint.path);
        if endpoint.match_type != PathMatchType::Regex && !endpoint.path.starts_with('/') {
            return Err(format!("{name}: the path must start with /"));
        }
        if http::Method::from_bytes(endpoint.method.as_bytes()).is_err() {
            return Err(format!("{name}: `{}` is not a method", endpoint.method));
        }
        if endpoint
            .failure_statuses
            .iter()
            .any(|status| !(100..600).contains(status))
        {
            return Err(format!("{name}: failure_statuses must be 100 to 599"));
        }
        if endpoint.failure_statuses.is_empty() && endpoint.failure_location.is_empty() {
            return Err(format!(
                "{name}: needs failure_statuses or failure_location"
            ));
        }
        if endpoint.account_field.chars().count() > MAX_ACCOUNT_FIELD_CHARS {
            return Err(format!("{name}: account_field is too long"));
        }
        if endpoint.account_from == AccountSource::Body
            && endpoint.account_field.trim().is_empty()
            && config.account_failures > 0
        {
            return Err(format!(
                "{name}: account_field names the form or JSON field with the account; set \
                 account_failures to 0 to count by client only"
            ));
        }
    }
    Ok(())
}
