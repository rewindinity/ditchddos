use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanelTheme {
    #[default]
    Dark,
    /// Black backgrounds for OLED screens.
    Oled,
    Light,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanelAccent {
    #[default]
    Orange,
    Red,
    Blue,
    Green,
    Purple,
    Yellow,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PanelAppearance {
    pub theme: PanelTheme,
    pub accent: PanelAccent,
    /// `None` lets each browser use its own language.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

/// One part of the panel API that a token may be granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiArea {
    Stats,
    Reports,
    Activity,
    Domains,
    Cache,
    Certificates,
    UnderAttack,
    Bans,
    Threats,
    Xdp,
    Datasets,
    Notifications,
    Settings,
    System,
    Backup,
    /// Packet captures, which hold the first bytes of other people's packets.
    Captures,
    /// The self-test of releases before 0.0.6. It grants nothing now, and stays so that stored tokens
    /// and users with it still load.
    Simulation,
}

impl ApiArea {
    pub const ALL: [Self; 16] = [
        Self::Stats,
        Self::Reports,
        Self::Activity,
        Self::Domains,
        Self::Cache,
        Self::Certificates,
        Self::UnderAttack,
        Self::Bans,
        Self::Threats,
        Self::Xdp,
        Self::Datasets,
        Self::Notifications,
        Self::Settings,
        Self::System,
        Self::Backup,
        Self::Captures,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stats => "stats",
            Self::Reports => "reports",
            Self::Activity => "activity",
            Self::Domains => "domains",
            Self::Cache => "cache",
            Self::Certificates => "certificates",
            Self::UnderAttack => "under_attack",
            Self::Bans => "bans",
            Self::Threats => "threats",
            Self::Xdp => "xdp",
            Self::Datasets => "datasets",
            Self::Notifications => "notifications",
            Self::Settings => "settings",
            Self::System => "system",
            Self::Backup => "backup",
            Self::Captures => "captures",
            Self::Simulation => "simulation",
        }
    }
}

/// `Write` includes `Read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiAccess {
    Read,
    Write,
}

pub type ApiPermissions = BTreeMap<ApiArea, ApiAccess>;

pub const MAX_TOKEN_DOMAINS: usize = 64;
pub const MAX_TOKEN_NETWORKS: usize = 32;

/// Only a digest of the secret is kept, so a token cannot be shown again after it is created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredApiToken")]
pub struct ApiTokenConfig {
    pub id: String,
    pub name: String,
    /// SHA-256 of the secret part, in hex.
    pub digest: String,
    pub permissions: ApiPermissions,
    /// Empty reaches every domain; otherwise only routes tied to one of these.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Empty accepts the token from any address the panel admits.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    pub created: u64,
    /// Unix seconds. `None` never expires.
    pub expires: Option<u64>,
}

impl ApiTokenConfig {
    pub fn allows(&self, area: ApiArea, access: ApiAccess) -> bool {
        self.permissions
            .get(&area)
            .is_some_and(|held| *held >= access)
    }

    pub fn everything(access: ApiAccess) -> ApiPermissions {
        ApiArea::ALL
            .into_iter()
            .map(|area| (area, access))
            .collect()
    }

    /// Shared by the token form and `check-config`, so both refuse the same limits.
    pub fn check_limits(domains: &[String], networks: &[String]) -> Result<(), String> {
        if domains.len() > MAX_TOKEN_DOMAINS {
            return Err(format!("a token names at most {MAX_TOKEN_DOMAINS} domains"));
        }
        for domain in domains {
            let valid = !domain.is_empty()
                && domain.len() <= 253
                && domain == super::normalize_domain(domain).as_ref()
                && domain
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-._*".contains(&byte));
            if !valid {
                return Err(format!("`{domain}` is not a lowercase domain name"));
            }
        }
        if networks.len() > MAX_TOKEN_NETWORKS {
            return Err(format!(
                "a token names at most {MAX_TOKEN_NETWORKS} networks"
            ));
        }
        if let Some(bad) = networks
            .iter()
            .find(|network| crate::ipset::parse_cidr_entry(network).is_none())
        {
            return Err(format!("`{bad}` is not an IP address or a subnet"));
        }
        Ok(())
    }
}

/// Tokens written before per-area permissions carried one `scope` for the whole API.
#[derive(Deserialize)]
struct StoredApiToken {
    id: String,
    name: String,
    digest: String,
    #[serde(default)]
    scope: Option<ApiAccess>,
    #[serde(default)]
    permissions: Option<ApiPermissions>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    networks: Vec<String>,
    created: u64,
    #[serde(default)]
    expires: Option<u64>,
}

impl From<StoredApiToken> for ApiTokenConfig {
    fn from(stored: StoredApiToken) -> Self {
        let permissions = stored
            .permissions
            .unwrap_or_else(|| Self::everything(stored.scope.unwrap_or(ApiAccess::Read)));
        Self {
            id: stored.id,
            name: stored.name,
            digest: stored.digest,
            permissions,
            domains: stored.domains,
            networks: stored.networks,
            created: stored.created,
            expires: stored.expires,
        }
    }
}

pub const MAX_PANEL_USERS: usize = 50;
pub const MAX_USERNAME_CHARS: usize = 64;

/// Someone besides the admin who signs in to the panel. What they may do is given as for an API
/// token; account settings, API tokens and other users stay with the admin.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelUserConfig {
    /// 12 hex digits; stays when the name changes.
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub permissions: ApiPermissions,
    /// Empty reaches every domain; otherwise only routes tied to one of these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Empty lets them sign in from any address the panel admits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// Kept with its settings but unable to sign in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    pub created: u64,
}

impl std::fmt::Debug for PanelUserConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PanelUserConfig")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_hash", &"<set>")
            .field("permissions", &self.permissions)
            .field("domains", &self.domains)
            .field("networks", &self.networks)
            .field("disabled", &self.disabled)
            .field("created", &self.created)
            .finish()
    }
}

impl PanelUserConfig {
    /// A sign-in name: letters, digits and `.`, `_`, `-`, `@`.
    pub fn check_username(username: &str) -> Result<(), String> {
        let chars = username.chars().count();
        if chars == 0 || chars > MAX_USERNAME_CHARS {
            return Err(format!(
                "a username has 1 to {MAX_USERNAME_CHARS} characters"
            ));
        }
        if !username
            .chars()
            .all(|c| c.is_alphanumeric() || "._-@".contains(c))
        {
            return Err(format!(
                "`{username}`: a username holds letters, digits and . _ - @ only"
            ));
        }
        Ok(())
    }

    /// As an API token, so one permission table covers both.
    pub fn as_token(&self) -> ApiTokenConfig {
        ApiTokenConfig {
            id: format!("user-{}", self.id),
            name: self.username.clone(),
            digest: String::new(),
            permissions: self.permissions.clone(),
            domains: self.domains.clone(),
            networks: self.networks.clone(),
            created: self.created,
            expires: None,
        }
    }
}

/// A WebAuthn credential of the admin. Nothing in it is secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyConfig {
    /// The credential ID, base64url.
    pub id: String,
    pub name: String,
    /// The host name it was registered at; the browser offers it nowhere else.
    pub rp_id: String,
    /// COSE: -7 ES256, -8 EdDSA, -257 RS256.
    pub algorithm: i64,
    /// Base64url: an uncompressed P-256 point, an Ed25519 key, or a DER `RSAPublicKey`.
    pub public_key: String,
    #[serde(default)]
    pub sign_count: u32,
    /// The authenticator checked a PIN or biometric at registration, so the passkey may sign in
    /// without the password.
    #[serde(default)]
    pub user_verified: bool,
    pub created: u64,
    #[serde(default)]
    pub last_used: Option<u64>,
}

pub const MAX_PASSKEYS: usize = 20;

/// Restore points written by the panel on a timer, into `state/backups/` on this node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackupScheduleConfig {
    /// `0` turns the timer off. Restore points can still be made by hand.
    pub every_hours: u32,
    /// The oldest automatic restore points go first. Ones made by hand are kept until deleted.
    pub keep: u32,
    pub include_sets: bool,
    pub include_templates: bool,
}

impl Default for BackupScheduleConfig {
    fn default() -> Self {
        Self {
            every_hours: 0,
            keep: 14,
            include_sets: true,
            include_templates: true,
        }
    }
}

pub const MAX_BACKUP_KEEP: u32 = 365;
pub const MAX_API_TOKENS: usize = 32;

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(extra: serde_json::Value) -> ApiTokenConfig {
        let mut value = serde_json::json!({
            "id": "a1b2c3d4e5f6", "name": "ci", "digest": "d", "created": 1,
        });
        if let (Some(base), Some(extra)) = (value.as_object_mut(), extra.as_object()) {
            base.extend(extra.clone());
        }
        serde_json::from_value(value).expect("token")
    }

    #[test]
    fn a_legacy_scope_becomes_the_same_access_everywhere() {
        let write = stored(serde_json::json!({ "scope": "write" }));
        assert!(
            ApiArea::ALL
                .iter()
                .all(|area| write.allows(*area, ApiAccess::Write))
        );

        let read = stored(serde_json::json!({}));
        assert!(read.allows(ApiArea::Backup, ApiAccess::Read));
        assert!(!read.allows(ApiArea::Backup, ApiAccess::Write));

        let written = serde_json::to_value(&write).expect("json");
        assert!(written.get("scope").is_none());
        assert_eq!(written["permissions"]["under_attack"], "write");
    }

    #[test]
    fn explicit_permissions_grant_only_what_they_name() {
        let token = stored(serde_json::json!({
            "scope": "write", "permissions": { "stats": "read", "cache": "write" },
        }));
        assert!(token.allows(ApiArea::Stats, ApiAccess::Read));
        assert!(!token.allows(ApiArea::Stats, ApiAccess::Write));
        assert!(token.allows(ApiArea::Cache, ApiAccess::Read));
        assert!(!token.allows(ApiArea::Domains, ApiAccess::Read));
    }

    #[test]
    fn limits_take_lowercase_names_and_real_networks() {
        let ok = |domains: &[&str], networks: &[&str]| {
            let owned = |list: &[&str]| {
                list.iter()
                    .map(|item| (*item).to_string())
                    .collect::<Vec<_>>()
            };
            ApiTokenConfig::check_limits(&owned(domains), &owned(networks)).is_ok()
        };
        assert!(ok(
            &["shop.example", "*.cdn.example"],
            &["203.0.113.0/24", "2001:db8::1"]
        ));
        assert!(!ok(&["Shop.example"], &[]));
        assert!(!ok(&["shop example"], &[]));
        assert!(!ok(&[""], &[]));
        assert!(!ok(&[], &["203.0.113.0/33"]));
    }
}
