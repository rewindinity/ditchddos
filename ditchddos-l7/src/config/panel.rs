use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanelTheme {
    #[default]
    Dark,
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiTokenScope {
    /// `GET` and `HEAD` only.
    #[default]
    Read,
    Write,
}

/// Only a digest of the secret is kept, so a token cannot be shown again after it is created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiTokenConfig {
    pub id: String,
    pub name: String,
    /// SHA-256 of the secret part, in hex.
    pub digest: String,
    #[serde(default)]
    pub scope: ApiTokenScope,
    pub created: u64,
    /// Unix seconds. `None` never expires.
    #[serde(default)]
    pub expires: Option<u64>,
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
