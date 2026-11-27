use serde::{Deserialize, Serialize};
use std::fmt;

pub const MAX_API_KEY_BYTES: usize = 256;
pub const DEFAULT_REPORT_THRESHOLD: u32 = 5;
pub const DEFAULT_REPORT_COOLDOWN_SECS: u64 = 24 * 3600;
/// Both services refuse a second report of one address within 15 to 20 minutes.
pub const MIN_REPORT_COOLDOWN_SECS: u64 = 1800;

/// What the node does with the addresses its own bans caught. Each service reports only once its
/// key is set, and keys apply to every node, since each node reports what it banned itself.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ThreatsConfig {
    pub report_enabled: bool,
    /// Violations of one address that start a public report. `0` never reports.
    pub report_threshold: u32,
    /// Between two reports of one address to one service.
    pub report_cooldown_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abuseipdb_api_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sniffcat_api_key: Option<String>,
}

impl Default for ThreatsConfig {
    fn default() -> Self {
        Self {
            report_enabled: false,
            report_threshold: DEFAULT_REPORT_THRESHOLD,
            report_cooldown_secs: DEFAULT_REPORT_COOLDOWN_SECS,
            abuseipdb_api_key: None,
            sniffcat_api_key: None,
        }
    }
}

impl fmt::Debug for ThreatsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThreatsConfig")
            .field("report_enabled", &self.report_enabled)
            .field("report_threshold", &self.report_threshold)
            .field("report_cooldown_secs", &self.report_cooldown_secs)
            .field("abuseipdb", &self.abuseipdb_api_key.is_some())
            .field("sniffcat", &self.sniffcat_api_key.is_some())
            .finish()
    }
}

pub fn validate_threats(config: &ThreatsConfig) -> Result<(), String> {
    if config.report_cooldown_secs < MIN_REPORT_COOLDOWN_SECS {
        return Err(format!(
            "threats.report_cooldown_secs must be at least {MIN_REPORT_COOLDOWN_SECS}"
        ));
    }
    for (name, key) in [
        ("abuseipdb_api_key", &config.abuseipdb_api_key),
        ("sniffcat_api_key", &config.sniffcat_api_key),
    ] {
        if let Some(key) = key
            && (key.is_empty()
                || key.len() > MAX_API_KEY_BYTES
                || !key.bytes().all(|byte| byte.is_ascii_graphic()))
        {
            return Err(format!(
                "threats.{name} must be printable ASCII of at most {MAX_API_KEY_BYTES} bytes"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_never_show_in_debug_output() {
        let config = ThreatsConfig {
            abuseipdb_api_key: Some("secret-key".into()),
            ..ThreatsConfig::default()
        };
        assert!(!format!("{config:?}").contains("secret-key"));
    }

    #[test]
    fn a_cooldown_below_the_service_limit_is_refused() {
        let config = ThreatsConfig {
            report_cooldown_secs: 60,
            ..ThreatsConfig::default()
        };
        assert!(validate_threats(&config).is_err());
    }
}
