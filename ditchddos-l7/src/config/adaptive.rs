use serde::{Deserialize, Serialize};

const MAX_CLIENT_BACKEND_SECS: u64 = 3600;
const MAX_BEHAVIOUR_SCORE: u64 = 1000;
const MAX_MEMORY_SECS: u64 = 30 * 86_400;
const MAX_FACTOR: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdaptiveMode {
    Off,
    /// Measures and counts what it would have stopped.
    #[default]
    Observe,
    Enforce,
}

settings_with_override! {
    /// Limits that follow what requests cost and how a client behaves, for floods that stay under
    /// the limits on their number.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct AdaptiveConfig;
    /// A domain's departures from the global `adaptive` block, field by field.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct AdaptiveOverride;
    pub fn resolve;
    mode: AdaptiveMode = AdaptiveMode::Observe,
    /// Holds back requests while the backend is slower than usual, those of unknown clients first.
    protect_backend: bool = true,
    /// Backend time one client may use a minute before it is challenged; at four times as much it
    /// is refused. `0` is off.
    client_backend_secs: u64 = 30,
    /// Points a client's behaviour within a minute may collect before it is challenged. `0` is off.
    behaviour_score: u64 = 100,
}

impl AdaptiveConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn validate(&self, scope: &str) -> Result<(), String> {
        if self.client_backend_secs > MAX_CLIENT_BACKEND_SECS {
            return Err(format!(
                "{scope}: client_backend_secs is at most {MAX_CLIENT_BACKEND_SECS}"
            ));
        }
        if self.behaviour_score > MAX_BEHAVIOUR_SCORE {
            return Err(format!(
                "{scope}: behaviour_score is at most {MAX_BEHAVIOUR_SCORE}"
            ));
        }
        Ok(())
    }
}

/// Makes each further ban of the same client longer than the one before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RepeatBansConfig {
    pub enabled: bool,
    pub factor: u64,
    /// How long after a ban ends the next one still counts as a repeat.
    pub memory_secs: u64,
    /// No ban grows past this. A rule that asks for a longer one gets what it asks for.
    pub max_ban_secs: u64,
}

impl Default for RepeatBansConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            factor: 4,
            memory_secs: 86_400,
            max_ban_secs: 7 * 86_400,
        }
    }
}

impl RepeatBansConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn validate(&self, scope: &str) -> Result<(), String> {
        if !(2..=MAX_FACTOR).contains(&self.factor) {
            return Err(format!("{scope}: factor must be 2 to {MAX_FACTOR}"));
        }
        for (field, secs) in [
            ("memory_secs", self.memory_secs),
            ("max_ban_secs", self.max_ban_secs),
        ] {
            if !(1..=MAX_MEMORY_SECS).contains(&secs) {
                return Err(format!(
                    "{scope}: {field} must be 1 to {MAX_MEMORY_SECS} seconds"
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DitchConfig;

    #[test]
    fn a_config_from_before_adaptive_protection_only_observes() {
        let config: DitchConfig = serde_json::from_str(r#"{ "node_id": "old" }"#).expect("json");

        assert_eq!(config.adaptive.mode, AdaptiveMode::Observe);
        assert!(!config.repeat_bans.enabled);
        let saved = serde_json::to_value(&config).expect("json");
        assert!(saved.get("adaptive").is_none() && saved.get("repeat_bans").is_none());
    }

    #[test]
    fn a_domain_changes_only_the_fields_it_sets() {
        let global = AdaptiveConfig {
            mode: AdaptiveMode::Enforce,
            client_backend_secs: 10,
            ..AdaptiveConfig::default()
        };
        let own: AdaptiveOverride =
            serde_json::from_str(r#"{ "protect_backend": false }"#).expect("json");

        let resolved = own.resolve(&global);

        assert_eq!(
            (resolved.mode, resolved.client_backend_secs),
            (AdaptiveMode::Enforce, 10)
        );
        assert!(!resolved.protect_backend);
        assert!(serde_json::from_str::<AdaptiveOverride>(r#"{ "mod": "off" }"#).is_err());
    }

    #[test]
    fn values_out_of_range_are_refused() {
        let adaptive = AdaptiveConfig {
            client_backend_secs: 3601,
            ..AdaptiveConfig::default()
        };
        assert!(adaptive.validate("adaptive").is_err());
        assert!(AdaptiveConfig::default().validate("adaptive").is_ok());
        let repeat = |factor, max_ban_secs| RepeatBansConfig {
            factor,
            max_ban_secs,
            ..RepeatBansConfig::default()
        };
        assert!(repeat(1, 60).validate("repeat_bans").is_err());
        assert!(repeat(2, 0).validate("repeat_bans").is_err());
        assert!(repeat(2, 60).validate("repeat_bans").is_ok());
    }
}
