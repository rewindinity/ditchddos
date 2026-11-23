use super::{ChallengeType, PathMatchType, XdpLimitsOverride};
use serde::{Deserialize, Serialize};

pub const MAX_BYPASS_ENTRIES: usize = 256;
pub const MAX_POW_EXTRA_ZEROS: u8 = 4;
const MAX_HOLD_SECS: u64 = 7 * 86_400;
const MAX_TRUSTED_WINDOW_SECS: u64 = 86_400;
const MIN_CLEARANCE_TTL_SECS: u64 = 60;

/// Kept as `f64` in JSON. Compared bit for bit, so that configurations stay `Eq`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Factor(pub f64);

impl Eq for Factor {}

impl Factor {
    /// Rounds up and keeps at least one, so that a factor never turns a limit into a ban on sight.
    #[must_use]
    pub fn scale(self, limit: u64) -> u64 {
        if limit == 0 {
            return 0;
        }
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let scaled = (limit as f64 * self.0).ceil() as u64;
        scaled.clamp(1, limit)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiPathsAction {
    /// Rate limits only.
    #[default]
    Pass,
    Drop,
}

/// What a client with no clearance and no standing gets while the mode is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewClientPolicy {
    #[default]
    Challenge,
    Drop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassPath {
    pub match_type: PathMatchType,
    pub pattern: String,
}

/// Writes the global block and the per-domain override from one field list, so that the two
/// cannot drift apart.
macro_rules! under_attack_settings {
    ($($(#[$doc:meta])* $field:ident: $kind:ty = $default:expr,)*) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(default, deny_unknown_fields)]
        pub struct UnderAttackConfig {
            $($(#[$doc])* pub $field: $kind,)*
        }

        impl Default for UnderAttackConfig {
            fn default() -> Self {
                Self { $($field: $default,)* }
            }
        }

        /// A domain's departures from the global `under_attack` block, field by field.
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(default, deny_unknown_fields)]
        pub struct UnderAttackOverride {
            $(#[serde(skip_serializing_if = "Option::is_none")] pub $field: Option<$kind>,)*
        }

        impl UnderAttackOverride {
            #[must_use]
            pub fn resolve(&self, global: &UnderAttackConfig) -> UnderAttackConfig {
                UnderAttackConfig {
                    $($field: self.$field.clone().unwrap_or_else(|| global.$field.clone()),)*
                }
            }

            #[must_use]
            pub fn is_empty(&self) -> bool {
                true $(&& self.$field.is_none())*
            }
        }
    };
}

under_attack_settings! {
    /// Turns the mode on when the attack detector opens an L7 incident for the domain.
    auto: bool = true,
    /// Also when it opens an L3 incident on the node.
    auto_on_l3: bool = false,
    /// The panel turns the mode on for every node when any node reports the incident.
    cluster_wide: bool = false,
    min_active_secs: u64 = 900,
    auto_off_after_secs: u64 = 600,
    challenge: ChallengeType = ChallengeType::JsPow,
    /// Added to `pow_difficulty_zeros` while the mode is on.
    pow_extra_zeros: u8 = 1,
    /// Refuses clearances issued before the mode turned on.
    require_fresh: bool = false,
    /// Replaces the domain's clearance TTL for clearances issued while the mode is on. `0` keeps it.
    clearance_ttl_secs: u64 = 0,
    rate_limit_factor: Factor = Factor(0.5),
    /// Caches HTML for requests without cookies while the mode is on. `0` is off.
    cache_anonymous_html_secs: u64 = 0,
    /// A fetch call cannot solve a challenge page, so these paths are never challenged.
    bypass_paths: Vec<BypassPath> = Vec::new(),
    /// IP, ASN or country sets that are never challenged.
    bypass_sets: Vec<String> = Vec::new(),
    api_paths_action: ApiPathsAction = ApiPathsAction::Pass,
    /// Clients that were seen without a single violation within this long before the mode turned on
    /// are never challenged, for apps that cannot solve a challenge. `0` is off.
    trusted_window_secs: u64 = 300,
    /// How long a client must have behaved, without a gap longer than `trusted_window_secs`, before
    /// the mode turned on. An automatic activation follows the attack it reacts to, so standing
    /// earned shortly before it is usually the attack's own.
    trusted_min_age_secs: u64 = 600,
    new_client_policy: NewClientPolicy = NewClientPolicy::Challenge,
    /// Bans a client served more than this many challenges within `unsolved_window_secs` without
    /// solving one, as a flood never does. `0` is off.
    unsolved_challenges: u64 = 40,
    unsolved_window_secs: u64 = 60,
    unsolved_ban_secs: u64 = 600,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnderAttackSynProxy {
    /// Forces the SYN proxy on while any domain on the node is under attack or an L3 incident is open.
    #[default]
    On,
    /// Leaves it as `xdp.synproxy` says.
    Off,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct XdpUnderAttackConfig {
    pub synproxy: UnderAttackSynProxy,
    /// Applied over the node's effective limits while any domain on the node is under attack or an L3
    /// incident is open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<XdpLimitsOverride>,
}

/// Checks a resolved block. `name` says where it came from in error messages.
pub fn validate_under_attack(settings: &UnderAttackConfig, name: &str) -> Result<(), String> {
    if !(settings.rate_limit_factor.0 > 0.0 && settings.rate_limit_factor.0 <= 1.0) {
        return Err(format!(
            "{name}.rate_limit_factor must be above 0 and at most 1"
        ));
    }
    if settings.pow_extra_zeros > MAX_POW_EXTRA_ZEROS {
        return Err(format!(
            "{name}.pow_extra_zeros is at most {MAX_POW_EXTRA_ZEROS}"
        ));
    }
    for (field, secs) in [
        ("min_active_secs", settings.min_active_secs),
        ("auto_off_after_secs", settings.auto_off_after_secs),
        (
            "cache_anonymous_html_secs",
            settings.cache_anonymous_html_secs,
        ),
        ("clearance_ttl_secs", settings.clearance_ttl_secs),
    ] {
        if secs > MAX_HOLD_SECS {
            return Err(format!("{name}.{field} is at most {MAX_HOLD_SECS} seconds"));
        }
    }
    if settings.unsolved_challenges > 0 {
        if !(1..=MAX_TRUSTED_WINDOW_SECS).contains(&settings.unsolved_window_secs) {
            return Err(format!(
                "{name}.unsolved_window_secs must be 1 to {MAX_TRUSTED_WINDOW_SECS} seconds"
            ));
        }
        if !(1..=MAX_HOLD_SECS).contains(&settings.unsolved_ban_secs) {
            return Err(format!(
                "{name}.unsolved_ban_secs must be 1 to {MAX_HOLD_SECS} seconds"
            ));
        }
    }
    for (field, secs) in [
        ("trusted_window_secs", settings.trusted_window_secs),
        ("trusted_min_age_secs", settings.trusted_min_age_secs),
    ] {
        if secs > MAX_TRUSTED_WINDOW_SECS {
            return Err(format!(
                "{name}.{field} is at most {MAX_TRUSTED_WINDOW_SECS} seconds"
            ));
        }
    }
    if settings.clearance_ttl_secs != 0 && settings.clearance_ttl_secs < MIN_CLEARANCE_TTL_SECS {
        return Err(format!(
            "{name}.clearance_ttl_secs is 0 or at least {MIN_CLEARANCE_TTL_SECS} seconds"
        ));
    }
    if settings.bypass_paths.len() > MAX_BYPASS_ENTRIES
        || settings.bypass_sets.len() > MAX_BYPASS_ENTRIES
    {
        return Err(format!(
            "{name} lists more than {MAX_BYPASS_ENTRIES} bypass paths or sets"
        ));
    }
    if settings
        .bypass_paths
        .iter()
        .any(|path| path.pattern.trim().is_empty())
    {
        return Err(format!("{name}.bypass_paths has an empty pattern"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_override_replaces_only_the_fields_it_sets() {
        let global = UnderAttackConfig {
            auto: true,
            min_active_secs: 300,
            ..UnderAttackConfig::default()
        };
        let domain: UnderAttackOverride =
            serde_json::from_str(r#"{ "rate_limit_factor": 0.25, "auto": false }"#).expect("json");

        let resolved = domain.resolve(&global);

        assert!(!resolved.auto);
        assert_eq!(resolved.min_active_secs, 300);
        assert_eq!(resolved.rate_limit_factor, Factor(0.25));
        assert!(UnderAttackOverride::default().is_empty());
        assert!(serde_json::from_str::<UnderAttackOverride>(r#"{ "autto": true }"#).is_err());
    }

    #[test]
    fn a_factor_scales_up_to_at_least_one() {
        assert_eq!(Factor(0.5).scale(100), 50);
        assert_eq!(Factor(0.5).scale(3), 2);
        assert_eq!(Factor(0.01).scale(10), 1);
        assert_eq!(Factor(0.5).scale(0), 0);
        assert_eq!(Factor(1.0).scale(7), 7);
    }

    #[test]
    fn validation_bounds_each_field() {
        let check = |change: fn(&mut UnderAttackConfig)| {
            let mut settings = UnderAttackConfig::default();
            change(&mut settings);
            validate_under_attack(&settings, "under_attack")
        };
        assert!(check(|_| {}).is_ok());
        assert!(check(|s| s.rate_limit_factor = Factor(0.0)).is_err());
        assert!(check(|s| s.rate_limit_factor = Factor(1.5)).is_err());
        assert!(check(|s| s.rate_limit_factor = Factor(f64::NAN)).is_err());
        assert!(check(|s| s.pow_extra_zeros = 9).is_err());
        assert!(check(|s| s.clearance_ttl_secs = 10).is_err());
        assert!(check(|s| s.min_active_secs = 30 * 86_400).is_err());
        assert!(check(|s| s.unsolved_window_secs = 0).is_err());
        assert!(check(|s| s.unsolved_ban_secs = 0).is_err());
        assert!(
            check(|s| {
                s.unsolved_challenges = 0;
                s.unsolved_ban_secs = 0;
            })
            .is_ok()
        );
    }
}
