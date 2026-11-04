use crate::config::{ChallengeType, RuleAction, WafAction, XdpConfig};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

/// Discriminants are the `preset_id` values of `struct ban_entry` in the XDP program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum BanPreset {
    DitchDdos = 1,
    RateLimit = 2,
    Manual = 3,
}

impl BanPreset {
    pub const ALL: [Self; 3] = [Self::DitchDdos, Self::RateLimit, Self::Manual];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DitchDdos => "ditchddos",
            Self::RateLimit => "ratelimit",
            Self::Manual => "manual",
        }
    }

    /// Mirrors the XDP program, which drops manual bans whatever the preset switches say.
    #[must_use]
    pub const fn drops_under(self, xdp: &XdpConfig) -> bool {
        match self {
            Self::DitchDdos => xdp.preset_ditchddos,
            Self::RateLimit => xdp.preset_ratelimit,
            Self::Manual => true,
        }
    }

    #[must_use]
    pub const fn ban_rule_id(self) -> &'static str {
        match self {
            Self::DitchDdos => "ban:ditchddos",
            Self::RateLimit => "ban:ratelimit",
            Self::Manual => "ban:manual",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WafVerdict {
    /// Ends the current stage only; later stages still run.
    Pass,
    /// Explicit whitelist match: skips every remaining stage.
    Bypass,
    Drop {
        status: StatusCode,
    },
    /// `ban_secs: 0` rejects at L7 without a ban, because `0` means permanent in the XDP ban map.
    FullDrop {
        status: StatusCode,
        ban_secs: u64,
        preset: BanPreset,
    },
    /// The type demanded, or `None` for the domain's `active_type`.
    Challenge(Option<ChallengeType>),
}

impl WafVerdict {
    #[must_use]
    pub const fn from_action(action: WafAction, ban_secs: u64) -> Self {
        match action {
            WafAction::Pass => Self::Pass,
            WafAction::Drop => Self::Drop {
                status: StatusCode::FORBIDDEN,
            },
            WafAction::FullDrop => Self::FullDrop {
                status: StatusCode::FORBIDDEN,
                ban_secs,
                preset: BanPreset::DitchDdos,
            },
            WafAction::Challenge => Self::Challenge(None),
        }
    }

    #[must_use]
    pub const fn from_rule(rule: RuleAction, default_ban_secs: u64) -> Self {
        let ban_secs = match rule.ban_secs {
            Some(ban_secs) => ban_secs,
            None => default_ban_secs,
        };
        match rule.action {
            WafAction::Challenge => Self::Challenge(rule.challenge),
            action => Self::from_action(action, ban_secs),
        }
    }

    #[must_use]
    pub const fn action(self) -> WafAction {
        match self {
            Self::Pass | Self::Bypass => WafAction::Pass,
            Self::Drop { .. } => WafAction::Drop,
            Self::FullDrop { .. } => WafAction::FullDrop,
            Self::Challenge(_) => WafAction::Challenge,
        }
    }

    #[must_use]
    pub const fn stops_pipeline(self) -> bool {
        !matches!(self, Self::Pass)
    }

    pub(super) const fn severity(self) -> u8 {
        match self {
            Self::Pass | Self::Bypass => 0,
            Self::Challenge(_) => 1,
            Self::Drop { .. } => 2,
            Self::FullDrop { .. } => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WafDecision {
    pub rule_id: Cow<'static, str>,
    pub verdict: WafVerdict,
}

impl WafDecision {
    #[must_use]
    pub fn new(rule_id: impl Into<Cow<'static, str>>, verdict: WafVerdict) -> Self {
        Self {
            rule_id: rule_id.into(),
            verdict,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_challenge_rule_carries_the_type_it_names() {
        let named = RuleAction::challenge(ChallengeType::Turnstile);

        assert_eq!(
            WafVerdict::from_rule(named, 60),
            WafVerdict::Challenge(Some(ChallengeType::Turnstile))
        );
        assert_eq!(
            WafVerdict::from_rule(WafAction::Challenge.into(), 60),
            WafVerdict::Challenge(None)
        );
    }

    #[test]
    fn preset_names_match_their_serialized_form() {
        for preset in BanPreset::ALL {
            assert_eq!(
                serde_json::to_string(&preset).expect("json"),
                format!("\"{}\"", preset.as_str())
            );
        }
    }

    #[test]
    fn configured_actions_map_to_verdicts() {
        assert_eq!(
            WafVerdict::from_action(WafAction::Pass, 60),
            WafVerdict::Pass
        );
        assert_eq!(
            WafVerdict::from_action(WafAction::Drop, 60),
            WafVerdict::Drop {
                status: StatusCode::FORBIDDEN
            }
        );
        assert_eq!(
            WafVerdict::from_action(WafAction::FullDrop, 60),
            WafVerdict::FullDrop {
                status: StatusCode::FORBIDDEN,
                ban_secs: 60,
                preset: BanPreset::DitchDdos
            }
        );
        assert_eq!(
            WafVerdict::from_action(WafAction::Challenge, 60),
            WafVerdict::Challenge(None)
        );
    }

    #[test]
    fn a_rule_duration_overrides_the_domain_default() {
        let ban = |rule| match WafVerdict::from_rule(rule, 60) {
            WafVerdict::FullDrop { ban_secs, .. } => ban_secs,
            other => panic!("not a full-drop: {other:?}"),
        };
        let rule = |ban_secs| RuleAction {
            action: WafAction::FullDrop,
            ban_secs,
            challenge: None,
        };

        assert_eq!(ban(WafAction::FullDrop.into()), 60);
        assert_eq!(ban(rule(Some(86_400))), 86_400);
        assert_eq!(ban(rule(Some(0))), 0, "an explicit 0 means no ban");
    }

    #[test]
    fn a_duration_changes_nothing_on_other_actions() {
        for action in [WafAction::Pass, WafAction::Drop, WafAction::Challenge] {
            let rule = RuleAction {
                action,
                ban_secs: Some(5),
                challenge: None,
            };

            assert_eq!(
                WafVerdict::from_rule(rule, 60),
                WafVerdict::from_action(action, 60)
            );
        }
    }

    #[test]
    fn verdicts_report_the_action_taken() {
        for action in [
            WafAction::Pass,
            WafAction::Drop,
            WafAction::FullDrop,
            WafAction::Challenge,
        ] {
            assert_eq!(WafVerdict::from_action(action, 60).action(), action);
        }
        assert_eq!(WafVerdict::Bypass.action(), WafAction::Pass);
    }

    #[test]
    fn only_a_plain_pass_lets_the_pipeline_continue() {
        assert!(!WafVerdict::Pass.stops_pipeline());

        for action in [WafAction::Drop, WafAction::FullDrop, WafAction::Challenge] {
            assert!(WafVerdict::from_action(action, 60).stops_pipeline());
        }
        assert!(WafVerdict::Bypass.stops_pipeline());
    }

    #[test]
    fn ban_presets_match_the_xdp_ban_entry_ids() {
        assert_eq!(BanPreset::DitchDdos as u8, 1);
        assert_eq!(BanPreset::RateLimit as u8, 2);
        assert_eq!(BanPreset::Manual as u8, 3);
    }
}
