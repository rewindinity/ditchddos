use crate::config::WafAction;
use http::StatusCode;
use std::borrow::Cow;

/// Discriminants are the `preset_id` values of `struct ban_entry` in the XDP program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BanPreset {
    DitchDdos = 1,
    RateLimit = 2,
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
    Challenge,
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
            WafAction::Challenge => Self::Challenge,
        }
    }

    #[must_use]
    pub const fn stops_pipeline(self) -> bool {
        !matches!(self, Self::Pass)
    }

    pub(super) const fn severity(self) -> u8 {
        match self {
            Self::Pass | Self::Bypass => 0,
            Self::Challenge => 1,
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
            WafVerdict::Challenge
        );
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
    }
}
