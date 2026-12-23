use crate::config::BlockedShareConfig;
use serde::Serialize;

/// Below this many requests, one scanner on an idle site would pass any threshold.
const MIN_REQUESTS: u64 = 100;

/// How much of all traffic was blocked, against `notifications.blocked_share`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BlockedShare {
    pub hours: u32,
    pub threshold_percent: u8,
    /// Rounded down, so it reads above the threshold only when it is.
    pub percent: u8,
    pub blocked: u64,
    pub total: u64,
    pub exceeded: bool,
}

impl BlockedShare {
    #[must_use]
    pub fn new(settings: BlockedShareConfig, blocked: u64, total: u64) -> Self {
        let blocked = blocked.min(total);
        let hundredfold = u128::from(blocked) * 100;
        let percent = hundredfold.checked_div(u128::from(total)).unwrap_or(0);
        Self {
            hours: settings.hours,
            threshold_percent: settings.percent,
            percent: u8::try_from(percent).unwrap_or(100),
            blocked,
            total,
            exceeded: total >= MIN_REQUESTS
                && hundredfold > u128::from(settings.percent) * u128::from(total),
        }
    }

    /// Well below the threshold again, so that a share hovering around it is told once.
    #[must_use]
    pub const fn is_over(&self) -> bool {
        !self.exceeded && self.percent < self.threshold_percent - self.threshold_percent / 10
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share(blocked: u64, total: u64) -> BlockedShare {
        BlockedShare::new(BlockedShareConfig::default(), blocked, total)
    }

    #[test]
    fn the_share_has_to_pass_the_threshold_on_enough_requests() {
        assert!(!share(99, 99).exceeded, "too few requests to judge");
        assert!(!share(50, 100).exceeded, "exactly at the threshold");
        assert!(share(51, 100).exceeded);
        assert_eq!(share(999, 1000).percent, 99);
        assert_eq!(share(0, 0).percent, 0);
        assert!(share(u64::MAX, u64::MAX).exceeded);
    }

    #[test]
    fn it_is_over_only_well_below_the_threshold() {
        assert!(!share(48, 100).is_over());
        assert!(share(44, 100).is_over());
        assert!(share(0, 0).is_over());
    }
}
