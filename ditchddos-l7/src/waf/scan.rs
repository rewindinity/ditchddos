use super::{BanPreset, BanRequest, BanSink};
use crate::config::ScanProtectionConfig;
use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const SCAN_RULE_ID: &str = "scan-404";
const SWEEP_AT: usize = 50_000;

#[derive(Debug, Clone, Copy)]
struct Window {
    started: Instant,
    count: u64,
}

/// Counts the 404 answers each client collects per domain, in fixed windows, so a client costs one
/// small entry however fast it scans.
#[derive(Debug, Default)]
pub(crate) struct ScanTracker {
    windows: DashMap<(Arc<str>, IpAddr), Window>,
}

impl ScanTracker {
    /// Returns `true` when this answer reaches the threshold, and starts the count over.
    pub(crate) fn note(
        &self,
        domain: &str,
        client: IpAddr,
        settings: &ScanProtectionConfig,
        now: Instant,
    ) -> bool {
        if self.windows.len() >= SWEEP_AT {
            self.windows.retain(|_, window| {
                now.saturating_duration_since(window.started) < Duration::from_secs(3600)
            });
        }
        let span = Duration::from_secs(settings.window_secs);
        let key = (Arc::<str>::from(domain), super::rate_bucket(client));
        let mut entry = self.windows.entry(key).or_insert(Window {
            started: now,
            count: 0,
        });
        if now.saturating_duration_since(entry.started) >= span {
            *entry = Window {
                started: now,
                count: 0,
            };
        }
        entry.count += 1;
        if entry.count >= settings.threshold {
            entry.count = 0;
            return true;
        }
        false
    }
}

pub(crate) fn ban(sink: &dyn BanSink, client: IpAddr, settings: &ScanProtectionConfig) {
    sink.ban_for_rule(
        BanRequest {
            ip: client,
            duration: Duration::from_secs(settings.ban_secs),
            preset: BanPreset::DitchDdos,
        },
        SCAN_RULE_ID,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> ScanProtectionConfig {
        ScanProtectionConfig {
            threshold: 3,
            window_secs: 60,
            ..ScanProtectionConfig::default()
        }
    }

    #[test]
    fn the_threshold_trips_within_a_window_and_not_across_two() {
        let tracker = ScanTracker::default();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let start = Instant::now();
        assert!(!tracker.note("a.test", ip, &settings(), start));
        assert!(!tracker.note("a.test", ip, &settings(), start));
        assert!(tracker.note("a.test", ip, &settings(), start));

        assert!(!tracker.note("a.test", ip, &settings(), start));
        assert!(!tracker.note("a.test", ip, &settings(), start + Duration::from_secs(61)));
        assert!(!tracker.note("b.test", ip, &settings(), start));
    }
}
