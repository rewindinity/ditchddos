use crate::metrics::ClientTable;
use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_ENTRIES: usize = 262_144;
const SWEEP_AT: usize = 65_536;
const SWEEP_INTERVAL_SECS: u64 = 5;

#[derive(Debug, Clone, Copy, Default)]
struct Standing {
    /// Zero when never seen clean, or after a violation.
    last_clean: u64,
    clean_until: u64,
    tainted_until: u64,
}

/// Remembers per domain which clients behaved while the mode was off, so that apps that cannot solve
/// a challenge keep working when it turns on. Nothing is recorded while a domain is under attack, so
/// that a client cannot earn standing during the attack itself.
#[derive(Debug, Default)]
pub(crate) struct TrustTracker {
    standing: DashMap<(Arc<str>, IpAddr), Standing>,
    last_sweep: AtomicU64,
}

impl TrustTracker {
    pub(crate) fn note_clean(
        &self,
        domain: &str,
        client: IpAddr,
        window_secs: u64,
        now: u64,
        attacked: impl Fn(&str) -> bool,
    ) {
        let key = (Arc::<str>::from(domain), super::rate_bucket(client));
        if self.standing.len() >= SWEEP_AT {
            self.sweep_if_due(now, attacked);
        }
        if self.is_full_without(&key) {
            return;
        }
        let mut entry = self.standing.entry(key).or_default();
        if entry.tainted_until > now {
            return;
        }
        entry.last_clean = now;
        entry.clean_until = now.saturating_add(window_secs);
    }

    pub(crate) fn note_violation(&self, domain: &str, client: IpAddr, window_secs: u64, now: u64) {
        let key = (Arc::<str>::from(domain), super::rate_bucket(client));
        if self.is_full_without(&key) {
            return;
        }
        let mut entry = self.standing.entry(key).or_default();
        entry.last_clean = 0;
        entry.clean_until = 0;
        entry.tainted_until = now.saturating_add(window_secs);
    }

    /// Whether the client was clean at some point in the `window_secs` before `since`.
    pub(crate) fn is_trusted(&self, domain: &str, client: IpAddr, since: u64) -> bool {
        let key = (Arc::<str>::from(domain), super::rate_bucket(client));
        self.standing
            .get(&key)
            .is_some_and(|entry| entry.last_clean != 0 && entry.clean_until >= since)
    }

    fn is_full_without(&self, key: &(Arc<str>, IpAddr)) -> bool {
        let full = self.standing.len() >= MAX_ENTRIES && !self.standing.contains_key(key);
        if full {
            crate::metrics::metrics().client_table_full(ClientTable::Trust);
        }
        full
    }

    /// At most once per interval, so a table full of live entries is not walked on every request.
    fn sweep_if_due(&self, now: u64, attacked: impl Fn(&str) -> bool) {
        let last = self.last_sweep.load(Ordering::Relaxed);
        if now < last.saturating_add(SWEEP_INTERVAL_SECS)
            || self
                .last_sweep
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        self.sweep(now, attacked);
    }

    fn sweep(&self, now: u64, attacked: impl Fn(&str) -> bool) {
        self.standing.retain(|(domain, _), entry| {
            attacked(domain) || entry.clean_until > now || entry.tainted_until > now
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: &str = "203.0.113.7";

    fn ip() -> IpAddr {
        IP.parse().unwrap()
    }

    #[test]
    fn a_client_seen_clean_before_the_attack_is_trusted_for_the_window() {
        let tracker = TrustTracker::default();
        tracker.note_clean("a.test", ip(), 300, 1_000, |_| false);
        assert!(tracker.is_trusted("a.test", ip(), 1_200));
        assert!(!tracker.is_trusted("a.test", ip(), 1_301));
        assert!(!tracker.is_trusted("b.test", ip(), 1_200));
        assert!(!tracker.is_trusted("a.test", "203.0.113.8".parse().unwrap(), 1_200));
    }

    #[test]
    fn a_violation_removes_standing_and_blocks_it_for_the_window() {
        let tracker = TrustTracker::default();
        tracker.note_clean("a.test", ip(), 300, 1_000, |_| false);
        tracker.note_violation("a.test", ip(), 300, 1_100);
        assert!(!tracker.is_trusted("a.test", ip(), 1_200));

        tracker.note_clean("a.test", ip(), 300, 1_200, |_| false);
        assert!(!tracker.is_trusted("a.test", ip(), 1_300));
        tracker.note_clean("a.test", ip(), 300, 1_401, |_| false);
        assert!(tracker.is_trusted("a.test", ip(), 1_500));
    }

    #[test]
    fn a_sweep_keeps_what_an_attack_may_still_need() {
        let tracker = TrustTracker::default();
        tracker.note_clean("a.test", ip(), 300, 1_000, |_| false);
        tracker.note_clean("b.test", ip(), 300, 1_000, |_| false);
        tracker.sweep(5_000, |domain| domain == "a.test");
        assert!(tracker.is_trusted("a.test", ip(), 1_100));
        assert!(!tracker.is_trusted("b.test", ip(), 1_100));
    }

    #[test]
    fn sweeps_run_at_most_once_per_interval() {
        let tracker = TrustTracker::default();
        tracker.note_clean("a.test", ip(), 300, 1_000, |_| false);
        tracker.sweep_if_due(2_000, |_| false);
        assert!(tracker.standing.is_empty());

        tracker.note_clean("a.test", ip(), 300, 1_000, |_| false);
        tracker.sweep_if_due(2_001, |_| false);
        assert_eq!(tracker.standing.len(), 1);
        tracker.sweep_if_due(2_000 + SWEEP_INTERVAL_SECS, |_| false);
        assert!(tracker.standing.is_empty());
    }
}
