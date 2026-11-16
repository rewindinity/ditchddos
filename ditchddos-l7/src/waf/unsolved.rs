use crate::metrics::ClientTable;
use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_ENTRIES: usize = 262_144;
const SWEEP_INTERVAL_SECS: u64 = 5;

#[derive(Debug, Clone, Copy)]
struct Count {
    window_start: u64,
    served: u64,
    window_secs: u64,
}

/// Counts the challenges each client is served while its domain is under attack. A client that
/// shows a clearance is forgotten, so that only one that never solves a challenge, which is what a
/// flood does, reaches the limit, and an address shared by people who do solve them never does.
#[derive(Debug, Default)]
pub(crate) struct UnsolvedTracker {
    counts: DashMap<(Arc<str>, IpAddr), Count>,
    last_sweep: AtomicU64,
}

impl UnsolvedTracker {
    /// Returns `true` once the client went over `limit` within `window_secs`, and starts it over.
    pub(crate) fn note(
        &self,
        domain: &str,
        client: IpAddr,
        limit: u64,
        window_secs: u64,
        now: u64,
    ) -> bool {
        let key = (Arc::<str>::from(domain), super::rate_bucket(client));
        if self.counts.len() >= MAX_ENTRIES && !self.counts.contains_key(&key) {
            self.sweep_if_due(now);
            if self.counts.len() >= MAX_ENTRIES {
                crate::metrics::metrics().client_table_full(ClientTable::Unsolved);
                return false;
            }
        }
        let over = {
            let mut entry = self.counts.entry(key.clone()).or_insert(Count {
                window_start: now,
                served: 0,
                window_secs,
            });
            if now.saturating_sub(entry.window_start) >= window_secs {
                *entry = Count {
                    window_start: now,
                    served: 0,
                    window_secs,
                };
            }
            entry.served += 1;
            entry.served > limit
        };
        if over {
            self.counts.remove(&key);
        }
        over
    }

    pub(crate) fn forget(&self, domain: &str, client: IpAddr) {
        if self.counts.is_empty() {
            return;
        }
        self.counts
            .remove(&(Arc::<str>::from(domain), super::rate_bucket(client)));
    }

    fn sweep_if_due(&self, now: u64) {
        let last = self.last_sweep.load(Ordering::Relaxed);
        if now < last.saturating_add(SWEEP_INTERVAL_SECS)
            || self
                .last_sweep
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        self.counts
            .retain(|_, count| now.saturating_sub(count.window_start) < count.window_secs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    #[test]
    fn a_client_that_never_solves_goes_over_the_limit_once_per_window() {
        let tracker = UnsolvedTracker::default();
        let client = ip("203.0.113.7");
        for _ in 0..3 {
            assert!(!tracker.note("a.test", client, 3, 60, 1_000));
        }
        assert!(tracker.note("a.test", client, 3, 60, 1_010));
        assert!(!tracker.note("a.test", client, 3, 60, 1_011), "starts over");
        assert!(!tracker.note("b.test", client, 3, 60, 1_011), "per domain");
    }

    #[test]
    fn a_new_window_and_a_clearance_both_start_the_count_over() {
        let tracker = UnsolvedTracker::default();
        let client = ip("203.0.113.8");
        for _ in 0..3 {
            tracker.note("a.test", client, 3, 60, 1_000);
        }
        assert!(!tracker.note("a.test", client, 3, 60, 1_060));

        for _ in 0..2 {
            tracker.note("a.test", client, 3, 60, 1_070);
        }
        tracker.forget("a.test", client);
        for _ in 0..3 {
            assert!(!tracker.note("a.test", client, 3, 60, 1_071));
        }
    }

    #[test]
    fn addresses_of_one_ipv6_network_share_a_count() {
        let tracker = UnsolvedTracker::default();
        tracker.note("a.test", ip("2001:db8:1:2::1"), 1, 60, 1_000);
        assert!(tracker.note("a.test", ip("2001:db8:1:2::2"), 1, 60, 1_000));
    }

    #[test]
    fn a_sweep_drops_only_finished_windows() {
        let tracker = UnsolvedTracker::default();
        tracker.note("a.test", ip("203.0.113.9"), 5, 60, 1_000);
        tracker.note("a.test", ip("203.0.113.10"), 5, 60, 1_050);
        tracker.sweep_if_due(1_070);
        assert_eq!(tracker.counts.len(), 1);
    }
}
