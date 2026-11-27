use super::trust::{DomainClient, DomainClientKey};
use crate::metrics::ClientTable;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const MAX_ENTRIES: usize = 262_144;
const SWEEP_INTERVAL_SECS: u64 = 5;

#[derive(Debug, Clone, Copy)]
struct Count {
    window_start: u64,
    served: u64,
    window_secs: u64,
    /// Showed a clearance until then: its cookie-less requests, such as those another site's page
    /// sends, are not counted.
    cleared_until: u64,
}

/// Counts the challenges each client is served while its domain is under attack. A client that
/// shows a clearance is forgotten, so that only one that never solves a challenge, which is what a
/// flood does, reaches the limit, and an address shared by people who do solve them never does.
#[derive(Debug, Default)]
pub(crate) struct UnsolvedTracker {
    counts: DashMap<DomainClient, Count>,
    len: AtomicUsize,
    last_sweep: AtomicU64,
}

impl UnsolvedTracker {
    /// Returns `true` once the client went over `limit` within `window_secs`, and starts it over.
    pub(crate) fn note(
        self: &Arc<Self>,
        domain: &str,
        client: IpAddr,
        limit: u64,
        window_secs: u64,
        now: u64,
    ) -> bool {
        let client = super::rate_bucket(client);
        let key = (domain, client);
        let key = &key as &dyn DomainClientKey;
        let fresh = Count {
            window_start: now,
            served: 0,
            window_secs,
            cleared_until: 0,
        };
        let count = |entry: &mut Count| {
            if entry.cleared_until > now {
                return false;
            }
            if now.saturating_sub(entry.window_start) >= window_secs {
                *entry = fresh;
            }
            entry.served += 1;
            entry.served > limit
        };
        let existing = self.counts.get_mut(key).map(|mut entry| count(&mut entry));
        let over = match existing {
            Some(over) => over,
            None => {
                if self.len.load(Ordering::Relaxed) >= MAX_ENTRIES {
                    self.sweep_if_due(now);
                    if self.len.load(Ordering::Relaxed) >= MAX_ENTRIES {
                        crate::metrics::metrics().client_table_full(ClientTable::Unsolved);
                        return false;
                    }
                }
                let mut entry = match self.counts.entry(DomainClient::new(domain, client)) {
                    Entry::Occupied(entry) => entry.into_ref(),
                    Entry::Vacant(entry) => {
                        self.len.fetch_add(1, Ordering::Relaxed);
                        entry.insert(fresh)
                    }
                };
                count(&mut entry)
            }
        };
        if over {
            self.remove(key);
        }
        over
    }

    /// Starts the count over and leaves it off for `window_secs`.
    pub(crate) fn forget(&self, domain: &str, client: IpAddr, window_secs: u64, now: u64) {
        let client = super::rate_bucket(client);
        let cleared_until = now.saturating_add(window_secs);
        if let Some(mut entry) = self
            .counts
            .get_mut(&(domain, client) as &dyn DomainClientKey)
        {
            entry.served = 0;
            entry.window_start = now;
            entry.cleared_until = cleared_until;
            return;
        }
        if self.len.load(Ordering::Relaxed) >= MAX_ENTRIES {
            return;
        }
        if let Entry::Vacant(entry) = self.counts.entry(DomainClient::new(domain, client)) {
            self.len.fetch_add(1, Ordering::Relaxed);
            entry.insert(Count {
                window_start: now,
                served: 0,
                window_secs,
                cleared_until,
            });
        }
    }

    fn remove(&self, key: &dyn DomainClientKey) {
        if self.counts.remove(key).is_some() {
            self.len.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Off the request path, since `retain` walks every shard; the request that finds the table
    /// full is not counted.
    fn sweep_if_due(self: &Arc<Self>, now: u64) {
        let last = self.last_sweep.load(Ordering::Relaxed);
        if now < last.saturating_add(SWEEP_INTERVAL_SECS)
            || self
                .last_sweep
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let tracker = Arc::clone(self);
                runtime.spawn_blocking(move || tracker.sweep(now));
            }
            Err(_) => self.sweep(now),
        }
    }

    fn sweep(&self, now: u64) {
        let mut removed = 0;
        self.counts.retain(|_, count| {
            let keep = now.saturating_sub(count.window_start) < count.window_secs;
            removed += usize::from(!keep);
            keep
        });
        self.len.fetch_sub(removed, Ordering::Relaxed);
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
        let tracker = Arc::new(UnsolvedTracker::default());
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
        let tracker = Arc::new(UnsolvedTracker::default());
        let client = ip("203.0.113.8");
        for _ in 0..3 {
            tracker.note("a.test", client, 3, 60, 1_000);
        }
        assert!(!tracker.note("a.test", client, 3, 60, 1_060));

        for _ in 0..2 {
            tracker.note("a.test", client, 3, 60, 1_070);
        }
        tracker.forget("a.test", client, 60, 1_070);
        for _ in 0..10 {
            assert!(
                !tracker.note("a.test", client, 3, 60, 1_071),
                "cleared: not counted"
            );
        }
        for _ in 0..3 {
            assert!(!tracker.note("a.test", client, 3, 60, 1_130));
        }
        assert!(
            tracker.note("a.test", client, 3, 60, 1_131),
            "counted again after the window"
        );
    }

    #[test]
    fn addresses_of_one_ipv6_network_share_a_count() {
        let tracker = Arc::new(UnsolvedTracker::default());
        tracker.note("a.test", ip("2001:db8:1:2::1"), 1, 60, 1_000);
        assert!(tracker.note("a.test", ip("2001:db8:1:2::2"), 1, 60, 1_000));
    }

    #[test]
    fn a_sweep_drops_only_finished_windows() {
        let tracker = Arc::new(UnsolvedTracker::default());
        tracker.note("a.test", ip("203.0.113.9"), 5, 60, 1_000);
        tracker.note("a.test", ip("203.0.113.10"), 5, 60, 1_050);
        tracker.sweep_if_due(1_070);
        assert_eq!(tracker.counts.len(), 1);
    }
}
