use crate::metrics::ClientTable;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use std::borrow::Borrow;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_ENTRIES: usize = 262_144;
const SWEEP_AT: usize = 65_536;
const SWEEP_INTERVAL_SECS: u64 = 5;

/// A per-domain client key that can be looked up as `(&str, IpAddr)`, so that only an insert
/// allocates the domain.
#[derive(Debug, Clone)]
pub(super) struct DomainClient {
    domain: Arc<str>,
    client: IpAddr,
}

impl DomainClient {
    pub(super) fn new(domain: &str, client: IpAddr) -> Self {
        Self {
            domain: Arc::from(domain),
            client,
        }
    }

    pub(super) fn domain(&self) -> &str {
        &self.domain
    }
}

pub(super) trait DomainClientKey {
    fn parts(&self) -> (&str, IpAddr);
}

impl DomainClientKey for DomainClient {
    fn parts(&self) -> (&str, IpAddr) {
        (&self.domain, self.client)
    }
}

impl DomainClientKey for (&str, IpAddr) {
    fn parts(&self) -> (&str, IpAddr) {
        *self
    }
}

impl<'a> Borrow<dyn DomainClientKey + 'a> for DomainClient {
    fn borrow(&self) -> &(dyn DomainClientKey + 'a) {
        self
    }
}

impl Hash for dyn DomainClientKey + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.parts().hash(state);
    }
}

impl PartialEq for dyn DomainClientKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn DomainClientKey + '_ {}

impl Hash for DomainClient {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self as &dyn DomainClientKey).hash(state);
    }
}

impl PartialEq for DomainClient {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for DomainClient {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Standing {
    /// Start of the current clean run; zero when never seen clean, or after a violation.
    first_clean: u64,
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
    standing: DashMap<DomainClient, Standing>,
    len: AtomicUsize,
    last_sweep: super::sweep::SweepClock,
}

impl TrustTracker {
    /// `attacked` lists the domains under attack; it is called only when a sweep is due.
    pub(crate) fn note_clean(
        self: &Arc<Self>,
        domain: &str,
        client: IpAddr,
        window_secs: u64,
        now: u64,
        attacked: impl FnOnce() -> HashSet<String>,
    ) {
        if self.len.load(Ordering::Relaxed) >= SWEEP_AT {
            self.sweep_if_due(now, attacked);
        }
        let mark = |entry: &mut Standing| {
            if entry.tainted_until <= now {
                if entry.first_clean == 0 || entry.clean_until < now {
                    entry.first_clean = now;
                }
                entry.last_clean = now;
                entry.clean_until = now.saturating_add(window_secs);
            }
        };
        // A busy client repeats the same note within a second, which then needs no write lock.
        let key = (domain, super::rate_bucket(client));
        let unchanged = self
            .standing
            .get(&key as &dyn DomainClientKey)
            .is_some_and(|entry| {
                let mut marked = *entry;
                mark(&mut marked);
                marked == *entry
            });
        if !unchanged {
            self.update(domain, client, mark);
        }
    }

    pub(crate) fn note_violation(&self, domain: &str, client: IpAddr, window_secs: u64, now: u64) {
        self.update(domain, client, |entry| {
            entry.first_clean = 0;
            entry.last_clean = 0;
            entry.clean_until = 0;
            entry.tainted_until = now.saturating_add(window_secs);
        });
    }

    /// Whether the client was clean at some point in the `window_secs` before `since`, in a clean
    /// run that began at least `min_age_secs` before it.
    pub(crate) fn is_trusted(
        &self,
        domain: &str,
        client: IpAddr,
        since: u64,
        min_age_secs: u64,
    ) -> bool {
        let key = (domain, super::rate_bucket(client));
        self.standing
            .get(&key as &dyn DomainClientKey)
            .is_some_and(|entry| {
                entry.last_clean != 0
                    && entry.clean_until >= since
                    && entry.first_clean.saturating_add(min_age_secs) <= since
            })
    }

    fn update(&self, domain: &str, client: IpAddr, apply: impl FnOnce(&mut Standing)) {
        let client = super::rate_bucket(client);
        if let Some(mut entry) = self
            .standing
            .get_mut(&(domain, client) as &dyn DomainClientKey)
        {
            apply(&mut entry);
            return;
        }
        if self.len.load(Ordering::Relaxed) >= MAX_ENTRIES {
            crate::metrics::metrics().client_table_full(ClientTable::Trust);
            return;
        }
        let mut entry = match self.standing.entry(DomainClient::new(domain, client)) {
            Entry::Occupied(entry) => entry.into_ref(),
            Entry::Vacant(entry) => {
                self.len.fetch_add(1, Ordering::Relaxed);
                entry.insert(Standing::default())
            }
        };
        apply(&mut entry);
    }

    /// At most once per interval and off the request path, so a table full of live entries is not
    /// walked on every request.
    fn sweep_if_due(self: &Arc<Self>, now: u64, attacked: impl FnOnce() -> HashSet<String>) {
        if !self.last_sweep.claim(now, SWEEP_INTERVAL_SECS) {
            return;
        }
        let attacked = attacked();
        super::sweep::off_request(self, move |tracker| tracker.sweep(now, &attacked));
    }

    fn sweep(&self, now: u64, attacked: &HashSet<String>) {
        let mut removed = 0;
        self.standing.retain(|key, entry| {
            let keep = attacked.contains(key.domain())
                || entry.clean_until > now
                || entry.tainted_until > now;
            removed += usize::from(!keep);
            keep
        });
        self.len.fetch_sub(removed, Ordering::Relaxed);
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
        let tracker = Arc::new(TrustTracker::default());
        tracker.note_clean("a.test", ip(), 300, 1_000, HashSet::new);
        assert!(tracker.is_trusted("a.test", ip(), 1_200, 0));
        assert!(!tracker.is_trusted("a.test", ip(), 1_301, 0));
        assert!(!tracker.is_trusted("b.test", ip(), 1_200, 0));
        assert!(!tracker.is_trusted("a.test", "203.0.113.8".parse().unwrap(), 1_200, 0));
    }

    #[test]
    fn standing_must_predate_the_activation_by_the_minimum_age() {
        let tracker = Arc::new(TrustTracker::default());
        tracker.note_clean("a.test", ip(), 300, 1_000, HashSet::new);
        tracker.note_clean("a.test", ip(), 300, 1_250, HashSet::new);
        tracker.note_clean("a.test", ip(), 300, 1_500, HashSet::new);
        assert!(tracker.is_trusted("a.test", ip(), 1_600, 600));
        assert!(!tracker.is_trusted("a.test", ip(), 1_599, 600));

        let flood: IpAddr = "198.51.100.9".parse().unwrap();
        tracker.note_clean("a.test", flood, 300, 1_595, HashSet::new);
        assert!(!tracker.is_trusted("a.test", flood, 1_600, 600));

        tracker.note_clean("a.test", ip(), 300, 2_000, HashSet::new);
        assert!(!tracker.is_trusted("a.test", ip(), 2_100, 600));
    }

    #[test]
    fn a_violation_removes_standing_and_blocks_it_for_the_window() {
        let tracker = Arc::new(TrustTracker::default());
        tracker.note_clean("a.test", ip(), 300, 1_000, HashSet::new);
        tracker.note_violation("a.test", ip(), 300, 1_100);
        assert!(!tracker.is_trusted("a.test", ip(), 1_200, 0));

        tracker.note_clean("a.test", ip(), 300, 1_200, HashSet::new);
        assert!(!tracker.is_trusted("a.test", ip(), 1_300, 0));
        tracker.note_clean("a.test", ip(), 300, 1_401, HashSet::new);
        assert!(tracker.is_trusted("a.test", ip(), 1_500, 0));
    }

    #[test]
    fn repeated_notes_keep_the_standing_a_single_note_would_leave() {
        let tracker = Arc::new(TrustTracker::default());
        let standing = |tracker: &TrustTracker| {
            let key = ("a.test", super::super::rate_bucket(ip()));
            let entry = *tracker
                .standing
                .get(&key as &dyn DomainClientKey)
                .expect("entry");
            (
                entry.first_clean,
                entry.last_clean,
                entry.clean_until,
                entry.tainted_until,
            )
        };
        for _ in 0..3 {
            tracker.note_clean("a.test", ip(), 300, 1_000, HashSet::new);
        }
        assert_eq!(standing(&tracker), (1_000, 1_000, 1_300, 0));
        tracker.note_clean("a.test", ip(), 600, 1_000, HashSet::new);
        assert_eq!(standing(&tracker), (1_000, 1_000, 1_600, 0));
        tracker.note_clean("a.test", ip(), 300, 1_001, HashSet::new);
        tracker.note_clean("a.test", ip(), 300, 1_001, HashSet::new);
        assert_eq!(standing(&tracker), (1_000, 1_001, 1_301, 0));

        tracker.note_violation("a.test", ip(), 300, 1_002);
        for now in [1_002, 1_002, 1_200, 1_301] {
            tracker.note_clean("a.test", ip(), 300, now, HashSet::new);
        }
        assert_eq!(standing(&tracker), (0, 0, 0, 1_302));
        tracker.note_clean("a.test", ip(), 300, 1_303, HashSet::new);
        tracker.note_clean("a.test", ip(), 300, 1_303, HashSet::new);
        assert_eq!(standing(&tracker), (1_303, 1_303, 1_603, 1_302));
        tracker.note_clean("a.test", ip(), 300, 1_700, HashSet::new);
        assert_eq!(standing(&tracker), (1_700, 1_700, 2_000, 1_302));
    }

    #[test]
    fn a_sweep_keeps_what_an_attack_may_still_need() {
        let tracker = Arc::new(TrustTracker::default());
        tracker.note_clean("a.test", ip(), 300, 1_000, HashSet::new);
        tracker.note_clean("b.test", ip(), 300, 1_000, HashSet::new);
        tracker.sweep(5_000, &HashSet::from(["a.test".to_owned()]));
        assert!(tracker.is_trusted("a.test", ip(), 1_100, 0));
        assert!(!tracker.is_trusted("b.test", ip(), 1_100, 0));
    }

    #[test]
    fn sweeps_run_at_most_once_per_interval() {
        let tracker = Arc::new(TrustTracker::default());
        tracker.note_clean("a.test", ip(), 300, 1_000, HashSet::new);
        tracker.sweep_if_due(2_000, HashSet::new);
        assert!(tracker.standing.is_empty());

        tracker.note_clean("a.test", ip(), 300, 1_000, HashSet::new);
        tracker.sweep_if_due(2_001, HashSet::new);
        assert_eq!(tracker.standing.len(), 1);
        tracker.sweep_if_due(2_000 + SWEEP_INTERVAL_SECS, HashSet::new);
        assert!(tracker.standing.is_empty());
    }
}
