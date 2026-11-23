use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Refusals and 404s a client may collect in a window on requests marked as made for another page
/// before the marks stop sparing it. A page can make a visitor's browser send that many, but a
/// scanner that sets the headers itself is banned and counted once past it.
const SPARED_PER_WINDOW: u32 = 50;
const WINDOW_SECS: u64 = 60;
const MAX_ENTRIES: usize = 65_536;
const SWEEP_INTERVAL_SECS: u64 = 5;

#[derive(Debug, Clone, Copy)]
struct Count {
    window_start: u64,
    seen: u32,
}

/// Counts, per client bucket, the refused or missing requests that [`super::chosen_by_another_page`]
/// would spare.
#[derive(Debug, Default)]
pub(crate) struct InducedTracker {
    counts: DashMap<IpAddr, Count>,
    len: AtomicUsize,
    last_sweep: AtomicU64,
}

impl InducedTracker {
    /// Counts one such request and returns whether it is still spared. A full table spares, as
    /// before this count existed.
    pub(crate) fn spare(self: &Arc<Self>, client: IpAddr, now: u64) -> bool {
        let client = super::rate_bucket(client);
        let count = |entry: &mut Count| {
            if now.saturating_sub(entry.window_start) >= WINDOW_SECS {
                *entry = Count {
                    window_start: now,
                    seen: 0,
                };
            }
            entry.seen = entry.seen.saturating_add(1);
            entry.seen <= SPARED_PER_WINDOW
        };
        if let Some(mut entry) = self.counts.get_mut(&client) {
            return count(&mut entry);
        }
        if self.len.load(Ordering::Relaxed) >= MAX_ENTRIES {
            self.sweep_if_due(now);
            return true;
        }
        let mut entry = self.counts.entry(client).or_insert_with(|| {
            self.len.fetch_add(1, Ordering::Relaxed);
            Count {
                window_start: now,
                seen: 0,
            }
        });
        count(&mut entry)
    }

    /// Off the request path, since `retain` walks every shard.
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
            let keep = now.saturating_sub(count.window_start) < WINDOW_SECS;
            removed += usize::from(!keep);
            keep
        });
        self.len.fetch_sub(removed, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_is_spared_up_to_the_limit_per_window() {
        let tracker = Arc::new(InducedTracker::default());
        let client: IpAddr = "203.0.113.7".parse().expect("ip");
        for _ in 0..SPARED_PER_WINDOW {
            assert!(tracker.spare(client, 1_000));
        }
        assert!(!tracker.spare(client, 1_030));
        assert!(
            tracker.spare("203.0.113.8".parse().expect("ip"), 1_030),
            "per client"
        );
        assert!(tracker.spare(client, 1_000 + WINDOW_SECS), "a new window");
    }

    #[test]
    fn a_sweep_drops_finished_windows() {
        let tracker = Arc::new(InducedTracker::default());
        tracker.spare("203.0.113.9".parse().expect("ip"), 1_000);
        tracker.spare("203.0.113.10".parse().expect("ip"), 1_050);
        tracker.sweep(1_070);
        assert_eq!(tracker.counts.len(), 1);
    }
}
