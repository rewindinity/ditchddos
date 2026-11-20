use super::trust::{DomainClient, DomainClientKey};
use super::{BanPreset, BanRequest, BanSink};
use crate::config::ScanProtectionConfig;
use crate::metrics::ClientTable;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

pub const SCAN_RULE_ID: &str = "scan-404";
const MAX_ENTRIES: usize = 1 << 18;
const SWEEP_AT: usize = 1 << 14;
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

#[derive(Debug, Clone, Copy)]
struct Window {
    started: Instant,
    span: Duration,
    count: u64,
}

impl Window {
    fn is_over(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started) >= self.span
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanVerdict {
    Clean,
    /// The client reached the threshold.
    Client,
    /// The client's IPv6 network is over its higher threshold. Every further `404` from it bans
    /// that client too, but only the first of the window is worth logging.
    Network {
        first: bool,
    },
}

impl ScanVerdict {
    pub(crate) const fn bans(self) -> bool {
        !matches!(self, Self::Clean)
    }
}

/// Counts the 404 answers each client, and each wider IPv6 network, collects per domain, in fixed
/// windows, so a client costs one small entry however fast it scans.
#[derive(Debug, Default)]
pub(crate) struct ScanTracker {
    windows: DashMap<DomainClient, Window>,
    /// Kept apart, as a network can have the address of a client bucket.
    networks: DashMap<DomainClient, Window>,
    len: AtomicUsize,
    last_sweep_ms: AtomicU64,
}

impl ScanTracker {
    pub(crate) fn note(
        self: &Arc<Self>,
        domain: &str,
        client: IpAddr,
        settings: &ScanProtectionConfig,
        now: Instant,
    ) -> ScanVerdict {
        let network = crate::net::network_bucket(client);
        self.note_with(domain, client, network, settings, now)
    }

    fn note_with(
        self: &Arc<Self>,
        domain: &str,
        client: IpAddr,
        network: Option<(IpAddr, u64)>,
        settings: &ScanProtectionConfig,
        now: Instant,
    ) -> ScanVerdict {
        self.sweep_if_due(now);
        let span = Duration::from_secs(settings.window_secs);

        let own = (domain, super::rate_bucket(client));
        let tripped = self.count(&self.windows, own, span, now, Some(settings.threshold))
            == Some(settings.threshold);

        let wide = network.and_then(|(network, factor)| {
            let threshold = settings.threshold.saturating_mul(factor);
            let count = self.count(&self.networks, (domain, network), span, now, None)?;
            (count >= threshold).then_some(ScanVerdict::Network {
                first: count == threshold,
            })
        });
        if tripped {
            ScanVerdict::Client
        } else {
            wide.unwrap_or(ScanVerdict::Clean)
        }
    }

    /// Adds one to the window and returns the new count, starting over after `reset_at`; `None`
    /// when the table had no room.
    fn count(
        &self,
        table: &DashMap<DomainClient, Window>,
        (domain, holder): (&str, IpAddr),
        span: Duration,
        now: Instant,
        reset_at: Option<u64>,
    ) -> Option<u64> {
        let fresh = Window {
            started: now,
            span,
            count: 0,
        };
        let existing = table.get_mut(&(domain, holder) as &dyn DomainClientKey);
        let mut window = match existing {
            Some(window) => window,
            None => {
                if self.len.load(Ordering::Relaxed) >= MAX_ENTRIES {
                    crate::metrics::metrics().client_table_full(ClientTable::Scan);
                    return None;
                }
                match table.entry(DomainClient::new(domain, holder)) {
                    Entry::Occupied(entry) => entry.into_ref(),
                    Entry::Vacant(entry) => {
                        self.len.fetch_add(1, Ordering::Relaxed);
                        entry.insert(fresh)
                    }
                }
            }
        };
        if window.is_over(now) {
            *window = fresh;
        }
        window.span = span;
        window.count = window.count.saturating_add(1);
        let count = window.count;
        if reset_at.is_some_and(|limit| count >= limit) {
            window.count = 0;
        }
        Some(count)
    }

    /// At most once per interval and off the request path, because `retain` walks every shard.
    fn sweep_if_due(self: &Arc<Self>, now: Instant) {
        if self.len.load(Ordering::Relaxed) < SWEEP_AT {
            return;
        }
        let elapsed = now.saturating_duration_since(*EPOCH).as_millis();
        let elapsed = u64::try_from(elapsed).unwrap_or(u64::MAX);
        let last = self.last_sweep_ms.load(Ordering::Relaxed);
        if last != 0 && elapsed.saturating_sub(last) < SWEEP_INTERVAL.as_millis() as u64 {
            return;
        }
        if self
            .last_sweep_ms
            .compare_exchange(last, elapsed.max(1), Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let tracker = Arc::clone(self);
                runtime.spawn_blocking(move || tracker.sweep(Instant::now()));
            }
            Err(_) => self.sweep(now),
        }
    }

    fn sweep(&self, now: Instant) {
        let mut removed = 0;
        for table in [&self.windows, &self.networks] {
            table.retain(|_, window| {
                let keep = !window.is_over(now);
                removed += usize::from(!keep);
                keep
            });
        }
        self.len.fetch_sub(removed, Ordering::Relaxed);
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

    fn ip(raw: &str) -> IpAddr {
        raw.parse().unwrap()
    }

    #[test]
    fn the_threshold_trips_within_a_window_and_not_across_two() {
        let tracker = Arc::new(ScanTracker::default());
        let ip = ip("203.0.113.7");
        let start = Instant::now();
        let note = |domain, at| tracker.note(domain, ip, &settings(), at);
        assert_eq!(note("a.test", start), ScanVerdict::Clean);
        assert_eq!(note("a.test", start), ScanVerdict::Clean);
        assert_eq!(note("a.test", start), ScanVerdict::Client);

        assert_eq!(note("a.test", start), ScanVerdict::Clean);
        assert_eq!(
            note("a.test", start + Duration::from_secs(61)),
            ScanVerdict::Clean
        );
        assert_eq!(note("b.test", start), ScanVerdict::Clean);
    }

    #[test]
    fn rotating_through_one_network_trips_its_wider_threshold() {
        let tracker = Arc::new(ScanTracker::default());
        let network = Some((ip("2001:db8:1::"), 2));
        let now = Instant::now();
        let verdicts: Vec<_> = (0..8)
            .map(|n| {
                let client = ip(&format!("2001:db8:1:{n:x}::1"));
                tracker.note_with("a.test", client, network, &settings(), now)
            })
            .collect();

        assert!(
            verdicts[..5]
                .iter()
                .all(|verdict| *verdict == ScanVerdict::Clean)
        );
        assert_eq!(verdicts[5], ScanVerdict::Network { first: true });
        assert!(
            verdicts[6..]
                .iter()
                .all(|verdict| *verdict == ScanVerdict::Network { first: false })
        );
    }

    #[test]
    fn a_full_table_leaves_new_clients_out_and_expired_windows_are_swept() {
        let tracker = Arc::new(ScanTracker::default());
        let now = Instant::now();
        tracker.len.store(MAX_ENTRIES, Ordering::Relaxed);
        assert_eq!(
            tracker.note_with("a.test", ip("203.0.113.7"), None, &settings(), now),
            ScanVerdict::Clean
        );
        assert!(tracker.windows.is_empty());

        tracker.len.store(0, Ordering::Relaxed);
        for n in 0..SWEEP_AT {
            let client = IpAddr::from(u32::try_from(n).unwrap().to_be_bytes());
            tracker.note_with("a.test", client, None, &settings(), now);
        }
        assert_eq!(tracker.windows.len(), SWEEP_AT);
        tracker.note_with(
            "a.test",
            ip("203.0.113.7"),
            None,
            &settings(),
            now + Duration::from_secs(61),
        );
        assert_eq!(tracker.windows.len(), 1);
        assert_eq!(tracker.len.load(Ordering::Relaxed), 1);
    }
}
