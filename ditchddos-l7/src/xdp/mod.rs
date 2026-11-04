mod manager;
mod maps;
mod sys;

use crate::waf::{BanLookup, BanPreset, BanRequest, BanSink};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;

pub use manager::{SyncReport, XdpManager};
pub use maps::{
    BAN_FLAG_STORED, CIDR_ACTION_DROP, CIDR_ACTION_PASS, CIDR_SET_MANAGED, CidrRule,
    PRESET_ANTI_AMP, PRESET_BYTE_RATE, PRESET_DITCHDDOS, PRESET_FRAGMENT, PRESET_GEOBLOCK,
    PRESET_ICMP, PRESET_L4_ANOMALY, PRESET_MALICIOUS, PRESET_MANUAL, PRESET_MANUAL_BLOCK,
    PRESET_NONE, PRESET_QUIC_ANOMALY, PRESET_RATELIMIT, PRESET_SLOTS, PRESET_SYNFLOOD,
    PRESET_TLS_ANOMALY, STAT_MALFORMED, STAT_NON_IP, STAT_PASSED, STAT_WHITELISTED, XdpError,
    XdpMaps,
};

/// A flood from many addresses must not grow this without limit. The eBPF maps are LRU for the same
/// reason.
const MAX_RECORDED_BANS: usize = 1 << 20;
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BanRecord {
    pub ip: IpAddr,
    pub preset: BanPreset,
    /// `None` means permanent, as `expires_at_ns == 0` does in the eBPF map.
    pub remaining_secs: Option<u64>,
    pub dropped_packets: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BanList {
    /// Bans beyond the requested limit are counted here but not listed.
    pub total: u64,
    /// Every packet XDP dropped, including those of presets that keep no ban.
    #[serde(default)]
    pub dropped_total: u64,
    /// `false` when no packets are being dropped for these bans, because they only exist in memory
    /// or the XDP program is not attached to any interface. L7 then rejects their requests itself.
    pub enforced: bool,
    pub bans: Vec<BanRecord>,
}

/// What a remote panel can do to a node's ban state.
pub trait XdpControl: Send + Sync + 'static {
    fn bans(&self, limit: usize) -> BanList;
    fn unban(&self, ip: IpAddr) -> bool;
    fn flush_preset(&self, preset: BanPreset) -> u64;
}

#[derive(Debug, Clone, Copy)]
struct Ban {
    expires_at: Instant,
    preset: BanPreset,
}

#[derive(Debug)]
struct Inner {
    entries: DashMap<IpAddr, Ban>,
    capacity: usize,
    started: Instant,
    last_sweep_ms: AtomicU64,
}

/// Records what the WAF asked to ban on a node running without XDP. Only L7 enforces these, so
/// [`BanList::enforced`] stays `false`.
#[derive(Debug, Clone)]
pub struct BanTable {
    inner: Arc<Inner>,
}

impl Default for BanTable {
    fn default() -> Self {
        Self::with_capacity(MAX_RECORDED_BANS)
    }
}

impl BanTable {
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                entries: DashMap::new(),
                capacity,
                started: Instant::now(),
                last_sweep_ms: AtomicU64::new(0),
            }),
        }
    }

    fn live_bans_by_preset(&self) -> [(BanPreset, u64); 3] {
        let now = Instant::now();
        let mut counts = BanPreset::ALL.map(|preset| (preset, 0));
        for ban in self.inner.entries.iter().filter(|ban| ban.expires_at > now) {
            if let Some((_, count)) = counts.iter_mut().find(|(p, _)| *p == ban.preset) {
                *count += 1;
            }
        }
        counts
    }

    fn sweep(&self, now: Instant) {
        self.inner.entries.retain(|_, ban| ban.expires_at > now);
    }

    fn live_ban(&self, ip: IpAddr) -> Option<BanPreset> {
        let ban = self.inner.entries.get(&ip)?;
        (ban.expires_at > Instant::now()).then_some(ban.preset)
    }

    /// Runs off the request path, because a sweep walks the whole table.
    fn sweep_if_due(&self, now: Instant) {
        let due_after = u64::try_from(SWEEP_INTERVAL.as_millis()).unwrap_or(u64::MAX);
        let now_ms =
            u64::try_from(now.duration_since(self.inner.started).as_millis()).unwrap_or(u64::MAX);
        let last = self.inner.last_sweep_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last) < due_after {
            return;
        }
        let claimed = self
            .inner
            .last_sweep_ms
            .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok();
        if claimed && let Ok(runtime) = Handle::try_current() {
            let table = self.clone();
            runtime.spawn_blocking(move || table.sweep(Instant::now()));
        }
    }
}

impl BanSink for BanTable {
    fn ban(&self, request: BanRequest) {
        let now = Instant::now();
        let entries = &self.inner.entries;
        if entries.len() >= self.inner.capacity && !entries.contains_key(&request.ip) {
            self.sweep_if_due(now);
            return;
        }

        entries.insert(
            request.ip,
            Ban {
                expires_at: now + request.duration,
                preset: request.preset,
            },
        );
    }
}

impl XdpControl for BanTable {
    fn bans(&self, limit: usize) -> BanList {
        let now = Instant::now();
        self.sweep(now);

        let bans = self
            .inner
            .entries
            .iter()
            .take(limit)
            .map(|entry| BanRecord {
                ip: *entry.key(),
                preset: entry.preset,
                remaining_secs: Some(entry.expires_at.duration_since(now).as_secs()),
                dropped_packets: 0,
            })
            .collect();

        BanList {
            total: self.inner.entries.len() as u64,
            enforced: false,
            dropped_total: 0,
            bans,
        }
    }

    fn unban(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        self.inner
            .entries
            .remove(&ip)
            .is_some_and(|(_, ban)| ban.expires_at > now)
    }

    fn flush_preset(&self, preset: BanPreset) -> u64 {
        let now = Instant::now();
        let mut removed = 0;
        self.inner.entries.retain(|_, ban| {
            let matches = ban.preset == preset;
            removed += u64::from(matches && ban.expires_at > now);
            !matches
        });
        removed
    }
}

/// Where a node keeps its bans: the pinned eBPF maps, or memory under `--no-xdp`.
#[derive(Debug, Clone)]
pub enum BanBackend {
    Memory(BanTable),
    Xdp(Arc<XdpMaps>),
}

impl BanBackend {
    fn control(&self) -> &dyn XdpControl {
        match self {
            Self::Memory(table) => table,
            Self::Xdp(maps) => maps.as_ref(),
        }
    }
}

impl BanBackend {
    #[must_use]
    pub fn live_bans_by_preset(&self) -> [(BanPreset, u64); 3] {
        match self {
            Self::Memory(table) => table.live_bans_by_preset(),
            Self::Xdp(maps) => maps.live_bans_by_preset(),
        }
    }
}

impl BanSink for BanBackend {
    fn ban(&self, request: BanRequest) {
        match self {
            Self::Memory(table) => table.ban(request),
            Self::Xdp(maps) => maps.ban(request),
        }
    }
}

impl BanLookup for BanBackend {
    fn live_ban(&self, ip: IpAddr) -> Option<BanPreset> {
        match self {
            Self::Memory(table) => table.live_ban(ip.to_canonical()),
            Self::Xdp(maps) => maps.live_ban(ip),
        }
    }

    fn enforced_at_l3(&self) -> bool {
        match self {
            Self::Memory(_) => false,
            Self::Xdp(maps) => maps.is_enforcing(),
        }
    }
}

impl XdpControl for BanBackend {
    fn bans(&self, limit: usize) -> BanList {
        self.control().bans(limit)
    }

    fn unban(&self, ip: IpAddr) -> bool {
        self.control().unban(ip)
    }

    fn flush_preset(&self, preset: BanPreset) -> u64 {
        self.control().flush_preset(preset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("ip")
    }

    fn ban(table: &BanTable, raw: &str, secs: u64, preset: BanPreset) {
        table.ban(BanRequest {
            ip: ip(raw),
            duration: Duration::from_secs(secs),
            preset,
        });
    }

    #[test]
    fn recorded_bans_are_listed_as_not_enforced() {
        let table = BanTable::default();
        ban(&table, "192.0.2.1", 3600, BanPreset::RateLimit);

        let list = table.bans(10);

        assert_eq!(list.total, 1);
        assert!(!list.enforced);
        assert_eq!(list.bans[0].ip, ip("192.0.2.1"));
        assert_eq!(list.bans[0].preset, BanPreset::RateLimit);
        assert!(list.bans[0].remaining_secs.is_some_and(|secs| secs > 3590));
        assert_eq!(list.bans[0].dropped_packets, 0);
    }

    #[test]
    fn without_xdp_every_live_ban_is_left_to_l7() {
        let table = BanTable::default();
        ban(&table, "192.0.2.1", 3600, BanPreset::RateLimit);
        ban(&table, "192.0.2.2", 0, BanPreset::DitchDdos);
        let backend = BanBackend::Memory(table);

        assert!(!backend.enforced_at_l3());
        assert_eq!(
            backend.live_ban(ip("192.0.2.1")),
            Some(BanPreset::RateLimit)
        );
        assert_eq!(
            backend.live_ban(ip("::ffff:192.0.2.1")),
            Some(BanPreset::RateLimit)
        );
        assert_eq!(backend.live_ban(ip("192.0.2.2")), None, "expired");
        assert_eq!(backend.live_ban(ip("192.0.2.3")), None);
    }

    #[test]
    fn expired_bans_disappear() {
        let table = BanTable::default();
        ban(&table, "192.0.2.1", 0, BanPreset::DitchDdos);
        ban(&table, "192.0.2.2", 3600, BanPreset::DitchDdos);

        let list = table.bans(10);

        assert_eq!(list.total, 1);
        assert_eq!(list.bans[0].ip, ip("192.0.2.2"));
    }

    #[test]
    fn the_limit_shortens_the_list_but_not_the_total() {
        let table = BanTable::default();
        for last in 1..=5 {
            ban(
                &table,
                &format!("192.0.2.{last}"),
                3600,
                BanPreset::DitchDdos,
            );
        }

        let list = table.bans(2);

        assert_eq!(list.total, 5);
        assert_eq!(list.bans.len(), 2);
    }

    #[test]
    fn a_new_ban_replaces_the_previous_one() {
        let table = BanTable::default();
        ban(&table, "2001:db8::1", 10, BanPreset::DitchDdos);
        ban(&table, "2001:db8::1", 3600, BanPreset::RateLimit);

        let list = table.bans(10);

        assert_eq!(list.total, 1);
        assert_eq!(list.bans[0].preset, BanPreset::RateLimit);
        assert!(list.bans[0].remaining_secs.is_some_and(|secs| secs > 10));
    }

    #[test]
    fn unban_reports_whether_it_removed_a_live_ban() {
        let table = BanTable::default();
        ban(&table, "192.0.2.1", 3600, BanPreset::DitchDdos);
        ban(&table, "192.0.2.2", 0, BanPreset::DitchDdos);

        assert!(table.unban(ip("192.0.2.1")));
        assert!(!table.unban(ip("192.0.2.1")), "already gone");
        assert!(!table.unban(ip("192.0.2.2")), "already expired");
        assert!(!table.unban(ip("192.0.2.3")), "never banned");
    }

    #[test]
    fn flushing_a_preset_leaves_the_others_alone() {
        let table = BanTable::default();
        ban(&table, "192.0.2.1", 3600, BanPreset::RateLimit);
        ban(&table, "192.0.2.2", 3600, BanPreset::RateLimit);
        ban(&table, "192.0.2.3", 3600, BanPreset::DitchDdos);

        assert_eq!(table.flush_preset(BanPreset::RateLimit), 2);
        assert_eq!(table.flush_preset(BanPreset::RateLimit), 0);

        let list = table.bans(10);
        assert_eq!(list.total, 1);
        assert_eq!(list.bans[0].preset, BanPreset::DitchDdos);
    }

    #[test]
    fn a_full_table_refuses_new_addresses_but_extends_known_ones() {
        let table = BanTable::with_capacity(1);
        ban(&table, "192.0.2.1", 10, BanPreset::DitchDdos);
        ban(&table, "192.0.2.2", 3600, BanPreset::DitchDdos);
        ban(&table, "192.0.2.1", 3600, BanPreset::DitchDdos);

        let list = table.bans(10);

        assert_eq!(list.total, 1);
        assert_eq!(list.bans[0].ip, ip("192.0.2.1"));
        assert!(list.bans[0].remaining_secs.is_some_and(|secs| secs > 10));
    }

    #[tokio::test]
    async fn a_full_table_frees_expired_entries_off_the_request_path() {
        let table = BanTable::with_capacity(1);
        table.inner.entries.insert(
            ip("192.0.2.1"),
            Ban {
                expires_at: Instant::now(),
                preset: BanPreset::DitchDdos,
            },
        );

        let later = Instant::now() + SWEEP_INTERVAL + Duration::from_secs(1);
        table.sweep_if_due(later);

        tokio::time::timeout(Duration::from_secs(5), async {
            while !table.inner.entries.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("expired entry swept");
    }
}
