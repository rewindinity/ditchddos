use super::{
    BAN_ENTRY_SIZE, BAN_FLAG_AUTO, BAN_FLAG_L7, BAN_FLAG_PREFIX, BAN_FLAG_STORED, BanEntry,
    PREFIX_BANS_ONLY_OFFSET, PRESET_MANUAL, XDP_LIMITS_SIZE, XdpError, XdpMaps, drop_slot_name,
    preset_from_id,
};
use crate::waf::{BanPreset, BanRequest, BanSink};
use crate::xdp::{BAN_SUMMARY_TTL, BanCreator, BanSummary, TOP_DROPPERS, XdpLimitValues, sys};
use dashmap::DashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tracing::warn;

/// How often the IPv6 ban map is walked to vouch that it holds prefix bans only.
const PREFIX_VOUCH_INTERVAL: Duration = Duration::from_secs(60);

/// Bounds what a flood of distinct addresses can make L7 remember about who banned them.
pub(super) const MAX_BAN_ORIGINS: usize = 1 << 16;
const ORIGIN_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// Wall and kernel clocks drift apart, and rewriting a ban for that alone would reset its counter.
const STORED_EXPIRY_SLACK_NS: u64 = 5_000_000_000;

/// Which rule wrote a ban, kept while that same ban lives. Matching the expiry tells it apart from a
/// later ban of the address by someone else.
#[derive(Debug, Default)]
pub(super) struct BanOrigins {
    entries: DashMap<IpAddr, (Arc<str>, u64)>,
    last_sweep_ns: AtomicU64,
}

impl BanOrigins {
    pub(super) fn record(&self, ip: IpAddr, rule: &str, expires_at_ns: u64, now_ns: u64) {
        if self.entries.len() >= MAX_BAN_ORIGINS && !self.entries.contains_key(&ip) {
            let interval = u64::try_from(ORIGIN_SWEEP_INTERVAL.as_nanos()).unwrap_or(u64::MAX);
            let last = self.last_sweep_ns.load(Ordering::Relaxed);
            if now_ns.saturating_sub(last) < interval
                || self
                    .last_sweep_ns
                    .compare_exchange(last, now_ns, Ordering::Relaxed, Ordering::Relaxed)
                    .is_err()
            {
                return;
            }
            self.entries
                .retain(|_, (_, expires)| *expires == 0 || *expires > now_ns);
            if self.entries.len() >= MAX_BAN_ORIGINS {
                return;
            }
        }
        self.entries.insert(ip, (Arc::from(rule), expires_at_ns));
    }

    pub(super) fn creator(&self, ip: IpAddr, entry: &BanEntry) -> BanCreator {
        if entry.flags & BAN_FLAG_STORED != 0 {
            return BanCreator::Panel;
        }
        if entry.flags & BAN_FLAG_AUTO != 0 {
            return BanCreator::Xdp {
                cause: drop_slot_name(entry.cause).to_string(),
            };
        }
        if entry.flags & BAN_FLAG_L7 == 0 {
            return BanCreator::Cli;
        }
        match self.entries.get(&ip) {
            Some(origin) if origin.1 == entry.expires_at_ns => BanCreator::Rule {
                rule: origin.0.to_string(),
            },
            _ => BanCreator::L7,
        }
    }
}

const MAX_L7_BAN_KEYS: usize = 1 << 18;
/// Every ban of an IPv6 address or of its client prefix lies inside the address's `/32`.
const L7_BAN_KEY_V6_PREFIX: u8 = 32;

/// Where the bans this process writes may be, so that a client behind a proxy, which XDP never
/// sees, costs a map lookup only when it may be banned. Until it is seeded from the maps, and once
/// it overflows, every lookup goes to the maps, until a walk of the maps fits again. Bans another
/// process writes, such as the CLI's, are learned at the next reseed, every
/// [`super::L7_BAN_RESEED`] or with a ban summary walk.
#[derive(Debug, Default)]
pub(super) struct L7BanKeys {
    entries: DashMap<IpAddr, u64>,
    len: AtomicUsize,
    seeded: AtomicBool,
    /// Overflowed while this differs from `cleared_at`: a count, so that an overflow during a
    /// walk is never lost to that walk's clearing.
    overflows: AtomicU64,
    cleared_at: AtomicU64,
    last_sweep_ns: AtomicU64,
}

impl L7BanKeys {
    fn key(ip: IpAddr) -> IpAddr {
        match ip.to_canonical() {
            IpAddr::V6(v6) => IpAddr::V6(crate::net::mask_v6(v6, L7_BAN_KEY_V6_PREFIX)),
            v4 => v4,
        }
    }

    pub(super) fn record(&self, ban_key: IpAddr, prefixlen: u8, expires_at_ns: u64, now_ns: u64) {
        if ban_key.is_ipv6() && prefixlen != 0 && prefixlen < L7_BAN_KEY_V6_PREFIX {
            self.overflows.fetch_add(1, Ordering::AcqRel);
            return;
        }
        let key = Self::key(ban_key);
        let longer = |current: &mut u64| {
            if *current != 0 && (expires_at_ns == 0 || expires_at_ns > *current) {
                *current = expires_at_ns;
            }
        };
        if let Some(mut current) = self.entries.get_mut(&key) {
            longer(&mut current);
            return;
        }
        if self.len.load(Ordering::Relaxed) >= MAX_L7_BAN_KEYS {
            self.sweep_if_due(now_ns);
            if self.len.load(Ordering::Relaxed) >= MAX_L7_BAN_KEYS {
                self.overflows.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }
        match self.entries.entry(key) {
            dashmap::Entry::Occupied(mut entry) => longer(entry.get_mut()),
            dashmap::Entry::Vacant(entry) => {
                entry.insert(expires_at_ns);
                self.len.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn sweep_if_due(&self, now_ns: u64) {
        let interval = u64::try_from(ORIGIN_SWEEP_INTERVAL.as_nanos()).unwrap_or(u64::MAX);
        let last = self.last_sweep_ns.load(Ordering::Relaxed);
        if now_ns.saturating_sub(last) < interval
            || self
                .last_sweep_ns
                .compare_exchange(last, now_ns, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        self.sweep(now_ns);
    }

    fn sweep(&self, now_ns: u64) {
        let mut removed = 0;
        self.entries.retain(|_, expires| {
            let keep = *expires == 0 || *expires > now_ns;
            removed += usize::from(!keep);
            keep
        });
        self.len.fetch_sub(removed, Ordering::Relaxed);
    }

    /// Starts a walk that records every live ban in the maps; returns the mark for
    /// [`Self::end_walk`].
    pub(super) fn begin_walk(&self, now_ns: u64) -> u64 {
        self.sweep(now_ns);
        self.overflows.load(Ordering::Acquire)
    }

    /// A walk that recorded every ban without overflowing turns lookups back on.
    pub(super) fn end_walk(&self, mark: u64) {
        if self.overflows.load(Ordering::Acquire) == mark {
            self.cleared_at.store(mark, Ordering::Release);
        }
    }

    pub(super) fn may_be_banned(&self, ip: IpAddr, now_ns: u64) -> bool {
        !self.seeded.load(Ordering::Acquire)
            || self.overflows.load(Ordering::Acquire) != self.cleared_at.load(Ordering::Acquire)
            || self
                .entries
                .get(&Self::key(ip))
                .is_some_and(|expires| *expires == 0 || *expires > now_ns)
    }
}

impl XdpMaps {
    /// The entry for `ip` in the operator list or the auto-ban list. Both can hold one, and the
    /// kernel drops on either, so a live entry wins over an expired one the LRU has not evicted yet.
    fn read_ban(&self, ip: IpAddr) -> io::Result<Option<BanEntry>> {
        let mut value = [0; BAN_ENTRY_SIZE];
        let found = match ip {
            IpAddr::V4(ip) => self.banlist_v4.lookup(&ip.octets(), &mut value)?,
            IpAddr::V6(ip) => self.banlist_v6.lookup(&ip.octets(), &mut value)?,
        };
        let operator = found.then(|| BanEntry::from_bytes(&value)).flatten();
        let now = sys::monotonic_ns();
        if operator.is_some_and(|ban| ban.is_live(now)) {
            return Ok(operator);
        }
        let Some((v4, v6)) = &self.autobans else {
            return Ok(operator);
        };
        let found = match ip {
            IpAddr::V4(ip) => v4.lookup(&ip.octets(), &mut value)?,
            IpAddr::V6(ip) => v6.lookup(&ip.octets(), &mut value)?,
        };
        let auto = found.then(|| BanEntry::from_bytes(&value)).flatten();
        Ok(match (operator, auto) {
            (_, Some(auto)) if auto.is_live(now) => Some(auto),
            (Some(operator), _) => Some(operator),
            (None, auto) => auto,
        })
    }

    /// The ban of `ip` itself, or of the IPv6 client prefix holding it, a live one first.
    pub(super) fn find_ban(&self, ip: IpAddr) -> io::Result<Option<(IpAddr, BanEntry)>> {
        let ip = ip.to_canonical();
        let exact = self.read_ban(ip)?.map(|entry| (ip, entry));
        if exact.is_some_and(|(_, entry)| entry.is_live(sys::monotonic_ns())) {
            return Ok(exact);
        }
        let (IpAddr::V6(v6), prefix) = (ip, crate::net::client_prefix_v6()) else {
            return Ok(exact);
        };
        if prefix >= 128 {
            return Ok(exact);
        }
        let network = IpAddr::V6(crate::net::mask_v6(v6, prefix));
        let covering = self
            .read_ban(network)?
            .filter(|entry| entry.flags & BAN_FLAG_PREFIX != 0 && entry.prefixlen == prefix)
            .map(|entry| (network, entry));
        Ok(match (exact, covering) {
            (_, Some(covering)) if covering.1.is_live(sys::monotonic_ns()) => Some(covering),
            (Some(exact), _) => Some(exact),
            (None, covering) => covering,
        })
    }

    /// A single-address IPv6 ban withdraws `v6_prefix_bans_only` after it is written, so that a
    /// vouch racing with it either sees the ban or is withdrawn.
    fn write_ban(&self, ip: IpAddr, entry: BanEntry) -> io::Result<()> {
        match ip {
            IpAddr::V4(ip) => self.banlist_v4.update(&ip.octets(), &entry.to_bytes()),
            IpAddr::V6(ip) if entry.flags & BAN_FLAG_PREFIX == 0 => {
                let _held = self
                    .prefix_bans
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                self.banlist_v6.update(&ip.octets(), &entry.to_bytes())?;
                self.set_prefix_bans_only(false)
            }
            IpAddr::V6(ip) => self.banlist_v6.update(&ip.octets(), &entry.to_bytes()),
        }
    }

    fn set_prefix_bans_only(&self, on: bool) -> io::Result<()> {
        self.limits
            .edit_slot(|bytes: &mut [u8; XDP_LIMITS_SIZE]| {
                bytes[PREFIX_BANS_ONLY_OFFSET..PREFIX_BANS_ONLY_OFFSET + 8]
                    .copy_from_slice(&u64::from(on).to_ne_bytes());
            })
            .map(drop)
    }

    fn live_single_v6_ban(&self) -> io::Result<bool> {
        let now = sys::monotonic_ns();
        let (mut key, mut next) = ([0; 16], [0; 16]);
        let mut value = [0; BAN_ENTRY_SIZE];
        let mut started = false;
        for _ in 0..=self.banlist_v6.info().max_entries {
            if !self
                .banlist_v6
                .next_key(started.then_some(key.as_slice()), &mut next)?
            {
                break;
            }
            key = next;
            started = true;
            if self.banlist_v6.lookup(&key, &mut value)?
                && let Some(entry) = BanEntry::from_bytes(&value)
                && entry.flags & BAN_FLAG_PREFIX == 0
                && entry.is_live(now)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Lets the filter skip the single-address IPv6 ban lookup while the map holds prefix bans
    /// only. Walks before setting the flag, so that it is never set over a ban it already saw,
    /// and again after, for a writer outside this process that wrote before the flag was set.
    pub fn vouch_prefix_bans_only(&self) -> Result<(), XdpError> {
        let now = sys::monotonic_ns();
        let interval = u64::try_from(PREFIX_VOUCH_INTERVAL.as_nanos()).unwrap_or(u64::MAX);
        let last = self.prefix_vouched_ns.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < interval {
            return Ok(());
        }
        self.prefix_vouched_ns.store(now, Ordering::Relaxed);
        let bytes = self.read_limit_bytes()?;
        let prefix = XdpLimitValues::from_bytes(&bytes).v6_ban_prefix;
        let set = bytes[PREFIX_BANS_ONLY_OFFSET..PREFIX_BANS_ONLY_OFFSET + 8] != [0; 8];
        if set || !(1..128).contains(&prefix) {
            return Ok(());
        }
        let _held = self
            .prefix_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.live_single_v6_ban()? {
            return Ok(());
        }
        self.set_prefix_bans_only(true)?;
        if self.live_single_v6_ban()? {
            self.set_prefix_bans_only(false)?;
        }
        Ok(())
    }

    pub(super) fn delete_ban(&self, ip: IpAddr) -> io::Result<bool> {
        let deleted = match ip {
            IpAddr::V4(ip) => self.banlist_v4.delete(&ip.octets())?,
            IpAddr::V6(ip) => self.banlist_v6.delete(&ip.octets())?,
        };
        let auto = match (&self.autobans, ip) {
            (Some((v4, _)), IpAddr::V4(ip)) => v4.delete(&ip.octets())?,
            (Some((_, v6)), IpAddr::V6(ip)) => v6.delete(&ip.octets())?,
            (None, _) => false,
        };
        Ok(deleted || auto)
    }

    /// Deletes from one table only, so a flush leaves another preset's ban on the address.
    pub(super) fn delete_ban_in(&self, ip: IpAddr, in_auto: bool) -> io::Result<bool> {
        match (in_auto, &self.autobans, ip) {
            (false, _, IpAddr::V4(ip)) => self.banlist_v4.delete(&ip.octets()),
            (false, _, IpAddr::V6(ip)) => self.banlist_v6.delete(&ip.octets()),
            (true, Some((v4, _)), IpAddr::V4(ip)) => v4.delete(&ip.octets()),
            (true, Some((_, v6)), IpAddr::V6(ip)) => v6.delete(&ip.octets()),
            (true, None, _) => Ok(false),
        }
    }

    /// A rule never replaces a live manual ban, which would shorten what an operator decided. An
    /// IPv6 address is banned with its client prefix. Returns the key and expiry written, if any.
    fn store_ban(&self, request: BanRequest, now: u64) -> io::Result<Option<(IpAddr, u64)>> {
        let ip = request.ip.to_canonical();
        let (key, prefixlen) = match (ip, crate::net::ban_prefix(ip)) {
            (IpAddr::V6(v6), Some(prefix)) => (IpAddr::V6(crate::net::mask_v6(v6, prefix)), prefix),
            _ => (ip, 0),
        };
        let duration = u64::try_from(request.duration.as_nanos()).unwrap_or(u64::MAX);
        let existing = self.read_ban(key)?;
        if existing.is_some_and(|ban| ban.preset_id == PRESET_MANUAL && ban.is_live(now)) {
            return Ok(None);
        }

        // Zero would turn this into a permanent ban.
        let expires_at_ns = now.saturating_add(duration).max(1);
        let write = |entry: BanEntry| {
            // A botnet controls how many of these there are, so they share the filter's own
            // tables and never evict a ban an operator wrote. The filter looks a single IPv6
            // address up there only without prefix bans, so such a ban stays with the others.
            match (&self.autobans, key) {
                (Some(_), _) if request.preset == BanPreset::Manual => self.write_ban(key, entry),
                (Some((v4, _)), IpAddr::V4(ip)) => v4.update(&ip.octets(), &entry.to_bytes()),
                (Some((_, v6)), IpAddr::V6(ip)) if prefixlen != 0 => {
                    v6.update(&ip.octets(), &entry.to_bytes())
                }
                _ => self.write_ban(key, entry),
            }
        };
        write(BanEntry {
            expires_at_ns,
            dropped_packets: existing.map_or(0, |ban| ban.dropped_packets),
            preset_id: request.preset as u8,
            flags: if prefixlen == 0 {
                BAN_FLAG_L7
            } else {
                BAN_FLAG_L7 | BAN_FLAG_PREFIX
            },
            prefixlen,
            cause: 0,
        })?;
        if request.preset == BanPreset::Manual {
            self.forget_ban_summary();
        }
        self.l7_ban_keys.record(key, prefixlen, expires_at_ns, now);
        Ok(Some((key, expires_at_ns)))
    }

    /// Writes a ban of L7's manual list, converting its wall-clock expiry to the kernel's clock.
    /// Returns `false` when an equal ban was already there, which keeps its drop counter.
    pub fn put_stored_ban(
        &self,
        ip: IpAddr,
        expires_at_unix: Option<u64>,
        now_unix: u64,
    ) -> Result<bool, XdpError> {
        let ip = ip.to_canonical();
        let now = sys::monotonic_ns();
        let expires_at_ns = expires_at_unix.map_or(0, |expires_at| {
            let left = expires_at
                .saturating_sub(now_unix)
                .saturating_mul(1_000_000_000);
            now.saturating_add(left).max(1)
        });
        let existing = self.read_ban(ip)?;
        let unchanged = existing.is_some_and(|ban| {
            ban.flags & BAN_FLAG_STORED != 0
                && ban.preset_id == PRESET_MANUAL
                && (ban.expires_at_ns == 0) == (expires_at_ns == 0)
                && ban.expires_at_ns.abs_diff(expires_at_ns) < STORED_EXPIRY_SLACK_NS
        });
        if unchanged {
            return Ok(false);
        }

        self.write_ban(
            ip,
            BanEntry {
                expires_at_ns,
                dropped_packets: existing.map_or(0, |ban| ban.dropped_packets),
                preset_id: PRESET_MANUAL,
                flags: BAN_FLAG_STORED,
                prefixlen: 0,
                cause: 0,
            },
        )?;
        Ok(true)
    }

    /// Every address whose ban was written by [`Self::put_stored_ban`].
    #[must_use]
    pub fn stored_ban_addresses(&self) -> Vec<IpAddr> {
        let mut stored = Vec::new();
        self.for_each_ban(|ip, entry| {
            if entry.flags & BAN_FLAG_STORED != 0 {
                stored.push(ip);
            }
        });
        stored
    }

    pub fn remove_ban(&self, ip: IpAddr) -> Result<bool, XdpError> {
        Ok(self.delete_ban(ip.to_canonical())?)
    }

    pub(super) fn for_each_ban(&self, mut visit: impl FnMut(IpAddr, BanEntry)) {
        self.for_each_ban_in(|ip, entry, _| visit(ip, entry));
    }

    /// `visit` learns whether the entry sits in an auto-ban map, since one address can hold an
    /// operator ban and an auto or rule ban at once.
    pub(super) fn for_each_ban_in(&self, mut visit: impl FnMut(IpAddr, BanEntry, bool)) {
        let auto = self.autobans.as_ref();
        let v4_maps =
            std::iter::once((&self.banlist_v4, false)).chain(auto.map(|(v4, _)| (v4, true)));
        let v6_maps =
            std::iter::once((&self.banlist_v6, false)).chain(auto.map(|(_, v6)| (v6, true)));
        let mut result = Ok(());
        for (map, in_auto) in v4_maps {
            result = result.and(map.for_each(|key, value| {
                if let (Ok(octets), Some(entry)) =
                    (<[u8; 4]>::try_from(key), BanEntry::from_bytes(value))
                {
                    visit(IpAddr::V4(Ipv4Addr::from(octets)), entry, in_auto);
                }
            }));
        }
        for (map, in_auto) in v6_maps {
            result = result.and(map.for_each(|key, value| {
                if let (Ok(octets), Some(entry)) =
                    (<[u8; 16]>::try_from(key), BanEntry::from_bytes(value))
                {
                    visit(IpAddr::V6(Ipv6Addr::from(octets)), entry, in_auto);
                }
            }));
        }
        if let Err(err) = result {
            warn!(%err, "Failed to read the XDP ban maps");
        }
    }

    fn walk_ban_summary(&self) -> BanSummary {
        let now = sys::monotonic_ns();
        let mark = self.l7_ban_keys.begin_walk(now);
        let mut summary = BanSummary::default();
        let mut droppers: Vec<(IpAddr, BanPreset, BanEntry)> = Vec::new();
        let by_drops = |a: &(IpAddr, BanPreset, BanEntry), b: &(IpAddr, BanPreset, BanEntry)| {
            b.2.dropped_packets.cmp(&a.2.dropped_packets)
        };
        self.for_each_ban(|ip, entry| {
            let Some(preset) = preset_from_id(entry.preset_id).filter(|_| entry.is_live(now))
            else {
                return;
            };
            summary.total += 1;
            if let Some((_, count)) = summary.by_preset.iter_mut().find(|(p, _)| *p == preset) {
                *count += 1;
            }
            if entry.flags & BAN_FLAG_AUTO == 0 {
                self.l7_ban_keys
                    .record(ip, entry.prefixlen, entry.expires_at_ns, now);
            }
            if entry.dropped_packets > 0 {
                droppers.push((ip, preset, entry));
                if droppers.len() >= TOP_DROPPERS * 4 {
                    droppers.select_nth_unstable_by(TOP_DROPPERS, by_drops);
                    droppers.truncate(TOP_DROPPERS);
                }
            }
        });
        self.l7_ban_keys.end_walk(mark);
        droppers.sort_unstable_by(by_drops);
        droppers.truncate(TOP_DROPPERS);
        summary.top_dropped = droppers
            .into_iter()
            .map(|(ip, preset, entry)| {
                let creator = self.origins.creator(ip, &entry);
                entry.record(ip, preset, now, creator)
            })
            .collect();
        summary
    }

    fn cached_ban_summary(&self, fresh_only: bool) -> Option<Arc<BanSummary>> {
        let cached = self
            .ban_summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cached
            .as_ref()
            .filter(|(at, _)| !fresh_only || at.elapsed() < BAN_SUMMARY_TTL)
            .map(|(_, summary)| Arc::clone(summary))
    }

    /// Walks the ban maps at most once per [`BAN_SUMMARY_TTL`], for every caller at once.
    pub fn ban_summary(&self) -> Arc<BanSummary> {
        if let Some(summary) = self.cached_ban_summary(true) {
            return summary;
        }
        let _walking = self
            .ban_summary_walk
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(summary) = self.cached_ban_summary(true) {
            return summary;
        }
        let generation = self.ban_summary_generation.load(Ordering::Acquire);
        let summary = Arc::new(self.walk_ban_summary());
        if self.ban_summary_generation.load(Ordering::Acquire) == generation {
            *self
                .ban_summary
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some((Instant::now(), Arc::clone(&summary)));
        }
        summary
    }

    #[must_use]
    pub fn live_bans_by_preset(&self) -> [(BanPreset, u64); 3] {
        self.ban_summary().by_preset
    }

    pub(in crate::xdp) fn recent_ban_summary(maps: &Arc<Self>) -> Option<Arc<BanSummary>> {
        if let Some(summary) = maps.cached_ban_summary(true) {
            return Some(summary);
        }
        if !maps.ban_summary_refreshing.swap(true, Ordering::AcqRel) {
            let refresh = Arc::clone(maps);
            let work = move || {
                refresh.ban_summary();
                refresh
                    .ban_summary_refreshing
                    .store(false, Ordering::Release);
            };
            match Handle::try_current() {
                Ok(handle) => drop(handle.spawn_blocking(work)),
                Err(_) => work(),
            }
        }
        maps.cached_ban_summary(false)
    }

    /// Called after the map change: a walk that began before it is then either dropped here or
    /// refused when it tries to store, by the generation.
    pub(super) fn forget_ban_summary(&self) {
        self.ban_summary_generation.fetch_add(1, Ordering::AcqRel);
        *self
            .ban_summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    #[must_use]
    pub fn live_ban(&self, ip: IpAddr) -> Option<BanPreset> {
        let (_, entry) = self.find_ban(ip).ok().flatten()?;
        if !entry.is_live(sys::monotonic_ns()) {
            return None;
        }
        preset_from_id(entry.preset_id)
    }

    /// [`Self::live_ban`] for a client behind a proxy, which only bans this process wrote can name.
    #[must_use]
    pub fn live_ban_behind_proxy(&self, ip: IpAddr) -> Option<BanPreset> {
        let now = sys::monotonic_ns();
        if !self.l7_ban_keys.may_be_banned(ip, now) {
            return None;
        }
        let (_, entry) = self.find_ban(ip).ok().flatten()?;
        if !entry.is_live(now) {
            return None;
        }
        preset_from_id(entry.preset_id)
    }

    /// Learns the bans in the maps that this process did not write: those that outlive it, and the
    /// CLI's. In-kernel bans are left out: they name packet sources, never a client behind a proxy,
    /// and a spoofed flood would fill the table with them. Blocking: walks every ban map.
    pub fn seed_l7_bans(&self) {
        let now = sys::monotonic_ns();
        let mark = self.l7_ban_keys.begin_walk(now);
        self.for_each_ban(|ip, entry| {
            if entry.flags & BAN_FLAG_AUTO == 0 && entry.is_live(now) {
                self.l7_ban_keys
                    .record(ip, entry.prefixlen, entry.expires_at_ns, now);
            }
        });
        self.l7_ban_keys.end_walk(mark);
        self.l7_ban_keys.seeded.store(true, Ordering::Release);
    }
}

impl BanSink for XdpMaps {
    fn ban(&self, request: BanRequest) {
        if let Err(err) = self.store_ban(request, sys::monotonic_ns()) {
            warn!(%err, ip = %request.ip, "Failed to write an XDP ban");
        }
    }

    fn ban_for_rule(&self, request: BanRequest, rule: &str) {
        let now = sys::monotonic_ns();
        match self.store_ban(request, now) {
            Ok(Some((key, expires_at_ns))) => {
                self.origins.record(key, rule, expires_at_ns, now);
            }
            Ok(None) => {}
            Err(err) => warn!(%err, ip = %request.ip, "Failed to write an XDP ban"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xdp::maps::{PRESET_DITCHDDOS, PRESET_SYNFLOOD};

    #[test]
    fn l7_ban_keys_send_only_possible_bans_to_the_maps() {
        let keys = L7BanKeys::default();
        let ip = |raw: &str| raw.parse::<IpAddr>().expect("ip");
        assert!(keys.may_be_banned(ip("192.0.2.1"), 100), "unseeded");
        keys.seeded.store(true, Ordering::Release);

        keys.record(ip("192.0.2.1"), 0, 1_000, 100);
        keys.record(ip("2001:db8:1:2::"), 64, 0, 100);
        assert!(keys.may_be_banned(ip("192.0.2.1"), 500));
        assert!(!keys.may_be_banned(ip("192.0.2.1"), 1_000), "expired");
        assert!(!keys.may_be_banned(ip("192.0.2.2"), 500));
        assert!(keys.may_be_banned(ip("2001:db8:1:2::7"), 500));
        assert!(keys.may_be_banned(ip("2001:db8:ffff::1"), 500), "same /32");
        assert!(!keys.may_be_banned(ip("2001:db9::1"), 500));

        keys.record(ip("2001:db8::"), 24, 0, 100);
        assert!(
            keys.may_be_banned(ip("2001:db9::1"), 500),
            "a wider ban turns it off"
        );

        let mark = keys.begin_walk(500);
        keys.record(ip("2001:db8::"), 24, 0, 500);
        keys.end_walk(mark);
        assert!(
            keys.may_be_banned(ip("2001:db9::1"), 500),
            "a walk that still meets the wide ban keeps it off"
        );
        let mark = keys.begin_walk(1_000);
        keys.record(ip("2001:db8:1:2::"), 64, 0, 1_000);
        keys.end_walk(mark);
        assert!(
            !keys.may_be_banned(ip("2001:db9::1"), 1_000),
            "a walk that fits turns it back on"
        );
        assert!(keys.may_be_banned(ip("2001:db8:1:2::7"), 1_000));
    }
    #[test]
    fn the_flags_and_the_remembered_rule_name_who_banned() {
        let origins = BanOrigins::default();
        let ip: IpAddr = "192.0.2.1".parse().expect("ip");
        let entry = |flags, expires_at_ns| BanEntry {
            expires_at_ns,
            dropped_packets: 0,
            preset_id: PRESET_DITCHDDOS,
            flags,
            prefixlen: 0,
            cause: 0,
        };
        origins.record(ip, "path-7", 500, 100);

        assert_eq!(
            origins.creator(ip, &entry(BAN_FLAG_STORED, 0)),
            BanCreator::Panel
        );
        assert_eq!(origins.creator(ip, &entry(0, 500)), BanCreator::Cli);
        assert_eq!(
            origins.creator(ip, &entry(BAN_FLAG_L7, 500)),
            BanCreator::Rule {
                rule: "path-7".to_string()
            }
        );
        assert_eq!(
            origins.creator(ip, &entry(BAN_FLAG_L7, 900)),
            BanCreator::L7,
            "a later ban of the address"
        );
        let auto = BanEntry {
            cause: PRESET_SYNFLOOD,
            ..entry(BAN_FLAG_AUTO, 500)
        };
        assert_eq!(
            origins.creator(ip, &auto),
            BanCreator::Xdp {
                cause: "synflood".to_string()
            }
        );
        let from_bytes = BanEntry::from_bytes(&auto.to_bytes()).expect("entry");
        assert_eq!(from_bytes, auto);
    }

    #[test]
    fn remembered_rules_stay_bounded() {
        let origins = BanOrigins::default();
        for index in 0..MAX_BAN_ORIGINS as u32 + 10 {
            origins.record(IpAddr::V4(Ipv4Addr::from(index)), "r", 0, 1);
        }

        assert_eq!(origins.entries.len(), MAX_BAN_ORIGINS);
    }
}
