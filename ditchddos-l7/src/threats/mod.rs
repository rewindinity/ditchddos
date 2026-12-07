mod report;

pub use report::{ReportOutcome, Service};

use crate::cluster::files::atomic_write_private;
use crate::config::ConfigEngine;
use crate::waf::{BanPreset, BanRequest, BanSink};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{info, warn};

const MAX_RECORDS: usize = 100_000;
const EVICT_BATCH: usize = MAX_RECORDS / 10;
const MAX_REASONS_PER_IP: usize = 16;
const MAX_REASON_CHARS: usize = 64;
const FLUSH_EVERY: Duration = Duration::from_secs(15);
const REPORT_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportMark {
    pub at: u64,
    /// The violation count it covered, so that a later report needs new violations.
    pub violations: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatRecord {
    pub ip: IpAddr,
    pub violations: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Violations by the rule or preset that banned the address.
    pub reasons: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reports: BTreeMap<String, ReportMark>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub promoted: bool,
}

#[derive(Debug, Default)]
pub struct ThreatSummary {
    pub records: Vec<ThreatRecord>,
    pub total: usize,
    pub promoted: usize,
    pub violations: u64,
}

/// Drops the least recently seen tenth of the unpromoted records in one pass, so that a full store
/// pays the scan once per `EVICT_BATCH` new addresses instead of on each one.
fn evict_oldest(records: &mut HashMap<IpAddr, ThreatRecord>) {
    let mut candidates: Vec<(u64, IpAddr)> = records
        .values()
        .filter(|record| !record.promoted)
        .map(|record| (record.last_seen, record.ip))
        .collect();
    let count = EVICT_BATCH.min(candidates.len());
    if count == 0 {
        return;
    }
    if count < candidates.len() {
        candidates.select_nth_unstable(count - 1);
    }
    for (_, ip) in &candidates[..count] {
        records.remove(ip);
    }
}

#[derive(Default)]
struct State {
    records: HashMap<IpAddr, ThreatRecord>,
    dirty: bool,
}

/// This node's file-backed stores, for [`ThreatStore::forget_unbanned`].
static NODE_STORES: Mutex<Vec<std::sync::Weak<Inner>>> = Mutex::new(Vec::new());

struct Inner {
    path: Option<PathBuf>,
    state: Mutex<State>,
    /// Records a [`RecordingSink`] queued that its thread has not stored yet.
    queued: std::sync::atomic::AtomicUsize,
}

/// Addresses that DitchDDoS banned for what they did, with how often and why. Each node keeps its
/// own, since each node bans and reports the addresses it saw.
#[derive(Clone)]
pub struct ThreatStore {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ThreatStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThreatStore").finish_non_exhaustive()
    }
}

impl ThreatStore {
    #[must_use]
    pub fn in_memory() -> Self {
        Self::with(None, HashMap::new())
    }

    fn with(path: Option<PathBuf>, records: HashMap<IpAddr, ThreatRecord>) -> Self {
        Self {
            inner: Arc::new(Inner {
                path,
                state: Mutex::new(State {
                    records,
                    dirty: false,
                }),
                queued: std::sync::atomic::AtomicUsize::new(0),
            }),
        }
    }

    /// A missing or unreadable file starts an empty store and is left alone until the first save.
    #[must_use]
    pub fn load(path: PathBuf) -> Self {
        let records = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Vec<ThreatRecord>>(&bytes) {
                Ok(list) => list
                    .into_iter()
                    .map(|record| (record.ip.to_canonical(), record))
                    .collect(),
                Err(err) => {
                    warn!(%err, path = %path.display(), "The threat database is unreadable; starting empty");
                    HashMap::new()
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(err) => {
                warn!(%err, path = %path.display(), "Failed to read the threat database");
                HashMap::new()
            }
        };
        let store = Self::with(Some(path), records);
        NODE_STORES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::downgrade(&store.inner));
        store
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn record(&self, ip: IpAddr, reason: &str, now: u64) {
        let ip = ip.to_canonical();
        let reason = reason
            .char_indices()
            .nth(MAX_REASON_CHARS)
            .map_or(reason, |(cut, _)| &reason[..cut]);
        let mut state = self.state();
        if !state.records.contains_key(&ip) && state.records.len() >= MAX_RECORDS {
            evict_oldest(&mut state.records);
            if state.records.len() >= MAX_RECORDS {
                return;
            }
        }
        let record = state.records.entry(ip).or_insert_with(|| ThreatRecord {
            ip,
            violations: 0,
            first_seen: now,
            last_seen: now,
            reasons: BTreeMap::new(),
            reports: BTreeMap::new(),
            promoted: false,
        });
        record.violations += 1;
        record.last_seen = now;
        if let Some(count) = record.reasons.get_mut(reason) {
            *count += 1;
        } else if record.reasons.len() < MAX_REASONS_PER_IP {
            record.reasons.insert(reason.to_owned(), 1);
        }
        state.dirty = true;
    }

    /// The `limit` records with the most violations, most recent first among equals, and totals
    /// over the whole store. Only the returned rows are cloned.
    #[must_use]
    pub fn top(&self, limit: usize) -> ThreatSummary {
        let state = self.state();
        let mut summary = ThreatSummary {
            total: state.records.len(),
            ..ThreatSummary::default()
        };
        let mut refs: Vec<&ThreatRecord> = Vec::with_capacity(state.records.len());
        for record in state.records.values() {
            summary.promoted += usize::from(record.promoted);
            summary.violations += record.violations;
            refs.push(record);
        }
        let order = |a: &&ThreatRecord, b: &&ThreatRecord| {
            b.violations
                .cmp(&a.violations)
                .then(b.last_seen.cmp(&a.last_seen))
                .then(a.ip.cmp(&b.ip))
        };
        if limit < refs.len() {
            refs.select_nth_unstable_by(limit, order);
            refs.truncate(limit);
        }
        refs.sort_unstable_by(order);
        summary.records = refs.into_iter().cloned().collect();
        summary
    }

    #[must_use]
    pub fn all(&self) -> Vec<ThreatRecord> {
        self.state().records.values().cloned().collect()
    }

    #[must_use]
    pub fn get(&self, ip: IpAddr) -> Option<ThreatRecord> {
        self.state().records.get(&ip.to_canonical()).cloned()
    }

    /// An unban is an operator saying the address is fine, so it is neither promoted nor reported
    /// for what led to the ban. Every unban reaches [`crate::xdp::XdpControl::unban`], which calls
    /// this for the node's stores.
    pub fn forget_unbanned(ip: IpAddr) {
        let stores: Vec<Arc<Inner>> = {
            let mut stores = NODE_STORES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            stores.retain(|store| store.strong_count() > 0);
            stores.iter().filter_map(std::sync::Weak::upgrade).collect()
        };
        for inner in stores {
            Self { inner }.remove(&[ip]);
        }
    }

    pub fn remove(&self, ips: &[IpAddr]) -> usize {
        let mut state = self.state();
        let removed = ips
            .iter()
            .filter(|ip| state.records.remove(&ip.to_canonical()).is_some())
            .count();
        state.dirty |= removed > 0;
        removed
    }

    pub fn clear(&self) -> usize {
        let mut state = self.state();
        let removed = state.records.len();
        state.records.clear();
        state.dirty |= removed > 0;
        removed
    }

    pub fn mark_promoted(&self, ips: &[IpAddr]) {
        let mut state = self.state();
        let mut changed = false;
        for ip in ips {
            if let Some(record) = state.records.get_mut(&ip.to_canonical())
                && !record.promoted
            {
                record.promoted = true;
                changed = true;
            }
        }
        state.dirty |= changed;
    }

    pub fn mark_reported(&self, ip: IpAddr, service: Service, now: u64) {
        let mut state = self.state();
        if let Some(record) = state.records.get_mut(&ip.to_canonical()) {
            let violations = record.violations;
            record.reports.insert(
                service.as_str().to_owned(),
                ReportMark {
                    at: now,
                    violations,
                },
            );
            state.dirty = true;
        }
    }

    /// At most `limit` addresses at or over `threshold` that `service` has not heard about since
    /// `cooldown` ago, or that have not offended again since it did. Due addresses that may not be
    /// reported, such as private ones, are marked as reported on the way, so only what one run
    /// can send is cloned.
    #[must_use]
    pub fn due(
        &self,
        service: Service,
        threshold: u32,
        cooldown: u64,
        now: u64,
        limit: usize,
    ) -> Vec<ThreatRecord> {
        let mut state = self.state();
        let mut due = Vec::new();
        let mut marked = false;
        for record in state.records.values_mut() {
            if due.len() == limit {
                break;
            }
            let is_due = record.violations >= u64::from(threshold)
                && match record.reports.get(service.as_str()) {
                    None => true,
                    Some(mark) => {
                        now.saturating_sub(mark.at) >= cooldown
                            && record.violations > mark.violations
                    }
                };
            if !is_due {
                continue;
            }
            if report::reportable(record.ip) {
                due.push(record.clone());
            } else {
                record.reports.insert(
                    service.as_str().to_owned(),
                    ReportMark {
                        at: now,
                        violations: record.violations,
                    },
                );
                marked = true;
            }
        }
        state.dirty |= marked;
        due
    }

    /// For shutdown: gives the recording thread up to `wait` to store what is queued, then
    /// saves. Blocking.
    pub fn flush_after_queue(&self, wait: std::time::Duration) {
        let deadline = std::time::Instant::now() + wait;
        while self.inner.queued.load(std::sync::atomic::Ordering::Acquire) > 0
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        self.flush();
    }

    pub fn flush(&self) {
        let Some(path) = &self.inner.path else {
            return;
        };
        let mut list: Vec<ThreatRecord> = {
            let mut state = self.state();
            if !state.dirty {
                return;
            }
            state.dirty = false;
            state.records.values().cloned().collect()
        };
        list.sort_unstable_by_key(|record| record.ip);
        let bytes = match serde_json::to_vec(&list) {
            Ok(bytes) => bytes,
            Err(err) => {
                warn!(%err, "Failed to serialize the threat database");
                return;
            }
        };
        drop(list);
        if let Err(err) = atomic_write_private(path, &bytes) {
            warn!(%err, path = %path.display(), "Failed to save the threat database");
            self.state().dirty = true;
        }
    }

    /// Saves changes on a timer and reports addresses over the configured threshold.
    pub fn spawn_worker(&self, config: ConfigEngine) {
        let store = self.clone();
        tokio::spawn(async move {
            let client = report::Reporter::new();
            let mut flush = tokio::time::interval(FLUSH_EVERY);
            let mut reports = tokio::time::interval(REPORT_EVERY);
            loop {
                tokio::select! {
                    _ = flush.tick() => {
                        let store = store.clone();
                        let _ = tokio::task::spawn_blocking(move || store.flush()).await;
                    }
                    _ = reports.tick() => {
                        let snapshot = config.snapshot();
                        let protected = crate::bans::guard_exempt_networks(
                            &snapshot,
                            &crate::bans::known_resolvers(),
                        );
                        client
                            .run_once(
                                &store,
                                &snapshot.threats,
                                &protected,
                                crate::challenge::unix_now(),
                            )
                            .await;
                    }
                }
            }
        });
        info!("Threat database started");
    }
}

/// Bans waiting for the recording thread. A flood that fills it loses records, never requests.
const RECORD_QUEUE: usize = 65_536;

type Recorded = (IpAddr, std::borrow::Cow<'static, str>, u64);

/// Counts every ban that answers what an address did. Manual bans are the administrator's decision,
/// not a violation, and the restored ones never pass through here. Records go to a thread of
/// their own, so a banning request never waits for the store's lock.
pub struct RecordingSink {
    inner: Arc<dyn BanSink>,
    store: ThreatStore,
    queue: Option<std::sync::mpsc::SyncSender<Recorded>>,
}

impl RecordingSink {
    #[must_use]
    pub fn new(inner: Arc<dyn BanSink>, store: ThreatStore) -> Self {
        let (queue, records) = std::sync::mpsc::sync_channel::<Recorded>(RECORD_QUEUE);
        let recorder = store.clone();
        let spawned = std::thread::Builder::new()
            .name("ditch-threats".to_string())
            .spawn(move || {
                while let Ok((ip, reason, now)) = records.recv() {
                    recorder.record(ip, &reason, now);
                    recorder
                        .inner
                        .queued
                        .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                }
            });
        if let Err(err) = &spawned {
            warn!(%err, "Recording threats on the request path: no thread for it");
        }
        Self {
            inner,
            store,
            queue: spawned.ok().map(|_| queue),
        }
    }

    fn record(&self, ip: IpAddr, reason: std::borrow::Cow<'static, str>) {
        let now = crate::challenge::unix_now();
        match &self.queue {
            Some(queue) => {
                let queued = &self.store.inner.queued;
                queued.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                if queue.try_send((ip, reason, now)).is_err() {
                    queued.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                }
            }
            None => self.store.record(ip, &reason, now),
        }
    }
}

impl BanSink for RecordingSink {
    fn ban(&self, request: BanRequest) {
        if request.preset != BanPreset::Manual {
            self.record(request.ip, request.preset.as_str().into());
        }
        self.inner.ban(request);
    }

    fn ban_for_rule(&self, request: BanRequest, rule: &str) {
        if request.preset != BanPreset::Manual {
            self.record(request.ip, rule.to_owned().into());
        }
        self.inner.ban_for_rule(request, rule);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("ip")
    }

    #[test]
    fn violations_add_up_per_address_and_reason() {
        let store = ThreatStore::in_memory();
        store.record(ip("203.0.113.9"), "ratelimit", 10);
        store.record(ip("::ffff:203.0.113.9"), "ratelimit", 20);
        store.record(ip("203.0.113.9"), "sqli", 30);

        let record = store.get(ip("203.0.113.9")).expect("record");
        assert_eq!(record.violations, 3);
        assert_eq!((record.first_seen, record.last_seen), (10, 30));
        assert_eq!(record.reasons["ratelimit"], 2);
    }

    #[test]
    fn reasons_are_cut_to_64_characters_and_capped_at_16_per_address() {
        let store = ThreatStore::in_memory();
        let long = "ż".repeat(70);
        store.record(ip("203.0.113.9"), &long, 1);
        store.record(ip("203.0.113.9"), &"ż".repeat(64), 2);
        for n in 1..20 {
            store.record(ip("203.0.113.9"), &format!("rule-{n}"), 3);
        }
        store.record(ip("203.0.113.9"), "rule-1", 4);
        store.record(ip("203.0.113.9"), &long, 5);

        let record = store.get(ip("203.0.113.9")).expect("record");
        assert_eq!(record.violations, 23);
        assert_eq!(record.reasons.len(), 16);
        assert_eq!(record.reasons[&"ż".repeat(64)], 3);
        assert_eq!(record.reasons["rule-1"], 2);
        assert_eq!(record.reasons["rule-15"], 1);
        assert!(!record.reasons.contains_key("rule-16"));
    }

    #[test]
    fn an_address_is_reported_again_only_after_the_cooldown_and_new_violations() {
        let store = ThreatStore::in_memory();
        let address = ip("198.51.100.4");
        for _ in 0..5 {
            store.record(address, "ratelimit", 100);
        }
        assert_eq!(
            store
                .due(Service::AbuseIpDb, 5, 3600, 100, usize::MAX)
                .len(),
            1
        );

        store.mark_reported(address, Service::AbuseIpDb, 100);
        assert!(
            store
                .due(Service::AbuseIpDb, 5, 3600, 200, usize::MAX)
                .is_empty()
        );
        store.record(address, "ratelimit", 300);
        assert!(
            store
                .due(Service::AbuseIpDb, 5, 3600, 400, usize::MAX)
                .is_empty()
        );
        assert_eq!(
            store
                .due(Service::AbuseIpDb, 5, 3600, 4000, usize::MAX)
                .len(),
            1
        );
        assert_eq!(
            store.due(Service::SniffCat, 5, 3600, 400, usize::MAX).len(),
            1
        );
    }

    #[test]
    fn a_full_store_evicts_the_oldest_tenth_and_keeps_promoted_records() {
        let store = ThreatStore::in_memory();
        for n in 0..MAX_RECORDS as u32 {
            store.record(IpAddr::from(n.to_be_bytes()), "scan", u64::from(n));
        }
        let first = IpAddr::from(0u32.to_be_bytes());
        store.mark_promoted(&[first]);
        store.record(ip("2001:db8::9"), "scan", u64::MAX);

        assert_eq!(store.all().len(), MAX_RECORDS - EVICT_BATCH + 1);
        assert!(store.get(first).is_some());
        assert!(store.get(IpAddr::from(1u32.to_be_bytes())).is_none());
        assert!(
            store
                .get(IpAddr::from((EVICT_BATCH as u32 + 1).to_be_bytes()))
                .is_some()
        );

        let top = store.top(2);
        assert_eq!(top.total, MAX_RECORDS - EVICT_BATCH + 1);
        assert_eq!(top.records.len(), 2);
        assert_eq!(top.records[0].ip, ip("2001:db8::9"));
    }

    #[test]
    fn bans_are_recorded_off_the_request_path_and_manual_ones_are_not() {
        let store = ThreatStore::in_memory();
        let sink = RecordingSink::new(Arc::new(crate::waf::NoopBanSink), store.clone());
        let request = |raw: &str, preset| BanRequest {
            ip: ip(raw),
            duration: Duration::from_secs(60),
            preset,
        };
        sink.ban(request("198.51.100.1", BanPreset::RateLimit));
        sink.ban_for_rule(request("198.51.100.2", BanPreset::DitchDdos), "sqli");
        sink.ban(request("198.51.100.3", BanPreset::Manual));
        drop(sink);

        for _ in 0..200 {
            if store.all().len() == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            store.get(ip("198.51.100.2")).expect("rule ban").reasons["sqli"],
            1
        );
        assert!(store.get(ip("198.51.100.1")).is_some());
        assert!(store.get(ip("198.51.100.3")).is_none());
    }

    #[test]
    fn the_database_survives_a_restart() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("threats.json");
        let store = ThreatStore::load(path.clone());
        store.record(ip("2001:db8::1"), "sqli", 5);
        store.flush();

        let again = ThreatStore::load(path);
        assert_eq!(again.get(ip("2001:db8::1")).expect("record").violations, 1);
    }
}
