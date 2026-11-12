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
const MAX_REASONS_PER_IP: usize = 16;
const MAX_REASON_BYTES: usize = 64;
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

#[derive(Default)]
struct State {
    records: HashMap<IpAddr, ThreatRecord>,
    dirty: bool,
}

struct Inner {
    path: Option<PathBuf>,
    state: Mutex<State>,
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

fn canonical(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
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
                    .map(|record| (canonical(record.ip), record))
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
        Self::with(Some(path), records)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn record(&self, ip: IpAddr, reason: &str, now: u64) {
        let ip = canonical(ip);
        let reason: String = reason.chars().take(MAX_REASON_BYTES).collect();
        let mut state = self.state();
        if !state.records.contains_key(&ip) && state.records.len() >= MAX_RECORDS {
            let oldest = state
                .records
                .values()
                .filter(|record| !record.promoted)
                .min_by_key(|record| record.last_seen)
                .map(|record| record.ip);
            match oldest {
                Some(oldest) => {
                    state.records.remove(&oldest);
                }
                None => return,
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
        if record.reasons.contains_key(&reason) || record.reasons.len() < MAX_REASONS_PER_IP {
            *record.reasons.entry(reason).or_insert(0) += 1;
        }
        state.dirty = true;
    }

    #[must_use]
    pub fn all(&self) -> Vec<ThreatRecord> {
        self.state().records.values().cloned().collect()
    }

    #[must_use]
    pub fn get(&self, ip: IpAddr) -> Option<ThreatRecord> {
        self.state().records.get(&canonical(ip)).cloned()
    }

    pub fn remove(&self, ips: &[IpAddr]) -> usize {
        let mut state = self.state();
        let removed = ips
            .iter()
            .filter(|ip| state.records.remove(&canonical(**ip)).is_some())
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
        for ip in ips {
            if let Some(record) = state.records.get_mut(&canonical(*ip)) {
                record.promoted = true;
            }
        }
        state.dirty = true;
    }

    pub fn mark_reported(&self, ip: IpAddr, service: Service, now: u64) {
        let mut state = self.state();
        if let Some(record) = state.records.get_mut(&canonical(ip)) {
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

    /// Addresses at or over `threshold` that `service` has not heard about since `cooldown` ago, or
    /// that have not offended again since it did.
    #[must_use]
    pub fn due(
        &self,
        service: Service,
        threshold: u32,
        cooldown: u64,
        now: u64,
    ) -> Vec<ThreatRecord> {
        self.state()
            .records
            .values()
            .filter(|record| record.violations >= u64::from(threshold))
            .filter(|record| match record.reports.get(service.as_str()) {
                None => true,
                Some(mark) => {
                    now.saturating_sub(mark.at) >= cooldown && record.violations > mark.violations
                }
            })
            .cloned()
            .collect()
    }

    pub fn flush(&self) {
        let Some(path) = &self.inner.path else {
            return;
        };
        let bytes = {
            let mut state = self.state();
            if !state.dirty {
                return;
            }
            state.dirty = false;
            let mut list: Vec<_> = state.records.values().collect();
            list.sort_by_key(|record| record.ip);
            match serde_json::to_vec(&list) {
                Ok(bytes) => bytes,
                Err(err) => {
                    warn!(%err, "Failed to serialize the threat database");
                    return;
                }
            }
        };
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
                        let settings = config.load().threats.clone();
                        client.run_once(&store, &settings, crate::challenge::unix_now()).await;
                    }
                }
            }
        });
        info!("Threat database started");
    }
}

/// Counts every ban that answers what an address did. Manual bans are the administrator's decision,
/// not a violation, and the restored ones never pass through here.
pub struct RecordingSink {
    inner: Arc<dyn BanSink>,
    store: ThreatStore,
}

impl RecordingSink {
    #[must_use]
    pub fn new(inner: Arc<dyn BanSink>, store: ThreatStore) -> Self {
        Self { inner, store }
    }
}

impl BanSink for RecordingSink {
    fn ban(&self, request: BanRequest) {
        if request.preset != BanPreset::Manual {
            self.store.record(
                request.ip,
                request.preset.as_str(),
                crate::challenge::unix_now(),
            );
        }
        self.inner.ban(request);
    }

    fn ban_for_rule(&self, request: BanRequest, rule: &str) {
        if request.preset != BanPreset::Manual {
            self.store
                .record(request.ip, rule, crate::challenge::unix_now());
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
    fn an_address_is_reported_again_only_after_the_cooldown_and_new_violations() {
        let store = ThreatStore::in_memory();
        let address = ip("198.51.100.4");
        for _ in 0..5 {
            store.record(address, "ratelimit", 100);
        }
        assert_eq!(store.due(Service::AbuseIpDb, 5, 3600, 100).len(), 1);

        store.mark_reported(address, Service::AbuseIpDb, 100);
        assert!(store.due(Service::AbuseIpDb, 5, 3600, 200).is_empty());
        store.record(address, "ratelimit", 300);
        assert!(store.due(Service::AbuseIpDb, 5, 3600, 400).is_empty());
        assert_eq!(store.due(Service::AbuseIpDb, 5, 3600, 4000).len(), 1);
        assert_eq!(store.due(Service::SniffCat, 5, 3600, 400).len(), 1);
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
