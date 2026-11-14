use super::detect::{IncidentKind, Rates, Second, Totals};
use super::notifier::ClusterIncident;
use super::topk::ClientTally;
use crate::cluster::files::atomic_write_private;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tracing::warn;

const MAX_POINTS: usize = 3600;
const MAX_REPORTS: usize = 1000;
pub(crate) const MAX_CLIENTS: usize = 100;

/// One attack as kept for the Reports page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackReport {
    pub id: String,
    pub incident: ClusterIncident,
    /// Seconds per timeline point; it doubles as a long attack outgrows the points kept.
    pub resolution_secs: u64,
    pub timeline: Vec<Second>,
    pub clients: Vec<ClientTally>,
    /// Set once the clients without local GeoIP data were looked up.
    #[serde(default)]
    pub enriched: bool,
    /// The panel stopped while the attack went on, so the report ends at its last write.
    #[serde(default)]
    pub interrupted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub id: String,
    pub kind: IncidentKind,
    pub domain: Option<String>,
    pub layer: String,
    pub nodes: Vec<String>,
    pub started_at: u64,
    pub ended_at: Option<u64>,
    pub peak: Rates,
    pub totals: Totals,
    pub interrupted: bool,
}

impl AttackReport {
    #[must_use]
    pub fn summary(&self) -> ReportSummary {
        let incident = &self.incident;
        ReportSummary {
            id: self.id.clone(),
            kind: incident.kind,
            domain: incident.domain.clone(),
            layer: incident.layer.clone(),
            nodes: incident.nodes.clone(),
            started_at: incident.started_at,
            ended_at: incident.ended_at,
            peak: incident.peak,
            totals: incident.totals,
            interrupted: self.interrupted,
        }
    }
}

/// The seconds of every node added up, at a resolution that keeps the points bounded. A node
/// never changes a second it recorded, so each is added once, as soon as it is seen.
#[derive(Debug, Clone)]
pub(crate) struct Timeline {
    resolution: u64,
    points: BTreeMap<u64, Second>,
    /// The newest second of each node already added.
    seen: HashMap<(String, String), u64>,
}

impl Default for Timeline {
    fn default() -> Self {
        Self {
            resolution: 1,
            points: BTreeMap::new(),
            seen: HashMap::new(),
        }
    }
}

impl Timeline {
    fn put(points: &mut BTreeMap<u64, Second>, bucket: u64, second: &Second) {
        points
            .entry(bucket)
            .or_insert_with(|| Second {
                at: bucket,
                ..Second::default()
            })
            .add(second);
    }

    pub(crate) fn add(&mut self, member: &(String, String), seconds: &[Second]) {
        let seen = self.seen.get(member).copied();
        for second in seconds
            .iter()
            .filter(|second| seen.is_none_or(|seen| second.at > seen))
        {
            let bucket = second.at - second.at % self.resolution;
            Self::put(&mut self.points, bucket, second);
        }
        if let Some(newest) = seconds.iter().map(|second| second.at).max() {
            self.seen
                .insert(member.clone(), seen.map_or(newest, |seen| seen.max(newest)));
        }
        while self.points.len() > MAX_POINTS {
            self.resolution *= 2;
            let resolution = self.resolution;
            for (at, second) in std::mem::take(&mut self.points) {
                Self::put(&mut self.points, at - at % resolution, &second);
            }
        }
    }

    pub(crate) fn render(&self) -> (u64, Vec<Second>) {
        (self.resolution, self.points.values().copied().collect())
    }
}

/// Each node's latest list for the same attack, added up by address.
pub(crate) fn merge_clients<'a>(
    lists: impl Iterator<Item = &'a [ClientTally]>,
) -> Vec<ClientTally> {
    let mut merged: HashMap<&str, ClientTally> = HashMap::new();
    for client in lists.flatten() {
        match merged.get_mut(client.ip.as_str()) {
            Some(known) => known.absorb(client),
            None => {
                merged.insert(client.ip.as_str(), client.clone());
            }
        }
    }
    let mut clients: Vec<ClientTally> = merged.into_values().collect();
    clients.sort_by(|a, b| {
        (b.requests + b.dropped_packets)
            .cmp(&(a.requests + a.dropped_packets))
            .then_with(|| a.ip.cmp(&b.ip))
    });
    clients.truncate(MAX_CLIENTS);
    clients
}

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Reports on the panel node, one file each in `state/reports/`.
#[derive(Clone)]
pub struct ReportStore {
    dir: PathBuf,
    index: Arc<Mutex<BTreeMap<String, ReportSummary>>>,
    /// The newest ticket written for each report, held while writing.
    written: Arc<Mutex<HashMap<String, u64>>>,
    tickets: Arc<AtomicU64>,
}

impl std::fmt::Debug for ReportStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReportStore")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl ReportStore {
    /// Unreadable files are left out and kept. A report still open was left by an earlier panel
    /// process, which no longer tracks it, so it is closed at its last recorded second.
    #[must_use]
    pub fn load(dir: PathBuf) -> Self {
        let mut index = BTreeMap::new();
        let mut interrupted = Vec::new();
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(id) = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .filter(|id| valid_id(id))
                    .map(str::to_owned)
                else {
                    continue;
                };
                match fs::read(&path).map(|bytes| serde_json::from_slice::<AttackReport>(&bytes)) {
                    Ok(Ok(mut report)) => {
                        if report.incident.ended_at.is_none() {
                            let last = report
                                .timeline
                                .last()
                                .map_or(report.incident.started_at, |point| {
                                    point.at + report.resolution_secs.saturating_sub(1)
                                });
                            report.incident.ended_at = Some(last.max(report.incident.started_at));
                            report.incident.current = Rates::default();
                            report.interrupted = true;
                            interrupted.push(report.clone());
                        }
                        index.insert(id, report.summary());
                    }
                    Ok(Err(err)) => {
                        warn!(path = %path.display(), %err, "Skipping an unreadable attack report")
                    }
                    Err(err) => warn!(path = %path.display(), %err, "Cannot read an attack report"),
                }
            }
        }
        let store = Self {
            dir,
            index: Arc::new(Mutex::new(index)),
            written: Arc::default(),
            tickets: Arc::default(),
        };
        for report in &interrupted {
            if let Err(err) = store.save(report) {
                warn!(id = %report.id, %err, "Cannot close an interrupted attack report");
            }
        }
        store
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub fn save(&self, report: &AttackReport) -> std::io::Result<()> {
        self.save_ticketed(self.ticket(), report)
    }

    /// Orders saves that finish on other threads: take it where the report is built.
    #[must_use]
    pub fn ticket(&self) -> u64 {
        self.tickets.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Skips a report older than one already written, so a late save of an open report never
    /// replaces the ended one.
    pub fn save_ticketed(&self, ticket: u64, report: &AttackReport) -> std::io::Result<()> {
        if !valid_id(&report.id) {
            return Err(std::io::Error::other("invalid report id"));
        }
        let mut written = self
            .written
            .lock()
            .map_err(|_| std::io::Error::other("report store poisoned"))?;
        if written.get(&report.id).is_some_and(|&last| last > ticket) {
            return Ok(());
        }
        fs::create_dir_all(&self.dir)?;
        let bytes = serde_json::to_vec(report).map_err(std::io::Error::other)?;
        atomic_write_private(&self.path(&report.id), &bytes)?;
        written.insert(report.id.clone(), ticket);
        drop(written);
        if let Ok(mut index) = self.index.lock() {
            index.insert(report.id.clone(), report.summary());
        }
        Ok(())
    }

    /// Newest first.
    #[must_use]
    pub fn list(&self) -> Vec<ReportSummary> {
        let Ok(index) = self.index.lock() else {
            return Vec::new();
        };
        let mut list: Vec<ReportSummary> = index.values().cloned().collect();
        list.sort_by(|a, b| {
            b.started_at
                .cmp(&a.started_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        list
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<AttackReport> {
        if !valid_id(id) {
            return None;
        }
        let bytes = fs::read(self.path(id)).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn delete(&self, id: &str) -> bool {
        if !valid_id(id) {
            return false;
        }
        let written = self.written.lock();
        let removed = self
            .index
            .lock()
            .map(|mut index| index.remove(id).is_some())
            .unwrap_or(false);
        let _ = fs::remove_file(self.path(id));
        if let Ok(mut written) = written {
            written.remove(id);
        }
        removed
    }

    /// Ended reports older than `retention_secs`, and the oldest beyond the cap.
    pub fn prune(&self, now: u64, retention_secs: u64) {
        let doomed: Vec<String> = {
            let Ok(index) = self.index.lock() else {
                return;
            };
            let mut by_age: Vec<&ReportSummary> = index.values().collect();
            by_age.sort_by_key(|summary| summary.started_at);
            let excess = by_age.len().saturating_sub(MAX_REPORTS);
            by_age
                .iter()
                .enumerate()
                .filter(|(position, summary)| {
                    *position < excess
                        || summary
                            .ended_at
                            .is_some_and(|ended| ended.saturating_add(retention_secs) < now)
                })
                .map(|(_, summary)| summary.id.clone())
                .collect()
        };
        for id in doomed {
            self.delete(&id);
        }
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn second(at: u64, passed: u64) -> Second {
        Second {
            at,
            passed,
            ..Second::default()
        }
    }

    fn member(node: &str) -> (String, String) {
        (node.to_string(), "1".to_string())
    }

    #[test]
    fn resent_seconds_are_counted_once_and_nodes_add_up() {
        let mut timeline = Timeline::default();
        let (a, b) = (member("a"), member("b"));
        let first: Vec<Second> = (1000..1060).map(|at| second(at, 1)).collect();
        let later: Vec<Second> = (1050..1110).map(|at| second(at, 1)).collect();
        timeline.add(&a, &first);
        timeline.add(&a, &later);
        timeline.add(&a, &later);
        timeline.add(
            &b,
            &(1100..1110).map(|at| second(at, 10)).collect::<Vec<_>>(),
        );

        let (resolution, points) = timeline.render();
        assert_eq!(resolution, 1);
        assert_eq!(points.len(), 110);
        assert_eq!(points.iter().map(|p| p.passed).sum::<u64>(), 110 + 100);
    }

    #[test]
    fn a_long_attack_coarsens_its_timeline() {
        let mut timeline = Timeline::default();
        let all: Vec<Second> = (0..10_000).map(|at| second(at, 1)).collect();
        for window in all.chunks(60) {
            timeline.add(&member("a"), window);
        }

        let (resolution, points) = timeline.render();
        assert_eq!(resolution, 4);
        assert!(points.len() <= MAX_POINTS);
        assert_eq!(points.iter().map(|p| p.passed).sum::<u64>(), 10_000);
        assert_eq!(points[1].at, 4);
    }

    #[test]
    fn reports_survive_a_restart_and_age_out() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let store = ReportStore::load(tmp.path().join("reports"));
        let mut report = AttackReport {
            id: "1000-ab12".into(),
            incident: ClusterIncident::empty_for_tests(1000, Some(1100)),
            resolution_secs: 1,
            timeline: vec![second(1000, 5)],
            clients: Vec::new(),
            enriched: false,
            interrupted: false,
        };
        store.save(&report).expect("save");
        report.id = "2000-cd34".into();
        report.incident.started_at = 2000;
        report.incident.ended_at = None;
        store.save(&report).expect("save");
        assert!(
            store
                .save(&AttackReport {
                    id: "../x".into(),
                    ..report.clone()
                })
                .is_err()
        );

        let reopened = ReportStore::load(tmp.path().join("reports"));
        let ids: Vec<String> = reopened
            .list()
            .into_iter()
            .map(|summary| summary.id)
            .collect();
        assert_eq!(ids, ["2000-cd34", "1000-ab12"]);
        let closed = reopened.get("2000-cd34").expect("kept");
        assert!(closed.interrupted, "an earlier process left it open");
        assert_eq!(closed.incident.ended_at, Some(2000));
        assert!(!reopened.get("1000-ab12").expect("kept").interrupted);

        reopened.prune(1100 + 86_400 + 1, 86_400);
        let ids: Vec<String> = reopened
            .list()
            .into_iter()
            .map(|summary| summary.id)
            .collect();
        assert_eq!(ids, ["2000-cd34"]);
        assert!(reopened.get("1000-ab12").is_none());
    }
}
