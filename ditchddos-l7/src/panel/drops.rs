use crate::challenge::unix_now;
use crate::cluster::ClusterManager;
use crate::xdp::{DROP_SLOTS, PresetCount, XdpControl};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub(super) const SAMPLE_SECS: u64 = 10;
const FINE_POINTS: usize = 360;
pub(super) const COARSE_SECS: u64 = 300;
const COARSE_POINTS: usize = 7 * 24 * 3600 / COARSE_SECS as usize;
/// Drops counted over a longer gap than this would land in one point as a spike that never was.
const MAX_GAP_SECS: u64 = 3 * SAMPLE_SECS;
const FORGET_AFTER_SECS: u64 = 3600;
const SLOTS: usize = DROP_SLOTS.len();

type Counts = [u64; SLOTS];

#[derive(Debug, Clone, Default)]
struct Point {
    at: u64,
    nodes: Vec<(Arc<str>, Counts)>,
}

impl Point {
    fn add(&mut self, node: &Arc<str>, counts: &Counts) {
        match self.nodes.iter_mut().find(|(name, _)| name == node) {
            Some((_, total)) => {
                for (total, count) in total.iter_mut().zip(counts) {
                    *total = total.saturating_add(*count);
                }
            }
            None => self.nodes.push((Arc::clone(node), *counts)),
        }
    }
}

#[derive(Debug, Default)]
struct State {
    last: HashMap<Arc<str>, (u64, Counts)>,
    fine: VecDeque<Point>,
    coarse: VecDeque<Point>,
    open: Option<Point>,
    since: Option<u64>,
}

#[derive(Debug, Serialize, PartialEq)]
pub(super) struct PresetSeries {
    preset: &'static str,
    packets: u64,
    values: Vec<f64>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct NodeDrops {
    node: String,
    packets: u64,
    by_preset: Vec<PresetCount>,
}

#[derive(Debug, Serialize, PartialEq)]
pub(super) struct DropSeries {
    bucket_secs: u64,
    /// The end of each bucket.
    times: Vec<u64>,
    /// Packets per second.
    total: Vec<f64>,
    by_preset: Vec<PresetSeries>,
    by_node: Vec<NodeDrops>,
    packets: u64,
    /// When the first sample was taken: history before it is not known.
    since: Option<u64>,
}

/// Samples the drop counters of every node, so that rates outlive a page reload. Counters are
/// cumulative, so a sample that fails loses nothing; the next one counts it.
#[derive(Debug, Clone, Default)]
pub(super) struct DropHistory {
    state: Arc<Mutex<State>>,
}

fn slot_of(preset: &str) -> Option<usize> {
    DROP_SLOTS.iter().position(|(_, name)| *name == preset)
}

fn counts_from_named(named: &[PresetCount]) -> Counts {
    let mut counts = [0; SLOTS];
    for entry in named {
        if let Some(slot) = slot_of(&entry.preset) {
            counts[slot] = entry.packets;
        }
    }
    counts
}

fn counts_from_slots(values: &[u64]) -> Counts {
    let mut counts = [0; SLOTS];
    for (count, value) in counts.iter_mut().zip(values) {
        *count = *value;
    }
    counts
}

#[allow(clippy::cast_precision_loss)]
fn per_second(packets: u64, secs: u64) -> f64 {
    packets as f64 / secs.max(1) as f64
}

impl DropHistory {
    pub(super) fn record(&self, now: u64, samples: Vec<(String, Counts)>) {
        let mut state = self.state.lock().expect("drop history lock");
        state.since.get_or_insert(now);
        let mut point = Point {
            at: now,
            nodes: Vec::new(),
        };

        for (node, counts) in samples {
            let node: Arc<str> = Arc::from(node);
            let previous = state.last.insert(Arc::clone(&node), (now, counts));
            let Some((at, before)) = previous else {
                continue;
            };
            if now.saturating_sub(at) > MAX_GAP_SECS {
                continue;
            }
            let mut delta = [0; SLOTS];
            for ((delta, now), before) in delta.iter_mut().zip(&counts).zip(&before) {
                // Recreated maps restart from zero.
                *delta = if now >= before { now - before } else { *now };
            }
            if delta.iter().any(|count| *count > 0) {
                point.add(&node, &delta);
            }
        }
        state
            .last
            .retain(|_, (at, _)| now.saturating_sub(*at) <= FORGET_AFTER_SECS);

        let bucket = now - now % COARSE_SECS;
        if state.open.as_ref().is_some_and(|open| open.at != bucket)
            && let Some(closed) = state.open.take()
        {
            push_capped(&mut state.coarse, closed, COARSE_POINTS);
        }
        let open = state.open.get_or_insert_with(|| Point {
            at: bucket,
            nodes: Vec::new(),
        });
        for (node, counts) in &point.nodes {
            open.add(node, counts);
        }
        push_capped(&mut state.fine, point, FINE_POINTS);
    }

    pub(super) fn series(&self, hours: u32, now: u64) -> DropSeries {
        let state = self.state.lock().expect("drop history lock");
        let from = now.saturating_sub(u64::from(hours) * 3600);
        let (bucket_secs, points): (u64, Vec<(u64, &Point)>) = if hours <= 1 {
            let points = state.fine.iter().filter(|point| point.at > from);
            (SAMPLE_SECS, points.map(|point| (point.at, point)).collect())
        } else {
            let points = state
                .coarse
                .iter()
                .chain(state.open.as_ref())
                .filter(|point| point.at + COARSE_SECS > from)
                .map(|point| ((point.at + COARSE_SECS).min(now), point));
            (COARSE_SECS, points.collect())
        };

        let mut by_slot: Vec<Vec<f64>> = (0..SLOTS)
            .map(|_| Vec::with_capacity(points.len()))
            .collect();
        let mut total = Vec::with_capacity(points.len());
        let mut slot_packets = [0u64; SLOTS];
        let mut nodes: Vec<(Arc<str>, Counts)> = Vec::new();
        for (end, point) in &points {
            // An open bucket has run for less than its length, but at least one sample.
            let secs = if bucket_secs == COARSE_SECS {
                end.saturating_sub(point.at).max(SAMPLE_SECS)
            } else {
                SAMPLE_SECS
            };
            let mut sums = [0u64; SLOTS];
            for (node, counts) in &point.nodes {
                for (sum, count) in sums.iter_mut().zip(counts) {
                    *sum = sum.saturating_add(*count);
                }
                match nodes.iter_mut().find(|(name, _)| name == node) {
                    Some((_, totals)) => {
                        for (total, count) in totals.iter_mut().zip(counts) {
                            *total = total.saturating_add(*count);
                        }
                    }
                    None => nodes.push((Arc::clone(node), *counts)),
                }
            }
            for (slot, sum) in sums.iter().enumerate() {
                by_slot[slot].push(per_second(*sum, secs));
                slot_packets[slot] = slot_packets[slot].saturating_add(*sum);
            }
            total.push(per_second(sums.iter().sum(), secs));
        }

        let mut by_preset: Vec<PresetSeries> = DROP_SLOTS
            .iter()
            .zip(by_slot)
            .zip(slot_packets)
            .filter(|(_, packets)| *packets > 0)
            .map(|(((_, preset), values), packets)| PresetSeries {
                preset,
                packets,
                values,
            })
            .collect();
        by_preset.sort_by_key(|series| std::cmp::Reverse(series.packets));

        let mut by_node: Vec<NodeDrops> = nodes
            .into_iter()
            .map(|(node, counts)| NodeDrops {
                node: node.to_string(),
                packets: counts.iter().sum(),
                by_preset: DROP_SLOTS
                    .iter()
                    .zip(counts)
                    .filter(|(_, packets)| *packets > 0)
                    .map(|((_, preset), packets)| PresetCount::new(preset, packets))
                    .collect(),
            })
            .collect();
        by_node.sort_by(|a, b| b.packets.cmp(&a.packets).then(a.node.cmp(&b.node)));

        DropSeries {
            bucket_secs,
            times: points.iter().map(|(end, _)| *end).collect(),
            total,
            by_preset,
            by_node,
            packets: slot_packets.iter().sum(),
            since: state.since,
        }
    }

    /// The local node is named by `node_id`, workers by URL, as in the bans table.
    pub(super) fn spawn(
        &self,
        local: Option<(String, Arc<dyn XdpControl>)>,
        manager: ClusterManager,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let history = self.clone();
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(Duration::from_secs(SAMPLE_SECS));
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticks.tick() => {}
                    _ = shutdown.changed() => return,
                }
                let mut samples = Vec::new();
                if let Some((node, xdp)) = &local {
                    let xdp = Arc::clone(xdp);
                    if let Ok(Some(values)) = tokio::task::spawn_blocking(move || xdp.drops()).await
                    {
                        samples.push((node.clone(), counts_from_slots(&values)));
                    }
                }
                for reply in manager.xdp_drops().await {
                    if let Ok(Some(dropped)) = reply.result.map(|drops| drops.dropped) {
                        samples.push((reply.url, counts_from_named(&dropped)));
                    }
                }
                history.record(unix_now(), samples);
            }
        })
    }
}

fn push_capped(points: &mut VecDeque<Point>, point: Point, cap: usize) {
    if points.len() == cap {
        points.pop_front();
    }
    points.push_back(point);
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: u64 = 1_800_000_000 - 1_800_000_000 % COARSE_SECS;

    fn counts(pairs: &[(&str, u64)]) -> Counts {
        let named: Vec<PresetCount> = pairs
            .iter()
            .map(|(preset, packets)| PresetCount::new(preset, *packets))
            .collect();
        counts_from_named(&named)
    }

    #[test]
    fn rates_come_from_the_difference_between_samples() {
        let history = DropHistory::default();
        history.record(START, vec![("a".into(), counts(&[("synflood", 100)]))]);
        history.record(
            START + SAMPLE_SECS,
            vec![("a".into(), counts(&[("synflood", 600), ("icmp", 50)]))],
        );

        let series = history.series(1, START + SAMPLE_SECS);

        assert_eq!(series.packets, 550);
        assert_eq!(series.total.last().copied(), Some(55.0));
        assert_eq!(series.by_preset[0].preset, "synflood");
        assert_eq!(series.by_preset[0].packets, 500);
        assert_eq!(series.by_node[0].node, "a");
        assert_eq!(series.since, Some(START));
    }

    #[test]
    fn the_first_sample_of_a_node_only_sets_its_baseline() {
        let history = DropHistory::default();
        history.record(
            START,
            vec![("a".into(), counts(&[("synflood", 1_000_000)]))],
        );

        assert_eq!(history.series(1, START).packets, 0);
    }

    #[test]
    fn a_long_gap_starts_over_instead_of_spiking() {
        let history = DropHistory::default();
        history.record(START, vec![("a".into(), counts(&[("icmp", 10)]))]);
        history.record(START + SAMPLE_SECS, Vec::new());
        history.record(
            START + MAX_GAP_SECS + SAMPLE_SECS,
            vec![("a".into(), counts(&[("icmp", 9000)]))],
        );
        history.record(
            START + MAX_GAP_SECS + 2 * SAMPLE_SECS,
            vec![("a".into(), counts(&[("icmp", 9010)]))],
        );

        assert_eq!(
            history
                .series(1, START + MAX_GAP_SECS + 2 * SAMPLE_SECS)
                .packets,
            10
        );
    }

    #[test]
    fn recreated_maps_count_from_zero() {
        let history = DropHistory::default();
        history.record(START, vec![("a".into(), counts(&[("icmp", 500)]))]);
        history.record(
            START + SAMPLE_SECS,
            vec![("a".into(), counts(&[("icmp", 20)]))],
        );

        assert_eq!(history.series(1, START + SAMPLE_SECS).packets, 20);
    }

    #[test]
    fn nodes_are_kept_apart_and_summed_for_the_total() {
        let history = DropHistory::default();
        let sample = |at, a, b| {
            history.record(
                at,
                vec![
                    ("a".into(), counts(&[("geoblock", a)])),
                    ("b".into(), counts(&[("synflood", b)])),
                ],
            );
        };
        sample(START, 0, 0);
        sample(START + SAMPLE_SECS, 30, 70);

        let series = history.series(1, START + SAMPLE_SECS);

        assert_eq!(series.total.last().copied(), Some(10.0));
        let nodes: Vec<(&str, u64)> = series
            .by_node
            .iter()
            .map(|node| (node.node.as_str(), node.packets))
            .collect();
        assert_eq!(nodes, [("b", 70), ("a", 30)]);
    }

    #[test]
    fn longer_ranges_read_five_minute_buckets_including_the_open_one() {
        let history = DropHistory::default();
        let mut total = 0;
        for step in 0..=(2 * COARSE_SECS / SAMPLE_SECS) {
            total += 100;
            history.record(
                START + step * SAMPLE_SECS,
                vec![("a".into(), counts(&[("fragment", total)]))],
            );
        }
        let now = START + 2 * COARSE_SECS;

        let series = history.series(24, now);

        assert_eq!(series.bucket_secs, COARSE_SECS);
        assert_eq!(
            series.times,
            [START + COARSE_SECS, START + 2 * COARSE_SECS, now]
        );
        assert_eq!(series.packets, total - 100);
        assert_eq!(series.total[0], per_second(2900, COARSE_SECS));
    }

    #[test]
    fn unknown_presets_from_a_newer_node_are_ignored() {
        let named = vec![
            PresetCount::new("from_the_future", 5),
            PresetCount::new("icmp", 7),
        ];

        let counts = counts_from_named(&named);

        assert_eq!(counts.iter().sum::<u64>(), 7);
    }
}
