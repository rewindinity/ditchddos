use super::topk::{ClientSketch, ClientTally, Hitter, Met, TopK};
use crate::config::{
    AttackDetectionConfig, DetectionMode, DitchConfig, DomainThresholds, WafAction,
};
use crate::ipset::IpSetManager;
use crate::metrics::XDP_DROP_SLOTS;
use crate::server::handler::ReqBody;
use crate::server::metadata::RequestContext;
use crate::striped::Striped;
use crate::waf::{WafDecision, WafVerdict};
use dashmap::DashMap;
use http::Request;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const TOP_CAPACITY: usize = 32;
pub(crate) const TOP_LISTED: usize = 5;
const CLIENT_CAPACITY: usize = 256;
pub(crate) const CLIENTS_LISTED: usize = 100;
/// Each report repeats this many seconds, so a panel that misses a few polls loses none.
pub(crate) const TIMELINE_SENT: usize = 60;
/// While a domain is under attack every n-th request is sampled so that about this many a second
/// reach the heavy-hitter lists, whatever the flood's rate.
const SAMPLES_PER_SEC: u64 = 1000;
const MAX_SAMPLED_PATH_BYTES: usize = 256;
/// The moving average follows normal traffic over about ten minutes.
const BASELINE_SECS: f64 = 600.0;
const BAN_WINDOW_SECS: usize = 60;
const ENDED_KEPT: usize = 32;
/// Long enough for a panel that was briefly unreachable to still see how an incident ended.
const ENDED_KEPT_SECS: u64 = 3600;
/// Pressure at which a flood opens its incident in half of `start_after_secs`.
const FAST_PRESSURE: f64 = 8.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentKind {
    L7,
    L3,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rates {
    pub rps: u64,
    pub blocked_rps: u64,
    pub challenged_rps: u64,
    pub bans_per_min: u64,
    pub pps: u64,
}

impl Rates {
    pub(crate) fn max(self, other: Self) -> Self {
        Self {
            rps: self.rps.max(other.rps),
            blocked_rps: self.blocked_rps.max(other.blocked_rps),
            challenged_rps: self.challenged_rps.max(other.challenged_rps),
            bans_per_min: self.bans_per_min.max(other.bans_per_min),
            pps: self.pps.max(other.pps),
        }
    }

    pub(crate) fn sum(self, other: Self) -> Self {
        Self {
            rps: self.rps.saturating_add(other.rps),
            blocked_rps: self.blocked_rps.saturating_add(other.blocked_rps),
            challenged_rps: self.challenged_rps.saturating_add(other.challenged_rps),
            bans_per_min: self.bans_per_min.saturating_add(other.bans_per_min),
            pps: self.pps.saturating_add(other.pps),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Totals {
    pub requests: u64,
    pub blocked: u64,
    pub challenged: u64,
    pub bans: u64,
    pub dropped_packets: u64,
}

impl Totals {
    pub(crate) fn sum(self, other: Self) -> Self {
        Self {
            requests: self.requests.saturating_add(other.requests),
            blocked: self.blocked.saturating_add(other.blocked),
            challenged: self.challenged.saturating_add(other.challenged),
            bans: self.bans.saturating_add(other.bans),
            dropped_packets: self.dropped_packets.saturating_add(other.dropped_packets),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TopLists {
    pub ips: Vec<Hitter>,
    pub countries: Vec<Hitter>,
    pub asns: Vec<Hitter>,
    pub rules: Vec<Hitter>,
    pub ja4: Vec<Hitter>,
    pub paths: Vec<Hitter>,
    pub presets: Vec<Hitter>,
}

/// One second of an incident: requests for L7, packets for L3.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Second {
    pub at: u64,
    pub passed: u64,
    pub blocked: u64,
    pub challenged: u64,
    pub dropped: u64,
}

impl Second {
    pub(crate) fn add(&mut self, other: &Self) {
        self.passed = self.passed.saturating_add(other.passed);
        self.blocked = self.blocked.saturating_add(other.blocked);
        self.challenged = self.challenged.saturating_add(other.challenged);
        self.dropped = self.dropped.saturating_add(other.dropped);
    }
}

/// Times are Unix seconds. `id` is unique on the node that reported it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub kind: IncidentKind,
    pub domain: Option<String>,
    pub layer: String,
    pub started_at: u64,
    pub ended_at: Option<u64>,
    pub updated_at: u64,
    /// Requests a second for L7, dropped packets a second for L3.
    pub threshold: u64,
    pub current: Rates,
    pub peak: Rates,
    pub totals: Totals,
    pub top: TopLists,
    /// The last [`TIMELINE_SENT`] seconds.
    #[serde(default)]
    pub timeline: Vec<Second>,
    /// The heaviest clients, with what each met; a node fills in their `state`.
    #[serde(default)]
    pub clients: Vec<ClientTally>,
}

struct Hitters {
    ips: TopK,
    countries: TopK,
    asns: TopK,
    rules: TopK,
    ja4: TopK,
    paths: TopK,
    clients: ClientSketch,
}

impl Default for Hitters {
    fn default() -> Self {
        Self {
            ips: TopK::new(TOP_CAPACITY),
            countries: TopK::new(TOP_CAPACITY),
            asns: TopK::new(TOP_CAPACITY),
            rules: TopK::new(TOP_CAPACITY),
            ja4: TopK::new(TOP_CAPACITY),
            paths: TopK::new(TOP_CAPACITY),
            clients: ClientSketch::new(CLIENT_CAPACITY),
        }
    }
}

impl Hitters {
    fn clear(&mut self) {
        for top in [
            &mut self.ips,
            &mut self.countries,
            &mut self.asns,
            &mut self.rules,
            &mut self.ja4,
            &mut self.paths,
        ] {
            top.clear();
        }
        self.clients.clear();
    }

    fn lists(&self) -> TopLists {
        TopLists {
            ips: self.ips.top(TOP_LISTED),
            countries: self.countries.top(TOP_LISTED),
            asns: self.asns.top(TOP_LISTED),
            rules: self.rules.top(TOP_LISTED),
            ja4: self.ja4.top(TOP_LISTED),
            paths: self.paths.top(TOP_LISTED),
            presets: Vec::new(),
        }
    }
}

const REQUESTS: usize = 0;
const BLOCKED: usize = 1;
const CHALLENGED: usize = 2;
const BANS: usize = 3;
/// Per stripe, so each thread samples one in a stride of the requests it sees.
const SEEN: usize = 4;

/// Read on every request and written once a second, so kept off the lines that requests write.
#[derive(Default)]
#[repr(align(128))]
struct Sampling {
    /// Set while the domain is above its threshold, which is the only time anything is sampled.
    hot: AtomicBool,
    stride: AtomicU64,
}

#[derive(Default)]
pub(crate) struct DomainCounters {
    sampling: Sampling,
    counts: Striped<5>,
    hitters: Mutex<Hitters>,
}

impl DomainCounters {
    fn read(&self) -> Totals {
        Totals {
            requests: self.counts.get(REQUESTS),
            blocked: self.counts.get(BLOCKED),
            challenged: self.counts.get(CHALLENGED),
            bans: self.counts.get(BANS),
            dropped_packets: 0,
        }
    }
}

pub(crate) type DetectorSlot = crate::server::runtime::Slot<Inner, Arc<DomainCounters>>;

struct Sample {
    weight: u64,
    ip: IpAddr,
    ja4: Option<String>,
    path: String,
}

/// Carries a request from [`AttackDetector::begin`] to [`AttackDetector::finish`]. Dropped
/// unfinished, the client left mid-request, which is what HTTP/2 rapid reset looks like, so it
/// still counts.
pub struct Observation {
    counters: Arc<DomainCounters>,
    sample: Option<Sample>,
    hot: bool,
    trusted_proxy: bool,
    finished: bool,
}

impl Observation {
    /// Whether the domain is above its attack threshold.
    #[must_use]
    pub const fn is_hot(&self) -> bool {
        self.hot
    }

    /// Whether this request stands for its share of a flood. Always true while the domain is calm.
    #[must_use]
    pub const fn is_sampled(&self) -> bool {
        !self.hot || self.sample.is_some()
    }
}

impl Drop for Observation {
    fn drop(&mut self) {
        if !self.finished {
            self.counters.counts.add(REQUESTS, 1);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Calm,
    Started,
    Ended,
}

/// Pressure is the measured rate over its threshold: `1` starts an incident, and it ends once
/// pressure stays under half that. Each second over it adds two points, or four from
/// [`FAST_PRESSURE`], and each second under takes one away, so that a flood pulsing on and off still
/// adds up while a lone spike fades.
#[derive(Debug, Default)]
struct Lifecycle {
    score: u32,
    pending_since: u64,
    open: Option<OpenIncident>,
    calm_secs: u32,
}

#[derive(Debug)]
struct OpenIncident {
    id: String,
    started_at: u64,
}

impl Lifecycle {
    fn is_active(&self) -> bool {
        self.score > 0 || self.open.is_some()
    }

    fn step(&mut self, pressure: f64, now: u64, start_after: u32, end_after: u32) -> Step {
        if self.open.is_some() {
            if pressure < 0.5 {
                self.calm_secs += 1;
                if self.calm_secs >= end_after {
                    return Step::Ended;
                }
            } else {
                self.calm_secs = 0;
            }
            return Step::Calm;
        }
        if pressure < 1.0 {
            self.score = self.score.saturating_sub(1);
            return Step::Calm;
        }
        if self.score == 0 {
            self.pending_since = now;
        }
        let points = if pressure >= FAST_PRESSURE { 4 } else { 2 };
        self.score = self.score.saturating_add(points);
        if self.score >= start_after.max(1).saturating_mul(2) {
            return Step::Started;
        }
        Step::Calm
    }

    /// When the calm that ended it began.
    fn ended_at(&self, now: u64) -> u64 {
        now.saturating_sub(u64::from(self.calm_secs.saturating_sub(1)))
    }
}

#[derive(Default)]
struct Accumulated {
    totals: Totals,
    peak: Rates,
    current: Rates,
    recent: VecDeque<Second>,
    /// Frozen when the rate first went over it, so the attack does not raise its own bar.
    threshold: f64,
}

struct DomainTrack {
    counters: Arc<DomainCounters>,
    last: Totals,
    baseline: f64,
    samples: u64,
    bans: [u64; BAN_WINDOW_SECS],
    ban_cell: usize,
    lifecycle: Lifecycle,
    acc: Accumulated,
}

struct L3Track {
    last: Option<Vec<u64>>,
    /// Of packets that passed, learnt like a domain's request baseline.
    baseline: f64,
    samples: u64,
    lifecycle: Lifecycle,
    acc: Accumulated,
    presets: HashMap<&'static str, u64>,
}

struct TickState {
    domains: HashMap<String, DomainTrack>,
    l3: L3Track,
    ended: VecDeque<Incident>,
    sequence: u64,
}

pub(crate) struct Inner {
    domains: DashMap<String, Arc<DomainCounters>>,
    ip_sets: Option<IpSetManager>,
    state: Mutex<TickState>,
}

/// Counts every request in every telemetry mode, `off` included: a few atomic additions per
/// request, and sampling into the heavy-hitter lists only while a domain is above its threshold.
#[derive(Clone)]
pub struct AttackDetector {
    inner: Arc<Inner>,
}

impl Default for AttackDetector {
    fn default() -> Self {
        Self::new(None)
    }
}

impl std::fmt::Debug for AttackDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttackDetector").finish_non_exhaustive()
    }
}

fn bounded(value: &str, limit: usize) -> String {
    value[..value.floor_char_boundary(limit)].to_owned()
}

pub(crate) fn layer_of(rule: &str) -> &'static str {
    let prefix = rule.split([':', '-']).next().unwrap_or_default();
    match prefix {
        "ban" => "bans",
        "rate" | "hard" => "rate limiting",
        "geoip" => "GeoIP rules",
        "malicious" | "ip" => "network lists",
        "ja4" | "bot" => "anti-bot",
        "path" | "lfi" | "no" => "path rules",
        "challenge" => "challenges",
        "under" => "Under Attack",
        "protocol" | "body" | "invalid" => "protocol checks",
        "cors" => "CORS",
        _ => "WAF rules",
    }
}

#[allow(clippy::cast_precision_loss)]
fn as_f64(value: u64) -> f64 {
    value as f64
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn as_u64(value: f64) -> u64 {
    value.max(0.0).round() as u64
}

impl AttackDetector {
    #[must_use]
    pub fn new(ip_sets: Option<IpSetManager>) -> Self {
        Self {
            inner: Arc::new(Inner {
                domains: DashMap::new(),
                ip_sets,
                state: Mutex::new(TickState {
                    domains: HashMap::new(),
                    l3: L3Track {
                        last: None,
                        baseline: 0.0,
                        samples: 0,
                        lifecycle: Lifecycle::default(),
                        acc: Accumulated::default(),
                        presets: HashMap::new(),
                    },
                    ended: VecDeque::new(),
                    sequence: 0,
                }),
            }),
        }
    }

    fn counters(&self, domain: &str) -> Arc<DomainCounters> {
        if let Some(counters) = self.inner.domains.get(domain) {
            return Arc::clone(&counters);
        }
        Arc::clone(&self.inner.domains.entry(domain.to_owned()).or_default())
    }

    /// Keyed by the configured name and never the `Host` header, so a wildcard domain stays one
    /// entry.
    #[must_use]
    pub fn begin(&self, req: &Request<ReqBody>, ctx: &RequestContext) -> Option<Observation> {
        let slot = &ctx.domain_runtime()?.detector;
        let counters = match slot.get(&self.inner) {
            Some(counters) => Arc::clone(counters),
            None => {
                let counters = self.counters(&ctx.domain()?.domain);
                slot.set(&self.inner, Arc::clone(&counters));
                counters
            }
        };
        let hot = counters.sampling.hot.load(Ordering::Relaxed);
        let sample = hot.then(|| {
            let stride = counters.sampling.stride.load(Ordering::Relaxed).max(1);
            let seen = counters.counts.add_local(SEEN, 1);
            seen.is_multiple_of(stride).then(|| Sample {
                weight: stride,
                ip: ctx.client_ip(),
                ja4: ctx
                    .connection()
                    .ja4()
                    .map(|ja4| ja4.client_stack().to_owned()),
                path: bounded(req.uri().path(), MAX_SAMPLED_PATH_BYTES),
            })
        });
        Some(Observation {
            counters,
            sample: sample.flatten(),
            hot,
            trusted_proxy: ctx.client().is_trusted_proxy,
            finished: false,
        })
    }

    pub fn finish(&self, mut observation: Observation, decision: Option<&WafDecision>) {
        observation.finished = true;
        let counters = &observation.counters;
        counters.counts.add(REQUESTS, 1);
        let action = decision.map_or(WafAction::Pass, |decision| decision.verdict.action());
        match action {
            WafAction::Drop | WafAction::FullDrop => {
                counters.counts.add(BLOCKED, 1);
            }
            WafAction::Challenge => {
                counters.counts.add(CHALLENGED, 1);
            }
            WafAction::Pass => {}
        }
        if let Some(WafDecision {
            verdict: WafVerdict::FullDrop { ban_secs, .. },
            ..
        }) = decision
            && *ban_secs > 0
            && !observation.trusted_proxy
        {
            counters.counts.add(BANS, 1);
        }

        let Some(sample) = observation.sample.take() else {
            return;
        };
        let (country, asn) = self.inner.ip_sets.as_ref().map_or((None, None), |sets| {
            let snapshot = sets.load();
            let lookup = snapshot.lookup(sample.ip);
            (
                lookup.country().map(str::to_owned),
                lookup.asn().map(str::to_owned),
            )
        });
        let rule = decision
            .filter(|_| action != WafAction::Pass)
            .map(|decision| decision.rule_id.as_ref());
        let met = match action {
            WafAction::Drop | WafAction::FullDrop => Met::Blocked,
            WafAction::Challenge => Met::Challenged,
            WafAction::Pass => Met::Passed,
        };
        let Ok(mut hitters) = counters.hitters.lock() else {
            return;
        };
        let weight = sample.weight;
        hitters.ips.add(&sample.ip.to_string(), weight);
        hitters
            .clients
            .add(sample.ip, weight, met, || (country.clone(), asn.clone()));
        if let Some(country) = country {
            hitters.countries.add(&country, weight);
        }
        if let Some(asn) = asn {
            hitters.asns.add(&asn, weight);
        }
        if let Some(rule) = rule {
            hitters.rules.add(rule, weight);
        }
        if let Some(ja4) = &sample.ja4 {
            hitters.ja4.add(ja4, weight);
        }
        hitters.paths.add(&sample.path, weight);
    }

    /// Runs once a second. `xdp` holds this second's `xdp_stats`, indexed by slot.
    pub fn tick(&self, config: &DitchConfig, now: u64, xdp: Option<&[u64]>) {
        let Ok(mut state) = self.inner.state.lock() else {
            return;
        };
        let detection = &config.notifications.attack_detection;
        let state = &mut *state;

        for entry in &self.inner.domains {
            let counters = entry.value();
            // What arrived before the first tick spans an unknown time, so it is no rate.
            let Some(track) = state.domains.get_mut(entry.key()) else {
                state.domains.insert(
                    entry.key().clone(),
                    DomainTrack {
                        counters: Arc::clone(counters),
                        last: counters.read(),
                        baseline: 0.0,
                        samples: 0,
                        bans: [0; BAN_WINDOW_SECS],
                        ban_cell: 0,
                        lifecycle: Lifecycle::default(),
                        acc: Accumulated::default(),
                    },
                );
                continue;
            };
            let thresholds = detection.thresholds_for(entry.key());
            if let Some(ended) = track.step(
                entry.key(),
                &thresholds,
                detection,
                now,
                &mut state.sequence,
            ) {
                state.ended.push_back(ended);
            }
        }

        if let Some(counters) = xdp
            && let Some(ended) = state.l3.step(counters, detection, now, &mut state.sequence)
        {
            state.ended.push_back(ended);
        }

        let configured: Vec<&str> = config
            .domains
            .iter()
            .map(|domain| domain.domain.as_str())
            .collect();
        state.domains.retain(|name, track| {
            let keep = configured.contains(&name.as_str()) || track.lifecycle.is_active();
            if !keep {
                self.inner.domains.remove(name);
            }
            keep
        });

        while state.ended.len() > ENDED_KEPT
            || state
                .ended
                .front()
                .is_some_and(|incident| incident.ended_at.unwrap_or(now) + ENDED_KEPT_SECS < now)
        {
            state.ended.pop_front();
        }
    }

    /// The country and network of an address, from the loaded sets.
    #[must_use]
    pub fn locate(&self, ip: IpAddr) -> (Option<String>, Option<String>) {
        self.inner.ip_sets.as_ref().map_or((None, None), |sets| {
            let snapshot = sets.load();
            let lookup = snapshot.lookup(ip);
            (
                lookup.country().map(str::to_owned),
                lookup.asn().map(str::to_owned),
            )
        })
    }

    /// Open incidents first, then those that ended within the last hour.
    #[must_use]
    pub fn incidents(&self, now: u64) -> Vec<Incident> {
        let Ok(state) = self.inner.state.lock() else {
            return Vec::new();
        };
        let mut incidents: Vec<Incident> = state
            .domains
            .iter()
            .filter_map(|(name, track)| track.open_incident(name, now))
            .collect();
        incidents.extend(state.l3.open_incident(now));
        incidents.sort_by_key(|incident| incident.started_at);
        incidents.extend(state.ended.iter().rev().cloned());
        incidents
    }
}

fn next_id(sequence: &mut u64, started_at: u64) -> String {
    *sequence += 1;
    format!("{started_at}-{sequence}")
}

impl Accumulated {
    fn record(&mut self, second: Second) {
        if self.recent.len() >= TIMELINE_SENT {
            self.recent.pop_front();
        }
        self.recent.push_back(second);
    }
}

impl DomainTrack {
    fn threshold(&self, thresholds: &DomainThresholds) -> f64 {
        let floor = as_f64(thresholds.min_rps);
        match thresholds.mode {
            DetectionMode::Fixed => floor,
            DetectionMode::Baseline => {
                floor.max(self.baseline * thresholds.baseline_multiplier.get())
            }
        }
    }

    fn pressure(&self, rates: &Rates, threshold: f64, thresholds: &DomainThresholds) -> f64 {
        let rps = as_f64(rates.rps);
        let by_rate = rps / threshold.max(1.0);
        if thresholds.mode == DetectionMode::Fixed || rates.rps == 0 {
            return by_rate;
        }
        let stopped = as_f64(rates.blocked_rps + rates.challenged_rps) / rps;
        let by_share = (rps / as_f64(thresholds.min_rps.max(1)))
            .min(stopped / thresholds.blocked_ratio.get().max(0.001));
        by_rate.max(by_share)
    }

    fn step(
        &mut self,
        name: &str,
        thresholds: &DomainThresholds,
        detection: &AttackDetectionConfig,
        now: u64,
        sequence: &mut u64,
    ) -> Option<Incident> {
        let read = self.counters.read();
        let delta = Totals {
            requests: read.requests.saturating_sub(self.last.requests),
            blocked: read.blocked.saturating_sub(self.last.blocked),
            challenged: read.challenged.saturating_sub(self.last.challenged),
            bans: read.bans.saturating_sub(self.last.bans),
            dropped_packets: 0,
        };
        self.last = read;
        self.ban_cell = (self.ban_cell + 1) % BAN_WINDOW_SECS;
        self.bans[self.ban_cell] = delta.bans;
        let rates = Rates {
            rps: delta.requests,
            blocked_rps: delta.blocked,
            challenged_rps: delta.challenged,
            bans_per_min: self.bans.iter().sum(),
            pps: 0,
        };
        self.counters
            .sampling
            .stride
            .store((rates.rps / SAMPLES_PER_SEC).max(1), Ordering::Relaxed);

        let learning = !self.lifecycle.is_active();
        let threshold = if learning {
            self.threshold(thresholds)
        } else {
            self.acc.threshold
        };
        let pressure = if self.samples == 0 && thresholds.mode == DetectionMode::Baseline {
            0.0
        } else {
            self.pressure(&rates, threshold, thresholds)
        };

        if learning && pressure < 1.0 {
            self.samples += 1;
            // A plain mean until the average has seen enough seconds to stand on.
            let weight = (1.0 / as_f64(self.samples)).max(1.0 - (-1.0 / BASELINE_SECS).exp());
            self.baseline += weight * (as_f64(rates.rps) - self.baseline);
        }

        let was_active = self.lifecycle.is_active();
        let step = self.lifecycle.step(
            pressure,
            now,
            detection.start_after_secs,
            detection.end_after_secs,
        );
        if !was_active && self.lifecycle.is_active() {
            self.acc = Accumulated {
                threshold,
                ..Accumulated::default()
            };
            self.counters.sampling.hot.store(true, Ordering::Relaxed);
        }
        if self.lifecycle.is_active() || step == Step::Ended {
            self.acc.totals = self.acc.totals.sum(delta);
            self.acc.current = rates;
            self.acc.peak = self.acc.peak.max(rates);
            self.acc.record(Second {
                at: now,
                passed: delta
                    .requests
                    .saturating_sub(delta.blocked + delta.challenged),
                blocked: delta.blocked,
                challenged: delta.challenged,
                dropped: 0,
            });
        }

        match step {
            Step::Started => {
                let started_at = self.lifecycle.pending_since;
                self.lifecycle.open = Some(OpenIncident {
                    id: next_id(sequence, started_at),
                    started_at,
                });
                None
            }
            Step::Ended => {
                let ended_at = self.lifecycle.ended_at(now);
                let mut incident = self.open_incident(name, now)?;
                incident.ended_at = Some(ended_at);
                incident.current = Rates::default();
                self.lifecycle = Lifecycle::default();
                self.counters.sampling.hot.store(false, Ordering::Relaxed);
                if let Ok(mut hitters) = self.counters.hitters.lock() {
                    hitters.clear();
                }
                Some(incident)
            }
            Step::Calm => {
                if was_active && !self.lifecycle.is_active() {
                    self.counters.sampling.hot.store(false, Ordering::Relaxed);
                    if let Ok(mut hitters) = self.counters.hitters.lock() {
                        hitters.clear();
                    }
                }
                None
            }
        }
    }

    fn open_incident(&self, name: &str, now: u64) -> Option<Incident> {
        let open = self.lifecycle.open.as_ref()?;
        let (top, clients) = self
            .counters
            .hitters
            .lock()
            .map(|hitters| (hitters.lists(), hitters.clients.top(CLIENTS_LISTED)))
            .unwrap_or_default();
        let stopped = self.acc.totals.blocked + self.acc.totals.challenged;
        let layer = match top.rules.first() {
            Some(rule) if stopped.saturating_mul(10) >= self.acc.totals.requests => {
                layer_of(&rule.key).to_string()
            }
            _ => "none: requests reached the backend".to_string(),
        };
        Some(Incident {
            id: open.id.clone(),
            kind: IncidentKind::L7,
            domain: Some(name.to_owned()),
            layer,
            started_at: open.started_at,
            ended_at: None,
            updated_at: now,
            threshold: as_u64(self.acc.threshold),
            current: self.acc.current,
            peak: self.acc.peak,
            totals: self.acc.totals,
            top,
            timeline: self.acc.recent.iter().copied().collect(),
            clients,
        })
    }
}

impl L3Track {
    fn step(
        &mut self,
        counters: &[u64],
        detection: &AttackDetectionConfig,
        now: u64,
        sequence: &mut u64,
    ) -> Option<Incident> {
        let last = self.last.replace(counters.to_vec())?;
        let mut by_preset: Vec<(&'static str, u64)> = Vec::with_capacity(XDP_DROP_SLOTS.len());
        for (slot, name) in XDP_DROP_SLOTS {
            let slot = usize::from(slot);
            let delta = counters
                .get(slot)
                .copied()
                .unwrap_or_default()
                .saturating_sub(last.get(slot).copied().unwrap_or_default());
            by_preset.push((name, delta));
        }
        let pps: u64 = by_preset.iter().map(|(_, delta)| delta).sum();
        let passed_slot = crate::xdp::STAT_PASSED as usize;
        let passed = counters
            .get(passed_slot)
            .copied()
            .unwrap_or_default()
            .saturating_sub(last.get(passed_slot).copied().unwrap_or_default());
        let rates = Rates {
            pps,
            ..Rates::default()
        };
        let threshold = as_f64(detection.xdp_min_pps);
        // A flood the filter lets through, such as one spread thinly over many sources, shows only
        // as passed packets. Fixed mode keeps to drops, as it has no baseline.
        let passing = detection.mode == DetectionMode::Baseline && self.samples > 0;
        let passed_threshold = threshold.max(self.baseline * detection.baseline_multiplier.get());
        let pressure = (as_f64(pps) / threshold.max(1.0)).max(if passing {
            as_f64(passed) / passed_threshold.max(1.0)
        } else {
            0.0
        });
        if !self.lifecycle.is_active() && pressure < 1.0 {
            self.samples += 1;
            let weight = (1.0 / as_f64(self.samples)).max(1.0 - (-1.0 / BASELINE_SECS).exp());
            self.baseline += weight * (as_f64(passed) - self.baseline);
        }

        let was_active = self.lifecycle.is_active();
        let step = self.lifecycle.step(
            pressure,
            now,
            detection.start_after_secs,
            detection.end_after_secs,
        );
        if !was_active && self.lifecycle.is_active() {
            self.acc = Accumulated {
                threshold,
                ..Accumulated::default()
            };
            self.presets.clear();
        }
        if self.lifecycle.is_active() || step == Step::Ended {
            self.acc.totals.dropped_packets = self.acc.totals.dropped_packets.saturating_add(pps);
            self.acc.current = rates;
            self.acc.peak = self.acc.peak.max(rates);
            for (name, delta) in by_preset.into_iter().filter(|(_, delta)| *delta > 0) {
                *self.presets.entry(name).or_default() += delta;
            }
            self.acc.record(Second {
                at: now,
                passed,
                dropped: pps,
                ..Second::default()
            });
        }

        match step {
            Step::Started => {
                let started_at = self.lifecycle.pending_since;
                self.lifecycle.open = Some(OpenIncident {
                    id: next_id(sequence, started_at),
                    started_at,
                });
                None
            }
            Step::Ended => {
                let ended_at = self.lifecycle.ended_at(now);
                let mut incident = self.open_incident(now)?;
                incident.ended_at = Some(ended_at);
                incident.current = Rates::default();
                self.lifecycle = Lifecycle::default();
                Some(incident)
            }
            Step::Calm => None,
        }
    }

    fn open_incident(&self, now: u64) -> Option<Incident> {
        let open = self.lifecycle.open.as_ref()?;
        let mut presets: Vec<Hitter> = self
            .presets
            .iter()
            .map(|(name, count)| Hitter {
                key: (*name).to_string(),
                count: *count,
            })
            .collect();
        presets.sort_by(|left, right| {
            right
                .count
                .cmp(&left.count)
                .then_with(|| left.key.cmp(&right.key))
        });
        presets.truncate(TOP_LISTED);
        let layer = presets.first().map_or_else(
            || "none: packets passed the filter".to_string(),
            |top| format!("XDP: {}", top.key),
        );
        Some(Incident {
            id: open.id.clone(),
            kind: IncidentKind::L3,
            domain: None,
            layer,
            started_at: open.started_at,
            ended_at: None,
            updated_at: now,
            threshold: as_u64(self.acc.threshold),
            current: self.acc.current,
            peak: self.acc.peak,
            totals: self.acc.totals,
            top: TopLists {
                presets,
                ..TopLists::default()
            },
            timeline: self.acc.recent.iter().copied().collect(),
            clients: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainConfig;
    use crate::server::metadata::ConnectionMetadata;
    use http::StatusCode;
    use serde_json::json;

    fn config(detection: serde_json::Value) -> Arc<DitchConfig> {
        let domain: DomainConfig = serde_json::from_value(json!({
            "domain": "a.example",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
        }))
        .expect("domain");
        let mut config = DitchConfig {
            domains: vec![domain],
            ..DitchConfig::default()
        };
        config.notifications.attack_detection =
            serde_json::from_value(detection).expect("detection");
        Arc::new(config)
    }

    fn context(config: &Arc<DitchConfig>, peer: &str) -> RequestContext {
        let connection = Arc::new(ConnectionMetadata::plaintext(
            peer.parse().expect("peer"),
            "127.0.0.1:443".parse().expect("local"),
        ));
        RequestContext::new(connection, Arc::clone(config), "a.example".into(), Some(0))
    }

    fn request(path: &str) -> Request<ReqBody> {
        Request::builder()
            .uri(path)
            .body(crate::server::handler::empty_response_body())
            .expect("request")
    }

    fn drop_decision() -> WafDecision {
        WafDecision {
            rule_id: "geoip:CN".into(),
            verdict: WafVerdict::FullDrop {
                status: StatusCode::FORBIDDEN,
                ban_secs: 60,
                preset: crate::waf::BanPreset::DitchDdos,
            },
        }
    }

    fn send(
        detector: &AttackDetector,
        config: &Arc<DitchConfig>,
        count: u64,
        peer: &str,
        decision: Option<&WafDecision>,
    ) {
        let ctx = context(config, peer);
        for _ in 0..count {
            let observation = detector.begin(&request("/login"), &ctx).expect("domain");
            detector.finish(observation, decision);
        }
    }

    #[test]
    fn a_fixed_threshold_opens_an_incident_after_the_delay_and_closes_it_with_hysteresis() {
        let config = config(json!({
            "mode": "fixed", "min_rps": 10, "start_after_secs": 3, "end_after_secs": 2
        }));
        let detector = AttackDetector::default();
        let decision = drop_decision();

        send(&detector, &config, 1, "198.51.100.1:1", None);
        detector.tick(&config, 100, None);
        for second in 101..=103 {
            send(&detector, &config, 50, "203.0.113.9:1", Some(&decision));
            detector.tick(&config, second, None);
            if second < 103 {
                assert!(detector.incidents(second).is_empty(), "second {second}");
            }
        }

        let open = detector.incidents(103);
        assert_eq!(open.len(), 1);
        let incident = &open[0];
        assert_eq!(incident.domain.as_deref(), Some("a.example"));
        assert_eq!(incident.started_at, 101);
        assert_eq!(incident.ended_at, None);
        assert_eq!(incident.current.rps, 50);
        assert_eq!(incident.totals.blocked, 150);
        assert_eq!(incident.totals.bans, 150);
        assert_eq!(incident.layer, "GeoIP rules");
        assert_eq!(incident.top.ips[0].key, "203.0.113.9");
        assert_eq!(incident.top.rules[0].key, "geoip:CN");
        assert_eq!(incident.top.paths[0].key, "/login");

        // Above half the threshold keeps it open; below, for `end_after_secs`, ends it.
        send(&detector, &config, 6, "203.0.113.9:1", None);
        detector.tick(&config, 104, None);
        detector.tick(&config, 105, None);
        assert_eq!(detector.incidents(105)[0].ended_at, None);
        detector.tick(&config, 106, None);

        let ended = detector.incidents(106);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].ended_at, Some(105));
        assert_eq!(ended[0].peak.rps, 50);
        assert_eq!(ended[0].totals.requests, 156);
    }

    #[test]
    fn a_lone_spike_fades_without_an_incident() {
        let config = config(json!({ "mode": "fixed", "min_rps": 10, "start_after_secs": 3 }));
        let detector = AttackDetector::default();

        send(&detector, &config, 1, "198.51.100.1:1", None);
        detector.tick(&config, 0, None);
        for second in 1..=10 {
            let burst = match second {
                1 => 100,
                5 | 9 => 20,
                _ => 0,
            };
            send(&detector, &config, burst, "203.0.113.9:1", None);
            detector.tick(&config, second, None);
        }

        assert!(detector.incidents(10).is_empty());
    }

    #[test]
    fn a_flood_pulsing_on_and_off_still_opens_an_incident() {
        let config = config(json!({ "mode": "fixed", "min_rps": 10, "start_after_secs": 3 }));
        let detector = AttackDetector::default();

        send(&detector, &config, 1, "198.51.100.1:1", None);
        detector.tick(&config, 0, None);
        for second in 1..=10 {
            let burst = if second % 2 == 0 { 30 } else { 0 };
            send(&detector, &config, burst, "203.0.113.9:1", None);
            detector.tick(&config, second, None);
        }

        let open = detector.incidents(10);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].started_at, 2);
    }

    #[test]
    fn a_flood_far_over_the_threshold_opens_in_half_the_delay() {
        let config = config(json!({ "mode": "fixed", "min_rps": 10, "start_after_secs": 4 }));
        let detector = AttackDetector::default();

        send(&detector, &config, 1, "198.51.100.1:1", None);
        detector.tick(&config, 0, None);
        for second in 1..=2 {
            send(&detector, &config, 100, "203.0.113.9:1", None);
            detector.tick(&config, second, None);
        }

        assert_eq!(detector.incidents(2).len(), 1);
    }

    #[test]
    fn a_packet_flood_the_filter_lets_through_opens_an_l3_incident() {
        let config = config(json!({
            "xdp_min_pps": 1000, "baseline_multiplier": 4.0, "start_after_secs": 2
        }));
        let detector = AttackDetector::default();
        let passed = crate::xdp::STAT_PASSED as usize;
        let mut counters = vec![0u64; 32];

        detector.tick(&config, 0, Some(&counters));
        for second in 1..=30 {
            counters[passed] += 3000;
            detector.tick(&config, second, Some(&counters));
        }
        assert!(detector.incidents(30).is_empty(), "normal traffic");

        for second in 31..=32 {
            counters[passed] += 20_000;
            detector.tick(&config, second, Some(&counters));
        }
        let open = detector.incidents(32);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].kind, IncidentKind::L3);
        assert_eq!(open[0].layer, "none: packets passed the filter");
    }

    #[test]
    fn the_baseline_follows_normal_traffic_and_catches_a_multiple_of_it() {
        let config = config(json!({
            "mode": "baseline", "min_rps": 10, "baseline_multiplier": 4.0,
            "start_after_secs": 2, "end_after_secs": 2
        }));
        let detector = AttackDetector::default();

        detector.tick(&config, 0, None);
        for second in 1..=30 {
            send(&detector, &config, 100, "198.51.100.1:1", None);
            detector.tick(&config, second, None);
        }
        assert!(
            detector.incidents(30).is_empty(),
            "normal traffic above min_rps"
        );

        for second in 31..=32 {
            send(&detector, &config, 300, "198.51.100.1:1", None);
            detector.tick(&config, second, None);
        }
        assert!(detector.incidents(32).is_empty(), "three times normal");

        for second in 33..=34 {
            send(&detector, &config, 500, "203.0.113.9:1", None);
            detector.tick(&config, second, None);
        }
        let open = detector.incidents(34);
        assert_eq!(open.len(), 1);
        assert!(
            (400..=460).contains(&open[0].threshold),
            "{}",
            open[0].threshold
        );
        assert_eq!(open[0].layer, "none: requests reached the backend");
    }

    #[test]
    fn a_mostly_blocked_flood_counts_below_the_baseline() {
        let config = config(json!({
            "mode": "baseline", "min_rps": 10, "baseline_multiplier": 4.0, "blocked_ratio": 0.5,
            "start_after_secs": 1
        }));
        let detector = AttackDetector::default();
        let decision = drop_decision();

        detector.tick(&config, 0, None);
        for second in 1..=20 {
            send(&detector, &config, 100, "198.51.100.1:1", None);
            detector.tick(&config, second, None);
        }
        send(&detector, &config, 40, "198.51.100.1:1", None);
        send(&detector, &config, 60, "203.0.113.9:1", Some(&decision));
        detector.tick(&config, 21, None);

        assert_eq!(detector.incidents(21).len(), 1);
    }

    #[test]
    fn xdp_drops_open_an_l3_incident_named_after_the_top_preset() {
        let config = config(json!({
            "xdp_min_pps": 1000, "start_after_secs": 2, "end_after_secs": 1
        }));
        let detector = AttackDetector::default();
        let synflood = usize::from(crate::xdp::PRESET_SYNFLOOD);
        let passed = crate::xdp::STAT_PASSED as usize;
        let mut counters = vec![0u64; 32];

        detector.tick(&config, 0, Some(&counters));
        for second in 1..=3 {
            counters[synflood] += 5000;
            counters[passed] += 1_000_000;
            detector.tick(&config, second, Some(&counters));
        }

        let open = detector.incidents(3);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].kind, IncidentKind::L3);
        assert_eq!(open[0].layer, "XDP: synflood");
        assert_eq!(open[0].current.pps, 5000);
        assert_eq!(open[0].totals.dropped_packets, 15_000);

        detector.tick(&config, 4, Some(&counters));
        assert_eq!(detector.incidents(4)[0].ended_at, Some(4));
    }

    #[test]
    fn nothing_is_sampled_while_a_domain_is_calm() {
        let config = config(json!({ "mode": "fixed", "min_rps": 1000 }));
        let detector = AttackDetector::default();

        send(&detector, &config, 50, "203.0.113.9:1", None);
        detector.tick(&config, 1, None);

        let counters = detector.counters("a.example");
        assert!(!counters.sampling.hot.load(Ordering::Relaxed));
        assert!(counters.hitters.lock().expect("lock").ips.top(1).is_empty());
    }

    #[test]
    fn floods_are_sampled_with_weights_that_keep_the_counts_close() {
        let config = config(json!({ "mode": "fixed", "min_rps": 10, "start_after_secs": 1 }));
        let detector = AttackDetector::default();

        detector.tick(&config, 0, None);
        send(&detector, &config, 20_000, "203.0.113.9:1", None);
        detector.tick(&config, 1, None);
        send(&detector, &config, 20_000, "203.0.113.9:1", None);
        detector.tick(&config, 2, None);
        send(&detector, &config, 20_000, "203.0.113.9:1", None);
        detector.tick(&config, 3, None);

        let counters = detector.counters("a.example");
        assert_eq!(counters.sampling.stride.load(Ordering::Relaxed), 20);
        let open = detector.incidents(3);
        let sampled = open[0].top.ips[0].count;
        assert!((19_000..=21_000).contains(&sampled), "{sampled}");
    }

    #[test]
    fn a_calm_domain_samples_every_request_and_a_flood_one_per_stride() {
        let config = config(json!({ "mode": "fixed", "min_rps": 10, "start_after_secs": 1 }));
        let detector = AttackDetector::default();
        let ctx = context(&config, "203.0.113.9:1");

        let calm = detector.begin(&request("/"), &ctx).expect("domain");
        assert!(!calm.is_hot() && calm.is_sampled());
        detector.finish(calm, None);

        detector.tick(&config, 0, None);
        for second in 1..=3 {
            send(&detector, &config, 20_000, "203.0.113.9:1", None);
            detector.tick(&config, second, None);
        }
        let sampled = (0..2_000)
            .filter(|_| {
                let observation = detector.begin(&request("/"), &ctx).expect("domain");
                assert!(observation.is_hot());
                let sampled = observation.is_sampled();
                detector.finish(observation, None);
                sampled
            })
            .count();
        assert_eq!(sampled, 100);
    }

    #[test]
    fn a_context_keeps_its_counters_for_the_detector_that_filled_it() {
        let config = config(json!({}));
        let (first, second) = (AttackDetector::default(), AttackDetector::default());
        let ctx = context(&config, "203.0.113.9:1");

        for detector in [&first, &first, &second] {
            let observation = detector.begin(&request("/"), &ctx).expect("domain");
            detector.finish(observation, None);
        }

        let requests = |detector: &AttackDetector| detector.counters("a.example").read().requests;
        assert_eq!((requests(&first), requests(&second)), (2, 1));
    }

    #[test]
    fn domains_that_left_the_configuration_are_forgotten_once_calm() {
        let config = config(json!({}));
        let detector = AttackDetector::default();
        send(&detector, &config, 1, "198.51.100.1:1", None);
        detector.tick(&config, 1, None);

        let mut empty = (*config).clone();
        empty.domains.clear();
        detector.tick(&empty, 2, None);

        assert!(detector.inner.domains.is_empty());
    }

    #[test]
    fn rule_ids_map_to_the_layer_that_stopped_the_request() {
        for (rule, layer) in [
            ("ban:ratelimit", "bans"),
            ("rate-limit:hard", "rate limiting"),
            ("geoip:CN", "GeoIP rules"),
            ("malicious:spamhaus", "network lists"),
            ("ja4-mismatch", "anti-bot"),
            ("bot:scanner", "anti-bot"),
            ("path:traversal", "path rules"),
            ("lfi-target", "path rules"),
            ("challenge-verify", "challenges"),
            ("under-attack", "Under Attack"),
            ("body-size-limit", "protocol checks"),
            ("something", "WAF rules"),
        ] {
            assert_eq!(layer_of(rule), layer, "{rule}");
        }
    }
}
