//! What a node does about attacks its own filters cannot stop: it watches how full the link is and
//! where the traffic goes, raises its answer step by step, and asks the provider for help.

pub mod bgp;
pub mod carpet;
pub mod escalation;
pub mod ha;
mod http;
pub mod link;
pub mod mitigation;
pub mod shared_bans;

use crate::cluster::files::atomic_write_private;
use crate::config::{
    BgpConfig, ConfigEngine, DefenseMode, DitchConfig, LinkConfig, SharedBansConfig, Step,
    UpstreamMode,
};
use crate::notify::{AttackDetector, IncidentKind, Trigger, unix_now};
use crate::proxy::pool::UpstreamPool;
use crate::under_attack::{Posture, UnderAttack};
use crate::xdp::BanBackend;
use bgp::{BgpSpeaker, PeerStatus};
use carpet::{CarpetDetector, Flood, TargetLoad, TrafficReport};
use escalation::{Change, Escalation, Pressure, Rung, Saved};
use link::{LinkMonitor, LinkState, LinkStatus};
use mitigation::{Call, ManualMitigation, Mitigation, Mitigations, Situation};
use serde::{Deserialize, Serialize};
use shared_bans::{SharedBans, SharedBansStatus};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{info, warn};

const TICK: Duration = Duration::from_secs(1);
/// Of the state file, while nothing in it changes.
const HISTORY_SENT: usize = 50;

/// What a node says about all of this, to its own panel and to the cluster's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DefenseReport {
    pub links: Vec<LinkStatus>,
    /// Whether XDP counts destinations: without it, `targets` and `floods` stay empty.
    pub counts_destinations: bool,
    pub targets: Vec<TargetLoad>,
    pub floods: Vec<Flood>,
    pub escalation: DefenseMode,
    pub steps: Vec<Rung>,
    /// Newest first.
    pub changes: Vec<Change>,
    pub upstream: UpstreamMode,
    pub peers: Vec<PeerStatus>,
    /// Newest first.
    pub mitigations: Vec<Mitigation>,
    pub shared_bans: SharedBansStatus,
}

/// What an operator does to a node's requests to its provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DefenseAction {
    Start(ManualMitigation),
    Approve { id: String },
    Withdraw { id: String },
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct StateFile {
    escalation: Saved,
    upstream: Mitigations,
}

#[derive(Default)]
struct State {
    link: LinkMonitor,
    carpet: CarpetDetector,
    escalation: Escalation,
    mitigations: Mitigations,
    report: DefenseReport,
    /// Escalation changed since the last save.
    dirty: bool,
}

struct Inner {
    engine: ConfigEngine,
    file: Option<PathBuf>,
    state: Mutex<State>,
    speaker: Mutex<Option<BgpSpeaker>>,
    wake: Notify,
    shared_bans: SharedBans,
    /// An operator took the node out of service.
    draining: AtomicBool,
    /// The process is about to end.
    leaving: AtomicBool,
}

#[derive(Clone)]
pub struct Defense {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Defense {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Defense").finish_non_exhaustive()
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Defense {
    /// An unreadable state file starts fresh, which withdraws every route it held. Blocking.
    #[must_use]
    pub fn load(engine: ConfigEngine, file: Option<PathBuf>) -> Self {
        let saved = file
            .as_ref()
            .and_then(|path| match std::fs::read(path) {
                Ok(bytes) => serde_json::from_slice::<StateFile>(&bytes)
                    .inspect_err(|err| {
                        warn!(path = %path.display(), %err, "Ignoring unreadable defense state");
                    })
                    .ok(),
                Err(_) => None,
            })
            .unwrap_or_default();
        Self {
            inner: Arc::new(Inner {
                shared_bans: SharedBans::new(engine.clone()),
                draining: AtomicBool::new(
                    file.as_ref()
                        .is_some_and(|path| path.with_file_name(ha::DRAIN_FILE).exists()),
                ),
                leaving: AtomicBool::new(false),
                engine,
                file,
                state: Mutex::new(State {
                    escalation: Escalation::restore(saved.escalation),
                    mitigations: saved.upstream,
                    ..State::default()
                }),
                speaker: Mutex::default(),
                wake: Notify::new(),
            }),
        }
    }

    #[must_use]
    pub fn shared_bans(&self) -> &SharedBans {
        &self.inner.shared_bans
    }

    /// Of the last second.
    #[must_use]
    pub fn report(&self) -> DefenseReport {
        let mut report = locked(&self.inner.state).report.clone();
        report.shared_bans = self.inner.shared_bans.status();
        report
    }

    /// Blocking, for the state file.
    pub fn act(&self, action: DefenseAction, by: &str) -> Result<Mitigation, String> {
        let config = self.inner.engine.snapshot();
        let upstream = &config.defense.upstream;
        let now = unix_now();
        let mut state = locked(&self.inner.state);
        let (what, done) = match action {
            DefenseAction::Start(manual) => {
                ("started", state.mitigations.add(upstream, manual, by, now)?)
            }
            DefenseAction::Approve { id } => (
                "approved",
                state.mitigations.approve(upstream, &id, by, now)?,
            ),
            DefenseAction::Withdraw { id } => {
                ("withdrew", state.mitigations.withdraw(&id, by, now)?)
            }
        };
        state.refresh_mitigations();
        info!(
            by, what, id = %done.id, target = %done.target, method = ?done.method,
            "An operator changed a request to the provider"
        );
        self.save(&mut state);
        drop(state);
        self.inner.wake.notify_one();
        Ok(done)
    }

    fn save(&self, state: &mut State) {
        let changed = state.mitigations.take_dirty() | std::mem::take(&mut state.dirty);
        let Some(path) = self.inner.file.as_ref().filter(|_| changed) else {
            return;
        };
        let file = StateFile {
            escalation: state.escalation.save(),
            upstream: state.mitigations.clone(),
        };
        let written = serde_json::to_vec(&file)
            .map_err(std::io::Error::other)
            .and_then(|bytes| atomic_write_private(path, &bytes));
        if let Err(err) = written {
            warn!(path = %path.display(), %err, "Cannot save the defense state");
        }
    }

    /// One second of everything that needs no waiting. Blocking.
    fn tick(&self, sources: &Sources, elapsed: f64) -> Vec<Call> {
        let config = self.inner.engine.snapshot();
        let now = unix_now();
        let defense = &config.defense;
        let own = defense.upstream.own();
        let detection = &config.notifications.attack_detection;

        let mut state = locked(&self.inner.state);
        let (counting, seen) = sources.destinations(&config);
        let traffic = match seen {
            Some(seen) => state.carpet.tick(
                seen,
                &defense.carpet,
                &own,
                (detection.start_after_secs, detection.end_after_secs),
                elapsed,
                now,
            ),
            None => {
                state.carpet.clear();
                TrafficReport::default()
            }
        };
        let links = state.link.tick(
            &defense.link,
            elapsed,
            now,
            counting.then_some(traffic.arrived),
        );
        for (before, link) in state
            .report
            .links
            .iter()
            .filter_map(|old| Some((old, links.iter().find(|l| l.interface == old.interface)?)))
        {
            if before.state != link.state {
                info!(
                    interface = %link.interface, state = ?link.state, percent = ?link.percent,
                    rx_mbps = link.rx_bps / 1_000_000, "The link's load changed"
                );
            }
        }
        sources.detector.follow_networks(&traffic.floods, now);

        let saturated = links.iter().any(|link| link.state == LinkState::Saturated);
        let alarmed = links.iter().any(|link| link.state >= LinkState::Alarm);
        let pressures = pressures(
            &config,
            &sources.detector,
            &traffic.floods,
            (alarmed, saturated),
            now,
        );
        let changes = state.escalation.tick(&defense.escalation, &pressures, now);
        for change in &changes {
            info!(
                scope = change.domain.as_deref().unwrap_or("node"),
                from = change.from.as_str(), to = change.to.as_str(), reason = ?change.reason,
                enforced = change.enforced, "The answer to an attack changed"
            );
        }
        state.dirty |= !changes.is_empty();
        sources
            .under_attack
            .set_posture(posture(defense.escalation.mode, &state.escalation));

        // Where the capacity is not known, an attack on the node has to do.
        let unmeasured = links.iter().all(|link| link.percent.is_none())
            && pressures.get(&None).is_some_and(|node| node.attacked);
        let (full, loaded_bps) = load_now(&links, &defense.link, unmeasured);
        let wanted = if defense.escalation.mode == DefenseMode::Off {
            full
        } else {
            state.escalation.step_of(None) == Step::Upstream
        };
        let speaker = locked(&self.inner.speaker);
        let carries = |route: &bgp::Route| {
            speaker
                .as_ref()
                .is_some_and(|speaker| speaker.carries(route.family()))
        };
        let added = state.mitigations.tick(
            &defense.upstream,
            Situation {
                wanted,
                saturated: full,
                floods: &traffic.floods,
                top: &traffic.top,
                loaded_bps,
                carries: &carries,
            },
            now,
        );
        for new in state.mitigations.entries().iter().rev().take(added) {
            warn!(
                id = %new.id, target = %new.target, method = ?new.method, rule = ?new.rule,
                state = ?new.state, mbps = new.mbps, "The node wants its provider to filter"
            );
        }
        if let Some(speaker) = speaker.as_ref() {
            speaker.announce(self.routes(&state.mitigations, &config));
        }
        let peers = speaker.as_ref().map(BgpSpeaker::status).unwrap_or_default();
        drop(speaker);
        let due = state.mitigations.due(now);
        self.save(&mut state);

        state.report = DefenseReport {
            links,
            counts_destinations: counting,
            targets: traffic.top,
            floods: traffic.floods,
            escalation: defense.escalation.mode,
            steps: state.escalation.rungs(),
            changes: state
                .escalation
                .history()
                .iter()
                .rev()
                .take(HISTORY_SENT)
                .cloned()
                .collect(),
            upstream: defense.upstream.mode,
            peers,
            mitigations: Vec::new(),
            shared_bans: SharedBansStatus::default(),
        };
        state.refresh_mitigations();
        due
    }

    /// Follows the configured BGP settings: any change ends the sessions and opens new ones.
    async fn follow_speaker(&self, config: &DitchConfig) {
        let upstream = &config.defense.upstream;
        let wanted: Option<&BgpConfig> = upstream
            .bgp
            .as_ref()
            .filter(|_| upstream.mode != UpstreamMode::Off || config.ha.anycast.is_some());
        let old = {
            let mut speaker = locked(&self.inner.speaker);
            if speaker.as_ref().map(BgpSpeaker::config) == wanted {
                return;
            }
            speaker.take()
        };
        if let Some(old) = old {
            old.shutdown().await;
        }
        if let Some(wanted) = wanted {
            let started = BgpSpeaker::start(wanted.clone());
            started.announce(self.routes(&locked(&self.inner.state).mitigations, config));
            *locked(&self.inner.speaker) = Some(started);
        }
    }

    /// Everything the peers should hold now.
    fn routes(&self, mitigations: &Mitigations, config: &DitchConfig) -> BTreeSet<bgp::Route> {
        let mut routes = mitigations.routes(&config.defense.upstream);
        if self.serves() {
            // Routers know one route a prefix, and a blackhole is there on purpose.
            routes.extend(config.ha.routes(config).into_iter().filter(|route| {
                !matches!(route, bgp::Route::Serve { network, .. }
                    if mitigations
                        .routes(&config.defense.upstream)
                        .contains(&bgp::Route::Blackhole(*network)))
            }));
        }
        routes
    }

    /// Needs a tokio runtime.
    #[must_use]
    pub fn spawn(&self, sources: Sources) -> DefenseService {
        let (stop, stopped) = oneshot::channel();
        let task =
            crate::supervise::spawn_critical("attack response", self.clone().run(sources, stopped));
        DefenseService { stop, task }
    }

    async fn run(self, sources: Sources, mut stopped: oneshot::Receiver<()>) {
        let sources = Arc::new(sources);
        let pool = UpstreamPool::default().with_outbound_policy();
        let (results, mut finished) = mpsc::unbounded_channel();
        let mut clock = tokio::time::interval(TICK);
        clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last = Instant::now();
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                _ = clock.tick() => {}
                () = self.inner.wake.notified() => {
                    // The provider need not wait for the next second.
                    let config = self.inner.engine.snapshot();
                    let routes = self.routes(&locked(&self.inner.state).mitigations, &config);
                    if let Some(speaker) = locked(&self.inner.speaker).as_ref() {
                        speaker.announce(routes);
                    }
                    continue;
                }
                Some((call, result)) = finished.recv() => {
                    self.settle(&call, result);
                    continue;
                }
            }
            let config = self.inner.engine.snapshot();
            self.follow_speaker(&config).await;
            let elapsed = last.elapsed().as_secs_f64();
            last = Instant::now();
            let (defense, sources) = (self.clone(), Arc::clone(&sources));
            let due =
                match tokio::task::spawn_blocking(move || defense.tick(&sources, elapsed)).await {
                    Ok(due) => due,
                    Err(err) => {
                        // A panic here must not leave routes up that nobody would withdraw.
                        self.stop_speaker().await;
                        std::panic::resume_unwind(err.into_panic());
                    }
                };
            for call in due {
                let (pool, results) = (pool.clone(), results.clone());
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    let result =
                        http::send(&pool, &config.defense.upstream, &config.node_id, &call).await;
                    let _ = results.send((call, result));
                });
            }
        }
        self.stop_speaker().await;
    }

    fn settle(&self, call: &Call, result: Result<Option<String>, String>) {
        let name = call.mitigation.via.as_deref().unwrap_or_default();
        match &result {
            Ok(_) => info!(
                name, start = call.start, target = %call.mitigation.target,
                "The provider took the request"
            ),
            Err(err) => warn!(
                name, start = call.start, target = %call.mitigation.target, %err,
                "The provider did not take the request"
            ),
        }
        let mut state = locked(&self.inner.state);
        state.mitigations.finished(call, result, unix_now());
        state.refresh_mitigations();
        self.save(&mut state);
    }

    async fn stop_speaker(&self) {
        let speaker = locked(&self.inner.speaker).take();
        if let Some(speaker) = speaker {
            speaker.shutdown().await;
        }
    }
}

impl State {
    fn refresh_mitigations(&mut self) {
        self.report.mitigations = self
            .mitigations
            .entries()
            .iter()
            .rev()
            .take(HISTORY_SENT)
            .cloned()
            .collect();
    }
}

/// What the service reads and steers on this node.
#[derive(Clone)]
pub struct Sources {
    pub detector: AttackDetector,
    pub under_attack: UnderAttack,
    pub bans: BanBackend,
}

impl Sources {
    /// Whether XDP counts destinations, and what it counted.
    fn destinations(
        &self,
        config: &DitchConfig,
    ) -> (
        bool,
        Option<HashMap<std::net::IpAddr, carpet::DestinationTotals>>,
    ) {
        let BanBackend::Xdp(maps) = &self.bans else {
            return (false, None);
        };
        // Without a target there is nothing to ask the provider for.
        let wanted =
            config.defense.carpet.enabled || config.defense.upstream.mode != UpstreamMode::Off;
        if let Err(err) = maps.count_destinations(wanted) {
            warn!(%err, "Cannot switch the counting of destinations in XDP");
            return (false, None);
        }
        if !wanted || !maps.counts_destinations() || maps.attached_interfaces().is_empty() {
            return (false, None);
        }
        match maps.destinations() {
            Ok(seen) => (seen.is_some(), seen),
            Err(err) => {
                warn!(%err, "Cannot read the destinations XDP counted");
                (false, None)
            }
        }
    }
}

/// Whether a link is full this second, and what the fullest one that is filling up receives. The
/// states alone hold on for `clear_after_secs`: the provider may have stopped the attack by then,
/// and the busiest address left is a site at work.
fn load_now(links: &[LinkStatus], config: &LinkConfig, unmeasured: bool) -> (bool, Option<u64>) {
    let full = links
        .iter()
        .any(|link| link.state == LinkState::Saturated && link.is_at(config.saturated_percent));
    let loaded_bps = links
        .iter()
        .filter(|link| {
            unmeasured || (link.state >= LinkState::Alarm && link.is_at(config.alarm_percent))
        })
        .map(|link| link.rx_bps)
        .max();
    (full, loaded_bps)
}

fn pressures(
    config: &DitchConfig,
    detector: &AttackDetector,
    floods: &[Flood],
    (alarmed, saturated): (bool, bool),
    now: u64,
) -> BTreeMap<Option<String>, Pressure> {
    let mut all: BTreeMap<Option<String>, Pressure> = config
        .domains
        .iter()
        .map(|domain| (Some(domain.domain.clone()), Pressure::default()))
        .collect();
    let mut node = Pressure {
        attacked: alarmed || !floods.is_empty(),
        getting_through: alarmed || !floods.is_empty(),
        saturated,
    };
    for incident in detector.incidents(now) {
        if incident.ended_at.is_some() {
            continue;
        }
        let rates = &incident.current;
        match incident.kind {
            IncidentKind::L7 => {
                let Some(pressure) = all.get_mut(&incident.domain) else {
                    continue;
                };
                let passed = rates
                    .rps
                    .saturating_sub(rates.blocked_rps + rates.challenged_rps);
                pressure.attacked = true;
                pressure.getting_through = passed > 0
                    && (passed >= incident.threshold
                        || config.domains.iter().any(|domain| {
                            incident.domain.as_ref() == Some(&domain.domain)
                                && crate::adaptive::is_strained(config, domain)
                        }));
            }
            IncidentKind::L3 => {
                node.attacked = true;
                node.getting_through |= incident.trigger == Trigger::Passed
                    && incident.networks.is_empty()
                    && rates.passed_pps >= incident.threshold;
            }
        }
    }
    all.insert(None, node);
    all
}

fn posture(mode: DefenseMode, escalation: &Escalation) -> Posture {
    if mode != DefenseMode::Enforce {
        return Posture::default();
    }
    Posture {
        enforcing: true,
        node: escalation.step_of(None),
        domains: escalation
            .rungs()
            .into_iter()
            .filter_map(|rung| Some((rung.domain?, rung.step)))
            .collect(),
    }
}

/// Dropping it also stops the service.
#[derive(Debug)]
pub struct DefenseService {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl DefenseService {
    /// Withdraws every route.
    pub async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

/// The settings shared bans follow, read at each use.
fn shared_settings(engine: &ConfigEngine) -> SharedBansConfig {
    engine.load().defense.shared_bans.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_the_provider_emptied_is_neither_full_nor_loaded() {
        let config = LinkConfig::default();
        let link = |percent, rx_bps| LinkStatus {
            state: LinkState::Saturated,
            percent,
            rx_bps,
            ..LinkStatus::default()
        };
        let now = |link: LinkStatus| load_now(&[link], &config, false);
        assert_eq!(now(link(Some(99), 990)), (true, Some(990)));
        assert_eq!(now(link(Some(75), 750)), (false, Some(750)));
        assert_eq!(now(link(Some(5), 50)), (false, None));
        assert_eq!(
            load_now(&[link(None, 50)], &config, true),
            (false, Some(50))
        );
    }
}
