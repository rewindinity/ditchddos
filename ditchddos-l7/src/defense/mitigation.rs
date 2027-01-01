//! What this node asks its provider to drop, from the decision until it is taken back.

use super::bgp::{FlowMatch, FlowRule, Route};
use super::carpet::{Flood, TargetLoad, TrafficClass};
use crate::config::{UpstreamConfig, UpstreamMethod, UpstreamMode};
use ip_network::IpNetwork;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};

const ENDED_KEPT: usize = 100;
/// A target that came back within this long gets twice the time.
const RELAPSE_SECS: u64 = 86_400;
/// A class of traffic below this share of the target's is not worth a rule.
const CLASS_PERCENT: u64 = 20;
/// One address is worth a request only when it takes this share of a full link.
const TARGET_PERCENT: u64 = 25;
/// An attacker chooses the source ports, and a rule for each would use up `max_active`.
const MAX_PORT_RULES: usize = 4;
const START_ATTEMPTS: u32 = 3;
/// A stop that never succeeds is given up on, loudly.
const STOP_GIVEN_UP_SECS: u64 = 86_400;
const MAX_NOTE_CHARS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitigationState {
    /// Waits for an operator.
    Suggested,
    /// The request to start is on its way.
    Starting,
    Active,
    /// The request to stop is on its way, and repeated until it succeeds.
    Stopping,
    Ended,
    Failed,
    Rejected,
}

impl MitigationState {
    #[must_use]
    pub const fn is_live(self) -> bool {
        matches!(
            self,
            Self::Suggested | Self::Starting | Self::Active | Self::Stopping
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mitigation {
    pub id: String,
    pub method: UpstreamMethod,
    /// Which entry of `defense.upstream.http`.
    #[serde(default)]
    pub via: Option<String>,
    pub target: IpNetwork,
    #[serde(default)]
    pub rule: Option<FlowRule>,
    pub state: MitigationState,
    /// Decided by the node, rather than by an operator.
    pub automatic: bool,
    /// What the target received at the time.
    pub mbps: u64,
    pub created_at: u64,
    #[serde(default)]
    pub started_at: Option<u64>,
    pub ttl_secs: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub ended_at: Option<u64>,
    /// Who approved, rejected or ended it.
    #[serde(default)]
    pub by: Option<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub error: Option<String>,
    /// The provider's own id for it.
    #[serde(default)]
    pub captured: Option<String>,
    /// An operator ended it, so the node leaves the target alone for `ttl_secs`.
    #[serde(default)]
    withdrawn: bool,
    #[serde(default)]
    attempts: u32,
    #[serde(default)]
    retry_at: u64,
}

impl Mitigation {
    #[must_use]
    pub fn route(&self) -> Option<Route> {
        match self.method {
            UpstreamMethod::Flowspec => self.rule.map(Route::Flow),
            UpstreamMethod::Blackhole => Some(Route::Blackhole(self.target)),
            UpstreamMethod::Http => None,
        }
    }

    fn held_back(&self, now: u64) -> bool {
        self.withdrawn && self.ended_at.is_some_and(|at| at + self.ttl_secs > now)
    }

    /// Whether a harsher method for the same target has to wait for this one.
    fn holds_others(&self, config: &UpstreamConfig, saturated: bool, now: u64) -> bool {
        match self.state {
            // Something harsher would hardly be what the operator meant.
            _ if self.held_back(now) => true,
            MitigationState::Suggested | MitigationState::Starting | MitigationState::Stopping => {
                true
            }
            MitigationState::Active => {
                !saturated
                    || self.started_at.unwrap_or(now) + u64::from(config.next_method_after_secs)
                        > now
            }
            _ => false,
        }
    }

    fn same_as(&self, other: &Proposal) -> bool {
        self.method == other.method
            && self.via == other.via
            && self.target == other.target
            && self.rule.map(|rule| rule.matches) == other.rule.map(|rule| rule.matches)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Proposal {
    method: UpstreamMethod,
    via: Option<String>,
    target: IpNetwork,
    rule: Option<FlowRule>,
    mbps: u64,
}

/// What an operator asks for by hand.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualMitigation {
    pub method: UpstreamMethod,
    pub target: String,
    #[serde(default)]
    pub via: Option<String>,
    /// For `flowspec`; everything to the target without one.
    #[serde(default)]
    pub matches: Option<FlowMatch>,
    /// For `flowspec`; `0` drops.
    #[serde(default)]
    pub rate_mbps: u64,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub note: String,
}

/// What the node knows this second.
#[derive(Clone, Copy)]
pub struct Situation<'a> {
    /// The provider's help is called for.
    pub wanted: bool,
    /// The link is still too full for what is already asked.
    pub saturated: bool,
    pub floods: &'a [Flood],
    /// The addresses that receive the most.
    pub top: &'a [TargetLoad],
    /// What a link that is filling up receives. `None` while there is room: the busiest address is
    /// then just the busiest site.
    pub loaded_bps: Option<u64>,
    /// Whether a session is up that can carry such a route.
    pub carries: &'a dyn Fn(&Route) -> bool,
}

/// An HTTP request that is due.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub start: bool,
    pub mitigation: Mitigation,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Mitigations {
    entries: VecDeque<Mitigation>,
    sequence: u64,
    /// HTTP requests that have not come back yet.
    #[serde(skip)]
    in_flight: BTreeSet<String>,
    #[serde(skip)]
    dirty: bool,
}

fn overlaps(a: &IpNetwork, b: &IpNetwork) -> bool {
    a.is_ipv4() == b.is_ipv4()
        && (a.contains(b.network_address()) || b.contains(a.network_address()))
}

fn covers(wide: &IpNetwork, narrow: &IpNetwork) -> bool {
    wide.is_ipv4() == narrow.is_ipv4()
        && wide.netmask() <= narrow.netmask()
        && wide.contains(narrow.network_address())
}

fn is_single(network: &IpNetwork) -> bool {
    network.netmask() == if network.is_ipv4() { 32 } else { 128 }
}

/// Routers hold few FlowSpec rules, and a list that long is no exception any more.
const MAX_PASSED: usize = 32;

/// The one gate every request passes, automatic or not, new or restored.
pub fn allowed(
    config: &UpstreamConfig,
    method: UpstreamMethod,
    target: &IpNetwork,
) -> Result<(), String> {
    if !config.own().iter().any(|own| covers(own, target)) {
        return Err(format!(
            "`{target}` is not in defense.upstream.own_networks"
        ));
    }
    let mut passed = 0;
    let never = config.untouchable();
    if let Some(never) = never.iter().find(|never| {
        // A FlowSpec rule can go around it.
        let around =
            method == UpstreamMethod::Flowspec && covers(target, never) && !covers(never, target);
        passed += usize::from(around);
        overlaps(never, target) && (!around || passed > MAX_PASSED)
    }) {
        return Err(format!(
            "`{target}` covers `{never}`, which defense.upstream.never protects"
        ));
    }
    if method == UpstreamMethod::Blackhole {
        if !is_single(target) {
            return Err("only a single address can be blackholed".to_string());
        }
        // The session itself would go down with it, and the route with the session.
        let session = config.bgp.iter().flat_map(|bgp| {
            bgp.peers
                .iter()
                .flat_map(|peer| [Some(peer.address), peer.source])
                .flatten()
                .chain([std::net::IpAddr::V4(bgp.router_id)])
        });
        for address in session {
            if target.contains(address) {
                return Err(format!("`{address}` carries the BGP session"));
            }
        }
    }
    Ok(())
}

/// What the attack's traffic looks like to a router. Plain TCP is left out: a rule for it would
/// also stop every open connection.
fn rules(load: &TargetLoad, config: &UpstreamConfig) -> Vec<FlowRule> {
    let rate_bytes = config.flowspec_rate_mbps * 125_000;
    load.classes
        .iter()
        .filter(|class| class.bps.saturating_mul(100) >= load.bps.saturating_mul(CLASS_PERCENT))
        .filter_map(|class| {
            let (matches, rate_bytes) = match class.class {
                TrafficClass::UdpReflected => (
                    FlowMatch::UdpFrom {
                        port: load.amp_port?,
                    },
                    0,
                ),
                TrafficClass::Fragment => (FlowMatch::Fragment, 0),
                TrafficClass::Udp => (FlowMatch::Udp, rate_bytes),
                TrafficClass::TcpSyn => (FlowMatch::TcpSyn, rate_bytes),
                TrafficClass::Icmp => (FlowMatch::Icmp, rate_bytes),
                TrafficClass::Tcp | TrafficClass::Other => return None,
            };
            Some(FlowRule {
                destination: load.network,
                matches,
                rate_bytes,
            })
        })
        .collect()
}

impl Mitigations {
    #[must_use]
    pub const fn entries(&self) -> &VecDeque<Mitigation> {
        &self.entries
    }

    /// Whether something changed since the last call, for the caller to save.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    fn live(&self) -> impl Iterator<Item = &Mitigation> {
        self.entries.iter().filter(|entry| entry.state.is_live())
    }

    /// Every route the peers should hold now.
    #[must_use]
    pub fn routes(&self, config: &UpstreamConfig) -> BTreeSet<Route> {
        let never = config.untouchable();
        let mut routes = BTreeSet::new();
        for route in self
            .entries
            .iter()
            .filter(|entry| entry.state == MitigationState::Active)
            .filter_map(Mitigation::route)
        {
            if let Route::Flow(rule) = route {
                routes.extend(
                    never
                        .iter()
                        .filter(|never| covers(&rule.destination, never))
                        .map(|never| {
                            Route::Pass(FlowRule {
                                destination: *never,
                                rate_bytes: 0,
                                ..rule
                            })
                        }),
                );
            }
            routes.insert(route);
        }
        routes
    }

    /// Call once a second. Ends what is over and starts or suggests what is needed. Returns how
    /// many entries it added at the end of [`Self::entries`].
    pub fn tick(&mut self, config: &UpstreamConfig, situation: Situation<'_>, now: u64) -> usize {
        self.expire(config, now);
        if config.mode == UpstreamMode::Off || !situation.wanted {
            return 0;
        }
        let mut added = 0;
        for proposal in self.proposals(config, situation, now) {
            if self.live().count() >= config.max_active as usize {
                break;
            }
            let ttl = self.ttl(config, &proposal, now);
            self.insert(
                proposal,
                if config.mode == UpstreamMode::Enforce {
                    MitigationState::Active
                } else {
                    MitigationState::Suggested
                },
                (ttl, now),
                (None, String::new()),
            );
            added += 1;
        }
        self.trim();
        added
    }

    fn expire(&mut self, config: &UpstreamConfig, now: u64) {
        let mut dirty = false;
        for entry in &mut self.entries {
            let refused = config.mode == UpstreamMode::Off
                || allowed(config, entry.method, &entry.target).is_err();
            match entry.state {
                MitigationState::Suggested if refused || entry.expires_at <= now => {
                    entry.state = MitigationState::Ended;
                    entry.ended_at = Some(now);
                    dirty = true;
                }
                MitigationState::Active | MitigationState::Starting
                    if refused || entry.expires_at <= now =>
                {
                    end(entry, now);
                    dirty = true;
                }
                MitigationState::Stopping
                    if entry
                        .ended_at
                        .is_some_and(|ended| ended + STOP_GIVEN_UP_SECS <= now) =>
                {
                    entry.state = MitigationState::Failed;
                    dirty = true;
                }
                _ => {}
            }
        }
        self.dirty |= dirty;
    }

    /// The next thing to try for each target under fire.
    fn proposals(
        &self,
        config: &UpstreamConfig,
        situation: Situation<'_>,
        now: u64,
    ) -> Vec<Proposal> {
        let heavy = situation.top.iter().filter(|load| {
            situation.loaded_bps.is_some_and(|loaded| {
                load.bps.saturating_mul(100) >= loaded.saturating_mul(TARGET_PERCENT)
            }) && load.bps > 0
                && !situation
                    .floods
                    .iter()
                    .any(|flood| covers(&flood.load.network, &load.network))
        });
        let mut proposals = Vec::new();
        for load in situation
            .floods
            .iter()
            .map(|flood| &flood.load)
            .chain(heavy)
        {
            for steps in self.ways(config, load, situation) {
                // What a milder method stops is no longer in the load, so that method may not be
                // among the ways any more. It still has its time.
                let rank = |method| config.methods.iter().position(|known| *known == method);
                let milder_at_work = steps.first().is_some_and(|step| {
                    self.entries.iter().any(|entry| {
                        rank(entry.method).is_some_and(|own| Some(own) < rank(step.method))
                            && covers(&entry.target, &load.network)
                            && entry.holds_others(config, situation.saturated, now)
                    })
                });
                if milder_at_work {
                    break;
                }
                // Turned down by an operator, or failed: not again while the attack lasts.
                let tried: Vec<Option<&Mitigation>> = steps
                    .iter()
                    .map(|step| {
                        self.entries.iter().rev().find(|entry| {
                            entry.same_as(step)
                                && (entry.state.is_live()
                                    || (matches!(
                                        entry.state,
                                        MitigationState::Rejected | MitigationState::Failed
                                    ) && entry.created_at + config.ttl_secs > now)
                                    || entry.held_back(now))
                        })
                    })
                    .collect();
                if tried.iter().all(Option::is_none) {
                    proposals.extend(steps);
                    break;
                }
                proposals.extend(
                    steps
                        .iter()
                        .zip(&tried)
                        .filter(|(_, tried)| tried.is_none())
                        .map(|(step, _)| step.clone()),
                );
                let waiting = tried
                    .iter()
                    .flatten()
                    .any(|entry| entry.holds_others(config, situation.saturated, now));
                if waiting {
                    break;
                }
            }
        }
        proposals.retain(|proposal| allowed(config, proposal.method, &proposal.target).is_ok());
        proposals
    }

    /// Once a target has [`MAX_PORT_RULES`], the next port gets no rule of its own: all UDP to the
    /// target is limited instead, as for a flood from any port. The rules that drop single ports
    /// stay, and routers apply those first.
    fn without_more_ports(&self, rules: Vec<FlowRule>, config: &UpstreamConfig) -> Vec<FlowRule> {
        let mut kept: Vec<FlowRule> = Vec::with_capacity(rules.len());
        for mut rule in rules {
            if matches!(rule.matches, FlowMatch::UdpFrom { .. }) {
                let ports: BTreeSet<FlowMatch> = self
                    .live()
                    .filter_map(|entry| entry.rule)
                    .filter(|live| live.destination == rule.destination)
                    .map(|live| live.matches)
                    .filter(|matches| matches!(matches, FlowMatch::UdpFrom { .. }))
                    .collect();
                if ports.len() >= MAX_PORT_RULES && !ports.contains(&rule.matches) {
                    rule.matches = FlowMatch::Udp;
                    rule.rate_bytes = config.flowspec_rate_mbps * 125_000;
                }
            }
            if !kept.iter().any(|other| other.matches == rule.matches) {
                kept.push(rule);
            }
        }
        kept
    }

    /// The methods that fit this target, each as the requests it takes, in the operator's order.
    fn ways(
        &self,
        config: &UpstreamConfig,
        load: &TargetLoad,
        situation: Situation<'_>,
    ) -> Vec<Vec<Proposal>> {
        let proposal = |method, via, rule| Proposal {
            method,
            via,
            target: load.network,
            rule,
            mbps: load.bps / 1_000_000,
        };
        let mut ways = Vec::new();
        for method in &config.methods {
            match method {
                UpstreamMethod::Flowspec => {
                    if config.bgp.is_none() {
                        continue;
                    }
                    let steps: Vec<Proposal> = self
                        .without_more_ports(rules(load, config), config)
                        .into_iter()
                        .filter(|rule| (situation.carries)(&Route::Flow(*rule)))
                        .map(|rule| proposal(*method, None, Some(rule)))
                        .collect();
                    if !steps.is_empty() {
                        ways.push(steps);
                    }
                }
                UpstreamMethod::Http => {
                    ways.extend(
                        config
                            .http
                            .iter()
                            .filter(|http| !http.single_address || is_single(&load.network))
                            .map(|http| vec![proposal(*method, Some(http.name.clone()), None)]),
                    );
                }
                UpstreamMethod::Blackhole => {
                    if config.bgp.is_some()
                        && is_single(&load.network)
                        && (situation.carries)(&Route::Blackhole(load.network))
                    {
                        ways.push(vec![proposal(*method, None, None)]);
                    }
                }
            }
        }
        // What an operator protects is not worth waiting for.
        ways.retain(|steps| {
            steps
                .iter()
                .all(|step| allowed(config, step.method, &step.target).is_ok())
        });
        ways
    }

    fn ttl(&self, config: &UpstreamConfig, proposal: &Proposal, now: u64) -> u64 {
        let before = self
            .entries
            .iter()
            .filter(|entry| {
                entry.same_as(proposal)
                    && entry.started_at.is_some()
                    && entry.created_at + RELAPSE_SECS > now
            })
            .count();
        config
            .ttl_secs
            .saturating_mul(1 << before.min(16))
            .min(config.max_ttl_secs)
    }

    fn insert(
        &mut self,
        proposal: Proposal,
        state: MitigationState,
        (ttl_secs, now): (u64, u64),
        (by, note): (Option<String>, String),
    ) -> &Mitigation {
        self.sequence += 1;
        let state = match (state, proposal.method) {
            (MitigationState::Active, UpstreamMethod::Http) => MitigationState::Starting,
            (state, _) => state,
        };
        self.entries.push_back(Mitigation {
            id: format!("{now}-{}", self.sequence),
            method: proposal.method,
            via: proposal.via,
            target: proposal.target,
            rule: proposal.rule,
            state,
            automatic: by.is_none(),
            mbps: proposal.mbps,
            created_at: now,
            started_at: (state == MitigationState::Active).then_some(now),
            ttl_secs,
            expires_at: now + ttl_secs,
            ended_at: None,
            by,
            note,
            error: None,
            captured: None,
            withdrawn: false,
            attempts: 0,
            retry_at: 0,
        });
        self.dirty = true;
        self.entries.back().expect("just pushed")
    }

    fn trim(&mut self) {
        let mut over = self
            .entries
            .iter()
            .filter(|entry| !entry.state.is_live())
            .count()
            .saturating_sub(ENDED_KEPT);
        self.entries.retain(|entry| {
            let drop = over > 0 && !entry.state.is_live();
            over -= usize::from(drop);
            !drop
        });
    }

    /// Starts what an operator asks for, in either mode.
    pub fn add(
        &mut self,
        config: &UpstreamConfig,
        manual: ManualMitigation,
        by: &str,
        now: u64,
    ) -> Result<Mitigation, String> {
        if config.mode == UpstreamMode::Off {
            return Err("defense.upstream.mode is off".to_string());
        }
        let target = crate::ipset::parse_cidr_entry(manual.target.trim())
            .ok_or_else(|| format!("`{}` is not an address or network", manual.target))?;
        allowed(config, manual.method, &target)?;
        let mut proposal = Proposal {
            method: manual.method,
            via: None,
            target,
            rule: None,
            mbps: 0,
        };
        match manual.method {
            UpstreamMethod::Http => {
                let name = manual.via.unwrap_or_default();
                let http = config
                    .http
                    .iter()
                    .find(|http| http.name == name)
                    .ok_or_else(|| format!("defense.upstream.http has no `{name}`"))?;
                if http.single_address && !is_single(&target) {
                    return Err(format!("`{name}` takes a single address only"));
                }
                proposal.via = Some(name);
            }
            _ if config.bgp.is_none() => {
                return Err("defense.upstream.bgp is not configured".to_string());
            }
            UpstreamMethod::Flowspec => {
                if manual.rate_mbps > 1_000_000 {
                    return Err("rate_mbps is at most 1000000".to_string());
                }
                proposal.rule = Some(FlowRule {
                    destination: target,
                    matches: manual.matches.unwrap_or(FlowMatch::Any),
                    rate_bytes: manual.rate_mbps * 125_000,
                });
            }
            UpstreamMethod::Blackhole => {}
        }
        if self.live().any(|entry| entry.same_as(&proposal)) {
            return Err("the same request is already there".to_string());
        }
        if self.live().count() >= config.max_active as usize {
            return Err(format!(
                "defense.upstream.max_active ({}) requests are already there",
                config.max_active
            ));
        }
        let ttl = manual.ttl_secs.unwrap_or(config.ttl_secs);
        if !(60..=config.max_ttl_secs).contains(&ttl) {
            return Err(format!(
                "ttl_secs is between 60 and {}",
                config.max_ttl_secs
            ));
        }
        let note = manual.note.chars().take(MAX_NOTE_CHARS).collect();
        let added = self
            .insert(
                proposal,
                MitigationState::Active,
                (ttl, now),
                (Some(by.to_owned()), note),
            )
            .clone();
        self.trim();
        Ok(added)
    }

    fn find(&mut self, id: &str) -> Result<&mut Mitigation, String> {
        self.entries
            .iter_mut()
            .find(|entry| entry.id == id)
            .ok_or_else(|| "no such request".to_string())
    }

    pub fn approve(
        &mut self,
        config: &UpstreamConfig,
        id: &str,
        by: &str,
        now: u64,
    ) -> Result<Mitigation, String> {
        let entry = self.find(id)?;
        if entry.state != MitigationState::Suggested {
            return Err("only a suggestion can be approved".to_string());
        }
        allowed(config, entry.method, &entry.target)?;
        entry.by = Some(by.to_owned());
        entry.expires_at = now + entry.ttl_secs;
        if entry.method == UpstreamMethod::Http {
            entry.state = MitigationState::Starting;
        } else {
            entry.state = MitigationState::Active;
            entry.started_at = Some(now);
        }
        let approved = entry.clone();
        self.dirty = true;
        Ok(approved)
    }

    /// Turns a suggestion down, or takes a request back.
    pub fn withdraw(&mut self, id: &str, by: &str, now: u64) -> Result<Mitigation, String> {
        let entry = self.find(id)?;
        match entry.state {
            MitigationState::Suggested => {
                entry.state = MitigationState::Rejected;
                entry.ended_at = Some(now);
            }
            MitigationState::Starting | MitigationState::Active => {
                end(entry, now);
                entry.withdrawn = true;
            }
            _ => return Err("this request has already ended".to_string()),
        }
        entry.by = Some(by.to_owned());
        let withdrawn = entry.clone();
        self.dirty = true;
        Ok(withdrawn)
    }

    /// The HTTP requests to send now. Each is out once at a time until [`Self::finished`].
    pub fn due(&mut self, now: u64) -> Vec<Call> {
        let mut due = Vec::new();
        for entry in &self.entries {
            let start = match entry.state {
                MitigationState::Starting => true,
                MitigationState::Stopping => false,
                _ => continue,
            };
            if entry.retry_at <= now && self.in_flight.insert(entry.id.clone()) {
                due.push(Call {
                    start,
                    mitigation: entry.clone(),
                });
            }
        }
        due
    }

    /// What became of a [`Call`]; `Ok` holds the captured id.
    pub fn finished(&mut self, call: &Call, result: Result<Option<String>, String>, now: u64) {
        self.in_flight.remove(&call.mitigation.id);
        let Ok(entry) = self.find(&call.mitigation.id) else {
            return;
        };
        match (call.start, result) {
            (true, Ok(captured)) => {
                entry.captured = captured;
                entry.error = None;
                entry.attempts = 0;
                entry.retry_at = 0;
                // It may have been withdrawn while the request was out: then it still has to stop.
                if entry.state == MitigationState::Starting {
                    entry.state = MitigationState::Active;
                    entry.started_at = Some(now);
                }
            }
            // Never started: it counts as tried, so that the next method gets its turn.
            (false, Ok(_)) if entry.started_at.is_none() && entry.error.is_some() => {
                entry.state = MitigationState::Failed;
            }
            (false, Ok(_)) => {
                entry.state = MitigationState::Ended;
                entry.error = None;
            }
            (start, Err(error)) => {
                entry.error = Some(error);
                entry.attempts += 1;
                entry.retry_at = now + (5u64 << entry.attempts.min(6));
                if start
                    && entry.state == MitigationState::Starting
                    && entry.attempts >= START_ATTEMPTS
                {
                    // The provider may have acted on a request whose reply got lost.
                    entry.state = MitigationState::Stopping;
                    entry.ended_at = Some(now);
                    entry.retry_at = now;
                }
            }
        }
        self.dirty = true;
    }
}

/// Routes go with the next announcement; an HTTP request needs one of its own.
fn end(entry: &mut Mitigation, now: u64) {
    entry.ended_at = Some(now);
    entry.attempts = 0;
    entry.retry_at = 0;
    entry.state = if entry.method == UpstreamMethod::Http {
        MitigationState::Stopping
    } else {
        MitigationState::Ended
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defense::carpet::ClassLoad;

    fn config(mode: &str) -> UpstreamConfig {
        serde_json::from_value(serde_json::json!({
            "mode": mode,
            "own_networks": ["198.51.100.0/24", "2001:db8:10::/48"],
            "never": ["198.51.100.1"],
            "methods": ["flowspec", "http", "blackhole"],
            "bgp": {"local_as": 64512, "router_id": "192.0.2.2",
                    "peers": [{"address": "192.0.2.1", "remote_as": 64496}]},
            "http": [{"name": "scrub", "single_address": true,
                      "start": {"url": "https://api.example/on"},
                      "stop": {"url": "https://api.example/off"}}],
        }))
        .expect("config")
    }

    fn load(network: &str, class: TrafficClass) -> TargetLoad {
        TargetLoad {
            network: network.parse().expect("network"),
            bps: 900_000_000,
            pps: 1_000_000,
            classes: vec![
                ClassLoad {
                    class,
                    bps: 890_000_000,
                },
                ClassLoad {
                    class: TrafficClass::Tcp,
                    bps: 10_000_000,
                },
            ],
            amp_port: Some(123),
        }
    }

    fn full<'a>(top: &'a [TargetLoad], carries: &'a dyn Fn(&Route) -> bool) -> Situation<'a> {
        Situation {
            wanted: true,
            saturated: true,
            floods: &[],
            top,
            loaded_bps: Some(1_000_000_000),
            carries,
        }
    }

    const ALL: &dyn Fn(&Route) -> bool = &|_| true;

    fn states(mitigations: &Mitigations) -> Vec<(UpstreamMethod, MitigationState)> {
        mitigations
            .entries()
            .iter()
            .map(|entry| (entry.method, entry.state))
            .collect()
    }

    #[test]
    fn it_tries_the_mildest_method_first_and_the_next_only_when_that_does_not_help() {
        use MitigationState::*;
        use UpstreamMethod::*;
        let config = config("enforce");
        let top = [load("198.51.100.7/32", TrafficClass::UdpReflected)];
        let mut all = Mitigations::default();
        all.tick(&config, full(&top, ALL), 1000);
        assert_eq!(states(&all), [(Flowspec, Active)]);
        assert_eq!(
            all.routes(&config).into_iter().collect::<Vec<_>>(),
            [Route::Flow(FlowRule {
                destination: top[0].network,
                matches: FlowMatch::UdpFrom { port: 123 },
                rate_bytes: 0,
            })]
        );
        all.tick(&config, full(&top, ALL), 1059);
        assert_eq!(all.entries().len(), 1, "it gets its minute");
        all.tick(&config, full(&top, ALL), 1060);
        assert_eq!(states(&all), [(Flowspec, Active), (Http, Starting)]);

        // The provider's API is down: three tries, then a stop in case one got through.
        for now in [1060, 1100, 1200] {
            let due = all.due(now);
            assert_eq!(due.len(), 1, "at {now}");
            assert!(all.due(now).is_empty(), "one request at a time");
            all.finished(&due[0], Err("HTTP 503".into()), now);
        }
        assert_eq!(states(&all)[1], (Http, Stopping));
        let due = all.due(1200);
        assert!(!due[0].start);
        all.finished(&due[0], Ok(None), 1200);
        all.tick(&config, full(&top, ALL), 1201);
        assert_eq!(states(&all)[1..], [(Http, Failed), (Blackhole, Active)]);
    }

    #[test]
    fn a_flood_from_ever_new_ports_ends_up_with_one_rule_for_all_udp() {
        let mut config = config("enforce");
        config.never = vec!["198.51.100.53".into()];
        config.methods = vec![UpstreamMethod::Flowspec];
        let flood = |network: &str, port| {
            [Flood {
                load: TargetLoad {
                    amp_port: Some(port),
                    ..load(network, TrafficClass::UdpReflected)
                },
                addresses: 200,
                since: 0,
                peak_bps: 0,
                peak_pps: 0,
            }]
        };
        let mut all = Mitigations::default();
        let mut second = |network: &str, port, now| {
            let floods = flood(network, port);
            let situation = Situation {
                floods: &floods,
                ..full(&[], ALL)
            };
            all.tick(&config, situation, now);
            all.clone()
        };
        for (n, port) in [53, 123, 1900, 11211].into_iter().enumerate() {
            let now = second("198.51.100.0/24", port, n as u64);
            let rule = now.entries()[n].rule.expect("rule");
            assert_eq!(
                (rule.matches, rule.rate_bytes),
                (FlowMatch::UdpFrom { port }, 0)
            );
        }
        for port in 2000..2050 {
            second("198.51.100.0/24", port, u64::from(port) - 1990);
        }
        let after = second("198.51.100.0/24", 53, 60);
        assert_eq!(after.entries().len(), 5);
        let rule = after.entries()[4].rule.expect("rule");
        assert_eq!((rule.matches, rule.rate_bytes), (FlowMatch::Udp, 1_250_000));
        assert!(after.routes(&config).contains(&Route::Pass(FlowRule {
            destination: "198.51.100.53/32".parse().expect("network"),
            matches: FlowMatch::Udp,
            rate_bytes: 0,
        })));

        let after = second("2001:db8:10::/48", 53, 61);
        assert_eq!(after.entries().len(), 6, "another target has its own four");
        assert_eq!(
            after.entries()[5].rule.expect("rule").matches,
            FlowMatch::UdpFrom { port: 53 }
        );
    }

    #[test]
    fn a_rule_that_worked_is_not_followed_by_a_harsher_one() {
        let mut config = config("enforce");
        config.methods = vec![UpstreamMethod::Flowspec, UpstreamMethod::Blackhole];
        let attacked = [load("198.51.100.7/32", TrafficClass::Udp)];
        let mut all = Mitigations::default();
        assert_eq!(all.tick(&config, full(&attacked, ALL), 1000), 1);

        // Only the site's own visitors are left, on a link that is still busy.
        let site = [TargetLoad {
            classes: vec![ClassLoad {
                class: TrafficClass::Tcp,
                bps: 700_000_000,
            }],
            bps: 700_000_000,
            ..load("198.51.100.7/32", TrafficClass::Tcp)
        }];
        for now in [1001, 1061, 1500] {
            let relieved = Situation {
                saturated: false,
                ..full(&site, ALL)
            };
            assert_eq!(all.tick(&config, relieved, now), 0, "at {now}");
        }
        assert_eq!(all.tick(&config, full(&site, ALL), 1059), 0, "its minute");
        assert_eq!(all.tick(&config, full(&site, ALL), 1061), 1);
        assert_eq!(all.entries()[1].method, UpstreamMethod::Blackhole);
    }

    #[test]
    fn a_request_ends_by_itself_and_returns_for_twice_as_long() {
        let config = config("enforce");
        let top = [load("198.51.100.7/32", TrafficClass::Udp)];
        let mut all = Mitigations::default();
        all.tick(&config, full(&top, ALL), 0);
        assert_eq!(all.entries()[0].expires_at, 600);
        assert_eq!(
            all.entries()[0].rule.expect("rule").rate_bytes,
            10 * 125_000,
            "some UDP is wanted"
        );
        let calm = Situation {
            wanted: false,
            ..full(&top, ALL)
        };
        all.tick(&config, calm, 599);
        assert_eq!(all.routes(&config).len(), 1);
        all.tick(&config, calm, 600);
        assert!(all.routes(&config).is_empty());
        all.tick(&config, full(&top, ALL), 605);
        assert_eq!(all.entries()[1].ttl_secs, 1200);
        for (n, now) in [(2, 3000), (3, 6000), (4, 12_000), (5, 30_000)] {
            all.tick(&config, calm, now);
            all.tick(&config, full(&top, ALL), now);
            assert_eq!(
                all.entries()[n].ttl_secs,
                (600 << n).min(config.max_ttl_secs)
            );
        }
    }

    #[test]
    fn a_link_with_room_names_no_target_and_a_withdrawal_holds() {
        let config = config("enforce");
        let top = [load("198.51.100.7/32", TrafficClass::Fragment)];
        let roomy = Situation {
            loaded_bps: None,
            saturated: false,
            ..full(&top, ALL)
        };
        let mut all = Mitigations::default();
        all.tick(&config, roomy, 0);
        assert!(all.entries().is_empty(), "only the busiest address");
        all.tick(&config, full(&top, ALL), 0);
        let id = all.entries()[0].id.clone();
        all.withdraw(&id, "ops", 10).expect("active");
        for now in [10, 100, 609] {
            all.tick(&config, full(&top, ALL), now);
            assert_eq!(all.entries().len(), 1, "nor anything harsher");
        }
        all.tick(&config, full(&top, ALL), 610);
        assert_eq!(all.entries().len(), 2);
    }

    #[test]
    fn nothing_leaves_without_approval_in_suggest_mode() {
        let config = config("suggest");
        let top = [load("198.51.100.7/32", TrafficClass::Fragment)];
        let mut all = Mitigations::default();
        all.tick(&config, full(&top, ALL), 0);
        all.tick(&config, full(&top, ALL), 100);
        assert_eq!(all.entries().len(), 1);
        assert!(all.routes(&config).is_empty());
        let id = all.entries()[0].id.clone();
        let approved = all.approve(&config, &id, "ops", 500).expect("approved");
        assert_eq!(
            (approved.expires_at, approved.by.as_deref()),
            (1100, Some("ops"))
        );
        assert_eq!(all.routes(&config).len(), 1);
        all.withdraw(&id, "ops", 600).expect("withdrawn");
        assert!(all.routes(&config).is_empty());
        assert!(all.withdraw(&id, "ops", 601).is_err());

        all.tick(&config, full(&top, ALL), 1200);
        let id = all.entries()[1].id.clone();
        all.withdraw(&id, "ops", 1201).expect("turned down");
        all.tick(&config, full(&top, ALL), 1202);
        let last = all.entries().back().expect("entry");
        assert_eq!(
            last.method,
            UpstreamMethod::Http,
            "not what was just refused"
        );
    }

    #[test]
    fn protected_and_foreign_addresses_are_out_of_reach() {
        let config = config("enforce");
        let carries = |route: &Route| matches!(route, Route::Blackhole(_));
        let top = [
            load("198.51.100.1/32", TrafficClass::Udp),
            load("203.0.113.9/32", TrafficClass::Udp),
        ];
        let mut all = Mitigations::default();
        all.tick(&config, full(&top, &carries), 0);
        assert!(all.entries().is_empty());

        let manual = |method, target: &str| ManualMitigation {
            method,
            target: target.into(),
            via: None,
            matches: None,
            rate_mbps: 0,
            ttl_secs: None,
            note: String::new(),
        };
        for (method, target, why) in [
            (UpstreamMethod::Http, "198.51.100.0/24", "never"),
            (UpstreamMethod::Flowspec, "0.0.0.0/0", "own_networks"),
            (
                UpstreamMethod::Blackhole,
                "198.51.100.8/29",
                "single address",
            ),
            (UpstreamMethod::Http, "198.51.100.9", "no ``"),
        ] {
            let err = all
                .add(&config, manual(method, target), "ops", 0)
                .expect_err(target);
            assert!(err.contains(why), "{err}");
        }
        let mut widened = config.clone();
        widened.own_networks.push("192.0.2.0/24".into());
        let err = allowed(
            &widened,
            UpstreamMethod::Blackhole,
            &"192.0.2.1/32".parse().expect("network"),
        );
        assert!(err.expect_err("the peer").contains("BGP session"));
        all.add(
            &config,
            manual(UpstreamMethod::Blackhole, "2001:db8:10::7"),
            "ops",
            0,
        )
        .expect("one of our own");
        assert_eq!(all.routes(&config).len(), 1);
    }

    #[test]
    fn narrowing_the_settings_takes_back_what_they_no_longer_allow() {
        let mut config = config("enforce");
        let top = [load("198.51.100.7/32", TrafficClass::Fragment)];
        let mut all = Mitigations::default();
        all.tick(&config, full(&top, ALL), 0);
        let saved = serde_json::to_vec(&all).expect("json");
        let mut all: Mitigations = serde_json::from_slice(&saved).expect("saved");
        assert_eq!(all.routes(&config).len(), 1, "a restart keeps it");
        config.never.push("198.51.100.0/29".into());
        all.tick(&config, full(&top, ALL), 1);
        assert!(all.routes(&config).is_empty());
    }

    #[test]
    fn a_rule_for_a_network_goes_around_the_untouchable_addresses() {
        let mut config = config("enforce");
        config.never = vec!["198.51.100.53".into(), "203.0.113.53".into()];
        let ask = |all: &mut Mitigations, config: &UpstreamConfig, target: &str| {
            all.add(
                config,
                ManualMitigation {
                    method: UpstreamMethod::Flowspec,
                    target: target.into(),
                    via: None,
                    matches: Some(FlowMatch::UdpFrom { port: 53 }),
                    rate_mbps: 8,
                    ttl_secs: None,
                    note: String::new(),
                },
                "ops",
                0,
            )
        };
        let mut all = Mitigations::default();
        ask(&mut all, &config, "198.51.100.0/24").expect("the network");
        let rule = |destination: &str, rate_bytes| FlowRule {
            destination: destination.parse().expect("network"),
            matches: FlowMatch::UdpFrom { port: 53 },
            rate_bytes,
        };
        assert_eq!(
            all.routes(&config).into_iter().collect::<Vec<_>>(),
            [
                Route::Pass(rule("198.51.100.53/32", 0)),
                Route::Flow(rule("198.51.100.0/24", 1_000_000)),
            ]
        );
        ask(&mut all, &config, "198.51.100.53").expect_err("the address itself");
        config.never = (0..=MAX_PASSED)
            .map(|n| format!("198.51.100.{n}"))
            .collect();
        ask(&mut all, &config, "198.51.100.0/24").expect_err("too many exceptions");
    }

    #[test]
    fn the_number_of_requests_is_capped() {
        let mut config = config("enforce");
        config.max_active = 3;
        let top: Vec<TargetLoad> = (10..20)
            .map(|n| TargetLoad {
                bps: 300_000_000,
                ..load(&format!("198.51.100.{n}/32"), TrafficClass::Fragment)
            })
            .collect();
        let mut all = Mitigations::default();
        all.tick(&config, full(&top, ALL), 0);
        assert_eq!(all.routes(&config).len(), 3);
    }
}
