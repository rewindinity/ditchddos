use crate::cluster::files::atomic_write_private;
use crate::config::{
    ActiveUnderAttack, ChallengeType, DitchConfig, DomainConfig, Step, UnderAttackConfig,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use foldhash::fast::RandomState;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::sync::watch;
use tracing::info;

/// The domain name that switches every domain at once.
pub const ALL_DOMAINS: &str = "*";
pub const MAX_ENTRIES: usize = 10_000;
const MAX_POW_ZEROS: u8 = 8;
const MAX_NOTE_CHARS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    On,
    /// A manual `off` with a duration keeps `auto` from turning the mode on for that long.
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Manual,
    Auto,
}

impl Source {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
        }
    }
}

/// Times are Unix seconds. An auto entry stays open (`until: None`) while its incident lasts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub domain: String,
    pub mode: Mode,
    pub source: Source,
    pub since: u64,
    #[serde(default)]
    pub until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

impl Entry {
    #[must_use]
    pub fn is_live(&self, now: u64) -> bool {
        self.until.is_none_or(|until| until > now)
    }
}

#[derive(Default, Serialize, Deserialize)]
struct StateFile {
    #[serde(default)]
    entries: Vec<Entry>,
}

#[derive(Serialize)]
struct StateFileRef<'a> {
    entries: &'a [Entry],
}

/// What a pushed or loaded file must satisfy, on the panel and on every worker alike.
pub fn parse_entries(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    let file: StateFile = serde_json::from_slice(bytes).map_err(|err| err.to_string())?;
    check_entries(&file.entries)?;
    Ok(file.entries)
}

fn check_entries(entries: &[Entry]) -> Result<(), String> {
    if entries.len() > MAX_ENTRIES {
        return Err(format!("more than {MAX_ENTRIES} entries"));
    }
    for entry in entries {
        if entry.domain.is_empty() || entry.domain.len() > 253 {
            return Err("an entry names no domain".to_string());
        }
        if entry.domain == ALL_DOMAINS && entry.source == Source::Auto {
            return Err("only a manual entry can name every domain".to_string());
        }
        if [&entry.incident, &entry.by]
            .into_iter()
            .flatten()
            .any(|note| note.chars().count() > MAX_NOTE_CHARS)
        {
            return Err(format!("a note of `{}` is too long", entry.domain));
        }
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum UnderAttackError {
    #[error("failed to read `{path}`: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("failed to write `{path}`: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("`{path}` is not a valid Under Attack state: {message}")]
    Invalid { path: PathBuf, message: String },

    #[error("{0}")]
    Refused(String),
}

/// Which file a change goes to. The panel owns `shared` and pushes it to every worker; `local`
/// holds what this node decided itself, so a push never wipes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Shared,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Switch {
    On,
    Off,
    /// Drops the manual setting, so that `auto` decides again.
    Auto,
}

/// The mode as it applies to one domain right now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activation {
    pub source: Source,
    pub since: u64,
    pub until: Option<u64>,
    pub incident: Option<String>,
    /// Set when the entry was the `*` switch.
    pub all_domains: bool,
}

/// A manual `off` holding `auto` back until `until`, or until changed with `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoHold {
    pub until: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainStatus {
    pub domain: String,
    pub active: Option<Activation>,
    pub auto_suppressed: Option<AutoHold>,
    pub auto: bool,
}

/// An incident the detector holds open: `domain` is `None` for one at L3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenIncident {
    pub domain: Option<String>,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub domain: String,
    pub on: bool,
    pub source: Source,
    pub incident: Option<String>,
}

struct Store {
    path: PathBuf,
    entries: Mutex<Vec<Entry>>,
}

impl Store {
    fn load(path: PathBuf) -> Result<Self, UnderAttackError> {
        let entries = if path.as_os_str().is_empty() {
            Vec::new()
        } else {
            read_entries(&path)?
        };
        Ok(Self {
            path,
            entries: Mutex::new(entries),
        })
    }

    fn snapshot(&self) -> Vec<Entry> {
        self.entries.lock().expect("under attack lock").clone()
    }

    /// Saves before keeping the change, so that a failed write changes nothing. Blocking.
    fn edit<T>(
        &self,
        now: u64,
        change: impl FnOnce(&mut Vec<Entry>) -> Result<T, UnderAttackError>,
    ) -> Result<T, UnderAttackError> {
        let mut guard = self.entries.lock().expect("under attack lock");
        let mut entries = guard.clone();
        let outcome = change(&mut entries)?;
        entries.retain(|entry| entry.is_live(now));
        // What is stored passed this check when it was loaded or edited.
        if entries != *guard {
            check_entries(&entries).map_err(UnderAttackError::Refused)?;
            if !self.path.as_os_str().is_empty() {
                let mut bytes = serde_json::to_vec_pretty(&StateFileRef { entries: &entries })
                    .unwrap_or_default();
                bytes.push(b'\n');
                atomic_write_private(&self.path, &bytes).map_err(|source| {
                    UnderAttackError::Write {
                        path: self.path.clone(),
                        source,
                    }
                })?;
            }
            *guard = entries;
        }
        Ok(outcome)
    }
}

/// Both files as one search: local entries before shared ones, live entries only.
struct Lookup<'a> {
    shared: &'a [Entry],
    local: &'a [Entry],
    now: u64,
    all_domains: Option<&'a Entry>,
}

impl<'a> Lookup<'a> {
    fn new(shared: &'a [Entry], local: &'a [Entry], now: u64) -> Self {
        let mut lookup = Self {
            shared,
            local,
            now,
            all_domains: None,
        };
        lookup.all_domains = lookup
            .live()
            .find(|entry| entry.source == Source::Manual && entry.domain == ALL_DOMAINS);
        lookup
    }

    fn live(&self) -> impl Iterator<Item = &'a Entry> + use<'a> {
        let now = self.now;
        self.local
            .iter()
            .chain(self.shared)
            .filter(move |entry| entry.is_live(now))
    }

    fn resolve(&self, domain: &str) -> (Option<Activation>, Option<AutoHold>) {
        // Stored names are matched against the lowercased domain, as written by `set_manual` and
        // `observe`; a pushed entry in another case matches nothing.
        let named = |entry: &Entry| {
            entry.domain.len() == domain.len()
                && entry
                    .domain
                    .bytes()
                    .zip(domain.bytes())
                    .all(|(stored, asked)| stored == asked.to_ascii_lowercase())
        };
        let manual = self
            .live()
            .find(|entry| entry.source == Source::Manual && named(entry))
            .or(self.all_domains);
        let activation = |entry: &Entry| Activation {
            source: entry.source,
            since: entry.since,
            until: entry.until,
            incident: entry.incident.clone(),
            all_domains: entry.domain == ALL_DOMAINS,
        };
        match manual {
            Some(entry) if entry.mode == Mode::On => (Some(activation(entry)), None),
            Some(entry) => (None, Some(AutoHold { until: entry.until })),
            None => (
                self.live()
                    .filter(|entry| entry.source == Source::Auto && named(entry))
                    .min_by_key(|entry| entry.since)
                    .map(activation),
                None,
            ),
        }
    }
}

fn read_entries(path: &Path) -> Result<Vec<Entry>, UnderAttackError> {
    match std::fs::read(path) {
        Ok(bytes) => parse_entries(&bytes).map_err(|message| UnderAttackError::Invalid {
            path: path.to_path_buf(),
            message,
        }),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(UnderAttackError::Read {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// The request path's configuration while some domain is under attack.
struct Derived {
    base: Arc<DitchConfig>,
    generation: u64,
    config: Arc<DitchConfig>,
}

impl Inner {
    fn bump(&self) {
        self.generation.send_modify(|generation| {
            *generation += 1;
            self.current_generation
                .store(*generation, Ordering::Release);
        });
    }
}

struct Inner {
    shared: Store,
    local: Store,
    /// Configured domains that are under attack now. Empty when none is, which keeps the request
    /// path at one pointer load.
    active: ArcSwap<HashMap<String, Activation>>,
    derived: ArcSwapOption<Derived>,
    building: Mutex<()>,
    /// One refresh at a time, so a slower one cannot store an older map over a newer one.
    refreshing: Mutex<()>,
    generation: watch::Sender<u64>,
    /// `generation` for the request path, which a watch would read under a lock.
    current_generation: AtomicU64,
    l3_incident: AtomicBool,
    posture: ArcSwap<Posture>,
}

/// How far `defense.escalation` lets this node go right now. While it does not enforce, automatic
/// Under Attack mode reacts to every incident at once, as it did before there were steps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Posture {
    pub enforcing: bool,
    pub node: Step,
    /// Domains above [`Step::Observe`], as configured.
    pub domains: HashMap<String, Step>,
}

/// Runtime state, not configuration: it lives in `state/under_attack.json`, which the panel owns
/// and pushes like the ban list, and in `state/under_attack-local.json` for this node's own
/// automatic activations. Both survive restarts.
#[derive(Clone)]
pub struct UnderAttack {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for UnderAttack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnderAttack")
            .field("active", &self.inner.active.load().len())
            .finish_non_exhaustive()
    }
}

impl Default for UnderAttack {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl UnderAttack {
    /// A broken file is an error: starting without it would quietly drop a mode an operator set.
    pub fn load(shared: PathBuf, local: PathBuf) -> Result<Self, UnderAttackError> {
        Ok(Self::with_stores(Store::load(shared)?, Store::load(local)?))
    }

    #[must_use]
    pub fn in_memory() -> Self {
        let empty = || Store {
            path: PathBuf::new(),
            entries: Mutex::new(Vec::new()),
        };
        Self::with_stores(empty(), empty())
    }

    fn with_stores(shared: Store, local: Store) -> Self {
        Self {
            inner: Arc::new(Inner {
                shared,
                local,
                active: ArcSwap::from_pointee(HashMap::new()),
                derived: ArcSwapOption::empty(),
                building: Mutex::new(()),
                refreshing: Mutex::new(()),
                generation: watch::channel(0).0,
                current_generation: AtomicU64::new(0),
                l3_incident: AtomicBool::new(false),
                posture: ArcSwap::default(),
            }),
        }
    }

    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.generation.subscribe()
    }

    /// Rereads the shared file after a push, keeping the current entries if it fails. Blocking.
    pub fn reload_shared(&self) -> Result<(), UnderAttackError> {
        let path = &self.inner.shared.path;
        if path.as_os_str().is_empty() {
            return Ok(());
        }
        let entries = read_entries(path)?;
        *self.inner.shared.entries.lock().expect("under attack lock") = entries;
        Ok(())
    }

    #[must_use]
    pub fn entries(&self, scope: Scope) -> Vec<Entry> {
        self.store(scope).snapshot()
    }

    fn store(&self, scope: Scope) -> &Store {
        match scope {
            Scope::Shared => &self.inner.shared,
            Scope::Local => &self.inner.local,
        }
    }

    /// Sets or clears the manual mode of one domain, or of every domain with [`ALL_DOMAINS`].
    /// Blocking.
    pub fn set_manual(
        &self,
        scope: Scope,
        domain: &str,
        switch: Switch,
        for_secs: Option<u64>,
        by: Option<String>,
        now: u64,
    ) -> Result<(), UnderAttackError> {
        let domain = domain.trim().to_ascii_lowercase();
        if domain.is_empty() {
            return Err(UnderAttackError::Refused("no domain named".to_string()));
        }
        self.store(scope).edit(now, |entries| {
            entries.retain(|entry| !(entry.domain == domain && entry.source == Source::Manual));
            let mode = match switch {
                Switch::On => Mode::On,
                Switch::Off => Mode::Off,
                Switch::Auto => return Ok(()),
            };
            entries.push(Entry {
                domain: domain.clone(),
                mode,
                source: Source::Manual,
                since: now,
                until: for_secs.map(|secs| now.saturating_add(secs)),
                incident: None,
                by: by.map(|by| by.chars().take(MAX_NOTE_CHARS).collect()),
            });
            Ok(())
        })
    }

    /// Opens, holds and closes automatic activations from the incidents open now, with the
    /// hysteresis of each domain's settings. `wants` picks the domains this caller decides for:
    /// every node for its own incidents, the panel for `cluster_wide` ones. Blocking.
    pub fn observe(
        &self,
        scope: Scope,
        config: &DitchConfig,
        incidents: &[OpenIncident],
        now: u64,
        wants: impl Fn(&UnderAttackConfig) -> bool,
    ) -> Result<(), UnderAttackError> {
        let l3 = incidents.iter().find(|incident| incident.domain.is_none());
        let mut by_domain: HashMap<&str, &OpenIncident, RandomState> = HashMap::default();
        for incident in incidents {
            if let Some(domain) = incident.domain.as_deref() {
                by_domain.entry(domain).or_insert(incident);
            }
        }
        let mut suppressed: HashSet<String, RandomState> = HashSet::default();
        for store in [&self.inner.shared, &self.inner.local] {
            let stored = store.entries.lock().expect("under attack lock");
            suppressed.extend(
                stored
                    .iter()
                    .filter(|entry| entry.source == Source::Manual && entry.is_live(now))
                    .map(|entry| entry.domain.clone()),
            );
        }

        self.store(scope).edit(now, |entries| {
            let mut configured: HashSet<String, RandomState> =
                HashSet::with_capacity_and_hasher(config.domains.len(), RandomState::default());
            for domain in &config.domains {
                let name = domain.domain.to_ascii_lowercase();
                let settings = settings_for(config, domain);
                if settings.auto && wants(&settings) {
                    let trigger = by_domain
                        .get(domain.domain.as_str())
                        .copied()
                        .or(l3.filter(|_| settings.auto_on_l3));
                    let existing = entries
                        .iter_mut()
                        .find(|entry| entry.domain == name && entry.source == Source::Auto);

                    match (trigger, existing) {
                        (Some(incident), Some(entry)) => {
                            entry.until = None;
                            entry.incident = Some(incident.id.clone());
                        }
                        (Some(incident), None) => {
                            let held_back =
                                suppressed.contains(&name) || suppressed.contains(ALL_DOMAINS);
                            if !held_back {
                                entries.push(Entry {
                                    domain: name.clone(),
                                    mode: Mode::On,
                                    source: Source::Auto,
                                    since: now,
                                    until: None,
                                    incident: Some(incident.id.clone()),
                                    by: None,
                                });
                            }
                        }
                        (None, Some(entry)) if entry.until.is_none() => {
                            entry.until = Some(
                                entry
                                    .since
                                    .saturating_add(settings.min_active_secs)
                                    .max(now.saturating_add(settings.auto_off_after_secs)),
                            );
                        }
                        (None, _) => {}
                    }
                }
                configured.insert(name);
            }
            entries
                .retain(|entry| entry.source != Source::Auto || configured.contains(&entry.domain));
            Ok(())
        })
    }

    /// The mode for one configured domain: its own manual entry, then the `*` switch, then an
    /// automatic activation from either file.
    #[must_use]
    pub fn resolve(&self, domain: &str, now: u64) -> (Option<Activation>, Option<AutoHold>) {
        self.with_lookup(now, |lookup| lookup.resolve(domain))
    }

    /// Locks `shared` before `local`, the one order used everywhere both are held.
    fn with_lookup<T>(&self, now: u64, read: impl FnOnce(&Lookup<'_>) -> T) -> T {
        let shared = self.inner.shared.entries.lock().expect("under attack lock");
        let local = self.inner.local.entries.lock().expect("under attack lock");
        read(&Lookup::new(&shared, &local, now))
    }

    #[must_use]
    pub fn status(&self, config: &DitchConfig, now: u64) -> Vec<DomainStatus> {
        self.with_lookup(now, |lookup| {
            config
                .domains
                .iter()
                .map(|domain| {
                    let (active, auto_suppressed) = lookup.resolve(&domain.domain);
                    DomainStatus {
                        domain: domain.domain.clone(),
                        active,
                        auto_suppressed,
                        auto: settings_for(config, domain).auto,
                    }
                })
                .collect()
        })
    }

    /// Recomputes which domains are under attack, for the request path and the XDP controllers.
    /// Returns what turned on or off since the last call.
    pub fn refresh(&self, config: &DitchConfig, now: u64) -> Vec<Transition> {
        let _refreshing = self
            .inner
            .refreshing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active: HashMap<String, Activation> = self.with_lookup(now, |lookup| {
            config
                .domains
                .iter()
                .filter_map(|domain| {
                    let (activation, _) = lookup.resolve(&domain.domain);
                    Some((domain.domain.clone(), activation?))
                })
                .collect()
        });
        let previous = self.inner.active.load_full();
        if *previous == active {
            return Vec::new();
        }

        let mut transitions = Vec::new();
        for (domain, activation) in &active {
            if !previous.contains_key(domain) {
                info!(%domain, source = activation.source.as_str(), incident = ?activation.incident, "Under Attack mode on");
                transitions.push(Transition {
                    domain: domain.clone(),
                    on: true,
                    source: activation.source,
                    incident: activation.incident.clone(),
                });
            }
        }
        for (domain, activation) in previous.iter() {
            if !active.contains_key(domain) {
                info!(%domain, "Under Attack mode off");
                transitions.push(Transition {
                    domain: domain.clone(),
                    on: false,
                    source: activation.source,
                    incident: activation.incident.clone(),
                });
            }
        }
        self.inner.active.store(Arc::new(active));
        self.inner.bump();
        transitions
    }

    #[must_use]
    pub fn active(&self) -> Arc<HashMap<String, Activation>> {
        self.inner.active.load_full()
    }

    /// Whether any domain on this node is under attack or the node has an open L3 incident, either
    /// of which tightens L3.
    #[must_use]
    pub fn node_active(&self) -> bool {
        self.inner.l3_incident.load(Ordering::Relaxed) || !self.inner.active.load().is_empty()
    }

    /// Wakes the XDP controllers when it changes.
    pub fn set_l3_incident(&self, open: bool) {
        if self.inner.l3_incident.swap(open, Ordering::Relaxed) != open {
            info!(open, "L3 incident changes the XDP limits");
            self.inner.bump();
        }
    }

    /// Wakes the XDP controllers when it changes.
    pub fn set_posture(&self, posture: Posture) {
        if **self.inner.posture.load() != posture {
            self.inner.posture.store(Arc::new(posture));
            self.inner.bump();
        }
    }

    /// Whether an incident of this domain, or of the node, may turn the mode on by itself yet.
    #[must_use]
    pub fn allows_auto(&self, domain: Option<&str>) -> bool {
        let posture = self.inner.posture.load();
        let step = domain.map_or(posture.node, |domain| {
            posture.domains.get(domain).copied().unwrap_or_default()
        });
        !posture.enforcing || step >= Step::Challenge
    }

    /// The node's own step, or what stands for it: a domain under attack tightens L3 as well.
    fn node_reached(&self, step: Step) -> bool {
        let posture = self.inner.posture.load();
        if posture.enforcing {
            posture.node >= step || !self.inner.active.load().is_empty()
        } else {
            self.node_active()
        }
    }

    /// Whether the XDP limits of `xdp.under_attack` apply.
    #[must_use]
    pub fn tightens_limits(&self) -> bool {
        self.node_reached(Step::Limit)
    }

    /// Whether every new connection has to prove its address.
    #[must_use]
    pub fn proves_connections(&self) -> bool {
        self.node_reached(Step::Challenge)
    }

    /// Whether XDP should ban floods sooner than usual.
    #[must_use]
    pub fn bans_sooner(&self) -> bool {
        let posture = self.inner.posture.load();
        posture.enforcing && posture.node >= Step::Ban
    }

    /// Changes whenever what [`Self::derive`] makes of the same configuration may change.
    pub(crate) fn generation(&self) -> u64 {
        self.inner.current_generation.load(Ordering::Acquire)
    }

    /// The configuration requests see: `base` itself while no domain is under attack, otherwise a
    /// copy with each such domain tightened, built once per change.
    #[must_use]
    pub fn derive(&self, base: &Arc<DitchConfig>) -> Arc<DitchConfig> {
        // Read before `active`, which is stored before the bump, so a build is never older than its tag.
        let generation = self.inner.current_generation.load(Ordering::Acquire);
        let active = self.inner.active.load();
        let posture = self.inner.posture.load();
        let steps = if posture.enforcing {
            &posture.domains
        } else {
            &HashMap::new()
        };
        if active.is_empty() && steps.is_empty() {
            return Arc::clone(base);
        }
        let fresh = |derived: &Derived| {
            Arc::ptr_eq(&derived.base, base) && derived.generation == generation
        };
        if let Some(derived) = &*self.inner.derived.load()
            && fresh(derived)
        {
            return Arc::clone(&derived.config);
        }

        // A panic while deriving leaves nothing half-published, so a poisoned lock is still usable.
        let _building = self
            .inner
            .building
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(derived) = &*self.inner.derived.load()
            && fresh(derived)
        {
            return Arc::clone(&derived.config);
        }
        let mut config = (**base).clone();
        let global = config.under_attack.clone();
        for domain in &mut config.domains {
            let step = steps.get(&domain.domain).copied().unwrap_or_default();
            if let Some(activation) = active.get(&domain.domain) {
                tighten(domain, &global, activation);
            } else if step >= Step::Limit {
                limit(domain, &global);
            }
            if step >= Step::Ban {
                ban_sooner(domain, &global);
            }
        }
        let config = Arc::new(config);
        self.inner.derived.store(Some(Arc::new(Derived {
            base: Arc::clone(base),
            generation,
            config: Arc::clone(&config),
        })));
        config
    }
}

#[must_use]
pub fn settings_for(config: &DitchConfig, domain: &DomainConfig) -> UnderAttackConfig {
    domain.waf.under_attack.resolve(&config.under_attack)
}

/// Lowers the rate limits alone, which no visitor within them notices.
fn limit(domain: &mut DomainConfig, global: &UnderAttackConfig) {
    let factor = domain.waf.under_attack.resolve(global).rate_limit_factor;
    let rate = &mut domain.waf.rate_limit;
    rate.soft_limit_requests = factor.scale(rate.soft_limit_requests);
    rate.hard_limit_requests = factor.scale(rate.hard_limit_requests);
    for rule in &mut rate.path_rules {
        rule.soft_limit_requests = factor.scale(rule.soft_limit_requests);
        rule.hard_limit_requests = factor.scale(rule.hard_limit_requests);
    }
}

/// Brings the limit that bans down again, but never below the one that only slows a client, and
/// takes fewer unsolved challenges for an answer.
fn ban_sooner(domain: &mut DomainConfig, global: &UnderAttackConfig) {
    let settings = domain.waf.under_attack.resolve(global);
    let factor = settings.rate_limit_factor;
    let rate = &mut domain.waf.rate_limit;
    rate.hard_limit_requests = factor
        .scale(rate.hard_limit_requests)
        .max(rate.soft_limit_requests.min(rate.hard_limit_requests));
    for rule in &mut rate.path_rules {
        rule.hard_limit_requests = factor
            .scale(rule.hard_limit_requests)
            .max(rule.soft_limit_requests.min(rule.hard_limit_requests));
    }
    domain.waf.under_attack.unsolved_challenges = Some(settings.unsolved_challenges.div_ceil(2));
}

/// The configuration as it would be with the mode on for one domain, for the rule test.
pub(crate) fn as_if_on(base: &DitchConfig, domain: usize, now: u64) -> DitchConfig {
    let mut config = base.clone();
    let global = config.under_attack.clone();
    if let Some(domain) = config.domains.get_mut(domain) {
        let activation = Activation {
            source: Source::Manual,
            since: now,
            until: None,
            incident: None,
            all_domains: false,
        };
        tighten(domain, &global, &activation);
    }
    config
}

fn tighten(domain: &mut DomainConfig, global: &UnderAttackConfig, activation: &Activation) {
    let settings = domain.waf.under_attack.resolve(global);
    let challenge = &mut domain.challenge;
    if settings.challenge == ChallengeType::JsPow || challenge.pow_first_tier {
        challenge.pow_difficulty_zeros = challenge
            .pow_difficulty_zeros
            .saturating_add(settings.pow_extra_zeros)
            .min(MAX_POW_ZEROS);
    }
    if settings.clearance_ttl_secs > 0 {
        challenge.clearance_cookie_ttl_secs = settings.clearance_ttl_secs;
    }

    limit(domain, global);
    domain.optimization.cache.serve_stale = domain
        .optimization
        .cache
        .serve_stale
        .widened(crate::config::ServeStale::UNDER_ATTACK);
    if settings.cache_anonymous_html_secs > 0 {
        domain.optimization.cache.under_attack = Some(crate::config::UnderAttackCaching {
            anonymous_html_secs: settings.cache_anonymous_html_secs,
        });
    }

    domain.waf.active_under_attack = Some(ActiveUnderAttack {
        since: activation.since,
        manual: activation.source == Source::Manual,
        challenge: settings.challenge,
    });
}

#[cfg(test)]
mod tests;
