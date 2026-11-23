use crate::cluster::files::atomic_write_private;
use crate::config::{
    ActiveUnderAttack, ChallengeType, DitchConfig, DomainConfig, UnderAttackConfig,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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
        check_entries(&entries).map_err(UnderAttackError::Refused)?;
        if entries != *guard {
            if !self.path.as_os_str().is_empty() {
                let mut bytes = serde_json::to_vec_pretty(&StateFile {
                    entries: entries.clone(),
                })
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
        let suppressed: Vec<Entry> = self
            .inner
            .shared
            .snapshot()
            .into_iter()
            .chain(self.inner.local.snapshot())
            .filter(|entry| entry.source == Source::Manual && entry.is_live(now))
            .collect();

        self.store(scope).edit(now, |entries| {
            for domain in &config.domains {
                let settings = settings_for(config, domain);
                if !settings.auto || !wants(&settings) {
                    continue;
                }
                let name = domain.domain.to_ascii_lowercase();
                let trigger = incidents
                    .iter()
                    .find(|incident| incident.domain.as_deref() == Some(domain.domain.as_str()))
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
                        let held_back = suppressed
                            .iter()
                            .any(|entry| entry.domain == name || entry.domain == ALL_DOMAINS);
                        if !held_back {
                            entries.push(Entry {
                                domain: name,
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
            let configured: Vec<String> = config
                .domains
                .iter()
                .map(|domain| domain.domain.to_ascii_lowercase())
                .collect();
            entries
                .retain(|entry| entry.source != Source::Auto || configured.contains(&entry.domain));
            Ok(())
        })
    }

    /// The mode for one configured domain: its own manual entry, then the `*` switch, then an
    /// automatic activation from either file.
    #[must_use]
    pub fn resolve(&self, domain: &str, now: u64) -> (Option<Activation>, Option<AutoHold>) {
        let name = domain.to_ascii_lowercase();
        let shared = self.inner.shared.entries.lock().expect("under attack lock");
        let local = self.inner.local.entries.lock().expect("under attack lock");
        let live = || {
            local
                .iter()
                .chain(shared.iter())
                .filter(|entry| entry.is_live(now))
        };
        let manual = live()
            .find(|entry| entry.source == Source::Manual && entry.domain == name)
            .or_else(|| {
                live().find(|entry| entry.source == Source::Manual && entry.domain == ALL_DOMAINS)
            });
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
                live()
                    .filter(|entry| entry.source == Source::Auto && entry.domain == name)
                    .min_by_key(|entry| entry.since)
                    .map(activation),
                None,
            ),
        }
    }

    #[must_use]
    pub fn status(&self, config: &DitchConfig, now: u64) -> Vec<DomainStatus> {
        config
            .domains
            .iter()
            .map(|domain| {
                let (active, auto_suppressed) = self.resolve(&domain.domain, now);
                DomainStatus {
                    domain: domain.domain.clone(),
                    active,
                    auto_suppressed,
                    auto: settings_for(config, domain).auto,
                }
            })
            .collect()
    }

    /// Recomputes which domains are under attack, for the request path and the XDP controllers.
    /// Returns what turned on or off since the last call.
    pub fn refresh(&self, config: &DitchConfig, now: u64) -> Vec<Transition> {
        let _refreshing = self
            .inner
            .refreshing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut active = HashMap::new();
        for domain in &config.domains {
            if let (Some(activation), _) = self.resolve(&domain.domain, now) {
                active.insert(domain.domain.clone(), activation);
            }
        }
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

    /// The configuration requests see: `base` itself while no domain is under attack, otherwise a
    /// copy with each such domain tightened, built once per change.
    #[must_use]
    pub fn derive(&self, base: &Arc<DitchConfig>) -> Arc<DitchConfig> {
        // Read before `active`, which is stored before the bump, so a build is never older than its tag.
        let generation = self.inner.current_generation.load(Ordering::Acquire);
        let active = self.inner.active.load();
        if active.is_empty() {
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
            if let Some(activation) = active.get(&domain.domain) {
                tighten(domain, &global, activation);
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

    let factor = settings.rate_limit_factor;
    let rate = &mut domain.waf.rate_limit;
    rate.soft_limit_requests = factor.scale(rate.soft_limit_requests);
    rate.hard_limit_requests = factor.scale(rate.hard_limit_requests);
    for rule in &mut rate.path_rules {
        rule.soft_limit_requests = factor.scale(rule.soft_limit_requests);
        rule.hard_limit_requests = factor.scale(rule.hard_limit_requests);
    }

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
