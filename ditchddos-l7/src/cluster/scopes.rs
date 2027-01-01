//! Which parts of the configuration one edge pushes to another, and how a receiving edge merges
//! them into its own: by domain name, keeping its own domains, its local paths and every scope it
//! does not accept.

use super::files::FileKind;
use super::wire::sha256_hex;
use crate::config::{DitchConfig, PathSegment, SyncScope, parse_local_path};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{OnceLock, RwLock};

/// The parts of one scope: top-level paths, paths inside each domain, and synced file kinds.
struct ScopeParts {
    global: &'static [&'static str],
    domain: &'static [&'static str],
    files: &'static [FileKind],
}

/// Settings that came after v0.0.5 to scopes it already had. Absent at their default, they are
/// left out of a fingerprint as well: a node that has just been updated would otherwise take the
/// difference to its saved marks for an edit of its own and hold every push back, and one still on
/// v0.0.5 would never agree with its source. Every later addition to `global` belongs here too.
const ADDED_LATER: &[&str] = &[
    "adaptive",
    "pentest_guard",
    "repeat_bans",
    "defense.carpet",
    "defense.escalation",
    "defense.shared_bans",
];

const fn parts(scope: SyncScope) -> ScopeParts {
    match scope {
        SyncScope::Domains => ScopeParts {
            global: &[
                "server_secret_key",
                "page_language",
                "global_cache_max_bytes",
            ],
            domain: &[],
            files: &[FileKind::Template],
        },
        SyncScope::DomainBackends => ScopeParts {
            global: &[],
            domain: &[
                "mode.backend_url",
                "mode.backends",
                "mode.balancing",
                "mode.max_fails",
                "mode.fail_cooldown_secs",
                "mode.health_path",
                "mode.health_interval_secs",
                "mode.verify_tls",
                "mode.ca_path",
                "mode.sni",
                "mode.root_dir",
                "uptime_monitor",
            ],
            files: &[],
        },
        SyncScope::Waf => ScopeParts {
            global: &[
                "scan_protection",
                "adaptive",
                "pentest_guard",
                "repeat_bans",
                "ja4_tool_fingerprints",
                "agents",
                "ipv6",
            ],
            domain: &["waf"],
            files: &[FileKind::Agents],
        },
        SyncScope::UnderAttack => ScopeParts {
            global: &["under_attack", "defense.carpet", "defense.escalation"],
            domain: &["waf.under_attack"],
            files: &[],
        },
        SyncScope::Certificates => ScopeParts {
            global: &["acme"],
            domain: &["tls"],
            files: &[FileKind::Certificate, FileKind::AcmeCertificate],
        },
        SyncScope::SetsCustom => ScopeParts {
            global: &[],
            domain: &[],
            files: &[
                FileKind::Malicious,
                FileKind::Proxies,
                FileKind::Uptime,
                FileKind::Bots,
            ],
        },
        SyncScope::SetsFeeds => ScopeParts {
            global: &["feeds.fetch_on", "feeds.sources"],
            domain: &[],
            files: &[],
        },
        SyncScope::SetsGeoAsn => ScopeParts {
            global: &["feeds.countries", "feeds.asns"],
            domain: &[],
            files: &[FileKind::Geoip, FileKind::Asn],
        },
        SyncScope::Bans => ScopeParts {
            global: &["threats", "defense.shared_bans"],
            domain: &[],
            files: &[FileKind::Bans],
        },
        SyncScope::Alerts => ScopeParts {
            global: &["notifications", "reports", "event_export"],
            domain: &[],
            files: &[],
        },
        SyncScope::Xdp => ScopeParts {
            global: &["xdp"],
            domain: &[],
            files: &[],
        },
        SyncScope::Telemetry => ScopeParts {
            global: &["telemetry"],
            domain: &[],
            files: &[],
        },
    }
}

/// Always this node's, whichever scopes it accepts: the Under Attack switch of a domain is state.
const DOMAIN_ALWAYS_LOCAL: &[&str] = &["waf.active_under_attack"];

/// The file kinds the scopes carry. `UnderAttack`, the current switches, is in none of them.
#[must_use]
pub fn file_kinds(scopes: &BTreeSet<SyncScope>) -> BTreeSet<FileKind> {
    scopes
        .iter()
        .flat_map(|scope| parts(*scope).files.iter().copied())
        .collect()
}

fn get<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(value, |node, key| node.get(key))
}

/// Writes `new` at `path`, or removes the key when `new` is `None`, so that serde defaults apply.
fn set(value: &mut Value, path: &str, new: Option<&Value>) {
    let mut keys: Vec<&str> = path.split('.').collect();
    let Some(last) = keys.pop() else {
        return;
    };
    let mut node = value;
    for key in keys {
        if !node.get(key).is_some_and(Value::is_object) {
            if new.is_none() {
                return;
            }
            let Some(object) = node.as_object_mut() else {
                return;
            };
            object.insert(key.to_string(), Value::Object(Map::new()));
        }
        node = node.get_mut(key).expect("present");
    }
    let Some(object) = node.as_object_mut() else {
        return;
    };
    match new {
        Some(new) => {
            object.insert(last.to_string(), new.clone());
        }
        None => {
            object.remove(last);
        }
    }
}

fn domain_name(domain: &Value) -> String {
    domain
        .get("domain")
        .and_then(Value::as_str)
        .map(|name| crate::config::normalize_domain(name).into_owned())
        .unwrap_or_default()
}

fn domains(config: &Value) -> Vec<&Value> {
    config
        .get("domains")
        .and_then(Value::as_array)
        .map(|list| list.iter().collect())
        .unwrap_or_default()
}

/// The paths every domain-level scope other than `Domains` claims, most specific last.
fn claimed_domain_paths() -> impl Iterator<Item = (SyncScope, &'static str)> {
    SyncScope::ALL
        .into_iter()
        .flat_map(|scope| parts(scope).domain.iter().map(move |path| (scope, *path)))
}

/// The value of `scope` in `config`, with domains by name, for comparing two nodes.
#[must_use]
pub fn projection(config: &Value, scope: SyncScope) -> Value {
    let scope_parts = parts(scope);
    let mut out = Map::new();
    for path in scope_parts.global {
        let value = get(config, path);
        if value.is_none() && ADDED_LATER.contains(path) {
            continue;
        }
        out.insert((*path).to_string(), value.cloned().unwrap_or(Value::Null));
    }
    let mut by_domain = Map::new();
    for domain in domains(config) {
        let entry = if scope == SyncScope::Domains {
            let mut rest = domain.clone();
            for (_, path) in claimed_domain_paths() {
                set(&mut rest, path, None);
            }
            for path in DOMAIN_ALWAYS_LOCAL {
                set(&mut rest, path, None);
            }
            rest
        } else if scope_parts.domain.is_empty() {
            continue;
        } else {
            let mut picked = Map::new();
            for path in scope_parts.domain {
                picked.insert(
                    (*path).to_string(),
                    get(domain, path).cloned().unwrap_or(Value::Null),
                );
            }
            if scope == SyncScope::Waf {
                for path in ["under_attack", "active_under_attack"] {
                    if let Some(Value::Object(waf)) = picked.get_mut("waf") {
                        waf.remove(path);
                    }
                }
            }
            Value::Object(picked)
        };
        by_domain.insert(domain_name(domain), entry);
    }
    if scope == SyncScope::Domains || !scope_parts.domain.is_empty() {
        out.insert("domains".to_string(), Value::Object(by_domain));
    }
    Value::Object(out)
}

/// Equal on two nodes whose `scope` holds the same. Goes through [`Value`] for sorted keys.
#[must_use]
pub fn fingerprint(config: &Value, scope: SyncScope) -> String {
    sha256_hex(&serde_json::to_vec(&projection(config, scope)).unwrap_or_default())
}

#[must_use]
pub fn fingerprints(
    config: &DitchConfig,
    scopes: &BTreeSet<SyncScope>,
) -> BTreeMap<SyncScope, String> {
    let value = masked(config, &[]);
    scopes
        .iter()
        .map(|scope| (*scope, fingerprint(&value, *scope)))
        .collect()
}

/// Domain-level scopes that single domains take in place of the node's, by domain name.
pub type DomainScopes = BTreeMap<String, BTreeSet<SyncScope>>;

/// `a.example:waf,certificates;b.example:domains`, for the `domain_scopes` query parameter.
#[must_use]
pub fn encode_domain_scopes(overrides: &DomainScopes) -> String {
    overrides
        .iter()
        .map(|(domain, scopes)| format!("{domain}:{}", join_scopes(scopes)))
        .collect::<Vec<_>>()
        .join(";")
}

/// Reads [`encode_domain_scopes`], dropping what is not a domain-level scope.
#[must_use]
pub fn parse_domain_scopes(raw: &str) -> DomainScopes {
    raw.split(';')
        .filter_map(|entry| {
            let (domain, scopes) = entry.split_once(':')?;
            let domain = crate::config::normalize_domain(domain.trim()).into_owned();
            if domain.is_empty() {
                return None;
            }
            let scopes = parse_scopes(scopes)
                .into_iter()
                .filter(|scope| scope.is_domain_level())
                .collect();
            Some((domain, scopes))
        })
        .collect()
}

/// `overrides` with only the scopes in `taking`.
fn only(overrides: &DomainScopes, taking: &BTreeSet<SyncScope>) -> DomainScopes {
    overrides
        .iter()
        .map(|(domain, own)| (domain.clone(), own.intersection(taking).copied().collect()))
        .collect()
}

/// The scopes that single domains take and the node as a whole, with `offered`, does not.
#[must_use]
pub fn override_only(
    overrides: &DomainScopes,
    offered: &BTreeSet<SyncScope>,
) -> BTreeSet<SyncScope> {
    overrides
        .values()
        .flatten()
        .copied()
        .filter(|scope| !offered.contains(scope))
        .collect()
}

/// `config` reduced to what a push of the `offered` scopes and the domains' own ones may carry;
/// everything else is at its default, and the server secret is a random one unless `domains` is
/// offered, because receivers refuse a weak secret whatever they take. A domain goes whole when
/// the node or the domain itself gets `domains`: it arrives whole on a node that lacks it, which
/// only the receiver knows. The Under Attack settings of a domain go with its `waf`, since
/// receivers up to v0.0.5 write that block whole.
///
/// # Errors
/// The reduced configuration does not deserialize.
pub(super) fn offered_config(
    config: &DitchConfig,
    offered: &BTreeSet<SyncScope>,
    overrides: &DomainScopes,
) -> Result<DitchConfig, serde_json::Error> {
    let full = serde_json::to_value(config)?;
    let mut out = serde_json::to_value(DitchConfig {
        server_secret_key: crate::panel::auth::random_hex(32).ok_or_else(|| {
            serde_json::Error::io(std::io::Error::other("no randomness available"))
        })?,
        ..DitchConfig::default()
    })?;
    for path in offered.iter().flat_map(|scope| parts(*scope).global) {
        set(&mut out, path, get(&full, path));
    }
    let list = domains(&full)
        .into_iter()
        .filter_map(|domain| {
            let own = overrides.get(&domain_name(domain)).unwrap_or(offered);
            if offered.contains(&SyncScope::Domains) || own.contains(&SyncScope::Domains) {
                return Some(domain.clone());
            }
            if !own.iter().any(|scope| scope.is_domain_level()) {
                return None;
            }
            let mut kept = narrow(domain, own);
            let kind = if own.contains(&SyncScope::DomainBackends) {
                get(domain, "mode.type").cloned()
            } else {
                None
            };
            let kind = kind.unwrap_or_else(|| Value::String("proxy".to_string()));
            set(&mut kept, "mode.type", Some(&kind));
            Some(kept)
        })
        .collect();
    set(&mut out, "domains", Some(&Value::Array(list)));
    serde_json::from_value(out)
}

/// [`fingerprints`] that also changes with the domains' own scopes, so that changing only those
/// still pushes. Without any it equals [`fingerprints`], as a node from before them computes.
#[must_use]
pub fn fingerprints_with(
    config: &DitchConfig,
    scopes: &BTreeSet<SyncScope>,
    overrides: &DomainScopes,
) -> BTreeMap<SyncScope, String> {
    let plain = fingerprints(config, scopes);
    if overrides.is_empty() {
        return plain;
    }
    let spec = encode_domain_scopes(overrides);
    plain
        .into_iter()
        .map(|(scope, print)| (scope, sha256_hex(format!("{print}|{spec}").as_bytes())))
        .collect()
}

/// The config as JSON with every local path cleared, so that what this node keeps for itself
/// never reads as a difference from the source.
#[must_use]
pub fn masked(config: &DitchConfig, local_paths: &[String]) -> Value {
    let mut value = serde_json::to_value(config).unwrap_or(Value::Null);
    for raw in local_paths {
        if let Ok(path) = parse_local_path(raw) {
            for concrete in expand(&value, &path) {
                clear(&mut value, &concrete);
            }
        }
    }
    value
}

/// A local path resolved against one config: keys, list indexes and domain names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Key(String),
    Domain(String),
}

fn expand(value: &Value, path: &[PathSegment]) -> Vec<Vec<Step>> {
    let Some((first, rest)) = path.split_first() else {
        return vec![Vec::new()];
    };
    let mut out = Vec::new();
    let mut follow = |step: Step, child: &Value| {
        for mut tail in expand(child, rest) {
            tail.insert(0, step.clone());
            out.push(tail);
        }
    };
    match (first, value) {
        (PathSegment::Key(key), Value::Object(object)) => {
            if let Some(child) = object.get(key) {
                follow(Step::Key(key.clone()), child);
            }
        }
        (PathSegment::Any, Value::Object(object)) => {
            for (key, child) in object {
                follow(Step::Key(key.clone()), child);
            }
        }
        (PathSegment::Any, Value::Array(list)) => {
            for child in list {
                follow(Step::Domain(domain_name(child)), child);
            }
        }
        (PathSegment::Name(name), Value::Array(list)) => {
            let wanted = crate::config::normalize_domain(name).into_owned();
            if let Some(child) = list.iter().find(|child| domain_name(child) == wanted) {
                follow(Step::Domain(wanted), child);
            }
        }
        _ => {}
    }
    out
}

fn walk<'a>(value: &'a Value, steps: &[Step]) -> Option<&'a Value> {
    steps.iter().try_fold(value, |node, step| match step {
        Step::Key(key) => node.get(key),
        Step::Domain(name) => node
            .as_array()?
            .iter()
            .find(|child| domain_name(child) == *name),
    })
}

fn walk_mut<'a>(value: &'a mut Value, steps: &[Step]) -> Option<&'a mut Value> {
    let mut node = value;
    for step in steps {
        node = match step {
            Step::Key(key) => node.get_mut(key)?,
            Step::Domain(name) => node
                .as_array_mut()?
                .iter_mut()
                .find(|child| domain_name(child) == *name)?,
        };
    }
    Some(node)
}

fn clear(value: &mut Value, steps: &[Step]) {
    if let Some(node) = walk_mut(value, steps) {
        *node = Value::Null;
    }
}

/// Copies the value at `steps` in `from` into `into`, where both have the parent.
fn keep_local(into: &mut Value, from: &Value, steps: &[Step]) {
    let Some((last, parent)) = steps.split_last() else {
        return;
    };
    let Some(Step::Key(key)) = Some(last) else {
        return;
    };
    if walk(from, parent).is_none() {
        return;
    }
    let Some(target) = walk_mut(into, parent).and_then(Value::as_object_mut) else {
        return;
    };
    match walk(from, steps) {
        Some(value) => {
            target.insert(key.clone(), value.clone());
        }
        None => {
            target.remove(key);
        }
    }
}

/// Which domains came from which source, so that only those can be deleted by it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeMark {
    /// The source's value of the scope when it was last applied.
    pub source: String,
    /// This node's value of it right after, which a later local edit changes.
    pub local: String,
}

/// A push this node did not apply, whole or in part, waiting for the operator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeldPush {
    pub received_unix: u64,
    pub source: String,
    pub scopes: Vec<SyncScope>,
    pub config: DitchConfig,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub domain_scopes: DomainScopes,
}

/// `state/cluster-sync.json` on a node that takes pushes from another edge.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncState {
    pub source: Option<String>,
    pub last_push_unix: u64,
    /// The source is gone and this node edits everything itself; pushes are held for review.
    pub promoted: bool,
    pub origins: BTreeMap<String, String>,
    pub applied: BTreeMap<SyncScope, ScopeMark>,
    pub held: Option<HeldPush>,
    /// 0 for a file from before the marks left out this node's own domains: those marks cannot be
    /// compared, and the next push rewrites them.
    pub version: u32,
    /// The domains the source sent and this node holds. Only these are the source's to manage;
    /// every other domain here is this node's own.
    pub pushed_domains: BTreeSet<String>,
    /// The scopes the last push offered that this node takes.
    pub offered: Option<BTreeSet<SyncScope>>,
    /// Domains the source sends other scopes for than the node's, as of the last push.
    pub domain_scopes: DomainScopes,
    /// The source no longer sends feed files: this node fetches its feeds itself.
    pub fetch_feeds: bool,
    /// Of the domains the source sent, those this node did not have before. `None` in a file
    /// from before v0.0.5, which did not tell them apart.
    pub arrived: Option<BTreeSet<String>>,
    /// This node's value of the scopes that only single domains take, right after the push that
    /// brought them: `applied` compares whole scopes, with settings no push touches here.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub override_marks: BTreeMap<SyncScope, String>,
}

pub const SYNC_STATE_VERSION: u32 = 1;

impl SyncState {
    /// A missing or unreadable file is a node that never took a push.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    /// # Errors
    /// The file could not be written.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        super::files::write_private(path, &bytes)
    }

    /// Scopes whose value changed here since the source's was applied, which a push must not
    /// overwrite without the operator.
    #[must_use]
    pub fn changed_locally(
        &self,
        current: &DitchConfig,
        scopes: &BTreeSet<SyncScope>,
        local_paths: &[String],
    ) -> BTreeSet<SyncScope> {
        if self.version < SYNC_STATE_VERSION {
            return BTreeSet::new();
        }
        let value = managed_value(current, local_paths, self);
        scopes
            .iter()
            .copied()
            .filter(|scope| {
                self.applied
                    .get(scope)
                    .is_some_and(|mark| mark.local != fingerprint(&value, *scope))
            })
            .collect()
    }

    /// [`Self::changed_locally`] for the scopes that only single domains take.
    #[must_use]
    pub fn overrides_changed_locally(
        &self,
        current: &DitchConfig,
        scopes: &BTreeSet<SyncScope>,
        local_paths: &[String],
    ) -> BTreeSet<SyncScope> {
        if scopes.is_empty() || self.override_marks.is_empty() {
            return BTreeSet::new();
        }
        let value = managed_value(current, local_paths, self);
        scopes
            .iter()
            .copied()
            .filter(|scope| {
                self.override_marks.get(scope).is_some_and(|mark| {
                    *mark != override_print(&value, &self.domain_scopes, *scope)
                })
            })
            .collect()
    }

    /// The scopes of the last push that the node takes as a whole, among `held` ones.
    fn offered_of(&self, held: &HeldPush) -> BTreeSet<SyncScope> {
        self.offered
            .clone()
            .unwrap_or_else(|| held.scopes.iter().copied().collect())
    }
}

/// `scope` of the domains in `value` that take it as one of their own scopes.
fn override_print(value: &Value, overrides: &DomainScopes, scope: SyncScope) -> String {
    let mut taken = projection(value, scope)
        .get("domains")
        .cloned()
        .unwrap_or(Value::Null);
    if let Some(domains) = taken.as_object_mut() {
        domains.retain(|name, _| overrides.get(name).is_some_and(|own| own.contains(&scope)));
    }
    sha256_hex(&serde_json::to_vec(&taken).unwrap_or_default())
}

/// The part of `domain` that `own` scopes cover, for comparing what a source manages.
fn narrow(domain: &Value, own: &BTreeSet<SyncScope>) -> Value {
    if own.contains(&SyncScope::Domains) {
        let mut kept = domain.clone();
        for (scope, path) in claimed_domain_paths() {
            if !own.contains(&scope) {
                set(&mut kept, path, None);
            }
        }
        return kept;
    }
    let mut kept = Value::Object(Map::new());
    set(&mut kept, "domain", domain.get("domain"));
    for (scope, path) in claimed_domain_paths() {
        if own.contains(&scope) {
            set(&mut kept, path, get(domain, path));
        }
    }
    kept
}

/// [`masked`] with only what the source manages: its domains, narrowed to their own scopes.
#[must_use]
pub fn managed_value(config: &DitchConfig, local_paths: &[String], state: &SyncState) -> Value {
    let mut value = masked(config, local_paths);
    let managed: BTreeSet<&String> = if state.version >= SYNC_STATE_VERSION {
        state.pushed_domains.iter().collect()
    } else {
        state.origins.keys().collect()
    };
    if let Some(Value::Array(list)) = value.get_mut("domains") {
        list.retain(|domain| managed.contains(&domain_name(domain)));
        for domain in list.iter_mut() {
            if let Some(own) = state.domain_scopes.get(&domain_name(domain)) {
                *domain = narrow(domain, own);
            }
        }
    }
    value
}

/// `local` with the `scopes` of `incoming` merged in. `incoming` is the source's shared config.
/// Domains are merged by name: one only here stays, and one the source deleted goes only if it
/// came from that source.
#[must_use]
pub fn merge(
    local: &DitchConfig,
    incoming: &DitchConfig,
    scopes: &BTreeSet<SyncScope>,
    overrides: &DomainScopes,
    local_paths: &[String],
    state: &mut SyncState,
    source: &str,
) -> Value {
    let here = serde_json::to_value(local).unwrap_or(Value::Null);
    let there = serde_json::to_value(incoming).unwrap_or(Value::Null);
    let mut merged = here.clone();

    for scope in scopes {
        for path in parts(*scope).global {
            set(&mut merged, path, get(&there, path));
        }
    }

    let local_domains = domains(&here);
    let find_local = |name: &str| {
        local_domains
            .iter()
            .find(|domain| domain_name(domain) == name)
            .copied()
    };
    let own_scopes = |name: &str| overrides.get(name).unwrap_or(scopes);
    // A domain on both sides: theirs with the parts its scopes do not cover kept from ours, or
    // ours with the parts they cover taken from theirs.
    let combine = |theirs: &Value, ours: &Value, own: &BTreeSet<SyncScope>| {
        let mut domain = if own.contains(&SyncScope::Domains) {
            theirs.clone()
        } else {
            ours.clone()
        };
        // Every path from the side it belongs to, as `waf` holds `waf.under_attack`.
        for (scope, path) in claimed_domain_paths() {
            let from = if own.contains(&scope) { theirs } else { ours };
            set(&mut domain, path, get(from, path));
        }
        for path in DOMAIN_ALWAYS_LOCAL {
            set(&mut domain, path, get(ours, path));
        }
        domain
    };
    let arrive = |theirs: &Value| {
        let mut domain = theirs.clone();
        for path in DOMAIN_ALWAYS_LOCAL {
            set(&mut domain, path, None);
        }
        domain
    };
    let mut list: Vec<Value> = Vec::new();
    let mut pushed: BTreeSet<String> = BTreeSet::new();
    let mut arrived = state.arrived.take().unwrap_or_default();
    if scopes.contains(&SyncScope::Domains) {
        let incoming_names: BTreeSet<String> =
            domains(&there).into_iter().map(domain_name).collect();
        for theirs in domains(&there) {
            let name = domain_name(theirs);
            let domain = match find_local(&name) {
                Some(ours) => combine(theirs, ours, own_scopes(&name)),
                None => {
                    arrived.insert(name.clone());
                    arrive(theirs)
                }
            };
            state.origins.insert(name.clone(), source.to_string());
            pushed.insert(name);
            list.push(domain);
        }
        for ours in &local_domains {
            let name = domain_name(ours);
            if incoming_names.contains(&name) {
                continue;
            }
            if state.origins.get(&name).is_some_and(|from| from == source) {
                state.origins.remove(&name);
            } else {
                list.push((*ours).clone());
            }
        }
    } else {
        for ours in &local_domains {
            let name = domain_name(ours);
            match domains(&there)
                .into_iter()
                .find(|theirs| domain_name(theirs) == name)
            {
                Some(theirs) => {
                    list.push(combine(theirs, ours, own_scopes(&name)));
                    pushed.insert(name);
                }
                None => list.push((*ours).clone()),
            }
        }
        // A domain that takes `domains` of its own arrives even when the node's scopes do not.
        for theirs in domains(&there) {
            let name = domain_name(theirs);
            if find_local(&name).is_none()
                && overrides
                    .get(&name)
                    .is_some_and(|own| own.contains(&SyncScope::Domains))
            {
                state.origins.insert(name.clone(), source.to_string());
                arrived.insert(name.clone());
                pushed.insert(name);
                list.push(arrive(theirs));
            }
        }
    }
    let listed: BTreeSet<String> = list.iter().map(domain_name).collect();
    arrived.retain(|name| listed.contains(name));
    state.arrived = Some(arrived);
    state.pushed_domains = pushed;
    if let Some(object) = merged.as_object_mut() {
        object.insert("domains".to_string(), Value::Array(list));
    }

    for raw in local_paths {
        if let Ok(path) = parse_local_path(raw) {
            for concrete in expand(&merged, &path)
                .into_iter()
                .chain(expand(&here, &path))
            {
                keep_local(&mut merged, &here, &concrete);
            }
        }
    }
    merged
}

/// `current` with the `taking` scopes taken from `pushed`, ready to save, and `state` marked to
/// match. Those in `offered` are taken for the node as a whole, and any of them for the domains
/// that `overrides` gives it. Node settings stay this node's; with `alerts` the channels come
/// along, which a push to a worker never carries.
///
/// # Errors
/// The merged configuration does not deserialize or does not validate.
pub fn apply(
    current: &DitchConfig,
    pushed: &DitchConfig,
    taking: &BTreeSet<SyncScope>,
    offered: &BTreeSet<SyncScope>,
    overrides: &DomainScopes,
    state: &mut SyncState,
    source: &str,
) -> Result<DitchConfig, String> {
    let local_paths = &current.cluster.local_paths;
    let apply: BTreeSet<SyncScope> = taking.intersection(offered).copied().collect();
    let from_source = fingerprints_with(pushed, &apply, overrides);
    let mut next_state = state.clone();
    next_state.version = SYNC_STATE_VERSION;
    next_state.domain_scopes = overrides.clone();
    let value = merge(
        current,
        pushed,
        &apply,
        &only(overrides, taking),
        local_paths,
        &mut next_state,
        source,
    );
    let merged: DitchConfig = serde_json::from_value(value).map_err(|err| err.to_string())?;
    let alerts = (
        merged.notifications.clone(),
        merged.reports.clone(),
        merged.event_export.clone(),
    );
    let mut merged = merged.for_node(current);
    if apply.contains(&SyncScope::Alerts) {
        (merged.notifications, merged.reports, merged.event_export) = alerts;
    }
    crate::config_check::validate_config(&merged)?;
    let local = managed_value(&merged, local_paths, &next_state);
    for scope in &apply {
        next_state.applied.insert(
            *scope,
            ScopeMark {
                source: from_source.get(scope).cloned().unwrap_or_default(),
                local: fingerprint(&local, *scope),
            },
        );
    }
    next_state.override_marks = override_only(overrides, offered)
        .into_iter()
        .filter_map(|scope| {
            let mark = if taking.contains(&scope) {
                Some(override_print(&local, overrides, scope))
            } else {
                state.override_marks.get(&scope).cloned()
            };
            Some((scope, mark?))
        })
        .collect();
    *state = next_state;
    Ok(merged)
}

/// The first accepted scope that `next` changes against `before`, outside the local paths: a
/// node that takes pushes leaves those to its source until it is promoted.
#[must_use]
pub fn managed_change(
    before: &DitchConfig,
    next: &DitchConfig,
    state: &SyncState,
) -> Option<SyncScope> {
    if state.promoted || state.source.is_none() || before.cluster.accept.is_none() {
        return None;
    }
    let accepted = accepted(before);
    let local_paths = &before.cluster.local_paths;
    let (a, b) = (
        managed_value(before, local_paths, state),
        managed_value(next, local_paths, state),
    );
    let overridden = |scope: &SyncScope| {
        state.override_marks.contains_key(scope)
            && override_print(&a, &state.domain_scopes, *scope)
                != override_print(&b, &state.domain_scopes, *scope)
    };
    accepted.into_iter().find(|scope| {
        (state.applied.contains_key(scope) && fingerprint(&a, *scope) != fingerprint(&b, *scope))
            || overridden(scope)
    })
}

/// One changed leaf between two projections, for the panel's diff.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub path: String,
    pub before: Value,
    pub after: Value,
}

const MAX_CHANGES: usize = 200;
const REDACTED: &str = "(redacted)";

fn secret_key(path: &str) -> bool {
    let last = path.rsplit('.').next().unwrap_or(path).to_ascii_lowercase();
    [
        "secret", "password", "token", "api_key", "webhook", "private",
    ]
    .iter()
    .any(|word| last.contains(word))
        || (path.starts_with("notifications.") && last == "url")
        || path.contains(".headers.")
        || path.ends_with("postgres_url")
}

fn redact_tree(path: &str, value: &Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(key, child)| {
                    // A database download carries the vendor's licence key in its URL.
                    if path == "feeds.sources"
                        && key == "url"
                        && !child.is_null()
                        && matches!(
                            object.get("format").and_then(Value::as_str),
                            Some("csv" | "archive")
                        )
                    {
                        return (key.clone(), Value::String(REDACTED.to_string()));
                    }
                    let child_path = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    (key.clone(), redact_tree(&child_path, child))
                })
                .collect(),
        ),
        Value::Array(list) => {
            Value::Array(list.iter().map(|item| redact_tree(path, item)).collect())
        }
        Value::Null => Value::Null,
        _ if secret_key(path) => Value::String(REDACTED.to_string()),
        other => other.clone(),
    }
}

fn diff_into(path: &str, before: &Value, after: &Value, out: &mut Vec<Change>) {
    if out.len() >= MAX_CHANGES || before == after {
        return;
    }
    match (before, after) {
        (Value::Object(a), Value::Object(b)) => {
            let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
            for key in keys {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                diff_into(
                    &child,
                    a.get(key).unwrap_or(&Value::Null),
                    b.get(key).unwrap_or(&Value::Null),
                    out,
                );
            }
        }
        _ => out.push(Change {
            path: path.to_string(),
            before: before.clone(),
            after: after.clone(),
        }),
    }
}

/// What applying `incoming` would change in `scope`, with secrets redacted.
#[must_use]
pub fn diff(before: &Value, after: &Value, scope: SyncScope) -> Vec<Change> {
    let mut out = Vec::new();
    diff_into(
        "",
        &redact_tree("", &projection(before, scope)),
        &redact_tree("", &projection(after, scope)),
        &mut out,
    );
    out
}

/// What taking `scope` of the held push would change here, with secrets redacted.
#[must_use]
pub fn held_changes(
    current: &DitchConfig,
    held: &HeldPush,
    state: &SyncState,
    scope: SyncScope,
) -> Vec<Change> {
    let taking = BTreeSet::from([scope]);
    let merged = merge(
        current,
        &held.config,
        &taking
            .intersection(&state.offered_of(held))
            .copied()
            .collect(),
        &only(&held.domain_scopes, &taking),
        &current.cluster.local_paths,
        &mut state.clone(),
        &held.source,
    );
    diff(
        &serde_json::to_value(current).unwrap_or(Value::Null),
        &merged,
        scope,
    )
}

/// [`apply`] for the `taking` scopes of a held push.
///
/// # Errors
/// As [`apply`].
pub fn apply_held(
    current: &DitchConfig,
    held: &HeldPush,
    taking: &BTreeSet<SyncScope>,
    state: &mut SyncState,
) -> Result<DitchConfig, String> {
    let offered = state.offered_of(held);
    apply(
        current,
        &held.config,
        taking,
        &offered,
        &held.domain_scopes,
        state,
        &held.source,
    )
}

/// The scope's value, with secrets redacted, for a preview of what a peer would receive.
#[must_use]
pub fn redacted_projection(config: &DitchConfig, scope: SyncScope) -> Value {
    redact_tree(
        "",
        &projection(&serde_json::to_value(config).unwrap_or(Value::Null), scope),
    )
}

static HANDED_OVER: OnceLock<RwLock<BTreeSet<String>>> = OnceLock::new();

/// Domains whose certificates another edge issues and pushes here, for which this node runs no
/// ACME: it would hit rate limits, and HTTP-01 fails while DNS points at the other edge.
pub fn set_certificate_handover(domains: BTreeSet<String>) {
    let cell = HANDED_OVER.get_or_init(RwLock::default);
    *cell
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = domains;
}

#[must_use]
pub fn certificate_handed_over(domain: &str) -> bool {
    HANDED_OVER.get().is_some_and(|cell| {
        cell.read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(domain)
    })
}

/// The domains for which `state` and `accept` hand ACME to the source.
#[must_use]
pub fn handover_domains(state: &SyncState, accept: &BTreeSet<SyncScope>) -> BTreeSet<String> {
    let certificates = SyncScope::Certificates;
    if state.promoted || !accept.contains(&certificates) {
        return BTreeSet::new();
    }
    if state.version < SYNC_STATE_VERSION {
        return state.origins.keys().cloned().collect();
    }
    let node_level = state
        .offered
        .as_ref()
        .is_none_or(|offered| offered.contains(&certificates));
    state
        .pushed_domains
        .iter()
        .filter(|domain| {
            state
                .domain_scopes
                .get(*domain)
                .map_or(node_level, |own| own.contains(&certificates))
        })
        .cloned()
        .collect()
}

/// The scopes a receiver takes: its `accept` list, or every scope for a worker without one.
#[must_use]
pub fn accepted(config: &DitchConfig) -> BTreeSet<SyncScope> {
    config.cluster.accept.as_ref().map_or_else(
        || SyncScope::ALL.into_iter().collect(),
        |list| list.iter().copied().collect(),
    )
}

#[must_use]
pub fn parse_scopes(raw: &str) -> BTreeSet<SyncScope> {
    raw.split(',').filter_map(SyncScope::parse).collect()
}

#[must_use]
pub fn join_scopes(scopes: &BTreeSet<SyncScope>) -> String {
    scopes
        .iter()
        .map(|scope| scope.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainMode;

    fn domain(name: &str, backend: &str) -> crate::config::DomainConfig {
        use crate::config::*;
        DomainConfig {
            access: Default::default(),
            domain: name.to_string(),
            mode: DomainMode::Proxy(ProxyConfig {
                backend_url: backend.to_string(),
                backends: vec![BackendConfig {
                    url: format!("{backend}/2"),
                    weight: 1,
                    backup: true,
                }],
                ..ProxyConfig::default()
            }),
            protocols: ProtocolConfig::default(),
            tls: TlsCertConfig::default(),
            limits: DomainLimits::default(),
            optimization: OptimizationConfig::default(),
            uptime_monitor: UptimeMonitorConfig::default(),
            waf: DomainWafConfig::default(),
            error_pages: ErrorPageConfig::default(),
            challenge: ChallengeConfig::default(),
            cors: CorsConfig::default(),
            headers: HeadersConfig::default(),
            redirects: Vec::new(),
            waiting_room: Default::default(),
            grpc: Default::default(),
            rule_tests: Vec::new(),
        }
    }

    fn scopes(list: &[SyncScope]) -> BTreeSet<SyncScope> {
        list.iter().copied().collect()
    }

    fn backend(config: &Value, name: &str) -> String {
        domains(config)
            .into_iter()
            .find(|domain| domain_name(domain) == name)
            .and_then(|domain| get(domain, "mode.backend_url"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    }

    fn pl_and_de() -> (DitchConfig, DitchConfig) {
        let mut pl = DitchConfig {
            domains: vec![
                domain("shop.example", "http://10.8.0.2:8080"),
                domain("blog.example", "http://10.8.0.3:8080"),
            ],
            ..DitchConfig::default()
        };
        pl.domains[0].waf.full_drop_ban_secs = 4_242;
        pl.scan_protection.enabled = !pl.scan_protection.enabled;
        let de = DitchConfig {
            domains: vec![
                domain("shop.example", "http://10.9.0.2:8080"),
                domain("de-only.example", "http://10.9.0.9:8080"),
            ],
            ..DitchConfig::default()
        };
        (pl, de)
    }

    #[test]
    fn backends_stay_local_while_domains_and_waf_arrive() {
        let (pl, de) = pl_and_de();
        let mut state = SyncState::default();
        let merged = merge(
            &de,
            &pl,
            &scopes(&[SyncScope::Domains, SyncScope::Waf]),
            &DomainScopes::new(),
            &[],
            &mut state,
            "pl",
        );
        assert_eq!(backend(&merged, "shop.example"), "http://10.9.0.2:8080");
        assert_eq!(backend(&merged, "blog.example"), "http://10.8.0.3:8080");
        assert_eq!(backend(&merged, "de-only.example"), "http://10.9.0.9:8080");
        let config: DitchConfig = serde_json::from_value(merged).expect("config");
        assert_eq!(config.domains.len(), 3);
        assert_eq!(config.domains[0].waf.full_drop_ban_secs, 4_242);
        assert_eq!(config.scan_protection.enabled, pl.scan_protection.enabled);
        assert_eq!(
            state.origins.get("blog.example").map(String::as_str),
            Some("pl")
        );
        assert!(!state.origins.contains_key("de-only.example"));
    }

    #[test]
    fn only_a_domain_the_source_brought_leaves_with_it() {
        let (mut pl, de) = pl_and_de();
        let mut state = SyncState::default();
        let both = scopes(&[SyncScope::Domains]);
        let first: DitchConfig = serde_json::from_value(merge(
            &de,
            &pl,
            &both,
            &DomainScopes::new(),
            &[],
            &mut state,
            "pl",
        ))
        .unwrap();
        pl.domains.retain(|domain| domain.domain != "blog.example");
        let second: DitchConfig = serde_json::from_value(merge(
            &first,
            &pl,
            &both,
            &DomainScopes::new(),
            &[],
            &mut state,
            "pl",
        ))
        .unwrap();
        let names: Vec<&str> = second.domains.iter().map(|d| d.domain.as_str()).collect();
        assert_eq!(names, ["shop.example", "de-only.example"]);
        pl.domains.clear();
        let third: DitchConfig = serde_json::from_value(merge(
            &second,
            &pl,
            &both,
            &DomainScopes::new(),
            &[],
            &mut state,
            "pl",
        ))
        .unwrap();
        assert_eq!(
            third
                .domains
                .iter()
                .map(|d| d.domain.as_str())
                .collect::<Vec<_>>(),
            ["de-only.example"],
            "a domain present here before the first push is kept"
        );
    }

    #[test]
    fn without_the_domains_scope_only_accepted_parts_of_shared_domains_change() {
        let (pl, de) = pl_and_de();
        let mut state = SyncState::default();
        let merged: DitchConfig = serde_json::from_value(merge(
            &de,
            &pl,
            &scopes(&[SyncScope::Waf]),
            &DomainScopes::new(),
            &[],
            &mut state,
            "pl",
        ))
        .unwrap();
        assert_eq!(merged.domains.len(), 2);
        assert_eq!(merged.domains[0].waf.full_drop_ban_secs, 4_242);
        assert!(
            matches!(&merged.domains[0].mode, DomainMode::Proxy(proxy) if proxy.backend_url == "http://10.9.0.2:8080")
        );
    }

    #[test]
    fn local_paths_win_over_accepted_scopes() {
        let (pl, mut de) = pl_and_de();
        de.domains[0].limits.max_request_body_size = 7;
        let mut state = SyncState::default();
        let merged: DitchConfig = serde_json::from_value(merge(
            &de,
            &pl,
            &SyncScope::ALL.into_iter().collect(),
            &DomainScopes::new(),
            &[
                "domains.*.mode.backend_url".to_string(),
                "domains[\"shop.example\"].limits".to_string(),
            ],
            &mut state,
            "pl",
        ))
        .unwrap();
        let shop = merged.find_domain("shop.example").expect("shop");
        assert!(
            matches!(&shop.mode, DomainMode::Proxy(proxy) if proxy.backend_url == "http://10.9.0.2:8080")
        );
        assert_eq!(shop.limits.max_request_body_size, 7);
        let blog = merged.find_domain("blog.example").expect("blog");
        assert!(
            matches!(&blog.mode, DomainMode::Proxy(proxy) if proxy.backend_url == "http://10.8.0.3:8080")
        );
    }

    #[test]
    fn fingerprints_of_unused_new_settings_are_those_of_v0_0_5() {
        let (mut pl, _) = pl_and_de();
        let globals = |config: &DitchConfig, scope| -> Vec<String> {
            let projected = projection(&serde_json::to_value(config).unwrap(), scope);
            let mut keys: Vec<String> = projected.as_object().unwrap().keys().cloned().collect();
            keys.retain(|key| key != "domains");
            keys
        };
        for (scope, had) in [
            (
                SyncScope::Waf,
                &["agents", "ipv6", "ja4_tool_fingerprints", "scan_protection"][..],
            ),
            (SyncScope::UnderAttack, &["under_attack"]),
            (SyncScope::Bans, &["threats"]),
        ] {
            assert_eq!(globals(&pl, scope), had);
        }
        pl.defense.shared_bans.mode = crate::config::DefenseMode::Enforce;
        assert_eq!(
            globals(&pl, SyncScope::Bans),
            ["defense.shared_bans", "threats"]
        );
    }

    #[test]
    fn a_scope_fingerprint_ignores_other_scopes_and_order() {
        let (pl, _) = pl_and_de();
        let value = serde_json::to_value(&pl).unwrap();
        let mut moved = pl.clone();
        moved.domains.reverse();
        let mut other = pl.clone();
        if let DomainMode::Proxy(proxy) = &mut other.domains[0].mode {
            proxy.backend_url = "http://elsewhere".into();
        }
        for scope in [SyncScope::Domains, SyncScope::Waf, SyncScope::Alerts] {
            let base = fingerprint(&value, scope);
            assert_eq!(
                base,
                fingerprint(&serde_json::to_value(&moved).unwrap(), scope)
            );
            assert_eq!(
                base,
                fingerprint(&serde_json::to_value(&other).unwrap(), scope)
            );
        }
        assert_ne!(
            fingerprint(&value, SyncScope::DomainBackends),
            fingerprint(
                &serde_json::to_value(&other).unwrap(),
                SyncScope::DomainBackends
            )
        );
    }

    /// What `apply` leaves in `state`, without the validation a test config would not pass.
    fn mark_applied(state: &mut SyncState, merged: &DitchConfig, accepted: &BTreeSet<SyncScope>) {
        state.version = SYNC_STATE_VERSION;
        let value = managed_value(merged, &[], state);
        for scope in accepted {
            state.applied.insert(
                *scope,
                ScopeMark {
                    source: String::new(),
                    local: fingerprint(&value, *scope),
                },
            );
        }
    }

    #[test]
    fn a_local_edit_of_an_accepted_scope_is_noticed() {
        let (pl, de) = pl_and_de();
        let accepted = scopes(&[SyncScope::Domains, SyncScope::Waf]);
        let mut state = SyncState::default();
        let merged: DitchConfig = serde_json::from_value(merge(
            &de,
            &pl,
            &accepted,
            &DomainScopes::new(),
            &[],
            &mut state,
            "pl",
        ))
        .unwrap();
        mark_applied(&mut state, &merged, &accepted);
        assert!(state.changed_locally(&merged, &accepted, &[]).is_empty());
        let mut edited = merged;
        edited.domains[0].waf.full_drop_ban_secs = 1;
        assert_eq!(
            state.changed_locally(&edited, &accepted, &[]),
            scopes(&[SyncScope::Waf])
        );
    }

    #[test]
    fn marks_from_before_this_nodes_own_domains_counted_hold_nothing() {
        let (pl, de) = pl_and_de();
        let accepted = scopes(&[SyncScope::Domains]);
        let mut state = SyncState::default();
        state.applied.insert(
            SyncScope::Domains,
            ScopeMark {
                source: String::new(),
                local: "an old mark".into(),
            },
        );
        let merged: DitchConfig = serde_json::from_value(merge(
            &de,
            &pl,
            &accepted,
            &DomainScopes::new(),
            &[],
            &mut state,
            "pl",
        ))
        .unwrap();
        assert!(state.changed_locally(&merged, &accepted, &[]).is_empty());
    }

    #[test]
    fn this_nodes_own_domains_are_its_own_to_add_and_edit() {
        let (pl, de) = pl_and_de();
        let accepted = scopes(&[SyncScope::Domains, SyncScope::Waf]);
        let mut state = SyncState {
            source: Some("pl".into()),
            ..SyncState::default()
        };
        let mut before: DitchConfig = serde_json::from_value(merge(
            &de,
            &pl,
            &accepted,
            &DomainScopes::new(),
            &[],
            &mut state,
            "pl",
        ))
        .unwrap();
        before.cluster.accept = Some(accepted.iter().copied().collect());
        mark_applied(&mut state, &before, &accepted);
        assert_eq!(
            state.pushed_domains,
            BTreeSet::from(["shop.example".to_string(), "blog.example".to_string()])
        );

        let mut added = before.clone();
        added
            .domains
            .push(domain("homelab.example", "http://10.9.0.7:8080"));
        assert_eq!(managed_change(&before, &added, &state), None);
        let mut own = before.clone();
        own.domains
            .iter_mut()
            .find(|d| d.domain == "de-only.example")
            .expect("own")
            .waf
            .full_drop_ban_secs = 5;
        assert_eq!(managed_change(&before, &own, &state), None);
        let mut pushed = before.clone();
        pushed
            .domains
            .iter_mut()
            .find(|d| d.domain == "shop.example")
            .expect("pushed")
            .waf
            .full_drop_ban_secs = 5;
        assert_eq!(
            managed_change(&before, &pushed, &state),
            Some(SyncScope::Waf)
        );
        let mut removed = before.clone();
        removed.domains.retain(|d| d.domain != "blog.example");
        assert_eq!(
            managed_change(&before, &removed, &state),
            Some(SyncScope::Domains)
        );
    }

    #[test]
    fn a_domain_with_scopes_of_its_own_takes_only_those() {
        let (pl, de) = pl_and_de();
        let node = scopes(&[
            SyncScope::Domains,
            SyncScope::DomainBackends,
            SyncScope::Waf,
        ]);
        let overrides =
            DomainScopes::from([("shop.example".to_string(), scopes(&[SyncScope::Waf]))]);
        let mut state = SyncState::default();
        let merged: DitchConfig =
            serde_json::from_value(merge(&de, &pl, &node, &overrides, &[], &mut state, "pl"))
                .unwrap();
        let shop = merged.find_domain("shop.example").expect("shop");
        assert_eq!(shop.waf.full_drop_ban_secs, 4_242, "waf follows");
        assert!(
            matches!(&shop.mode, DomainMode::Proxy(proxy) if proxy.backend_url == "http://10.9.0.2:8080"),
            "backends stay"
        );
        let blog = merged
            .find_domain("blog.example")
            .expect("blog arrives whole");
        assert!(
            matches!(&blog.mode, DomainMode::Proxy(proxy) if proxy.backend_url == "http://10.8.0.3:8080")
        );

        state.domain_scopes = overrides;
        mark_applied(&mut state, &merged, &node);
        let mut before = merged;
        before.cluster.accept = Some(node.iter().copied().collect());
        state.source = Some("pl".into());
        let mut edited = before.clone();
        if let DomainMode::Proxy(proxy) = &mut edited
            .domains
            .iter_mut()
            .find(|d| d.domain == "shop.example")
            .unwrap()
            .mode
        {
            proxy.backend_url = "http://10.9.0.3:8080".into();
        }
        assert_eq!(
            managed_change(&before, &edited, &state),
            None,
            "shop's backends are not synced"
        );
    }

    #[test]
    fn domain_scopes_change_the_fingerprints_and_read_back() {
        let (pl, _) = pl_and_de();
        let node = scopes(&[SyncScope::Domains, SyncScope::Waf]);
        assert_eq!(
            fingerprints_with(&pl, &node, &DomainScopes::new()),
            fingerprints(&pl, &node)
        );
        let overrides = DomainScopes::from([(
            "shop.example".to_string(),
            scopes(&[SyncScope::Waf, SyncScope::Certificates]),
        )]);
        assert_ne!(
            fingerprints_with(&pl, &node, &overrides),
            fingerprints(&pl, &node)
        );
        let encoded = encode_domain_scopes(&overrides);
        assert_eq!(encoded, "shop.example:waf,certificates");
        assert_eq!(parse_domain_scopes(&encoded), overrides);
        assert_eq!(
            parse_domain_scopes("Shop.Example.:waf,xdp;:waf"),
            DomainScopes::from([("shop.example".to_string(), scopes(&[SyncScope::Waf]))])
        );
    }

    #[test]
    fn acme_is_handed_over_only_for_domains_whose_certificates_come_along() {
        let accept: BTreeSet<SyncScope> = SyncScope::ALL.into_iter().collect();
        let mut state = SyncState {
            version: SYNC_STATE_VERSION,
            pushed_domains: BTreeSet::from(["a.example".to_string(), "b.example".to_string()]),
            offered: Some(scopes(&[SyncScope::Domains])),
            ..SyncState::default()
        };
        assert!(handover_domains(&state, &accept).is_empty());
        state.domain_scopes =
            DomainScopes::from([("b.example".to_string(), scopes(&[SyncScope::Certificates]))]);
        assert_eq!(
            handover_domains(&state, &accept),
            BTreeSet::from(["b.example".to_string()])
        );
        state.offered = Some(scopes(&[SyncScope::Domains, SyncScope::Certificates]));
        assert_eq!(handover_domains(&state, &accept).len(), 2);
        state.promoted = true;
        assert!(handover_domains(&state, &accept).is_empty());
    }

    #[test]
    fn the_diff_names_paths_and_hides_secrets() {
        let mut before = DitchConfig::default();
        let mut after = before.clone();
        after.notifications.ntfy.push(
            serde_json::from_value(serde_json::json!({
                "name": "edge", "topic": "edge", "access_token": "secret-token"
            }))
            .expect("ntfy"),
        );
        before.reports.retention_days = 1;
        let changes = diff(
            &serde_json::to_value(&before).unwrap(),
            &serde_json::to_value(&after).unwrap(),
            SyncScope::Alerts,
        );
        assert!(
            changes
                .iter()
                .any(|change| change.path == "reports.retention_days")
        );
        let text = serde_json::to_string(&changes).unwrap();
        assert!(!text.contains("secret-token"), "{text}");
    }

    #[test]
    fn a_feed_download_url_with_its_licence_key_is_hidden() {
        let config: DitchConfig = serde_json::from_value(serde_json::json!({"feeds": {"sources": [
            {"name": "vendor", "category": "geoip", "format": "csv",
             "url": "https://download.example/db.csv.gz?license_key=vendor-key"},
            {"name": "list", "category": "malicious", "url": "https://lists.example/plain.txt"},
        ]}}))
        .expect("config");
        let preview = redacted_projection(&config, SyncScope::SetsFeeds).to_string();
        assert!(!preview.contains("vendor-key"), "{preview}");
        assert!(preview.contains("https://lists.example/plain.txt"));
        let changes = diff(
            &serde_json::to_value(DitchConfig::default()).unwrap(),
            &serde_json::to_value(&config).unwrap(),
            SyncScope::SetsFeeds,
        );
        assert!(
            !serde_json::to_string(&changes)
                .unwrap()
                .contains("vendor-key")
        );
    }

    #[test]
    fn a_domains_under_attack_settings_follow_their_own_scope_only() {
        let (mut pl, mut de) = pl_and_de();
        let settings = |config: &DitchConfig| {
            let shop = config.find_domain("shop.example").expect("shop");
            shop.waf.under_attack.min_active_secs
        };
        pl.domains[0].waf.under_attack.min_active_secs = Some(11);
        de.domains[0].waf.under_attack.min_active_secs = Some(22);
        let taken = |scope: SyncScope| -> DitchConfig {
            serde_json::from_value(merge(
                &de,
                &pl,
                &scopes(&[scope]),
                &DomainScopes::new(),
                &[],
                &mut SyncState::default(),
                "pl",
            ))
            .unwrap()
        };
        assert_eq!(settings(&taken(SyncScope::Waf)), Some(22));
        assert_eq!(settings(&taken(SyncScope::Domains)), Some(22));
        assert_eq!(settings(&taken(SyncScope::UnderAttack)), Some(11));
    }

    fn held_push() -> (DitchConfig, HeldPush, SyncState) {
        let (pl, mut de) = pl_and_de();
        de.server_secret_key = "d".repeat(64);
        de.cluster.accept = Some(SyncScope::ALL.to_vec());
        let state = SyncState {
            version: SYNC_STATE_VERSION,
            offered: Some(scopes(&[SyncScope::Domains])),
            ..SyncState::default()
        };
        let held = HeldPush {
            received_unix: 1,
            source: "pl".into(),
            scopes: vec![SyncScope::Domains, SyncScope::Waf],
            config: DitchConfig {
                server_secret_key: "p".repeat(64),
                ..pl
            },
            domain_scopes: DomainScopes::from([(
                "shop.example".to_string(),
                scopes(&[SyncScope::Domains, SyncScope::Waf]),
            )]),
        };
        (de, held, state)
    }

    #[test]
    fn taking_one_held_scope_leaves_the_others_of_every_domain() {
        let (de, held, state) = held_push();
        let shop_waf = |config: &DitchConfig| {
            let shop = config.find_domain("shop.example").expect("shop");
            shop.waf.full_drop_ban_secs
        };
        let taken = apply_held(
            &de,
            &held,
            &scopes(&[SyncScope::Domains]),
            &mut state.clone(),
        )
        .expect("applied");
        assert_eq!(taken.server_secret_key, held.config.server_secret_key);
        assert_eq!(shop_waf(&taken), shop_waf(&de), "waf was not taken");

        let taken = apply_held(&de, &held, &scopes(&[SyncScope::Waf]), &mut state.clone())
            .expect("applied");
        assert_eq!(shop_waf(&taken), 4_242);
        assert_eq!(taken.server_secret_key, de.server_secret_key);
        assert_eq!(
            taken.scan_protection, de.scan_protection,
            "only shop.example takes waf, not the node"
        );
        let shown = held_changes(&de, &held, &state, SyncScope::Waf);
        assert!(
            shown
                .iter()
                .all(|change| change.path.starts_with("domains.shop.example."))
                && !shown.is_empty(),
            "{shown:?}"
        );
    }

    #[test]
    fn a_scope_only_one_domain_takes_is_held_once_it_changed_here() {
        let (de, held, mut state) = held_push();
        let offered = scopes(&[SyncScope::Domains]);
        let single = override_only(&held.domain_scopes, &offered);
        assert_eq!(single, scopes(&[SyncScope::Waf]));
        let both = scopes(&[SyncScope::Domains, SyncScope::Waf]);
        state.source = Some("pl".into());
        let before = apply_held(&de, &held, &both, &mut state).expect("applied");
        assert!(
            state
                .overrides_changed_locally(&before, &single, &[])
                .is_empty()
        );

        let mut other = before.clone();
        other.scan_protection.enabled = !other.scan_protection.enabled;
        assert!(
            state
                .overrides_changed_locally(&other, &single, &[])
                .is_empty(),
            "the node's own part of waf"
        );
        assert_eq!(managed_change(&before, &other, &state), None);
        let mut edited = before.clone();
        edited.domains[0].waf.full_drop_ban_secs = 7;
        assert_eq!(
            state.overrides_changed_locally(&edited, &single, &[]),
            single
        );
        assert_eq!(
            managed_change(&before, &edited, &state),
            Some(SyncScope::Waf)
        );
    }

    #[test]
    fn a_push_carries_only_what_the_node_takes() {
        let (mut pl, _) = pl_and_de();
        pl.server_secret_key = "s".repeat(64);
        pl.telemetry.postgres_url = Some("postgres://u:db-secret@db/x".into());
        pl.domains[0].challenge.turnstile_secret_key = Some("turnstile-secret".into());
        let json = |config: &DitchConfig| serde_json::to_string(config).unwrap();

        let waf = scopes(&[SyncScope::Waf]);
        let sent = offered_config(&pl, &waf, &DomainScopes::new()).expect("reduced");
        let text = json(&sent);
        for secret in [
            pl.server_secret_key.as_str(),
            "db-secret",
            "turnstile-secret",
            "10.8.0.2",
        ] {
            assert!(!text.contains(secret), "{secret}");
        }
        assert!(
            sent.has_strong_server_secret(),
            "receivers refuse a weak one"
        );
        assert_eq!(sent.domains.len(), 2);
        assert_eq!(fingerprints(&sent, &waf), fingerprints(&pl, &waf));

        // A new domain arrives whole, so `domains` brings all of it.
        let offered = scopes(&[SyncScope::Domains]);
        let own = DomainScopes::from([("shop.example".to_string(), waf.clone())]);
        let sent = offered_config(&pl, &offered, &own).expect("reduced");
        assert_eq!(sent.domains, pl.domains);
        assert_eq!(sent.server_secret_key, pl.server_secret_key);
        assert_eq!(sent.telemetry.postgres_url, None);

        let own = DomainScopes::from([(
            "shop.example".to_string(),
            scopes(&[SyncScope::DomainBackends]),
        )]);
        let sent = offered_config(&pl, &scopes(&[SyncScope::Bans]), &own).expect("reduced");
        assert_eq!(sent.domains.len(), 1, "blog.example has nothing to send");
        assert_eq!(
            backend(&serde_json::to_value(&sent).unwrap(), "shop.example"),
            "http://10.8.0.2:8080"
        );
    }
}
