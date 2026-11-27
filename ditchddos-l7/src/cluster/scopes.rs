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
            global: &["scan_protection", "ja4_tool_fingerprints", "agents", "ipv6"],
            domain: &["waf"],
            files: &[FileKind::Agents],
        },
        SyncScope::UnderAttack => ScopeParts {
            global: &["under_attack"],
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
            global: &["threats"],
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
        out.insert(
            (*path).to_string(),
            get(config, path).cloned().unwrap_or(Value::Null),
        );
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
}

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
        let value = masked(current, local_paths);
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
}

/// `local` with the `scopes` of `incoming` merged in. `incoming` is the source's shared config.
/// Domains are merged by name: one only here stays, and one the source deleted goes only if it
/// came from that source.
#[must_use]
pub fn merge(
    local: &DitchConfig,
    incoming: &DitchConfig,
    scopes: &BTreeSet<SyncScope>,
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
    let mut list: Vec<Value> = Vec::new();
    if scopes.contains(&SyncScope::Domains) {
        let incoming_names: BTreeSet<String> =
            domains(&there).into_iter().map(domain_name).collect();
        for theirs in domains(&there) {
            let name = domain_name(theirs);
            let mut domain = theirs.clone();
            if let Some(ours) = find_local(&name) {
                for (scope, path) in claimed_domain_paths() {
                    if !scopes.contains(&scope) {
                        set(&mut domain, path, get(ours, path));
                    }
                }
                for path in DOMAIN_ALWAYS_LOCAL {
                    set(&mut domain, path, get(ours, path));
                }
            } else {
                for path in DOMAIN_ALWAYS_LOCAL {
                    set(&mut domain, path, None);
                }
            }
            state.origins.insert(name, source.to_string());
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
            let mut domain = (*ours).clone();
            if let Some(theirs) = domains(&there)
                .into_iter()
                .find(|theirs| domain_name(theirs) == domain_name(ours))
            {
                for (scope, path) in claimed_domain_paths() {
                    if scopes.contains(&scope) {
                        set(&mut domain, path, get(theirs, path));
                    }
                }
            }
            list.push(domain);
        }
    }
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

/// `current` with `apply` taken from `pushed`, ready to save, and `state` marked to match. Node
/// settings stay this node's; with `alerts` the channels come along, which a push to a worker
/// never carries.
///
/// # Errors
/// The merged configuration does not deserialize or does not validate.
pub fn apply(
    current: &DitchConfig,
    pushed: &DitchConfig,
    apply: &BTreeSet<SyncScope>,
    state: &mut SyncState,
    source: &str,
) -> Result<DitchConfig, String> {
    let local_paths = &current.cluster.local_paths;
    let from_source = fingerprints(pushed, apply);
    let mut next_state = state.clone();
    let value = merge(current, pushed, apply, local_paths, &mut next_state, source);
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
    let local = masked(&merged, local_paths);
    for scope in apply {
        next_state.applied.insert(
            *scope,
            ScopeMark {
                source: from_source.get(scope).cloned().unwrap_or_default(),
                local: fingerprint(&local, *scope),
            },
        );
    }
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
    let (a, b) = (masked(before, local_paths), masked(next, local_paths));
    accepted
        .into_iter()
        .filter(|scope| state.applied.contains_key(scope))
        .find(|scope| fingerprint(&a, *scope) != fingerprint(&b, *scope))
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
    if state.promoted || !accept.contains(&SyncScope::Certificates) {
        return BTreeSet::new();
    }
    state.origins.keys().cloned().collect()
}

/// The scopes a receiver takes: its `accept` list, or every scope for a worker without one.
#[must_use]
pub fn accepted(config: &DitchConfig) -> BTreeSet<SyncScope> {
    config.cluster.accept.as_ref().map_or_else(
        || SyncScope::ALL.into_iter().collect(),
        |list| list.iter().copied().collect(),
    )
}

/// The header that carries the offered scopes, comma separated.
pub const SCOPES_HEADER: &str = "x-ditch-sync-scopes";
/// The header that names the pushing node.
pub const SOURCE_HEADER: &str = "x-ditch-sync-source";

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
        let first: DitchConfig =
            serde_json::from_value(merge(&de, &pl, &both, &[], &mut state, "pl")).unwrap();
        pl.domains.retain(|domain| domain.domain != "blog.example");
        let second: DitchConfig =
            serde_json::from_value(merge(&first, &pl, &both, &[], &mut state, "pl")).unwrap();
        let names: Vec<&str> = second.domains.iter().map(|d| d.domain.as_str()).collect();
        assert_eq!(names, ["shop.example", "de-only.example"]);
        pl.domains.clear();
        let third: DitchConfig =
            serde_json::from_value(merge(&second, &pl, &both, &[], &mut state, "pl")).unwrap();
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

    #[test]
    fn a_local_edit_of_an_accepted_scope_is_noticed() {
        let (pl, de) = pl_and_de();
        let accepted = scopes(&[SyncScope::Domains, SyncScope::Waf]);
        let mut state = SyncState::default();
        let merged: DitchConfig =
            serde_json::from_value(merge(&de, &pl, &accepted, &[], &mut state, "pl")).unwrap();
        let value = masked(&merged, &[]);
        for scope in &accepted {
            state.applied.insert(
                *scope,
                ScopeMark {
                    source: String::new(),
                    local: fingerprint(&value, *scope),
                },
            );
        }
        assert!(state.changed_locally(&merged, &accepted, &[]).is_empty());
        let mut edited = merged;
        edited.domains[0].waf.full_drop_ban_secs = 1;
        assert_eq!(
            state.changed_locally(&edited, &accepted, &[]),
            scopes(&[SyncScope::Waf])
        );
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
}
