use super::pool::{OriginPool, ParsedBackendTarget, UpstreamPool, UpstreamTls};
use super::{BackendProbe, ProxyError, probe_target};
use crate::config::{
    Balancing, DomainLimits, MAX_PROXY_ROUTES, ProxyConfig, ProxyRoute, RouteMatch,
};
use crate::metrics::{ClientTable, metrics};
use crate::uptime::{BackendHealth, HealthTracker};
use crate::waf::rate_bucket;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use rustls::pki_types::pem::PemObject as _;
use serde::{Deserialize, Serialize};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tracing::{debug, warn};

/// Clients counted at once for `max_requests_per_client`. Past it new clients go uncounted.
const MAX_COUNTED_CLIENTS: usize = 1 << 16;

/// A probe result older than this many intervals says nothing about the backend any more, which
/// matters because probes run only while the domain has traffic.
const STALE_PROBE_INTERVALS: u64 = 3;

pub(crate) struct Member {
    pub(crate) target: ParsedBackendTarget,
    connections: OnceLock<Arc<OriginPool>>,
    url: String,
    weight: u32,
    backup: bool,
    /// Requests in flight, which `max_requests_per_backend` bounds.
    active: AtomicUsize,
    /// Open WebSocket tunnels, which have their own per-client cap instead.
    tunnels: AtomicUsize,
    /// Wakes a request waiting for `max_requests_per_backend`.
    freed: Notify,
    fails: AtomicU32,
    down_until_ms: AtomicU64,
    probe_failing: AtomicBool,
    probed_at_ms: AtomicU64,
}

impl Member {
    pub(crate) fn connections(&self, pool: &UpstreamPool) -> &Arc<OriginPool> {
        self.connections
            .get_or_init(|| pool.origin(&self.target.origin))
    }

    fn load(&self) -> usize {
        self.active.load(Ordering::Relaxed) + self.tunnels.load(Ordering::Relaxed)
    }
}

pub(crate) struct Group {
    config: ProxyConfig,
    members: Vec<Member>,
    next: AtomicUsize,
    epoch: Instant,
    clients: DashMap<IpAddr, u32>,
    /// Kept apart because `DashMap::len` read-locks every shard.
    counted_clients: AtomicUsize,
}

pub fn validate_upstream(config: &ProxyConfig) -> Result<(), String> {
    validate_members(config)?;
    if config.routes.len() > MAX_PROXY_ROUTES {
        return Err(format!("more than {MAX_PROXY_ROUTES} routes"));
    }
    let mut seen = std::collections::HashSet::new();
    for route in &config.routes {
        let path = route.path.as_str();
        RouteMatcher::compile(route).map_err(|err| format!("route `{path}`: {err}"))?;
        if !seen.insert(path) {
            return Err(format!("route `{path}` is listed twice"));
        }
        validate_members(&config.for_route(route))
            .map_err(|err| format!("route `{path}`: {err}"))?;
    }
    Ok(())
}

fn validate_members(config: &ProxyConfig) -> Result<(), String> {
    if config.members().next().is_none() {
        return Err("no backend: set `backend_url` or `backends`".to_string());
    }
    for (url, weight, _) in config.members() {
        ParsedBackendTarget::parse(url).map_err(|err| format!("backend `{url}`: {err}"))?;
        if weight == 0 {
            return Err(format!("backend `{url}`: weight must be at least 1"));
        }
    }
    if let Some(sni) = &config.sni
        && rustls::pki_types::ServerName::try_from(sni.as_str()).is_err()
    {
        return Err(format!("`sni` `{sni}` is not a valid server name"));
    }
    if let Some(path) = &config.ca_path {
        let pem = super::pool::read_ca_file(path).map_err(|err| format!("`ca_path` {err}"))?;
        if !rustls::pki_types::CertificateDer::pem_slice_iter(&pem).any(|cert| cert.is_ok()) {
            return Err(format!("`ca_path` {} holds no certificate", path.display()));
        }
    }
    Ok(())
}

impl Group {
    fn build(config: &ProxyConfig) -> Result<Self, ProxyError> {
        let tls = UpstreamTls {
            verify: config.verify_tls,
            ca_path: config.ca_path.clone(),
            sni: config.sni.clone(),
        };
        let members = config
            .members()
            .map(|(url, weight, backup)| {
                Ok(Member {
                    target: ParsedBackendTarget::parse(url)?.with_tls(tls.clone()),
                    connections: OnceLock::new(),
                    url: url.to_string(),
                    weight: weight.max(1),
                    backup,
                    active: AtomicUsize::new(0),
                    tunnels: AtomicUsize::new(0),
                    freed: Notify::new(),
                    fails: AtomicU32::new(0),
                    down_until_ms: AtomicU64::new(0),
                    probe_failing: AtomicBool::new(false),
                    probed_at_ms: AtomicU64::new(0),
                })
            })
            .collect::<Result<Vec<_>, ProxyError>>()?;
        Ok(Self {
            config: config.clone(),
            members,
            next: AtomicUsize::new(0),
            epoch: Instant::now(),
            clients: DashMap::new(),
            counted_clients: AtomicUsize::new(0),
        })
    }

    pub(crate) fn member(&self, index: usize) -> &Member {
        &self.members[index]
    }

    pub(crate) fn members(&self) -> impl Iterator<Item = &Member> {
        self.members.iter()
    }

    /// Never zero, which [`Member::down_until_ms`] uses for "up".
    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX) + 1
    }

    fn is_up(&self, member: &Member, now: u64) -> bool {
        if member.down_until_ms.load(Ordering::Acquire) > now {
            return false;
        }
        let stale_after = self
            .config
            .health_interval_secs
            .saturating_mul(1000 * STALE_PROBE_INTERVALS);
        let probed_at = member.probed_at_ms.load(Ordering::Acquire);
        !(member.probe_failing.load(Ordering::Acquire)
            && now.saturating_sub(probed_at) <= stale_after)
    }

    #[cfg(test)]
    fn any_up(&self) -> bool {
        let now = self.now_ms();
        self.members.iter().any(|member| self.is_up(member, now))
    }

    /// Backups serve only while no primary is up. With every backend down, the primaries are tried
    /// anyway, since refusing outright would turn a brief outage into a longer one.
    pub(crate) fn pick(&self, client: IpAddr, exclude: Option<usize>) -> Option<usize> {
        // Every pass below ends at the only member unless it is excluded.
        if self.members.len() == 1 {
            return (exclude != Some(0)).then_some(0);
        }
        let now = self.now_ms();
        let eligible = |index: usize, backup: bool, healthy: bool| {
            let member = &self.members[index];
            Some(index) != exclude
                && member.backup == backup
                && (!healthy || self.is_up(member, now))
        };
        let all = 0..self.members.len();
        let (backup, healthy, first) = [(false, true), (true, true), (false, false), (true, false)]
            .into_iter()
            .find_map(|(backup, healthy)| {
                let first = all
                    .clone()
                    .find(|&index| eligible(index, backup, healthy))?;
                Some((backup, healthy, first))
            })?;
        let candidates = all.filter(|&index| eligible(index, backup, healthy));

        let turn = self.next.fetch_add(1, Ordering::Relaxed);
        let picked = match self.config.balancing {
            Balancing::RoundRobin => self.weighted_turn(candidates, turn),
            Balancing::LeastConnections => self.least_connections(candidates, turn),
            Balancing::IpHash => self.rendezvous(candidates, client),
        };
        // Health may change between two passes over the members, which can leave a pass empty.
        Some(picked.unwrap_or(first))
    }

    fn weighted_turn(
        &self,
        mut candidates: impl Iterator<Item = usize> + Clone,
        turn: usize,
    ) -> Option<usize> {
        let weight = |index: usize| self.members[index].weight as usize;
        let total: usize = candidates.clone().map(weight).sum();
        let mut slot = turn % total.max(1);
        candidates.find(|&index| {
            let weight = weight(index);
            let taken = slot < weight;
            slot = slot.saturating_sub(weight);
            taken
        })
    }

    /// Fewest requests in flight per unit of weight. Ties rotate, so an idle group still spreads.
    fn least_connections(
        &self,
        candidates: impl Iterator<Item = usize> + Clone,
        turn: usize,
    ) -> Option<usize> {
        let start = turn % candidates.clone().count().max(1);
        candidates
            .clone()
            .skip(start)
            .chain(candidates.take(start))
            .min_by(|&a, &b| {
                let (a, b) = (&self.members[a], &self.members[b]);
                let load_a = a.load() as u128 * u128::from(b.weight);
                let load_b = b.load() as u128 * u128::from(a.weight);
                load_a.cmp(&load_b)
            })
    }

    /// Weighted rendezvous hashing: losing a backend moves only the clients that were on it.
    fn rendezvous(&self, candidates: impl Iterator<Item = usize>, client: IpAddr) -> Option<usize> {
        let client = rate_bucket(client.to_canonical());
        let score = |index: usize| {
            let member = &self.members[index];
            let mut hasher = DefaultHasher::new();
            (client, &member.url).hash(&mut hasher);
            let unit = ((hasher.finish() >> 11) as f64 + 1.0) / (1u64 << 53) as f64;
            -unit.ln() / f64::from(member.weight)
        };
        candidates
            .map(|index| (score(index), index))
            .min_by(|a, b| a.0.total_cmp(&b.0))
            .map(|(_, index)| index)
    }

    pub(crate) fn report(&self, index: usize, ok: bool) {
        let member = &self.members[index];
        if ok {
            member.fails.store(0, Ordering::Release);
            member.down_until_ms.store(0, Ordering::Release);
            return;
        }
        let max_fails = self.config.max_fails;
        if max_fails == 0 {
            return;
        }
        if member.fails.fetch_add(1, Ordering::AcqRel) + 1 >= max_fails {
            member.fails.store(0, Ordering::Release);
            let cooldown = self.config.fail_cooldown_secs.saturating_mul(1000);
            member
                .down_until_ms
                .store(self.now_ms().saturating_add(cooldown), Ordering::Release);
            warn!(
                backend = member.url,
                cooldown_secs = self.config.fail_cooldown_secs,
                "Taking a failing backend out"
            );
        }
    }

    /// Waits up to `wait` while the backend has `max_requests_per_backend` in flight, and returns
    /// `false` if none ended in that time.
    async fn take_slot(&self, index: usize, wait: Duration) -> bool {
        let limit = self.config.max_requests_per_backend as usize;
        let member = &self.members[index];
        if limit == 0 {
            member.active.fetch_add(1, Ordering::AcqRel);
            return true;
        }
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let freed = member.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            let admitted = member
                .active
                .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                    (active < limit).then_some(active + 1)
                })
                .is_ok();
            if admitted {
                return true;
            }
            if tokio::time::timeout_at(deadline, freed).await.is_err() {
                return false;
            }
        }
    }

    fn end(&self, index: usize) {
        let member = &self.members[index];
        member.active.fetch_sub(1, Ordering::AcqRel);
        if self.config.max_requests_per_backend > 0 {
            member.freed.notify_one();
        }
    }

    /// `None` when the client already has `max_requests_per_client` requests in flight.
    pub(crate) fn admit_client(self: &Arc<Self>, client: IpAddr) -> Option<ClientShare> {
        let limit = self.config.max_requests_per_client;
        let uncounted = || ClientShare {
            group: Arc::clone(self),
            client: None,
        };
        if limit == 0 {
            return Some(uncounted());
        }
        let client = crate::net::client_bucket(client);
        match self.clients.entry(client) {
            Entry::Occupied(mut held) => {
                if *held.get() >= limit {
                    return None;
                }
                *held.get_mut() += 1;
            }
            Entry::Vacant(vacant) => {
                if self.counted_clients.load(Ordering::Acquire) >= MAX_COUNTED_CLIENTS {
                    metrics().client_table_full(ClientTable::UpstreamClients);
                    return Some(uncounted());
                }
                self.counted_clients.fetch_add(1, Ordering::AcqRel);
                vacant.insert(1);
            }
        }
        Some(ClientShare {
            group: Arc::clone(self),
            client: Some(client),
        })
    }
}

/// An open WebSocket tunnel. It counts toward least-connections balancing only.
pub(crate) struct ActiveTunnel {
    group: Arc<Group>,
    index: usize,
}

impl Drop for ActiveTunnel {
    fn drop(&mut self) {
        self.group.members[self.index]
            .tunnels
            .fetch_sub(1, Ordering::AcqRel);
    }
}

/// One of a client's `max_requests_per_client`, held until the response ends.
pub(crate) struct ClientShare {
    group: Arc<Group>,
    client: Option<IpAddr>,
}

impl ClientShare {
    /// A slot on backend `index` that also holds this share; the share comes back if the backend
    /// stayed full for `wait`.
    pub(crate) async fn acquire(self, index: usize, wait: Duration) -> Result<RequestSlot, Self> {
        if self.group.take_slot(index, wait).await {
            Ok(RequestSlot {
                share: Some(self),
                index,
            })
        } else {
            Err(self)
        }
    }
}

impl Drop for ClientShare {
    fn drop(&mut self) {
        let Some(client) = self.client else {
            return;
        };
        if let Entry::Occupied(mut held) = self.group.clients.entry(client) {
            if *held.get() <= 1 {
                held.remove();
                self.group.counted_clients.fetch_sub(1, Ordering::AcqRel);
            } else {
                *held.get_mut() -= 1;
            }
        }
    }
}

/// A request on one backend, with its client share: one guard, so one `Arc<Group>` per request.
pub(crate) struct RequestSlot {
    /// `None` only after `release`.
    share: Option<ClientShare>,
    index: usize,
}

impl RequestSlot {
    /// Frees the backend slot and keeps the client share, to try another backend.
    pub(crate) fn release(mut self) -> ClientShare {
        let share = self.share.take().expect("held until released");
        share.group.end(self.index);
        share
    }

    /// Frees the slot and the client share of a request that became a tunnel.
    pub(crate) fn into_tunnel(self) -> ActiveTunnel {
        let index = self.index;
        let group = Arc::clone(&self.release().group);
        group.members[index].tunnels.fetch_add(1, Ordering::AcqRel);
        ActiveTunnel { group, index }
    }
}

impl Drop for RequestSlot {
    fn drop(&mut self) {
        if let Some(share) = &self.share {
            share.group.end(self.index);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendState {
    pub url: String,
    pub weight: u32,
    pub backup: bool,
    pub up: bool,
    pub active_requests: usize,
    /// Passive checks took it out for this much longer.
    pub cooling_down_secs: Option<u64>,
    /// `None` until a health probe ran, or when its result is too old to count.
    pub probe_healthy: Option<bool>,
    pub probed_secs_ago: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainUpstreams {
    pub domain: String,
    pub backends: Vec<BackendState>,
}

impl Group {
    fn snapshot(&self, domain: &str) -> DomainUpstreams {
        let now = self.now_ms();
        let stale_after = self
            .config
            .health_interval_secs
            .saturating_mul(1000 * STALE_PROBE_INTERVALS);
        let backends = self
            .members
            .iter()
            .map(|member| {
                let down_until = member.down_until_ms.load(Ordering::Acquire);
                let probed_at = member.probed_at_ms.load(Ordering::Acquire);
                let fresh = probed_at != 0 && now.saturating_sub(probed_at) <= stale_after;
                BackendState {
                    url: member.url.clone(),
                    weight: member.weight,
                    backup: member.backup,
                    up: self.is_up(member, now),
                    active_requests: member.load(),
                    cooling_down_secs: (down_until > now)
                        .then(|| (down_until - now).div_ceil(1000)),
                    probe_healthy: (self.config.health_path.is_some() && fresh)
                        .then(|| !member.probe_failing.load(Ordering::Acquire)),
                    probed_secs_ago: (probed_at != 0).then(|| now.saturating_sub(probed_at) / 1000),
                }
            })
            .collect();
        DomainUpstreams {
            domain: domain.to_owned(),
            backends,
        }
    }
}

/// What the proxy knows about its backends. A domain shows up once it has had traffic, because
/// groups are built on first use.
#[derive(Clone, Default)]
pub struct UpstreamHealth(pub(crate) Arc<Upstreams>);

impl std::fmt::Debug for UpstreamHealth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamHealth").finish_non_exhaustive()
    }
}

impl UpstreamHealth {
    #[must_use]
    pub fn snapshot(&self) -> Vec<DomainUpstreams> {
        let mut domains: Vec<DomainUpstreams> = self
            .0
            .groups
            .iter()
            .map(|entry| entry.value().snapshot(entry.key()))
            .collect();
        domains.sort_by(|a, b| a.domain.cmp(&b.domain));
        domains
    }
}

pub(crate) type UpstreamSlot = crate::server::runtime::Slot<Upstreams, Arc<Routing>>;

enum RouteMatcher {
    Prefix(String),
    Exact(String),
    Regex(regex::Regex),
}

impl RouteMatcher {
    fn compile(route: &ProxyRoute) -> Result<Self, String> {
        let path = route.path.trim();
        match route.match_type {
            RouteMatch::Regex => regex::RegexBuilder::new(path)
                .size_limit(1 << 20)
                .build()
                .map(Self::Regex)
                .map_err(|err| err.to_string()),
            _ if !path.starts_with('/') => Err("a path starts with `/`".to_string()),
            RouteMatch::Exact => Ok(Self::Exact(path.to_string())),
            RouteMatch::Prefix => Ok(Self::Prefix(path.trim_end_matches('/').to_string())),
        }
    }

    /// For a prefix, the length to take off when stripping it.
    fn matches(&self, path: &str) -> Option<usize> {
        match self {
            Self::Exact(exact) => (path == exact).then_some(0),
            Self::Regex(regex) => regex.is_match(path).then_some(0),
            // `/api` covers `/api` and `/api/…` but not `/apiary`; the root `/` covers everything.
            Self::Prefix(prefix) => path
                .strip_prefix(prefix.as_str())
                .filter(|rest| rest.is_empty() || rest.starts_with('/'))
                .map(|_| prefix.len()),
        }
    }
}

struct Route {
    matcher: RouteMatcher,
    strip_prefix: bool,
    group: Arc<Group>,
}

/// Where each path of a domain goes: its routes, and the group for every other path.
pub(crate) struct Routing {
    default: Arc<Group>,
    routes: Vec<Route>,
}

/// The backend group for a path, and for a stripped prefix how many bytes to take off.
pub(crate) struct Picked<'a> {
    pub(crate) group: &'a Arc<Group>,
    pub(crate) strip: Option<usize>,
}

impl Routing {
    pub(crate) fn pick(&self, path: &str) -> Picked<'_> {
        let found = |kind: fn(&RouteMatcher) -> bool| {
            self.routes
                .iter()
                .filter(move |route| kind(&route.matcher))
                .filter_map(move |route| route.matcher.matches(path).map(|len| (route, len)))
        };
        let chosen = found(|m| matches!(m, RouteMatcher::Exact(_)))
            .next()
            .or_else(|| found(|m| matches!(m, RouteMatcher::Regex(_))).next())
            .or_else(|| {
                found(|m| matches!(m, RouteMatcher::Prefix(_))).max_by_key(|(_, len)| *len)
            });
        match chosen {
            Some((route, len)) => Picked {
                group: &route.group,
                strip: (route.strip_prefix && matches!(route.matcher, RouteMatcher::Prefix(_)))
                    .then_some(len),
            },
            None => Picked {
                group: &self.default,
                strip: None,
            },
        }
    }

    /// The backends a path goes to, without the credentials a URL may hold.
    pub(crate) fn backends(config: &ProxyConfig, path: &str) -> Result<Vec<String>, ProxyError> {
        let routing = Upstreams::default().routing("", config)?;
        let picked = routing.pick(path);
        Ok(picked
            .group
            .members
            .iter()
            .map(|member| match member.url.split_once("://") {
                Some((scheme, rest)) => {
                    let end = rest.find('/').unwrap_or(rest.len());
                    let host = rest[..end].rsplit('@').next().unwrap_or_default();
                    format!("{scheme}://{host}{}", &rest[end..])
                }
                None => member.url.clone(),
            })
            .collect())
    }

    pub(crate) fn groups(&self) -> impl Iterator<Item = &Arc<Group>> {
        std::iter::once(&self.default).chain(self.routes.iter().map(|route| &route.group))
    }
}

/// The key a route's group is kept and reported under, next to the domain's own.
#[must_use]
pub fn route_key(domain: &str, path: &str) -> String {
    format!("{domain} {path}")
}

/// Groups are rebuilt, with fresh health, whenever their domain's proxy settings change.
#[derive(Default)]
pub(crate) struct Upstreams {
    groups: DashMap<String, Arc<Group>>,
    health: HealthTracker,
}

impl Upstreams {
    pub(crate) fn group(
        &self,
        domain: &str,
        config: &ProxyConfig,
    ) -> Result<Arc<Group>, ProxyError> {
        if let Some(group) = self.groups.get(domain)
            && group.config == *config
        {
            return Ok(Arc::clone(&group));
        }
        let group = Arc::new(Group::build(config)?);
        self.groups.insert(domain.to_string(), Arc::clone(&group));
        Ok(group)
    }

    pub(crate) fn routing(
        &self,
        domain: &str,
        config: &ProxyConfig,
    ) -> Result<Arc<Routing>, ProxyError> {
        let default = self.group(domain, &config.without_routes())?;
        let mut routes = Vec::with_capacity(config.routes.len());
        for route in &config.routes {
            let Ok(matcher) = RouteMatcher::compile(route) else {
                warn!(domain, path = %route.path, "Skipping a route that does not compile");
                continue;
            };
            let group = self.group(&route_key(domain, &route.path), &config.for_route(route))?;
            routes.push(Route {
                matcher,
                strip_prefix: route.strip_prefix,
                group,
            });
        }
        Ok(Arc::new(Routing { default, routes }))
    }

    /// Probes run only while requests arrive, at most once per interval and backend, so a removed
    /// domain stops being probed. Shared backends are probed once through the singleflight tracker.
    pub(crate) fn check_health(
        &self,
        group: &Arc<Group>,
        pool: &UpstreamPool,
        host: &str,
        limits: &DomainLimits,
    ) {
        let Some(path) = &group.config.health_path else {
            return;
        };
        let interval = Duration::from_secs(group.config.health_interval_secs.max(1));
        let interval_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
        let now = group.now_ms();
        for (index, member) in group.members.iter().enumerate() {
            let last = member.probed_at_ms.load(Ordering::Acquire);
            if last != 0 && now.saturating_sub(last) < interval_ms {
                continue;
            }
            if member
                .probed_at_ms
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }

            let probe = BackendProbe {
                path: path.clone(),
                host: host.to_string(),
                client: None,
                client_encrypted: false,
                limits: limits.clone(),
            };
            let target = member.target.clone();
            let pool = pool.clone();
            let key = format!("{}#{path}", member.url);
            let tracker = self.health.clone();
            let group = Arc::clone(group);
            tokio::spawn(async move {
                let health = tracker
                    .status(&key, interval / 2, move || async move {
                        match probe_target(&pool, &target, &probe).await {
                            Ok(status) if status.is_success() || status.is_redirection() => {
                                BackendHealth::Healthy
                            }
                            Ok(status) => {
                                debug!(%status, "Backend health check failed");
                                BackendHealth::Unhealthy
                            }
                            Err(err) => {
                                debug!(%err, "Backend health check failed");
                                BackendHealth::Unhealthy
                            }
                        }
                    })
                    .await;
                let member = &group.members[index];
                member
                    .probe_failing
                    .store(health == BackendHealth::Unhealthy, Ordering::Release);
                member.probed_at_ms.store(group.now_ms(), Ordering::Release);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BackendConfig;

    fn config(balancing: Balancing, backends: &[(&str, u32, bool)]) -> ProxyConfig {
        ProxyConfig {
            backends: backends
                .iter()
                .map(|&(url, weight, backup)| BackendConfig {
                    url: url.to_string(),
                    weight,
                    backup,
                })
                .collect(),
            balancing,
            ..ProxyConfig::default()
        }
    }

    fn group(balancing: Balancing, backends: &[(&str, u32, bool)]) -> Arc<Group> {
        Arc::new(Group::build(&config(balancing, backends)).expect("group"))
    }

    fn capped(per_backend: u32, per_client: u32) -> Arc<Group> {
        let config = ProxyConfig {
            max_requests_per_backend: per_backend,
            max_requests_per_client: per_client,
            ..config(Balancing::RoundRobin, &[("http://a", 1, false)])
        };
        Arc::new(Group::build(&config).expect("group"))
    }

    async fn acquire(group: &Arc<Group>, index: usize, wait: Duration) -> Option<RequestSlot> {
        let share = group.admit_client(ip("192.0.2.200")).expect("share");
        share.acquire(index, wait).await.ok()
    }

    #[tokio::test]
    async fn a_slot_frees_its_backend_and_its_client_share_together() {
        let group = capped(1, 1);
        let client = ip("198.51.100.1");
        let active = |group: &Group| group.members[0].active.load(Ordering::Acquire);

        let slot = group
            .admit_client(client)
            .expect("share")
            .acquire(0, Duration::ZERO)
            .await
            .ok()
            .expect("slot");
        assert_eq!(active(&group), 1);
        assert!(group.admit_client(client).is_none());

        let share = group
            .admit_client(ip("198.51.100.2"))
            .expect("another client");
        let share = share
            .acquire(0, Duration::ZERO)
            .await
            .err()
            .expect("backend full");
        assert_eq!(active(&group), 1, "a refused slot takes nothing");
        drop(share);

        let share = slot.release();
        assert_eq!(active(&group), 0, "release frees the backend");
        assert!(
            group.admit_client(client).is_none(),
            "and keeps the client's share"
        );

        let slot = share
            .acquire(0, Duration::ZERO)
            .await
            .ok()
            .expect("slot again");
        drop(slot);
        assert_eq!(active(&group), 0);
        assert!(group.clients.is_empty());
        assert_eq!(group.counted_clients.load(Ordering::Acquire), 0);
        assert!(group.admit_client(client).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_backend_hands_its_next_free_slot_to_a_waiting_request() {
        let group = capped(1, 0);
        let first = acquire(&group, 0, Duration::ZERO).await.expect("free");

        assert!(acquire(&group, 0, Duration::from_secs(1)).await.is_none());

        let waiting = tokio::spawn({
            let group = Arc::clone(&group);
            async move { acquire(&group, 0, Duration::from_secs(5)).await.is_some() }
        });
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(first);
        assert!(waiting.await.expect("join"));
        assert_eq!(group.members[0].active.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn an_uncapped_backend_never_waits() {
        let group = capped(0, 0);
        let held: Vec<_> =
            futures_util::future::join_all((0..100).map(|_| acquire(&group, 0, Duration::ZERO)))
                .await;

        assert!(held.iter().all(Option::is_some));
    }

    #[test]
    fn a_client_holds_at_most_its_share_and_gets_it_back() {
        let group = capped(0, 2);
        let a = ip("2001:db8::1");

        let first = group.admit_client(a).expect("first");
        let _second = group.admit_client(ip("2001:db8::2")).expect("same /64");
        assert!(group.admit_client(a).is_none());
        assert!(group.admit_client(ip("192.0.2.1")).is_some());

        drop(first);
        let _third = group.admit_client(a).expect("freed");
        assert!(group.admit_client(a).is_none());
    }

    #[test]
    fn a_client_that_ends_every_request_leaves_no_entry() {
        let group = capped(0, 2);
        for _ in 0..3 {
            drop(group.admit_client(ip("192.0.2.1")));
        }

        assert!(group.clients.is_empty());
        assert_eq!(group.counted_clients.load(Ordering::Acquire), 0);
    }

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("ip")
    }

    fn counts(group: &Group, picks: usize, client: &str) -> Vec<usize> {
        let mut counts = vec![0; group.members.len()];
        for _ in 0..picks {
            counts[group.pick(ip(client), None).expect("pick")] += 1;
        }
        counts
    }

    fn reference_pick(group: &Group, client: IpAddr, exclude: Option<usize>) -> Option<usize> {
        let now = group.now_ms();
        let candidates = [(false, true), (true, true), (false, false), (true, false)]
            .into_iter()
            .map(|(backup, healthy)| -> Vec<usize> {
                group
                    .members
                    .iter()
                    .enumerate()
                    .filter(|&(index, member)| {
                        Some(index) != exclude
                            && member.backup == backup
                            && (!healthy || group.is_up(member, now))
                    })
                    .map(|(index, _)| index)
                    .collect()
            })
            .find(|candidates| !candidates.is_empty())?;
        let turn = group.next.fetch_add(1, Ordering::Relaxed);
        Some(match group.config.balancing {
            Balancing::RoundRobin => {
                let turns: Vec<usize> = candidates
                    .iter()
                    .flat_map(|&index| {
                        std::iter::repeat_n(index, group.members[index].weight as usize)
                    })
                    .collect();
                turns[turn % turns.len()]
            }
            Balancing::LeastConnections => {
                let start = turn % candidates.len();
                candidates[start..]
                    .iter()
                    .chain(&candidates[..start])
                    .copied()
                    .min_by(|&a, &b| {
                        let (a, b) = (&group.members[a], &group.members[b]);
                        let load_a = a.load() as u128 * u128::from(b.weight);
                        let load_b = b.load() as u128 * u128::from(a.weight);
                        load_a.cmp(&load_b)
                    })
                    .unwrap_or(candidates[0])
            }
            Balancing::IpHash => {
                let client = rate_bucket(client.to_canonical());
                let score = |index: usize| {
                    let member = &group.members[index];
                    let mut hasher = DefaultHasher::new();
                    (client, &member.url).hash(&mut hasher);
                    let unit = ((hasher.finish() >> 11) as f64 + 1.0) / (1u64 << 53) as f64;
                    -unit.ln() / f64::from(member.weight)
                };
                candidates
                    .iter()
                    .copied()
                    .min_by(|&a, &b| score(a).total_cmp(&score(b)))
                    .unwrap_or(candidates[0])
            }
        })
    }

    #[test]
    fn picks_match_the_reference_for_every_balancer_and_health_state() {
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = |bound: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % bound
        };
        let urls = ["http://a", "http://b", "http://c", "http://d", "http://e"];
        for balancing in [
            Balancing::RoundRobin,
            Balancing::LeastConnections,
            Balancing::IpHash,
        ] {
            for round in 0..200 {
                let size = 1 + round % urls.len();
                let backends: Vec<_> = urls[..size]
                    .iter()
                    .map(|&url| (url, 1 + next(4) as u32, next(3) == 0))
                    .collect();
                let (subject, reference) =
                    (group(balancing, &backends), group(balancing, &backends));
                for index in 0..size {
                    let fails = next(4);
                    let load = next(5) as usize;
                    for group in [&subject, &reference] {
                        for _ in 0..fails {
                            group.report(index, false);
                        }
                        group.members[index].active.store(load, Ordering::Relaxed);
                    }
                }
                for _ in 0..20 {
                    let client = if next(2) == 0 {
                        IpAddr::from([198, 51, 100, next(256) as u8])
                    } else {
                        IpAddr::from([0x2001, 0xdb8, next(16) as u16, 0, 0, 0, 0, 1])
                    };
                    let exclude = (next(3) == 0).then(|| next(size as u64) as usize);
                    assert_eq!(
                        subject.pick(client, exclude),
                        reference_pick(&reference, client, exclude),
                        "{balancing:?} {backends:?} {client} {exclude:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn round_robin_follows_the_weights() {
        let group = group(
            Balancing::RoundRobin,
            &[("http://a", 3, false), ("http://b", 1, false)],
        );

        assert_eq!(counts(&group, 400, "192.0.2.1"), [300, 100]);
    }

    #[test]
    fn backups_serve_only_while_every_primary_is_down() {
        let group = group(
            Balancing::RoundRobin,
            &[
                ("http://a", 1, false),
                ("http://b", 1, false),
                ("http://spare", 1, true),
            ],
        );
        assert_eq!(counts(&group, 10, "192.0.2.1")[2], 0);

        for index in [0, 1] {
            for _ in 0..3 {
                group.report(index, false);
            }
        }

        assert_eq!(counts(&group, 10, "192.0.2.1"), [0, 0, 10]);
        assert!(group.any_up());
    }

    #[test]
    fn consecutive_failures_take_a_backend_out_and_a_success_resets_them() {
        let group = group(
            Balancing::RoundRobin,
            &[("http://a", 1, false), ("http://b", 1, false)],
        );

        group.report(0, false);
        group.report(0, false);
        group.report(0, true);
        group.report(0, false);
        group.report(0, false);
        assert_eq!(
            counts(&group, 10, "192.0.2.1"),
            [5, 5],
            "never three in a row"
        );

        group.report(0, false);
        assert_eq!(counts(&group, 10, "192.0.2.1"), [0, 10]);
    }

    #[test]
    fn with_every_backend_down_the_primaries_are_tried_anyway() {
        let group = group(
            Balancing::RoundRobin,
            &[("http://a", 1, false), ("http://spare", 1, true)],
        );
        for index in [0, 1] {
            for _ in 0..3 {
                group.report(index, false);
            }
        }

        assert!(!group.any_up());
        assert_eq!(group.pick(ip("192.0.2.1"), None), Some(0));
        assert_eq!(
            group.pick(ip("192.0.2.1"), Some(0)),
            Some(1),
            "failover reaches the backup"
        );
    }

    #[test]
    fn a_zero_max_fails_never_takes_a_backend_out() {
        let mut config = config(
            Balancing::RoundRobin,
            &[("http://a", 1, false), ("http://b", 1, false)],
        );
        config.max_fails = 0;
        let group = Group::build(&config).expect("group");

        for _ in 0..10 {
            group.report(0, false);
        }

        assert_eq!(counts(&group, 10, "192.0.2.1"), [5, 5]);
    }

    #[tokio::test]
    async fn a_tunnel_leaves_its_request_slot_and_still_counts_as_load() {
        let group = capped(1, 1);
        let slot = acquire(&group, 0, Duration::ZERO).await.expect("free");
        let tunnel = slot.into_tunnel();
        assert_eq!(group.members[0].load(), 1);
        assert_eq!(group.snapshot("a").backends[0].active_requests, 1);

        let next = acquire(&group, 0, Duration::ZERO).await.expect("free");
        assert_eq!(group.members[0].load(), 2);
        drop((tunnel, next));
        assert_eq!(group.members[0].load(), 0);
        assert!(group.clients.is_empty());
    }

    #[tokio::test]
    async fn least_connections_prefers_the_least_loaded_per_weight() {
        let group = group(
            Balancing::LeastConnections,
            &[("http://a", 1, false), ("http://b", 2, false)],
        );

        let mut held = Vec::new();
        for _ in 0..6 {
            let index = group.pick(ip("192.0.2.1"), None).expect("pick");
            held.push(acquire(&group, index, Duration::ZERO).await);
        }

        assert_eq!(group.members[0].active.load(Ordering::Relaxed), 2);
        assert_eq!(group.members[1].active.load(Ordering::Relaxed), 4);
        drop(held);
        assert_eq!(group.members[1].active.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn ip_hash_keeps_a_client_and_moves_only_the_clients_of_a_lost_backend() {
        let group = group(
            Balancing::IpHash,
            &[
                ("http://a", 1, false),
                ("http://b", 1, false),
                ("http://c", 1, false),
            ],
        );
        let clients: Vec<String> = (1..=200)
            .map(|n| format!("198.51.100.{}", n % 250))
            .collect();
        let before: Vec<usize> = clients
            .iter()
            .map(|client| group.pick(ip(client), None).expect("pick"))
            .collect();
        assert!(
            clients
                .iter()
                .zip(&before)
                .all(|(client, &index)| group.pick(ip(client), None) == Some(index))
        );
        assert!(
            (0..3).all(|index| before.contains(&index)),
            "spreads over every backend"
        );

        for _ in 0..3 {
            group.report(1, false);
        }

        for (client, &index) in clients.iter().zip(&before) {
            let now = group.pick(ip(client), None).expect("pick");
            if index == 1 {
                assert_ne!(now, 1);
            } else {
                assert_eq!(now, index, "{client} moved without cause");
            }
        }
    }

    fn route(path: &str, match_type: RouteMatch, url: &str, strip_prefix: bool) -> ProxyRoute {
        ProxyRoute {
            path: path.to_string(),
            match_type,
            backend_url: url.to_string(),
            backends: Vec::new(),
            balancing: None,
            health_path: None,
            strip_prefix,
        }
    }

    fn routed() -> ProxyConfig {
        ProxyConfig {
            backend_url: "http://127.0.0.1:8080".to_string(),
            health_path: Some("/health".to_string()),
            routes: vec![
                route("/api", RouteMatch::Prefix, "http://127.0.0.1:8081", false),
                route(
                    "/api/v2/",
                    RouteMatch::Prefix,
                    "http://127.0.0.1:8082/v2",
                    true,
                ),
                route(
                    "/api/status",
                    RouteMatch::Exact,
                    "http://127.0.0.1:8083",
                    false,
                ),
                route(r"\.php$", RouteMatch::Regex, "http://127.0.0.1:9000", false),
            ],
            ..ProxyConfig::default()
        }
    }

    fn picked_url(routing: &Routing, path: &str) -> (String, Option<usize>) {
        let picked = routing.pick(path);
        (picked.group.member(0).url.clone(), picked.strip)
    }

    #[test]
    fn a_path_goes_to_its_route_as_nginx_picks_a_location() {
        let upstreams = Upstreams::default();
        let routing = upstreams
            .routing("example.com", &routed())
            .expect("routing");
        let url = |path| picked_url(&routing, path).0;

        assert_eq!(url("/"), "http://127.0.0.1:8080");
        assert_eq!(url("/apiary"), "http://127.0.0.1:8080");
        assert_eq!(url("/api"), "http://127.0.0.1:8081");
        assert_eq!(url("/api/users"), "http://127.0.0.1:8081");
        assert_eq!(url("/api/v2/users"), "http://127.0.0.1:8082/v2");
        assert_eq!(url("/api/status"), "http://127.0.0.1:8083");
        assert_eq!(url("/api/status/x"), "http://127.0.0.1:8081");
        assert_eq!(url("/api/index.php"), "http://127.0.0.1:9000");
        assert_eq!(
            picked_url(&routing, "/api/v2/users").1,
            Some("/api/v2".len())
        );
        assert_eq!(picked_url(&routing, "/api/users").1, None);
    }

    #[test]
    fn routes_inherit_the_domain_settings_and_keep_their_own_health() {
        let upstreams = Upstreams::default();
        let mut config = routed();
        config.routes[0].health_path = Some(String::new());
        config.routes[1].balancing = Some(Balancing::IpHash);
        let routing = upstreams.routing("example.com", &config).expect("routing");
        let api = routing.pick("/api/x").group;
        let v2 = routing.pick("/api/v2/x").group;
        assert_eq!(api.config.health_path, None);
        assert_eq!(v2.config.health_path.as_deref(), Some("/health"));
        assert_eq!(v2.config.balancing, Balancing::IpHash);

        let mut moved = config.clone();
        moved.routes[0].backend_url = "http://127.0.0.1:8090".to_string();
        let again = upstreams.routing("example.com", &moved).expect("routing");
        assert!(Arc::ptr_eq(&routing.default, &again.default));
        assert!(Arc::ptr_eq(v2, again.pick("/api/v2/x").group));
        assert!(!Arc::ptr_eq(api, again.pick("/api/x").group));
    }

    #[test]
    fn a_route_is_refused_without_a_backend_or_with_a_bad_path() {
        let mut config = routed();
        assert_eq!(validate_upstream(&config), Ok(()));
        config
            .routes
            .push(route("/empty", RouteMatch::Prefix, "", false));
        assert!(validate_upstream(&config).is_err_and(|err| err.contains("/empty")));
        let mut config = routed();
        config.routes.push(route(
            "api",
            RouteMatch::Prefix,
            "http://127.0.0.1:1",
            false,
        ));
        assert!(validate_upstream(&config).is_err());
        let mut config = routed();
        config
            .routes
            .push(route("(", RouteMatch::Regex, "http://127.0.0.1:1", false));
        assert!(validate_upstream(&config).is_err());
        let mut config = routed();
        config.routes.push(route(
            "/api",
            RouteMatch::Exact,
            "http://127.0.0.1:1",
            false,
        ));
        assert!(validate_upstream(&config).is_err_and(|err| err.contains("twice")));
    }

    #[test]
    fn ip_hash_groups_an_ipv6_64() {
        let group = group(
            Balancing::IpHash,
            &[
                ("http://a", 1, false),
                ("http://b", 1, false),
                ("http://c", 1, false),
            ],
        );

        for client in ["2001:db8:1:2::1", "2001:db8:1:2:ffff::9"] {
            assert_eq!(
                group.pick(ip(client), None),
                group.pick(ip("2001:db8:1:2::7"), None)
            );
        }
    }

    #[test]
    fn upstream_settings_are_validated() {
        let ok = config(Balancing::RoundRobin, &[("https://a.internal", 1, false)]);
        assert!(validate_upstream(&ok).is_ok());
        assert!(
            validate_upstream(&ProxyConfig::default()).is_err(),
            "no backend"
        );

        for broken in [
            config(Balancing::RoundRobin, &[("ftp://a", 1, false)]),
            config(Balancing::RoundRobin, &[("http://a", 0, false)]),
            ProxyConfig {
                sni: Some("not a name".to_string()),
                ..ok.clone()
            },
        ] {
            assert!(validate_upstream(&broken).is_err(), "{broken:?}");
        }
    }

    #[test]
    fn the_single_backend_url_joins_the_group_first() {
        let config = ProxyConfig {
            backend_url: "http://first".to_string(),
            ..config(Balancing::RoundRobin, &[("http://second", 2, true)])
        };

        let members: Vec<_> = config.members().collect();

        assert_eq!(
            members,
            [("http://first", 1, false), ("http://second", 2, true)]
        );
    }

    #[test]
    fn group_settings_reach_the_tls_options_of_https_backends_only() {
        let mut config = config(
            Balancing::RoundRobin,
            &[("https://a", 1, false), ("http://b", 1, false)],
        );
        config.verify_tls = false;
        config.sni = Some("backend.internal".to_string());
        let group = Group::build(&config).expect("group");

        assert!(!group.members[0].target.origin.tls.verify);
        assert_eq!(
            group.members[0].target.origin.tls.sni.as_deref(),
            Some("backend.internal")
        );
        assert_eq!(group.members[1].target.origin.tls, UpstreamTls::default());
    }

    #[test]
    fn a_changed_config_rebuilds_the_group() {
        let upstreams = Upstreams::default();
        let first = config(Balancing::RoundRobin, &[("http://a", 1, false)]);
        let second = config(Balancing::RoundRobin, &[("http://b", 1, false)]);

        let a = upstreams.group("example.com", &first).expect("a");
        let again = upstreams.group("example.com", &first).expect("again");
        let b = upstreams.group("example.com", &second).expect("b");

        assert!(Arc::ptr_eq(&a, &again));
        assert_eq!(b.members[0].url, "http://b");
    }
}
