//! Protection that follows what requests cost instead of how many there are: a limit on requests at
//! a struggling backend, and a record of each client's backend time and habits.

mod client;
mod load;

pub(crate) use client::{ClientLimits, Distinct, Suspicion, Trait, hash};
pub(crate) use load::Standing;
pub use load::UsualLoad;

use crate::config::{AdaptiveConfig, AdaptiveMode, DitchConfig, DomainConfig};
use crate::server::metadata::RequestContext;
use client::ClientTracker;
use dashmap::DashMap;
use load::{BackendLoad, Flight};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

pub const BACKEND_RULE_ID: &str = "adaptive:backend";
pub const COST_RULE_ID: &str = "adaptive:cost";
pub const EXCESS_RULE_ID: &str = "adaptive:cost:hard";
pub const BEHAVIOUR_RULE_ID: &str = "adaptive:behaviour";
pub(crate) const RULE_PREFIX: &str = "adaptive:";

/// Domains no longer configured whose load is still remembered.
const MAX_FORMER_DOMAINS: usize = 1024;

static LOADS: LazyLock<DashMap<String, Arc<BackendLoad>>> = LazyLock::new(DashMap::default);
static CLIENTS: LazyLock<Arc<ClientTracker>> = LazyLock::new(Arc::default);

fn load_of(domain: &str) -> Arc<BackendLoad> {
    if let Some(load) = LOADS.get(domain) {
        return Arc::clone(&load);
    }
    Arc::clone(&LOADS.entry(domain.to_owned()).or_default())
}

/// A domain's settings and counters, resolved once per configuration. The counters are kept by
/// name, so a reload does not clear them.
pub(crate) struct DomainGuard {
    pub(crate) settings: AdaptiveConfig,
    id: u32,
    load: Arc<BackendLoad>,
}

impl DomainGuard {
    pub(crate) fn new(config: &DitchConfig, domain: &DomainConfig) -> Self {
        Self {
            settings: domain.waf.adaptive.resolve(&config.adaptive),
            id: crate::waf::scope_id(format!("{}#adaptive", domain.domain)),
            load: load_of(&domain.domain),
        }
    }

    pub(crate) fn is_limited(&self) -> bool {
        self.load.limit().is_some()
    }

    pub(crate) fn note(&self, client: IpAddr, request: &Trait, now: u64) -> Suspicion {
        let limits = ClientLimits {
            score: self.settings.behaviour_score,
            backend_secs: self.settings.client_backend_secs,
        };
        CLIENTS.note(self.id, client, request, limits, now)
    }
}

/// What the WAF found out about the client of a request it let through. A request without one, such
/// as a cache refresh, is never held back or charged to anyone.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Admission {
    pub(crate) standing: Standing,
}

/// Marks the answer to a request that was held back.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HeldBack;

/// A request at the backend; dropped, it is charged to its client.
pub(crate) struct Attempt {
    flight: Option<Flight>,
    client: Option<(u32, IpAddr)>,
}

impl Attempt {
    pub(crate) fn answered(mut self, healthy: bool) {
        self.charge();
        if let Some(flight) = self.flight.take() {
            flight.answered(healthy);
        }
    }

    fn charge(&mut self) {
        if let Some(((domain, client), flight)) = self.client.take().zip(self.flight.as_ref()) {
            CLIENTS.charge(domain, client, flight.elapsed());
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.charge();
    }
}

/// `None` when the backend has no room for this client now.
pub(crate) fn begin(ctx: &RequestContext, admission: Option<Admission>) -> Option<Attempt> {
    let Some((domain, runtime)) = ctx.domain().zip(ctx.domain_runtime()) else {
        return Some(Attempt {
            flight: None,
            client: None,
        });
    };
    let guard = runtime.adaptive(ctx.config(), domain);
    let settings = &guard.settings;
    let watched = admission.filter(|_| settings.mode != AdaptiveMode::Off);
    let guarded = watched.is_some() && settings.protect_backend;
    let standing = admission.map_or(Standing::Known, |admission| admission.standing);
    let enforce = guarded && settings.mode == AdaptiveMode::Enforce;
    let flight = guard.load.begin(standing, enforce)?;
    if flight.over
        && guarded
        && let Some(metrics) = ctx.domain_metrics()
    {
        metrics.observed(BACKEND_RULE_ID);
    }
    Some(Attempt {
        flight: Some(flight),
        client: watched
            .filter(|_| !ctx.client().is_trusted_proxy)
            .map(|_| (guard.id, crate::waf::rate_bucket(ctx.client_ip()))),
    })
}

/// The backend, or the site itself, turned the client's request down.
pub(crate) fn note_refused(ctx: &RequestContext) {
    if let Some((domain, runtime)) = ctx.domain().zip(ctx.domain_runtime()) {
        let guard = runtime.adaptive(ctx.config(), domain);
        CLIENTS.note_refused(guard.id, crate::waf::rate_bucket(ctx.client_ip()));
    }
}

/// Runs once a second, ahead of the attack detector that asks [`is_strained`].
pub(crate) fn tick(config: &DitchConfig) {
    for domain in &config.domains {
        load_of(&domain.domain).tick();
    }
    // One in use must stay, or its guard would count into a load that nobody ticks.
    if LOADS.len() > config.domains.len() + MAX_FORMER_DOMAINS {
        LOADS.retain(|name, load| {
            Arc::strong_count(load) > 1
                || config.domains.iter().any(|domain| &domain.domain == name)
        });
    }
}

/// Whether the domain's backend is being protected from more requests than it can take.
pub(crate) fn is_strained(config: &DitchConfig, domain: &DomainConfig) -> bool {
    let settings = domain.waf.adaptive.resolve(&config.adaptive);
    settings.mode == AdaptiveMode::Enforce
        && settings.protect_backend
        && limit(&domain.domain).is_some()
}

/// Requests the domain's backend gets at once while it struggles.
#[must_use]
pub fn limit(domain: &str) -> Option<u64> {
    LOADS.get(domain)?.limit()
}

pub(crate) fn usual(domain: &str) -> UsualLoad {
    LOADS
        .get(domain)
        .map(|load| load.usual())
        .unwrap_or_default()
}

pub(crate) fn restore(domain: &str, usual: UsualLoad) {
    load_of(domain).restore(usual);
}
