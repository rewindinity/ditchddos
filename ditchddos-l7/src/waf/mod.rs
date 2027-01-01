mod adaptive;
mod antibot;
mod body;
pub mod crs;
pub(crate) mod decode;
mod decoy;
mod expression;
mod induced;
pub mod inject;
pub(crate) mod json;
pub mod lfi;
mod login;
pub(crate) use login::form_decoded;
mod network;
mod path;
mod pentest;
mod policy;
mod rate_limit;
mod scan;
pub mod signatures;
mod sweep;
mod trust;
mod under_attack;
mod unsolved;
mod verdict;

use crate::bans::ManualBans;
use crate::challenge::{
    ClearanceCheck, TurnstileClient, challenge_response, is_verify_path, unix_now, verify_captcha,
    verify_pow,
};
use crate::config::{ChallengeType, DitchConfig, DomainMode};
use crate::error_pages::{RayId, mark_rejected};
use crate::ipset::{IpSetLookup, IpSetManager};
use crate::proxy::{early_rejection_response, validate_upstream};
use crate::server::handler::{ReqBody, RespBody, empty_response_body};
use crate::server::metadata::RequestContext;
pub(crate) use body::{is_encoded, read_whole};
use http::header::HeaderValue;
use http::{Method, Request, Response, StatusCode};
use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::debug;

pub use antibot::AntiBotFilter;
pub use decoy::{BAIT_RULE_ID, LABYRINTH_RULE_ID};
pub use expression::ExpressionFilter;
pub use network::NetworkFilter;
pub use path::{PathFilter, RequestPath, builtin_rule, inspect_request_line};
pub(crate) use path::{PathMatcher, ResolvedPath, normalized_path, prefix_matches};
pub use pentest::{
    AGENT_RULE_ID as PENTEST_AGENT_RULE_ID, BAIT_SECRET_RULE_ID,
    BEHAVIOUR_RULE_ID as PENTEST_RULE_ID,
};
pub use policy::{DomainPolicy, WafConfigError};
pub use rate_limit::RateLimitFilter;
pub(crate) use rate_limit::{rate_bucket, scope_id};
pub(crate) use sweep::{SweepClock, off_request};
pub use under_attack::{
    UNDER_ATTACK_API_RULE_ID, UNDER_ATTACK_NEW_RULE_ID, UNDER_ATTACK_RULE_ID, flush_ban_log,
    spawn_ban_log_flush,
};
pub use verdict::{BanPreset, RuleId, WafDecision, WafVerdict};

use policy::{CompiledConfig, PolicyCache};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanRequest {
    pub ip: IpAddr,
    pub duration: Duration,
    pub preset: BanPreset,
}

/// Called on the request path, so implementations must not block.
pub trait BanSink: Send + Sync + 'static {
    fn ban(&self, request: BanRequest);

    /// Lets the panel name the rule behind a ban, where the sink can remember it.
    fn ban_for_rule(&self, request: BanRequest, _rule: &str) {
        self.ban(request);
    }
}

/// Bans that L7 must enforce itself where no XDP program drops their packets. Called on the request
/// path, so implementations must not block.
pub trait BanLookup: Send + Sync + 'static {
    fn live_ban(&self, ip: IpAddr) -> Option<BanPreset>;

    /// For a client behind a trusted proxy, whose address only an L7 ban can name.
    fn live_ban_behind_proxy(&self, ip: IpAddr) -> Option<BanPreset> {
        self.live_ban(ip)
    }

    /// An attached XDP program already drops banned addresses that connect directly.
    fn enforced_at_l3(&self) -> bool;
}

/// Used where nothing tracks bans, so that `full-drop` only rejects the request.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopBanSink;

impl BanSink for NoopBanSink {
    fn ban(&self, _request: BanRequest) {}
}

pub struct WafRequest<'a> {
    pub req: &'a Request<ReqBody>,
    pub ctx: &'a RequestContext,
    pub client_ip: IpAddr,
    pub ip_sets: Option<IpSetLookup<'a>>,
    pub policy: Option<&'a DomainPolicy>,
    pub path: RequestPath<'a>,
    pub clearance: ClearanceCheck<'a>,
    pub agent: AgentCategories,
}

/// The User-Agent's categories, worked out when a rule first asks and kept for the others.
#[derive(Debug, Default)]
pub struct AgentCategories(std::cell::OnceCell<crate::agents::AgentMatch>);

impl<'a> WafRequest<'a> {
    fn new(
        req: &'a Request<ReqBody>,
        ctx: &'a RequestContext,
        ip_sets: Option<IpSetLookup<'a>>,
        compiled: &'a CompiledConfig,
    ) -> Self {
        Self {
            req,
            ctx,
            client_ip: ctx.client_ip(),
            ip_sets,
            policy: ctx.domain_index().and_then(|index| compiled.domain(index)),
            path: RequestPath::parse(req.uri()),
            agent: AgentCategories::default(),
            clearance: if is_verify_path(req.uri().path()) {
                // Clients under challenge must reach it. It ends in the handler and never at the
                // backend, and every drop and rate limit still applies on the way.
                ClearanceCheck::waived()
            } else {
                ClearanceCheck::new(compiled.clearance())
            },
        }
    }

    /// The loaded User-Agent sets, or the built-in ones where no IP sets are loaded.
    #[must_use]
    pub fn agent_sets(&self) -> &'a crate::agents::AgentSnapshot {
        match self.ip_sets {
            Some(lookup) => lookup.agents(),
            None => crate::agents::AgentSnapshot::builtin_ref(),
        }
    }

    #[must_use]
    pub fn agent_match(&self) -> crate::agents::AgentMatch {
        *self.agent.0.get_or_init(|| {
            let agent = self
                .req
                .headers()
                .get(http::header::USER_AGENT)
                .map_or(&[][..], |agent| agent.as_bytes().trim_ascii());
            self.agent_sets().classify(agent)
        })
    }
}

impl WafRequest<'_> {
    /// A clearance answers a challenge and nothing else, so it turns one into `Pass` and not
    /// `Bypass`: the remaining rules still apply. A rule that checks several conditions must settle
    /// each verdict before stopping, or a settled challenge would hide its later conditions.
    #[must_use]
    pub fn settle(&self, verdict: WafVerdict) -> WafVerdict {
        let WafVerdict::Challenge(demand) = verdict else {
            return verdict;
        };
        let is_tool = |ja4: &crate::tls::Ja4Fingerprint| {
            self.policy
                .is_some_and(|policy| policy.anti_bot.is_tool_fingerprint(ja4))
        };
        if self
            .clearance
            .passes(self.req.headers(), self.ctx, demand, &is_tool)
        {
            WafVerdict::Pass
        } else {
            verdict
        }
    }
}

/// `decision` also reports a whitelist `Bypass`, which forwards the request and so has no `response`.
pub(crate) struct Enforcement {
    pub decision: Option<WafDecision>,
    pub response: Option<Response<RespBody>>,
    /// A `Set-Cookie` that extends the client's clearance to the transport it just moved to.
    pub refresh: Option<HeaderValue>,
    /// For the backend, when the request goes on to it.
    pub admission: Option<crate::adaptive::Admission>,
}

/// Synchronous because all rules are CPU-only checks, which spares a boxed future per rule per request.
pub trait WafRule: Send + Sync + 'static {
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision>;

    /// Also runs after an earlier rule stopped the request, unless that was a whitelist `Bypass`, and
    /// can then only make the decision stricter. A flood that keeps being challenged must still
    /// reach a rate limit and its ban.
    fn counts_stopped_requests(&self) -> bool {
        false
    }
}

impl<F> WafRule for F
where
    F: Fn(&WafRequest<'_>) -> Option<WafDecision> + Send + Sync + 'static,
{
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        self(request)
    }
}

#[derive(Clone)]
pub struct WafEngine {
    rules: Vec<Arc<dyn WafRule>>,
    ban_sink: Arc<dyn BanSink>,
    ban_lookup: Option<Arc<dyn BanLookup>>,
    manual_bans: Option<ManualBans>,
    ip_sets: Option<IpSetManager>,
    policies: Arc<PolicyCache>,
    scans: Arc<scan::ScanTracker>,
    trust: Arc<trust::TrustTracker>,
    unsolved: Arc<unsolved::UnsolvedTracker>,
    induced: Arc<induced::InducedTracker>,
    logins: Arc<login::LoginTracker>,
    pentests: Arc<pentest::PentestTracker>,
}

impl Default for WafEngine {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            ban_sink: Arc::new(NoopBanSink),
            ban_lookup: None,
            manual_bans: None,
            ip_sets: None,
            policies: Arc::default(),
            scans: Arc::default(),
            trust: Arc::default(),
            unsolved: Arc::default(),
            induced: Arc::default(),
            logins: Arc::default(),
            pentests: Arc::default(),
        }
    }
}

impl fmt::Debug for WafEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WafEngine")
            .field("rules", &self.rules.len())
            .finish_non_exhaustive()
    }
}

/// What the rules of [`WafEngine::standard`] look at, in order.
pub(crate) const STANDARD_LAYERS: [&str; 7] = [
    "expression",
    "network",
    "api",
    "crs",
    "bots",
    "path",
    "rate",
];

impl WafEngine {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn standard(ip_sets: IpSetManager) -> Self {
        // In the order of `STANDARD_LAYERS`.
        Self::new()
            .with_ip_sets(ip_sets)
            .with_rule(ExpressionFilter)
            .with_rule(NetworkFilter)
            .with_rule(crate::apiguard::ApiFilter)
            .with_rule(crs::CrsFilter)
            .with_rule(AntiBotFilter::new())
            .with_rule(PathFilter)
            .with_rule(RateLimitFilter::new())
    }

    /// Reports the first rule that [`Self::standard`] layers would have to skip.
    pub fn validate(config: &DitchConfig) -> Result<(), WafConfigError> {
        config
            .domains
            .iter()
            .find_map(|domain| {
                if let DomainMode::Proxy(proxy) = &domain.mode
                    && let Err(message) = validate_upstream(proxy)
                {
                    return Some(WafConfigError::Upstream {
                        domain: domain.domain.clone(),
                        message,
                    });
                }
                let (_, errors) = DomainPolicy::compile(domain, config);
                errors.into_iter().next()
            })
            .map_or(Ok(()), Err)
    }

    #[must_use]
    pub fn with_rule(mut self, rule: impl WafRule) -> Self {
        self.rules.push(Arc::new(rule));
        self
    }

    #[must_use]
    pub fn with_ban_sink(mut self, ban_sink: Arc<dyn BanSink>) -> Self {
        self.ban_sink = ban_sink;
        self
    }

    #[must_use]
    pub fn with_ban_lookup(mut self, ban_lookup: Arc<dyn BanLookup>) -> Self {
        self.ban_lookup = Some(ban_lookup);
        self
    }

    /// Its subnets reach the kernel only as trie entries, which [`BanLookup`] does not read.
    #[must_use]
    pub fn with_manual_bans(mut self, manual_bans: ManualBans) -> Self {
        self.manual_bans = Some(manual_bans);
        self
    }

    #[must_use]
    pub fn with_ip_sets(mut self, ip_sets: IpSetManager) -> Self {
        self.ip_sets = Some(ip_sets);
        self
    }

    #[must_use]
    pub fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        let mut rules = self.rules.iter();
        let decision = rules
            .by_ref()
            .filter_map(|rule| rule.evaluate(request))
            .find(|decision| request.settle(decision.verdict).stops_pipeline())?;
        if decision.verdict == WafVerdict::Bypass {
            return Some(decision);
        }

        Some(
            rules
                .filter(|rule| rule.counts_stopped_requests())
                .filter_map(|rule| rule.evaluate(request))
                .fold(decision, |current, later| {
                    let severity = request.settle(later.verdict).severity();
                    // Of two bans the rate limit decides, because a bait file may answer in place
                    // of the other rules and would hide that the client is over its limit.
                    let stricter = severity > current.verdict.severity()
                        || (severity == current.verdict.severity()
                            && bans_for_rate(later.verdict)
                            && !bans_for_rate(current.verdict));
                    if stricter { later } else { current }
                }),
        )
    }

    /// What each rule says on its own, whatever the ones before it decided, and whether a
    /// clearance the client holds answers it. For the rule test.
    pub(crate) fn each_rule(
        &self,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
    ) -> Vec<Option<(WafDecision, bool)>> {
        let ip_sets = self.ip_sets.as_ref().map(IpSetManager::load);
        let compiled = self.policies.load(ctx.config_arc());
        let lookup = ip_sets.as_ref().map(|sets| sets.lookup(ctx.client_ip()));
        let request = WafRequest::new(req, ctx, lookup, &compiled);
        self.rules
            .iter()
            .map(|rule| {
                rule.evaluate(&request).map(|decision| {
                    let settled = request.settle(decision.verdict) != decision.verdict;
                    (decision, settled)
                })
            })
            .collect()
    }

    /// Returns the `Set-Cookie` value for a client that solved `tier`, or `None` if it cannot hold
    /// a clearance.
    #[must_use]
    pub fn issue_clearance(
        &self,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
        tier: ChallengeType,
    ) -> Option<HeaderValue> {
        self.policies.load(ctx.config_arc()).clearance()?.issue(
            req.headers(),
            ctx,
            tier,
            unix_now(),
        )
    }

    pub(crate) async fn verify_pow(
        &self,
        req: Request<ReqBody>,
        ctx: &RequestContext,
    ) -> Response<RespBody> {
        let compiled = self.policies.for_config(ctx.config_arc());
        verify_pow(compiled.clearance(), req, ctx).await
    }

    pub(crate) async fn verify_captcha(
        &self,
        turnstile: &TurnstileClient,
        req: Request<ReqBody>,
        ctx: &RequestContext,
    ) -> Response<RespBody> {
        let compiled = self.policies.for_config(ctx.config_arc());
        verify_captcha(compiled.clearance(), turnstile, req, ctx).await
    }

    /// Counts a `404` the backend or a static root answered. A client that reaches the threshold is
    /// banned, which XDP then enforces where it is active.
    /// Whether a refusal or 404 of a request that `foreign` says another page chose is spared the
    /// ban and the scan count. Each one counts, and past a limit per window it is not.
    pub(crate) fn spares_induced(&self, foreign: bool, client: IpAddr) -> bool {
        foreign && self.induced.spare(client, unix_now())
    }

    pub(crate) fn note_not_found(&self, ctx: &RequestContext) {
        if crate::emergency::bypassed() {
            return;
        }
        let Some(domain) = ctx.domain() else { return };
        let settings = domain
            .waf
            .scan_protection
            .resolve(&ctx.config().scan_protection);
        if !settings.enabled
            || domain.waf.paused
            || ctx.client().is_trusted_proxy
            || ctx.runtime().is_admin(ctx.client_ip())
        {
            return;
        }
        let client = ctx.client_ip();
        let verdict = self
            .scans
            .note(&domain.domain, client, &settings, std::time::Instant::now());
        match verdict {
            scan::ScanVerdict::Client => {
                tracing::warn!(%client, host = %domain.domain, "Banning a client for scanning paths");
            }
            scan::ScanVerdict::Network { first: true } => {
                tracing::warn!(%client, host = %domain.domain, "Banning clients of an IPv6 network for scanning paths");
            }
            _ => {}
        }
        if verdict.bans() {
            scan::ban(self.ban_sink.as_ref(), client, &settings);
        }
    }

    /// A refused form body counts against the client's standing like any other violation.
    pub(crate) fn note_violation(&self, ctx: &RequestContext) {
        if crate::emergency::bypassed() {
            return;
        }
        let Some(domain) = ctx.domain() else { return };
        let config = ctx.config();
        let window = crate::under_attack::settings_for(config, domain).trusted_window_secs;
        if window > 0 && !ctx.client().is_trusted_proxy {
            self.trust
                .note_violation(&domain.domain, ctx.client_ip(), window, unix_now());
        }
    }

    /// An attack found in a body, for the record of [`pentest`].
    fn note_attack(&self, req: &Request<ReqBody>, ctx: &RequestContext, rule_id: &str) {
        if let Some(settings) = self.pentest_settings(ctx)
            && !self.spares_induced(chosen_by_another_page(req.headers()), ctx.client_ip())
        {
            self.pentests.note(ctx, &settings, rule_id, unix_now());
        }
    }

    /// `path` is the hash of a path whose answer was an error the client may have provoked.
    pub(crate) fn note_error_path(&self, ctx: &RequestContext, path: u64) {
        if let Some(settings) = self.pentest_settings(ctx) {
            self.pentests.note_error(ctx, &settings, path, unix_now());
        }
    }

    fn pentest_settings(&self, ctx: &RequestContext) -> Option<crate::config::PentestGuardConfig> {
        if self.rules.is_empty()
            || crate::emergency::bypassed()
            || ctx.client().is_trusted_proxy
            || ctx.runtime().is_admin(ctx.client_ip())
        {
            return None;
        }
        pentest::settings(ctx)
    }

    /// Whether [`Self::inspect_bait_use`] has something to look at.
    pub(crate) fn may_carry_bait(
        &self,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
        earlier: Option<&WafDecision>,
    ) -> bool {
        ctx.domain().is_some_and(|d| d.waf.decoys.bait_files)
            && earlier.is_none_or(|decision| decision.verdict != WafVerdict::Bypass)
            && pentest::may_carry_bait(req)
            && self.pentest_settings(ctx).is_some()
    }

    /// Refuses a client that sends a password or key only a bait file held, and hands any other
    /// request on with its body intact.
    pub(crate) async fn inspect_bait_use(
        &self,
        req: Request<ReqBody>,
        ctx: &RequestContext,
    ) -> Result<Request<ReqBody>, Box<(Response<RespBody>, WafDecision)>> {
        let read_timeout = ctx.domain().map_or(Duration::from_secs(30), |domain| {
            Duration::from_millis(domain.limits.read_timeout_ms)
        });
        let secret = &ctx.config().server_secret_key;
        let (req, found) = pentest::body_holds_bait(req, secret, read_timeout).await;
        let Some(settings) = self.pentest_settings(ctx).filter(|_| found) else {
            return Ok(req);
        };
        if self.spares_induced(chosen_by_another_page(req.headers()), ctx.client_ip()) {
            return Ok(req);
        }
        let host = ctx.domain().map_or("", |domain| domain.domain.as_str());
        if self
            .pentests
            .is_news(host, ctx.client_ip(), settings.window_secs, unix_now())
        {
            tracing::warn!(client = %ctx.client_ip(), host, mode = ?settings.mode, "A client used a secret from a bait file");
        }
        let Some(decision) = pentest::verdict(ctx, &settings, BAIT_SECRET_RULE_ID) else {
            return Ok(req);
        };
        let compiled = self.policies.for_config(ctx.config_arc());
        match self.respond(&decision, &req, ctx, &compiled) {
            Some(response) => Err(Box::new((response, decision))),
            None => Ok(req),
        }
    }

    /// The ban L7 must enforce for `client`, if any. XDP sees only the proxy, so a client behind
    /// one is never dropped at L3; any other is, while XDP enforces.
    pub(crate) fn ban_at_l7(
        &self,
        client: &crate::server::metadata::ClientAddress,
        config: &DitchConfig,
    ) -> Option<BanPreset> {
        if crate::emergency::bypassed() {
            return None;
        }
        let at_l3 = self
            .ban_lookup
            .as_ref()
            .is_some_and(|lookup| lookup.enforced_at_l3());
        if client.proxy.is_none() && at_l3 {
            return None;
        }
        let client_ip = client.ip;
        self.ban_lookup
            .as_ref()
            .and_then(|lookup| {
                if client.proxy.is_some() {
                    lookup.live_ban_behind_proxy(client_ip)
                } else {
                    lookup.live_ban(client_ip)
                }
            })
            .filter(|preset| preset.drops_under(&config.xdp))
            .or_else(|| {
                self.manual_bans
                    .as_ref()
                    .filter(|manual| manual.blocks(client_ip, &config.node_id, unix_now()))
                    .map(|_| BanPreset::Manual)
            })
    }

    pub(crate) fn enforce_ban(
        &self,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
    ) -> Option<(Response<RespBody>, WafDecision)> {
        let client = ctx.client();
        let client_ip = client.ip;
        let preset = self.ban_at_l7(client, ctx.config())?;

        let ray_id = RayId::generate();
        debug!(%ray_id, %client_ip, ?preset, host = ctx.host(), "Rejected a banned client at L7");
        let status = StatusCode::FORBIDDEN;
        Some((
            rejection_response(status, req, ray_id),
            WafDecision::new(preset.ban_rule_id(), WafVerdict::Drop { status }),
        ))
    }

    pub(crate) fn enforce(&self, req: &Request<ReqBody>, ctx: &RequestContext) -> Enforcement {
        if self.rules.is_empty()
            || ctx.domain().is_some_and(|domain| domain.waf.paused)
            || crate::emergency::bypassed()
        {
            return Enforcement {
                decision: None,
                response: None,
                refresh: None,
                admission: None,
            };
        }

        let client_ip = ctx.client_ip();
        let ip_sets = self.ip_sets.as_ref().map(IpSetManager::load);
        let compiled = self.policies.load(ctx.config_arc());
        let request = WafRequest::new(
            req,
            ctx,
            ip_sets.as_ref().map(|sets| sets.lookup(client_ip)),
            &compiled,
        );
        let decision = self
            .evaluate(&request)
            .or_else(|| signatures::global().evaluate(&request))
            .or_else(|| adaptive::evaluate(&request, &self.trust, &self.unsolved))
            .or_else(|| {
                request.policy.and_then(|policy| {
                    policy
                        .under_attack
                        .evaluate(&request, &self.trust, &self.unsolved)
                })
            })
            .map(|decision| match request.policy {
                Some(policy) => policy
                    .under_attack
                    .escalate(&request, decision, &self.unsolved),
                None => decision,
            });
        let decision = pentest::evaluate(
            &request,
            decision.as_ref(),
            &self.pentests,
            || self.spares_induced(chosen_by_another_page(req.headers()), client_ip),
            unix_now(),
        )
        .or(decision);
        if let Some(policy) = request.policy {
            policy
                .under_attack
                .note(&request, decision.as_ref(), &self.trust);
        }
        let refresh = request.clearance.refresh();
        if let Some(domain) = ctx.domain()
            && let Some(decoy) = decoy::choose(
                domain.waf.decoys,
                &request.path.normalized,
                decision.as_ref(),
                || request.agent_match().has(crate::agents::AI_CRAWLER),
            )
        {
            let (response, decoy_decision) = decoy::respond(
                decoy,
                req,
                ctx.host(),
                domain.waf.decoys.tarpit_secs,
                &ctx.config().server_secret_key,
            );
            debug!(
                rule_id = %decoy_decision.rule_id,
                replaced = ?decision.as_ref().map(|decision| decision.rule_id.as_str()),
                %client_ip,
                host = ctx.host(),
                "WAF answered with a decoy"
            );
            return Enforcement {
                decision: Some(decoy_decision),
                response: Some(response),
                refresh,
                admission: None,
            };
        }
        let Some(decision) = decision else {
            return Enforcement {
                decision: None,
                response: None,
                refresh,
                admission: Some(adaptive::admission(&request, &self.trust, false)),
            };
        };
        let admission = (decision.verdict == WafVerdict::Bypass)
            .then(|| adaptive::admission(&request, &self.trust, true));

        let response = self.respond(&decision, req, ctx, &compiled);
        Enforcement {
            decision: Some(decision),
            response,
            refresh,
            admission,
        }
    }

    fn respond(
        &self,
        decision: &WafDecision,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
        compiled: &CompiledConfig,
    ) -> Option<Response<RespBody>> {
        let client_ip = ctx.client_ip();
        let ray_id = RayId::generate();
        debug!(
            %ray_id,
            rule_id = %decision.rule_id,
            verdict = ?decision.verdict,
            %client_ip,
            host = ctx.host(),
            "WAF stopped request"
        );

        match decision.verdict {
            WafVerdict::Pass | WafVerdict::Bypass => None,
            WafVerdict::Drop { status } => Some(rejection_response(status, req, ray_id)),
            WafVerdict::FullDrop {
                status,
                ban_secs,
                preset,
            } => {
                // Banning a trusted proxy would cut off every client behind it, and a single request
                // a browser sent on another page's behalf would ban whoever that page chose.
                if ban_secs > 0
                    && !ctx.client().is_trusted_proxy
                    && !ctx.runtime().is_admin(client_ip)
                    && (preset == BanPreset::RateLimit
                        || !self.spares_induced(chosen_by_another_page(req.headers()), client_ip))
                {
                    self.ban_sink.ban_for_rule(
                        BanRequest {
                            ip: client_ip,
                            duration: Duration::from_secs(ban_secs),
                            preset,
                        },
                        &decision.rule_id,
                    );
                }
                Some(rejection_response(status, req, ray_id))
            }
            WafVerdict::Challenge(demand) => Some(without_body_for_head(
                challenge_response(compiled.clearance(), req, ctx, demand),
                req,
            )),
        }
    }

    /// Holds back up to `path_filter.lfi.inspect_form_body_bytes` of a form body, scans its fields,
    /// and hands the request on with the body intact. A body that is compressed, or that stalls past
    /// the read timeout before the filters have seen their share, is refused. `earlier` is what [`Self::enforce`] decided, as a whitelist
    /// `Bypass` covers the body too.
    pub(crate) async fn inspect_form_body(
        &self,
        req: Request<ReqBody>,
        ctx: &RequestContext,
        earlier: Option<&WafDecision>,
    ) -> Result<Request<ReqBody>, Box<(Response<RespBody>, WafDecision)>> {
        if http_body::Body::is_end_stream(req.body())
            || self.rules.is_empty()
            || earlier.is_some_and(|decision| decision.verdict == WafVerdict::Bypass)
            || crate::emergency::bypassed()
        {
            return Ok(req);
        }
        if ctx.domain().is_some_and(|domain| domain.waf.paused) {
            return Ok(req);
        }
        let compiled = self.policies.for_config(ctx.config_arc());
        let Some(policy) = ctx.domain_index().and_then(|index| compiled.domain(index)) else {
            return Ok(req);
        };
        let lfi = policy.path.lfi().filter(|lfi| lfi.body_bytes > 0);
        let injections = policy
            .path
            .injections()
            .iter()
            .filter(|injection| injection.body_bytes > 0);
        let wanted = injections
            .clone()
            .map(|injection| injection.body_bytes)
            .chain(lfi.map(|lfi| lfi.body_bytes))
            .max()
            .unwrap_or(0);
        if wanted == 0 {
            return Ok(req);
        }
        let Some(form) = FormKind::of(&req) else {
            return Ok(req);
        };

        let Some(index) = ctx.domain_index() else {
            return Ok(req);
        };
        let is_tool = |ja4: &crate::tls::Ja4Fingerprint| policy.anti_bot.is_tool_fingerprint(ja4);
        let passes = |req: &Request<ReqBody>, verdict: WafVerdict| {
            matches!(verdict, WafVerdict::Challenge(demand)
                if ClearanceCheck::new(compiled.clearance()).passes(req.headers(), ctx, demand, &is_tool))
        };
        let refuse = |req: &Request<ReqBody>, rule_id: &'static str, status: StatusCode| {
            // Nothing the filters could find would stop this client.
            let waived = injections
                .clone()
                .map(|injection| injection.verdict)
                .chain(lfi.map(|lfi| lfi.verdict))
                .all(|verdict| passes(req, verdict));
            let decision = WafDecision::new(rule_id, WafVerdict::Drop { status });
            (!waived)
                .then(|| self.respond(&decision, req, ctx, &compiled))
                .flatten()
                .map(|response| Box::new((response, decision)))
        };
        if body::is_encoded(req.headers()) {
            let status = StatusCode::UNSUPPORTED_MEDIA_TYPE;
            return match refuse(&req, body::ENCODED_RULE_ID, status) {
                Some(refused) => Err(refused),
                None => Ok(req),
            };
        }

        let read_timeout = ctx.domain().map_or(Duration::from_secs(30), |domain| {
            Duration::from_millis(domain.limits.read_timeout_ms)
        });
        let (parts, body) = req.into_parts();
        let held = body::buffer_prefix(body, wanted, read_timeout).await;
        let req = Request::from_parts(parts, held.body);
        let prefix = held.prefix;
        if held.stalled
            && let Some(refused) = refuse(&req, body::SLOW_RULE_ID, StatusCode::REQUEST_TIMEOUT)
        {
            return Err(refused);
        }
        // A large body is scanned off the async workers, which every other request needs.
        let found = if prefix.len() > INLINE_SCAN_BYTES {
            let (compiled, prefix) = (Arc::clone(&compiled), prefix.clone());
            tokio::task::spawn_blocking(move || scan_form(&compiled, index, &prefix, &form))
                .await
                .ok()
                .flatten()
        } else {
            scan_form(&compiled, index, &prefix, &form)
        };
        let Some((rule_id, verdict)) = found else {
            return Ok(req);
        };
        if passes(&req, verdict) {
            return Ok(req);
        }
        let decision = WafDecision::new(rule_id, verdict);
        self.note_attack(&req, ctx, rule_id);
        match self.respond(&decision, &req, ctx, &compiled) {
            Some(response) => Err(Box::new((response, decision))),
            None => Ok(req),
        }
    }
}

impl WafEngine {
    /// The OWASP CRS subset over a form, multipart or JSON body, which [`crs::CrsFilter`] left for here.
    pub(crate) async fn inspect_crs_body(
        &self,
        req: Request<ReqBody>,
        ctx: &RequestContext,
        earlier: Option<&WafDecision>,
    ) -> Result<Request<ReqBody>, Box<(Response<RespBody>, WafDecision)>> {
        if crate::emergency::bypassed() {
            return Ok(req);
        }
        let (req, decision) = match crs::inspect_body(req, ctx, earlier).await {
            Ok(req) => return Ok(req),
            Err(refused) => *refused,
        };
        self.note_attack(&req, ctx, &decision.rule_id);
        let compiled = self.policies.for_config(ctx.config_arc());
        let response = self
            .respond(&decision, &req, ctx, &compiled)
            .unwrap_or_else(|| {
                let mut response =
                    Response::new(crate::server::handler::full_response_body("Forbidden\n"));
                *response.status_mut() = StatusCode::FORBIDDEN;
                response
            });
        Err(Box::new((response, decision)))
    }
}

impl WafEngine {
    /// Counts a sign-in attempt before the backend sees it, so that parallel guesses cannot
    /// outrun the answers, and refuses one past the limits. The attempt it returns must be
    /// settled with the backend's answer; one that never gets an answer stays counted.
    pub(crate) async fn check_login(
        &self,
        req: Request<ReqBody>,
        ctx: &RequestContext,
        earlier: Option<&WafDecision>,
    ) -> Result<
        (Request<ReqBody>, Option<login::LoginAttempt>),
        Box<(Response<RespBody>, WafDecision)>,
    > {
        let Some(domain) = ctx.domain() else {
            return Ok((req, None));
        };
        if domain.waf.login.mode == crate::config::LoginMode::Off
            || domain.waf.paused
            || earlier.is_some_and(|decision| decision.verdict == WafVerdict::Bypass)
            || crate::emergency::bypassed()
        {
            return Ok((req, None));
        }
        let compiled = self.policies.for_config(ctx.config_arc());
        let Some(policy) = ctx.domain_index().and_then(|index| compiled.domain(index)) else {
            return Ok((req, None));
        };
        let Some((login, endpoint)) = policy
            .login
            .as_ref()
            .and_then(|login| Some((login, login.endpoint(&req)?)))
        else {
            return Ok((req, None));
        };
        let read_timeout = Duration::from_millis(domain.limits.read_timeout_ms);
        let (req, accounts) = login::accounts(req, endpoint, read_timeout).await;
        let attempt = login::LoginAttempt::new(
            Arc::clone(&self.logins),
            login,
            endpoint,
            (!ctx.client().is_trusted_proxy).then(|| ctx.client_ip()),
            &accounts,
        );
        let is_tool = |ja4: &crate::tls::Ja4Fingerprint| policy.anti_bot.is_tool_fingerprint(ja4);
        let clearance = ClearanceCheck::new(compiled.clearance());
        let decision = attempt.judge(login).filter(|decision| {
            !matches!(decision.verdict, WafVerdict::Challenge(demand)
                if clearance.passes(req.headers(), ctx, demand, &is_tool))
        });
        let Some(decision) = decision else {
            return Ok((req, Some(attempt)));
        };
        if login.observes() {
            ctx.observed(&decision.rule_id);
            return Ok((req, Some(attempt)));
        }
        attempt.refund();
        match self.respond(&decision, &req, ctx, &compiled) {
            Some(response) => Err(Box::new((response, decision))),
            None => Ok((req, None)),
        }
    }
}

const INLINE_SCAN_BYTES: usize = 64 * 1024;

/// Each filter sees no more of the body than its own limit, as the larger buffer is another
/// filter's choice. Filters usually share a limit, so the body is split once per distinct one.
fn scan_form(
    compiled: &CompiledConfig,
    index: usize,
    prefix: &[u8],
    form: &FormKind,
) -> Option<(&'static str, WafVerdict)> {
    let policy = compiled.domain(index)?;
    let lfi = policy.path.lfi().filter(|lfi| lfi.body_bytes > 0);
    let mut split: Vec<(usize, Vec<Cow<'_, [u8]>>)> = Vec::new();
    let mut fields = |limit: usize| -> Vec<Cow<'_, [u8]>> {
        let limit = prefix.len().min(limit);
        if let Some((_, fields)) = split.iter().find(|(seen, _)| *seen == limit) {
            return fields.clone();
        }
        let prefix = &prefix[..limit];
        let fields: Vec<Cow<'_, [u8]>> = match form {
            FormKind::UrlEncoded => lfi::query_fields(prefix).map(Cow::Borrowed).collect(),
            FormKind::Multipart(boundaries) => {
                let (mut fields, mut split) = (Vec::new(), false);
                for boundary in boundaries {
                    if lfi::find(prefix, format!("--{boundary}").as_bytes()).is_some() {
                        split = true;
                        fields.extend(lfi::multipart_fields(prefix, boundary));
                    }
                }
                if !split {
                    fields.push(Cow::Borrowed(prefix));
                }
                fields
            }
        };
        split.push((limit, fields.clone()));
        fields
    };
    lfi.and_then(|lfi| {
        let targets = &lfi.targets;
        fields(lfi.body_bytes)
            .into_iter()
            .find_map(|value| lfi::scan(&value, lfi::Placement::Value, targets))
            .map(|rule| (rule.rule_id(), lfi.verdict))
    })
    .or_else(|| {
        policy
            .path
            .injections()
            .iter()
            .filter(|injection| injection.body_bytes > 0)
            .find_map(|injection| {
                fields(injection.body_bytes)
                    .into_iter()
                    .find_map(|value| inject::scan(&value, injection.kind))
                    .map(|rule_id| (rule_id, injection.verdict))
            })
    })
}

enum FormKind {
    UrlEncoded,
    /// Each boundary a backend might use. A body that none of them splits is inspected as a
    /// single value.
    Multipart(Vec<String>),
}

impl FormKind {
    fn of(req: &Request<ReqBody>) -> Option<Self> {
        body::media_types(req.headers()).find_map(|(essence, value)| {
            if essence.eq_ignore_ascii_case(b"application/x-www-form-urlencoded") {
                Some(Self::UrlEncoded)
            } else {
                essence
                    .eq_ignore_ascii_case(b"multipart/form-data")
                    .then(|| Self::Multipart(boundaries(value)))
            }
        })
    }
}

/// Each boundary a backend might read from a multipart `Content-Type`.
fn boundaries(content_type: &HeaderValue) -> Vec<String> {
    lfi::multipart_boundaries(&String::from_utf8_lossy(content_type.as_bytes()))
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn bans_for_rate(verdict: WafVerdict) -> bool {
    matches!(
        verdict,
        WafVerdict::FullDrop {
            preset: BanPreset::RateLimit,
            ..
        }
    )
}

pub(crate) fn rejection_response(
    status: StatusCode,
    req: &Request<ReqBody>,
    ray_id: RayId,
) -> Response<RespBody> {
    let reason = status.canonical_reason().unwrap_or("Request rejected");
    let resp = early_rejection_response(status, reason, req.version(), true);
    without_body_for_head(mark_rejected(resp, ray_id), req)
}

/// Only hyper's HTTP/1 path drops a HEAD body. HTTP/3 sends it, and HTTP/2 clients reset the stream.
pub(crate) fn without_body_for_head(
    mut resp: Response<RespBody>,
    req: &Request<ReqBody>,
) -> Response<RespBody> {
    if *req.method() == Method::HEAD {
        *resp.body_mut() = empty_response_body();
    }
    resp
}

/// Name and value of each request cookie, in bytes that need not be ASCII.
pub(crate) fn cookies(
    headers: &http::HeaderMap,
) -> impl Iterator<Item = (std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>)> {
    headers
        .get_all(http::header::COOKIE)
        .iter()
        .flat_map(|header| header.as_bytes().split(|byte| *byte == b';'))
        .map(|pair| {
            let pair = pair.trim_ascii();
            let at = pair.iter().position(|byte| *byte == b'=');
            let (name, value) = at.map_or((pair, &[][..]), |at| (&pair[..at], &pair[at + 1..]));
            (
                String::from_utf8_lossy(name.trim_ascii()),
                String::from_utf8_lossy(value.trim_ascii()),
            )
        })
}

/// Browsers mark requests a page made them send, always with all three fetch metadata headers and
/// in combinations a browser can produce. A client that sets them itself is still refused, and is
/// spared the ban only up to [`WafEngine::spares_induced`]'s limit.
pub(crate) fn chosen_by_another_page(headers: &http::HeaderMap) -> bool {
    const SITE: http::HeaderName = http::HeaderName::from_static("sec-fetch-site");
    const MODE: http::HeaderName = http::HeaderName::from_static("sec-fetch-mode");
    const DEST: http::HeaderName = http::HeaderName::from_static("sec-fetch-dest");
    let value = |name: &http::HeaderName| headers.get(name).and_then(|value| value.to_str().ok());
    let (Some(site), Some(mode), Some(dest)) = (value(&SITE), value(&MODE), value(&DEST)) else {
        return false;
    };
    let one_of =
        |value: &str, tokens: &[&str]| tokens.iter().any(|t| value.eq_ignore_ascii_case(t));
    let site_known = one_of(site, &["cross-site", "same-site", "same-origin", "none"]);
    let mode_known = one_of(
        mode,
        &["cors", "navigate", "no-cors", "same-origin", "websocket"],
    );
    let navigable = one_of(dest, &["document", "iframe", "frame", "embed", "object"]);
    if !site_known || !mode_known || mode.eq_ignore_ascii_case("navigate") != navigable {
        return false;
    }
    let cross = one_of(site, &["cross-site", "same-site"]);
    let subresource = !one_of(dest, &["document", "empty"]);
    cross || subresource
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DitchConfig, WafAction};
    use crate::server::metadata::ConnectionMetadata;
    use http::Version;
    use http::header::{CACHE_CONTROL, CONNECTION};
    use http_body_util::BodyExt;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct RecordingSink(Mutex<Vec<BanRequest>>);

    impl BanSink for RecordingSink {
        fn ban(&self, request: BanRequest) {
            self.0.lock().expect("sink lock").push(request);
        }
    }

    impl RecordingSink {
        fn bans(&self) -> Vec<BanRequest> {
            self.0.lock().expect("sink lock").clone()
        }
    }

    fn get_request() -> Request<ReqBody> {
        Request::new(empty_response_body())
    }

    fn context(peer: &str) -> RequestContext {
        let peer: SocketAddr = peer.parse().expect("peer address");
        let local: SocketAddr = "127.0.0.1:443".parse().expect("local address");
        RequestContext::new(
            Arc::new(ConnectionMetadata::plaintext(peer, local)),
            Arc::new(DitchConfig::default()),
            "example.com".to_string(),
            None,
        )
    }

    fn always(rule_id: &'static str, verdict: WafVerdict) -> impl WafRule {
        move |_: &WafRequest<'_>| Some(WafDecision::new(rule_id, verdict))
    }

    fn counting(calls: &Arc<AtomicUsize>, verdict: Option<WafVerdict>) -> impl WafRule {
        let calls = Arc::clone(calls);
        move |_: &WafRequest<'_>| {
            calls.fetch_add(1, Ordering::SeqCst);
            verdict.map(|verdict| WafDecision::new("counted", verdict))
        }
    }

    fn decide(engine: &WafEngine) -> Option<WafDecision> {
        let (req, ctx) = (get_request(), context("192.0.2.1:1000"));
        engine.evaluate(&WafRequest {
            req: &req,
            ctx: &ctx,
            client_ip: ctx.connection().peer_addr.ip(),
            ip_sets: None,
            agent: AgentCategories::default(),
            policy: None,
            path: RequestPath::parse(req.uri()),
            clearance: ClearanceCheck::default(),
        })
    }

    const DROP: WafVerdict = WafVerdict::Drop {
        status: StatusCode::FORBIDDEN,
    };

    #[test]
    fn empty_pipeline_lets_the_request_through() {
        assert_eq!(decide(&WafEngine::new()), None);
    }

    #[test]
    fn non_matching_rules_and_plain_pass_continue_to_the_next_rule() {
        let last = Arc::new(AtomicUsize::new(0));
        let engine = WafEngine::new()
            .with_rule(|_: &WafRequest<'_>| None)
            .with_rule(always("geoip-pl", WafVerdict::Pass))
            .with_rule(counting(&last, None));

        assert_eq!(decide(&engine), None);
        assert_eq!(last.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn stopping_verdicts_end_the_pipeline_at_the_first_match() {
        for verdict in [
            WafVerdict::Bypass,
            DROP,
            WafVerdict::Challenge(None),
            WafVerdict::from_action(WafAction::FullDrop, 60),
        ] {
            let later = Arc::new(AtomicUsize::new(0));
            let engine = WafEngine::new()
                .with_rule(always("first", WafVerdict::Pass))
                .with_rule(always("deciding", verdict))
                .with_rule(counting(&later, Some(DROP)));

            let decision = decide(&engine).expect("a rule stopped the pipeline");

            assert_eq!(decision, WafDecision::new("deciding", verdict));
            assert_eq!(later.load(Ordering::SeqCst), 0, "{verdict:?}");
        }
    }

    struct CountsEverything {
        calls: Arc<AtomicUsize>,
        verdict: Option<WafVerdict>,
    }

    impl WafRule for CountsEverything {
        fn evaluate(&self, _request: &WafRequest<'_>) -> Option<WafDecision> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.verdict
                .map(|verdict| WafDecision::new("rate-limit", verdict))
        }

        fn counts_stopped_requests(&self) -> bool {
            true
        }
    }

    fn counts_everything(
        calls: &Arc<AtomicUsize>,
        verdict: Option<WafVerdict>,
    ) -> CountsEverything {
        CountsEverything {
            calls: Arc::clone(calls),
            verdict,
        }
    }

    #[test]
    fn a_counting_rule_sees_requests_an_earlier_rule_stopped() {
        for verdict in [
            DROP,
            WafVerdict::Challenge(None),
            WafVerdict::from_action(WafAction::FullDrop, 60),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let engine = WafEngine::new()
                .with_rule(always("geoip", verdict))
                .with_rule(counts_everything(&calls, None));

            assert_eq!(decide(&engine), Some(WafDecision::new("geoip", verdict)));
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{verdict:?}");
        }
    }

    #[test]
    fn a_hard_rate_limit_decides_over_a_ban_a_bait_file_would_replace() {
        let ban = |preset| WafVerdict::FullDrop {
            status: StatusCode::FORBIDDEN,
            ban_secs: 60,
            preset,
        };
        let engine = WafEngine::new()
            .with_rule(always("path:sensitive-file", ban(BanPreset::DitchDdos)))
            .with_rule(counts_everything(
                &Arc::new(AtomicUsize::new(0)),
                Some(ban(BanPreset::RateLimit)),
            ));
        let decision = decide(&engine).expect("a decision");
        assert!(bans_for_rate(decision.verdict));
    }

    #[test]
    fn a_whitelist_bypass_is_not_counted() {
        let calls = Arc::new(AtomicUsize::new(0));
        let engine = WafEngine::new()
            .with_rule(always("whitelist", WafVerdict::Bypass))
            .with_rule(counts_everything(&calls, Some(DROP)));

        assert_eq!(decide(&engine).expect("decision").rule_id, "whitelist");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_counting_rule_escalates_but_never_relaxes() {
        let full_drop = WafVerdict::from_action(WafAction::FullDrop, 60);
        for (earlier, later, expected) in [
            (WafVerdict::Challenge(None), full_drop, "rate-limit"),
            (WafVerdict::Challenge(None), DROP, "rate-limit"),
            (DROP, full_drop, "rate-limit"),
            (
                WafVerdict::Challenge(None),
                WafVerdict::Challenge(None),
                "geoip",
            ),
            (DROP, WafVerdict::Challenge(None), "geoip"),
            (full_drop, DROP, "geoip"),
            (DROP, WafVerdict::Bypass, "geoip"),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let engine = WafEngine::new()
                .with_rule(always("geoip", earlier))
                .with_rule(counts_everything(&calls, Some(later)));

            let decision = decide(&engine).expect("decision");

            assert_eq!(decision.rule_id, expected, "{earlier:?} then {later:?}");
        }
    }

    struct Banned(Option<BanPreset>);

    impl BanLookup for Banned {
        fn live_ban(&self, _ip: IpAddr) -> Option<BanPreset> {
            self.0
        }

        fn enforced_at_l3(&self) -> bool {
            false
        }
    }

    fn ban_check(engine: &WafEngine, config: DitchConfig) -> Option<(StatusCode, WafDecision)> {
        let peer: SocketAddr = "192.0.2.1:1000".parse().expect("peer address");
        let local: SocketAddr = "127.0.0.1:443".parse().expect("local address");
        let ctx = RequestContext::new(
            Arc::new(ConnectionMetadata::plaintext(peer, local)),
            Arc::new(config),
            "example.com".to_string(),
            None,
        );
        engine
            .enforce_ban(&get_request(), &ctx)
            .map(|(resp, decision)| (resp.status(), decision))
    }

    #[test]
    fn a_ban_xdp_does_not_drop_is_rejected_at_l7() {
        let engine = WafEngine::new().with_ban_lookup(Arc::new(Banned(Some(BanPreset::RateLimit))));

        let (status, decision) = ban_check(&engine, DitchConfig::default()).expect("rejected");

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(decision.rule_id, "ban:ratelimit");
        assert_eq!(decision.verdict, DROP);
    }

    #[test]
    fn the_l7_ban_check_follows_the_xdp_preset_switches() {
        let mut config = DitchConfig::default();
        config.xdp.preset_ditchddos = false;
        config.xdp.preset_ratelimit = false;

        for (preset, rejected) in [
            (BanPreset::DitchDdos, false),
            (BanPreset::RateLimit, false),
            (BanPreset::Manual, true),
        ] {
            let engine = WafEngine::new().with_ban_lookup(Arc::new(Banned(Some(preset))));

            assert_eq!(
                ban_check(&engine, config.clone()).is_some(),
                rejected,
                "{preset:?}"
            );
        }
    }

    struct EnforcedAtL3;

    impl BanLookup for EnforcedAtL3 {
        fn live_ban(&self, _ip: IpAddr) -> Option<BanPreset> {
            None
        }

        fn enforced_at_l3(&self) -> bool {
            true
        }
    }

    fn manually_banned(target: &str, scope: crate::bans::BanScope) -> ManualBans {
        let manual = ManualBans::in_memory();
        manual
            .edit(|bans| {
                bans.push(crate::bans::ManualBan {
                    target: target.parse().expect("target"),
                    expires_at: None,
                    note: String::new(),
                    scope,
                    created_at: 0,
                    created_by: None,
                });
                Ok::<_, String>(())
            })
            .expect("edit");
        manual
    }

    #[test]
    fn a_manual_subnet_is_rejected_at_l7_unless_xdp_drops_it() {
        use crate::bans::BanScope;
        let config = DitchConfig {
            node_id: "edge-1".to_string(),
            ..DitchConfig::default()
        };
        let without_xdp = WafEngine::new()
            .with_ban_lookup(Arc::new(Banned(None)))
            .with_manual_bans(manually_banned("192.0.2.0/24", BanScope::All));

        let (status, decision) = ban_check(&without_xdp, config.clone()).expect("rejected");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(decision.rule_id, "ban:manual");

        let elsewhere = WafEngine::new().with_manual_bans(manually_banned(
            "192.0.2.0/24",
            BanScope::Nodes(vec!["edge-2".to_string()]),
        ));
        assert!(
            ban_check(&elsewhere, config.clone()).is_none(),
            "out of scope"
        );

        let at_l3 = WafEngine::new()
            .with_ban_lookup(Arc::new(EnforcedAtL3))
            .with_manual_bans(manually_banned("192.0.2.0/24", BanScope::All));
        assert!(
            ban_check(&at_l3, config).is_none(),
            "XDP drops it before L7"
        );
    }

    #[test]
    fn no_ban_or_no_lookup_lets_the_request_on() {
        let unbanned = WafEngine::new().with_ban_lookup(Arc::new(Banned(None)));

        assert!(ban_check(&unbanned, DitchConfig::default()).is_none());
        assert!(ban_check(&WafEngine::new(), DitchConfig::default()).is_none());
    }

    #[test]
    fn rules_run_in_the_order_they_were_added() {
        let engine = WafEngine::new()
            .with_rule(always("first", DROP))
            .with_rule(always("second", WafVerdict::Bypass));

        assert_eq!(decide(&engine).expect("decision").rule_id, "first");
    }

    #[test]
    fn dynamic_rule_ids_are_preserved() {
        let engine = WafEngine::new()
            .with_rule(|_: &WafRequest<'_>| Some(WafDecision::new(format!("path-{}", 7), DROP)));

        assert_eq!(decide(&engine).expect("decision").rule_id, "path-7");
    }

    #[test]
    fn rules_see_the_request_and_the_canonical_client_ip() {
        let seen = Arc::new(Mutex::new(None));
        let seen_by_rule = Arc::clone(&seen);
        let engine = WafEngine::new().with_rule(move |request: &WafRequest<'_>| {
            *seen_by_rule.lock().expect("lock") =
                Some((request.client_ip, request.ctx.host().to_string()));
            None
        });
        let (req, ctx) = (get_request(), context("[::ffff:192.0.2.9]:1000"));

        assert!(engine.enforce(&req, &ctx).response.is_none());

        let (ip, host) = seen.lock().expect("lock").clone().expect("rule ran");
        assert_eq!(ip, "192.0.2.9".parse::<IpAddr>().expect("ip"));
        assert_eq!(host, "example.com");
    }

    #[test]
    fn bypass_and_empty_pipeline_forward_the_request() {
        let (req, ctx) = (get_request(), context("192.0.2.1:1000"));

        let bypass = WafEngine::new().with_rule(always("whitelist", WafVerdict::Bypass));

        assert!(bypass.enforce(&req, &ctx).response.is_none());
        assert!(WafEngine::new().enforce(&req, &ctx).response.is_none());
    }

    #[test]
    fn enforcement_reports_the_deciding_rule_even_when_it_forwards_the_request() {
        let (req, ctx) = (get_request(), context("192.0.2.1:1000"));

        let bypass = WafEngine::new()
            .with_rule(always("whitelist", WafVerdict::Bypass))
            .enforce(&req, &ctx);
        let dropped = WafEngine::new()
            .with_rule(always("scanner", DROP))
            .enforce(&req, &ctx);
        let clean = WafEngine::new()
            .with_rule(always("geoip", WafVerdict::Pass))
            .enforce(&req, &ctx);

        assert_eq!(bypass.decision.expect("bypass").rule_id, "whitelist");
        assert!(bypass.response.is_none());
        assert_eq!(dropped.decision.expect("drop").rule_id, "scanner");
        assert!(dropped.response.is_some());
        assert!(clean.decision.is_none());
        assert!(clean.response.is_none());
    }

    #[test]
    fn full_drop_bans_the_canonical_ip_for_the_rule_duration() {
        let sink = Arc::new(RecordingSink::default());
        let engine = WafEngine::new()
            .with_ban_sink(sink.clone())
            .with_rule(always(
                "scanner",
                WafVerdict::from_action(WafAction::FullDrop, 3600),
            ));
        let (req, ctx) = (get_request(), context("[::ffff:192.0.2.9]:1000"));

        let resp = engine.enforce(&req, &ctx).response.expect("rejected");

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            sink.bans(),
            [BanRequest {
                ip: "192.0.2.9".parse().expect("ip"),
                duration: Duration::from_secs(3600),
                preset: BanPreset::DitchDdos,
            }]
        );
    }

    #[test]
    fn fetch_metadata_classification_matches_the_lowercasing_oracle() {
        fn oracle(headers: &http::HeaderMap) -> bool {
            let value = |name: &str| {
                headers
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_ascii_lowercase)
            };
            let (Some(site), Some(mode), Some(dest)) = (
                value("sec-fetch-site"),
                value("sec-fetch-mode"),
                value("sec-fetch-dest"),
            ) else {
                return false;
            };
            let site_known = matches!(
                site.as_str(),
                "cross-site" | "same-site" | "same-origin" | "none"
            );
            let mode_known = matches!(
                mode.as_str(),
                "cors" | "navigate" | "no-cors" | "same-origin" | "websocket"
            );
            let navigable = matches!(
                dest.as_str(),
                "document" | "iframe" | "frame" | "embed" | "object"
            );
            if !site_known || !mode_known || (mode == "navigate") != navigable {
                return false;
            }
            let cross = site == "cross-site" || site == "same-site";
            let subresource = dest != "document" && dest != "empty";
            cross || subresource
        }
        let sites: &[Option<&[u8]>] = &[
            None,
            Some(b"cross-site"),
            Some(b"Same-Site"),
            Some(b"same-origin"),
            Some(b"NONE"),
            Some(b"other"),
            Some(b""),
            Some(b"cross-site\xff"),
        ];
        let modes: &[Option<&[u8]>] = &[
            None,
            Some(b"cors"),
            Some(b"NAVIGATE"),
            Some(b"no-cors"),
            Some(b"Same-Origin"),
            Some(b"websocket"),
            Some(b"navigatex"),
            Some(b"nav\xe9"),
        ];
        let dests: &[Option<&[u8]>] = &[
            None,
            Some(b"document"),
            Some(b"IFrame"),
            Some(b"frame"),
            Some(b"embed"),
            Some(b"OBJECT"),
            Some(b"empty"),
            Some(b"Empty"),
            Some(b"image"),
            Some(b"script"),
            Some(b"\xffdocument"),
        ];
        let mut matched = 0;
        for site in sites {
            for mode in modes {
                for dest in dests {
                    let mut headers = http::HeaderMap::new();
                    for (name, value) in [
                        ("sec-fetch-site", site),
                        ("sec-fetch-mode", mode),
                        ("sec-fetch-dest", dest),
                    ] {
                        if let Some(value) = value {
                            headers
                                .insert(name, http::HeaderValue::from_bytes(value).expect("value"));
                        }
                    }
                    let expected = oracle(&headers);
                    matched += usize::from(expected);
                    assert_eq!(
                        chosen_by_another_page(&headers),
                        expected,
                        "{site:?} {mode:?} {dest:?}"
                    );
                }
            }
        }
        assert!(matched > 0);
    }

    #[test]
    fn full_drop_from_another_page_is_refused_without_a_ban() {
        let sink = Arc::new(RecordingSink::default());
        let engine = WafEngine::new()
            .with_ban_sink(sink.clone())
            .with_rule(always(
                "path:sensitive-file",
                WafVerdict::FullDrop {
                    status: StatusCode::FORBIDDEN,
                    ban_secs: 3600,
                    preset: BanPreset::DitchDdos,
                },
            ));
        let ctx = context("192.0.2.9:1000");
        let with = |marks: &[(&'static str, &'static str)]| {
            let mut req = get_request();
            for (name, value) in marks {
                req.headers_mut()
                    .insert(*name, http::HeaderValue::from_static(value));
            }
            req
        };
        for marks in [
            [
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
            ],
            [
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-dest", "empty"),
            ],
            [
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-mode", "no-cors"),
                ("sec-fetch-dest", "image"),
            ],
        ] {
            let resp = engine
                .enforce(&with(&marks), &ctx)
                .response
                .expect("rejected");
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
        assert!(sink.bans().is_empty());

        for marks in [
            &[("sec-fetch-dest", "image")][..],
            &[
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "image"),
            ],
            &[
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
            ],
        ] {
            let ctx = context("192.0.2.10:1000");
            engine
                .enforce(&with(marks), &ctx)
                .response
                .expect("rejected");
        }
        assert_eq!(
            sink.bans().len(),
            3,
            "incomplete, impossible or own-page marks"
        );
    }

    #[test]
    fn marks_of_another_page_spare_a_client_only_up_to_a_limit() {
        let sink = Arc::new(RecordingSink::default());
        let engine = WafEngine::new()
            .with_ban_sink(sink.clone())
            .with_rule(always(
                "path:sensitive-file",
                WafVerdict::FullDrop {
                    status: StatusCode::FORBIDDEN,
                    ban_secs: 3600,
                    preset: BanPreset::DitchDdos,
                },
            ));
        let ctx = context("192.0.2.11:1000");
        let mut req = get_request();
        for (name, value) in [
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "no-cors"),
            ("sec-fetch-dest", "image"),
        ] {
            req.headers_mut()
                .insert(name, http::HeaderValue::from_static(value));
        }
        let mut refused = 0;
        while sink.bans().is_empty() {
            engine.enforce(&req, &ctx).response.expect("rejected");
            refused += 1;
            assert!(refused <= 100, "never banned");
        }
        assert!(refused > 10, "a page's few requests are spared");
    }

    #[test]
    fn full_drop_keeps_a_custom_status_and_preset() {
        let sink = Arc::new(RecordingSink::default());
        let engine = WafEngine::new()
            .with_ban_sink(sink.clone())
            .with_rule(always(
                "hard-limit",
                WafVerdict::FullDrop {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    ban_secs: 60,
                    preset: BanPreset::RateLimit,
                },
            ));
        let (req, ctx) = (get_request(), context("[2001:db8::1]:1000"));

        let resp = engine.enforce(&req, &ctx).response.expect("rejected");

        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(sink.bans()[0].preset, BanPreset::RateLimit);
        assert_eq!(
            sink.bans()[0].ip,
            "2001:db8::1".parse::<IpAddr>().expect("ip")
        );
    }

    #[test]
    fn zero_ban_duration_rejects_without_banning() {
        let sink = Arc::new(RecordingSink::default());
        let engine = WafEngine::new()
            .with_ban_sink(sink.clone())
            .with_rule(always(
                "no-ban",
                WafVerdict::from_action(WafAction::FullDrop, 0),
            ));
        let (req, ctx) = (get_request(), context("192.0.2.1:1000"));

        let resp = engine.enforce(&req, &ctx).response.expect("rejected");

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(sink.bans().is_empty());
    }

    #[test]
    fn drop_and_challenge_never_ban() {
        for verdict in [DROP, WafVerdict::Challenge(None)] {
            let sink = Arc::new(RecordingSink::default());
            let engine = WafEngine::new()
                .with_ban_sink(sink.clone())
                .with_rule(always("rule", verdict));
            let (req, ctx) = (get_request(), context("192.0.2.1:1000"));

            assert!(engine.enforce(&req, &ctx).response.is_some());
            assert!(sink.bans().is_empty(), "{verdict:?}");
        }
    }

    #[test]
    fn rejections_close_http1_connections_but_challenges_keep_them_open() {
        let (mut req, ctx) = (get_request(), context("192.0.2.1:1000"));
        *req.version_mut() = Version::HTTP_11;

        let drop = WafEngine::new()
            .with_rule(always("drop", DROP))
            .enforce(&req, &ctx)
            .response
            .expect("rejected");
        let challenge = WafEngine::new()
            .with_rule(always("challenge", WafVerdict::Challenge(None)))
            .enforce(&req, &ctx)
            .response
            .expect("challenged");

        assert_eq!(drop.headers()[CONNECTION], "close");
        assert!(!challenge.headers().contains_key(CONNECTION));
        assert_eq!(challenge.headers()[CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn head_requests_receive_no_body() {
        for verdict in [DROP, WafVerdict::Challenge(None)] {
            let (mut req, ctx) = (get_request(), context("192.0.2.1:1000"));
            *req.method_mut() = Method::HEAD;

            let resp = WafEngine::new()
                .with_rule(always("rule", verdict))
                .enforce(&req, &ctx)
                .response
                .expect("stopped");

            let body = resp.into_body().collect().await.expect("body").to_bytes();
            assert!(body.is_empty(), "{verdict:?}");
        }
    }
}
