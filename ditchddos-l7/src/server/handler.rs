use crate::challenge::{TurnstileClient, VERIFY_CAPTCHA_PATH, VERIFY_POW_PATH, WithoutAltSvc};
use crate::config::{DomainMode, ErrorPageConfig, ProtocolConfig, normalize_domain};
use crate::edge::{Answer, Edge, EdgeRequest, Source};
use crate::error_pages::{ErrorPages, PageRequest, is_rejection};
use crate::ipset::IpSetManager;
use crate::metrics::DomainMetrics;
use crate::notify::{AttackDetector, Observation};
use crate::optimization::{ResponseCache, execute_optimized_request};
use crate::proxy::body_limit::{CheckedContentLength, inspect_content_length};
use crate::proxy::{ReverseProxy, is_ws_upgrade_request, strip_host_port};
use crate::server::connection::SendLimits;
use crate::server::metadata::{ConnectionMetadata, RequestContext, TransportSecurity};
use crate::server::runtime::ConfigRuntime;
use crate::static_host::StaticFileServer;
use crate::telemetry::{RequestProbe, Telemetry};
use crate::tls::{ACME_CHALLENGE_PREFIX, AcmeChallengeStore};
use crate::uptime::UptimeFastPath;
use crate::waf::{WafDecision, WafEngine, WafVerdict};
use bytes::Bytes;
use http::header::{ALT_SVC, CACHE_CONTROL, CONTENT_TYPE, HOST, HeaderValue, SET_COOKIE};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::Body;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

const UPTIME_RULE_ID: &str = "uptime-monitor";
const CHALLENGE_VERIFY_RULE_ID: &str = "challenge-verify";
const PROTOCOL_POLICY_RULE_ID: &str = "protocol-policy";

#[derive(Debug, Error)]
pub enum BodyError {
    #[error("HTTP/1.1 or HTTP/2 stream body error: {0}")]
    Hyper(#[from] hyper::Error),

    #[error("HTTP/3 stream body error: {0}")]
    H3(#[from] h3::error::StreamError),

    #[error("request payload exceeded max_request_body_size limit")]
    PayloadTooLarge,

    #[error("client request body stream timed out")]
    ClientReadTimeout,

    #[error("upstream backend response stream timed out")]
    UpstreamReadTimeout,

    #[error("upstream backend stream error: {0}")]
    Upstream(#[source] hyper::Error),

    #[error("static file read error: {0}")]
    StaticFileIo(#[source] std::io::Error),

    #[error("gzip compression stream error: {0}")]
    Compression(#[source] std::io::Error),
}

pub type ReqBody = BoxBody<Bytes, BodyError>;
pub type RespBody = BoxBody<Bytes, BodyError>;

#[must_use]
pub fn empty_response_body() -> RespBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

struct GuardedBody<G> {
    body: RespBody,
    _guard: G,
}

impl<G: Unpin> Body for GuardedBody<G> {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BodyError>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// Keeps `guard` alive until the body is dropped, which hyper does once it has sent the last byte.
pub(crate) fn guard_body<G: Send + Sync + Unpin + 'static>(body: RespBody, guard: G) -> RespBody {
    GuardedBody {
        body,
        _guard: guard,
    }
    .boxed()
}

#[must_use]
pub fn full_response_body(bytes: impl Into<Bytes>) -> RespBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

pub trait RequestHandler: Send + Sync + 'static {
    fn handle<'a>(
        &'a self,
        req: Request<ReqBody>,
        ctx: RequestContext,
    ) -> Pin<Box<dyn Future<Output = Response<RespBody>> + Send + 'a>>;

    /// Sees a request that the dispatcher answered itself instead of calling [`Self::handle`].
    fn refused_early(
        &self,
        _req: &Request<ReqBody>,
        _ctx: &RequestContext,
        _rule_id: &'static str,
        response: Response<RespBody>,
    ) -> Response<RespBody> {
        response
    }
}

pub struct FnRequestHandler<F> {
    func: F,
}

impl<F> FnRequestHandler<F> {
    #[must_use]
    pub const fn new(func: F) -> Self {
        Self { func }
    }
}

impl<F, Fut> RequestHandler for FnRequestHandler<F>
where
    F: Fn(Request<ReqBody>, RequestContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<RespBody>> + Send + 'static,
{
    fn handle<'a>(
        &'a self,
        req: Request<ReqBody>,
        ctx: RequestContext,
    ) -> Pin<Box<dyn Future<Output = Response<RespBody>> + Send + 'a>> {
        Box::pin((self.func)(req, ctx))
    }
}

#[derive(Debug, Default, Clone)]
pub struct DefaultL7Handler {
    proxy: ReverseProxy,
    static_host: StaticFileServer,
    cache: ResponseCache,
    uptime: UptimeFastPath,
    waf: WafEngine,
    error_pages: ErrorPages,
    turnstile: TurnstileClient,
    telemetry: Telemetry,
    edge: Edge,
    detector: AttackDetector,
}

impl DefaultL7Handler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_proxy_and_cache(proxy: ReverseProxy, cache: ResponseCache) -> Self {
        Self {
            proxy,
            cache,
            ..Self::default()
        }
    }

    /// Without IP sets, `ip_only` and `ip_and_ua` domains verify nobody.
    #[must_use]
    pub fn with_ip_sets(mut self, ip_sets: IpSetManager) -> Self {
        self.edge = self.edge.with_ip_sets(ip_sets.clone());
        self.uptime = UptimeFastPath::new(ip_sets);
        self
    }

    #[must_use]
    pub fn with_waf(mut self, waf: WafEngine) -> Self {
        self.waf = waf;
        self
    }

    #[must_use]
    pub fn with_error_pages(mut self, error_pages: ErrorPages) -> Self {
        self.error_pages = error_pages;
        self
    }

    #[must_use]
    pub fn with_turnstile(mut self, turnstile: TurnstileClient) -> Self {
        self.turnstile = turnstile;
        self
    }

    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Telemetry) -> Self {
        self.telemetry = telemetry;
        self
    }

    #[must_use]
    pub fn with_detector(mut self, detector: AttackDetector) -> Self {
        self.detector = detector;
        self
    }
}

impl RequestHandler for DefaultL7Handler {
    fn handle<'a>(
        &'a self,
        req: Request<ReqBody>,
        ctx: RequestContext,
    ) -> Pin<Box<dyn Future<Output = Response<RespBody>> + Send + 'a>> {
        Box::pin(async move {
            let Some(page_request) = PageRequest::capture(&req, &ctx) else {
                return plain_status_response(StatusCode::NOT_FOUND, "Domain not configured\n");
            };

            let grpc = ctx
                .domain()
                .is_some_and(|domain| crate::proxy::grpc::is_call(&req, domain));
            let started = Instant::now();
            let observation = self.detector.begin(&req, &ctx);
            let sampled = crate::replay::begin(&req, &ctx);
            let exported = crate::export::wants_requests().then(|| {
                crate::export::RequestRecord::capture(
                    &req,
                    ctx.client_ip(),
                    ctx.domain().map(|domain| domain.domain.as_str()),
                )
            });

            // A banned client is answered before anything is built for a request that will run.
            let (response, decision, source, edge, probe) =
                if let Some((response, ban)) = self.waf.enforce_ban(&req, &ctx) {
                    self.waf.note_violation(&ctx);
                    let edge = self.edge.begin_refused(&req, &ctx);
                    let probe = self.refused_probe(&req, &ctx, observation.as_ref());
                    (response, Some(ban), Source::Error, edge, probe)
                } else {
                    let logging = Logging::of(observation.as_ref());
                    let mut probe = match logging {
                        Logging::Every => self.telemetry.begin(&req, &ctx),
                        Logging::Skipped | Logging::Sampled => self.telemetry.begin_counting(&ctx),
                    };
                    let req = match &probe {
                        Some(probe) => probe.meter_request(req),
                        None => req,
                    };
                    let edge = self.edge.begin(&req, &ctx);
                    let detail = Detail {
                        probe: probe.as_mut().filter(|_| logging != Logging::Skipped),
                    };
                    let (response, decision, source) =
                        self.route(req, ctx, edge.as_ref(), detail).await;
                    (response, decision, source, edge, probe)
                };

            let response = self.error_pages.apply(response, &page_request);
            let response = match &edge {
                Some(edge) => edge.finish(response, source),
                None => response,
            };
            record_request(
                page_request.metrics(),
                decision.as_ref(),
                Some(started.elapsed()),
            );
            if let Some(sampled) = sampled {
                sampled.finish(decision.as_ref(), response.status());
            }
            if let Some(exported) = exported {
                let (action, rule) = decision
                    .as_ref()
                    .map_or((crate::config::WafAction::Pass, None), |decision| {
                        (decision.verdict.action(), Some(decision.rule_id.as_ref()))
                    });
                exported.finish(
                    response.status().as_u16(),
                    action.as_str(),
                    rule,
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                );
            }
            if let Some(observation) = observation {
                self.detector.finish(observation, decision.as_ref());
            }

            let response = match probe {
                Some(probe) => probe.finish(response, decision),
                None => response,
            };
            if grpc && matches!(source, Source::Error | Source::Challenge) {
                return crate::proxy::grpc::as_grpc_error(&response);
            }
            response
        })
    }

    fn refused_early(
        &self,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
        rule_id: &'static str,
        response: Response<RespBody>,
    ) -> Response<RespBody> {
        let decision = WafDecision::new(
            rule_id,
            WafVerdict::Drop {
                status: response.status(),
            },
        );
        let response = match self.edge.begin_refused(req, ctx) {
            Some(edge) => edge.finish(response, Source::Error),
            None => response,
        };
        record_request(ctx.domain_metrics(), Some(&decision), None);
        let observation = self.detector.begin(req, ctx);
        let probe = self.refused_probe(req, ctx, observation.as_ref());
        if let Some(observation) = observation {
            self.detector.finish(observation, Some(&decision));
        }
        match probe {
            Some(probe) => probe.finish(response, Some(decision)),
            None => response,
        }
    }
}

/// Refusals answered before routing leave the latency histogram out, as they never waited on
/// anything.
fn record_request(
    metrics: Option<&DomainMetrics>,
    decision: Option<&WafDecision>,
    elapsed: Option<Duration>,
) {
    let (action, rule) = decision.map_or((crate::config::WafAction::Pass, None), |decision| {
        (decision.verdict.action(), Some(decision.rule_id.as_ref()))
    });
    if let Some(metrics) = metrics {
        metrics.record_request(action, rule, elapsed);
    }
}

/// Which requests get a row in `full` telemetry. Every request is counted whatever this says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Logging {
    Every,
    /// A domain under attack logs one request in a stride, passed or stopped, so a flood costs
    /// no allocation for each request it sends; the rows still show what the flood looked like.
    Skipped,
    Sampled,
}

impl Logging {
    fn of(observation: Option<&Observation>) -> Self {
        match observation {
            Some(observation) if observation.is_hot() => {
                if observation.is_sampled() {
                    Self::Sampled
                } else {
                    Self::Skipped
                }
            }
            _ => Self::Every,
        }
    }
}

/// `None` when this request gets no log row.
struct Detail<'a> {
    probe: Option<&'a mut RequestProbe>,
}

impl Detail<'_> {
    fn describe(&mut self, req: &Request<ReqBody>, ctx: &RequestContext) {
        if let Some(probe) = &mut self.probe {
            probe.describe(req, ctx);
        }
    }
}

impl DefaultL7Handler {
    fn refused_probe(
        &self,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
        observation: Option<&Observation>,
    ) -> Option<RequestProbe> {
        if Logging::of(observation) == Logging::Skipped {
            self.telemetry.begin_counting(ctx)
        } else {
            self.telemetry.begin(req, ctx)
        }
    }

    /// Also returns what decided the request, for telemetry, and where the response came from.
    async fn route(
        &self,
        mut req: Request<ReqBody>,
        ctx: RequestContext,
        edge: Option<&Arc<EdgeRequest>>,
        mut detail: Detail<'_>,
    ) -> (Response<RespBody>, Option<WafDecision>, Source) {
        if let Some(response) = self
            .uptime
            .respond_to_monitor(&req, &ctx, &self.proxy)
            .await
        {
            detail.describe(&req, &ctx);
            let monitor = WafDecision::new(UPTIME_RULE_ID, WafVerdict::Bypass);
            return (response, Some(monitor), Source::Untouched);
        }

        // Ahead of the cache as well as the backend, so a cached page cannot outrun a rule.
        let enforcement = self.waf.enforce(&req, &ctx);
        detail.describe(&req, &ctx);
        if let Some(response) = enforcement.response {
            let challenged = enforcement
                .decision
                .as_ref()
                .is_some_and(|decision| matches!(decision.verdict, WafVerdict::Challenge(_)));
            if !challenged {
                return (response, enforcement.decision, Source::Error);
            }
            // A preflight cannot solve a challenge, and the request it clears will meet one.
            if let Some(edge) = edge.filter(|edge| edge.is_preflight())
                && let Some(answer) = edge.answer(&req)
            {
                return edge_answer(answer, enforcement.decision);
            }
            return (response, enforcement.decision, Source::Challenge);
        }

        // What few requests need is boxed below: its room would otherwise be part of every request.
        // Answers to challenges never reach the backend, so they do not count as allowed traffic.
        let verifying = WafDecision::new(CHALLENGE_VERIFY_RULE_ID, WafVerdict::Challenge(None));
        match req.uri().path() {
            VERIFY_POW_PATH => {
                let response = Box::pin(self.waf.verify_pow(req, &ctx)).await;
                return (response, Some(verifying), Source::Challenge);
            }
            VERIFY_CAPTCHA_PATH => {
                let response = Box::pin(self.waf.verify_captcha(&self.turnstile, req, &ctx)).await;
                return (response, Some(verifying), Source::Challenge);
            }
            _ => {}
        }

        if let Some(domain) = ctx.domain()
            && domain.access.mode != crate::config::AccessMode::Off
            && let Err(refused) = Box::pin(crate::access::check(&mut req, &ctx, domain)).await
        {
            let (response, decision) = *refused;
            return (response, Some(decision), Source::Challenge);
        }

        if let Some((domain, runtime)) = ctx.domain().zip(ctx.domain_runtime())
            && !domain.redirects.is_empty()
            && let Some(response) = runtime.redirects(domain).answer(&req, ctx.host())
        {
            return (response, enforcement.decision, Source::Content);
        }

        let whitelisted = enforcement
            .decision
            .as_ref()
            .is_some_and(|decision| decision.verdict == WafVerdict::Bypass);
        let mut room_pass = None;
        if let Some(domain) = ctx.domain()
            && !whitelisted
            && crate::waiting_room::applies(domain, req.uri())
            && !ctx.runtime().is_admin(ctx.client_ip())
        {
            match crate::waiting_room::check(&req, &ctx, domain) {
                crate::waiting_room::Outcome::Enter(cookie) => room_pass = cookie,
                crate::waiting_room::Outcome::Wait(response) => {
                    return (response, enforcement.decision, Source::Error);
                }
            }
        }

        let req = if self
            .waf
            .may_carry_bait(&req, &ctx, enforcement.decision.as_ref())
        {
            match Box::pin(self.waf.inspect_bait_use(req, &ctx)).await {
                Ok(req) => req,
                Err(refused) => {
                    let (response, decision) = *refused;
                    self.waf.note_violation(&ctx);
                    return (response, Some(decision), Source::Error);
                }
            }
        } else {
            req
        };

        let req = match self
            .waf
            .inspect_form_body(req, &ctx, enforcement.decision.as_ref())
            .await
        {
            Ok(req) => req,
            Err(refused) => {
                let (response, decision) = *refused;
                self.waf.note_violation(&ctx);
                return (response, Some(decision), Source::Error);
            }
        };

        let req = match self
            .waf
            .inspect_crs_body(req, &ctx, enforcement.decision.as_ref())
            .await
        {
            Ok(req) => req,
            Err(refused) => {
                let (response, decision) = *refused;
                self.waf.note_violation(&ctx);
                return (response, Some(decision), Source::Error);
            }
        };

        let req = match crate::graphql::inspect(req, &ctx, enforcement.decision.as_ref()).await {
            Ok(req) => req,
            Err(refused) => {
                let (response, decision) = *refused;
                return (response, Some(decision), Source::Error);
            }
        };

        let mut req =
            match crate::apiguard::inspect_body(req, &ctx, enforcement.decision.as_ref()).await {
                Ok(req) => req,
                Err(refused) => {
                    let (response, decision) = *refused;
                    return (response, Some(decision), Source::Error);
                }
            };

        if let Some(edge) = edge {
            if let Some(answer) = edge.answer(&req) {
                return edge_answer(answer, enforcement.decision);
            }
            edge.attach(&mut req);
        }

        let (mut req, login) = match self
            .waf
            .check_login(req, &ctx, enforcement.decision.as_ref())
            .await
        {
            Ok(checked) => checked,
            Err(refused) => {
                let (response, decision) = *refused;
                let source = if matches!(decision.verdict, WafVerdict::Challenge(_)) {
                    Source::Challenge
                } else {
                    Source::Error
                };
                return (response, Some(decision), source);
            }
        };

        if let Some(admission) = enforcement.admission {
            req.extensions_mut().insert(admission);
        }
        let foreign = crate::waf::chosen_by_another_page(req.headers());
        let path = crate::adaptive::hash(req.uri().path().as_bytes());
        let call = match ctx
            .domain()
            .map(|domain| crate::proxy::grpc::admit(&req, &ctx, domain))
        {
            Some(Err(refused)) => {
                let (response, decision) = *refused;
                return (response, Some(decision), Source::Error);
            }
            Some(Ok(call)) => call,
            None => None,
        };
        let proxied = ctx
            .domain()
            .is_some_and(|domain| matches!(domain.mode, DomainMode::Proxy(_)));
        let outlives_checks = call.is_some() || (proxied && is_ws_upgrade_request(&req));
        if outlives_checks && let Some(live) = req.extensions_mut().remove::<LiveConfig>() {
            let check = self.tunnel_check(live, &req, &ctx);
            req.extensions_mut().insert(check);
        }
        let mut response = if let Some(open) = call {
            Box::pin(self.proxy.forward_call(req, &ctx, open)).await
        } else if outlives_checks {
            Box::pin(self.proxy.forward(req, &ctx)).await
        } else {
            execute_optimized_request(req, &ctx, &self.proxy, &self.static_host, &self.cache).await
        };
        if let Some(login) = login {
            login.settle(&response, is_rejection(&response));
        }
        if let Some(refresh) = enforcement.refresh {
            response.headers_mut().append(SET_COOKIE, refresh);
        }
        if let Some(pass) = room_pass {
            response.headers_mut().append(SET_COOKIE, pass);
        }
        let source = if is_rejection(&response) {
            Source::Error
        } else {
            Source::Content
        };
        if response.status() == StatusCode::NOT_FOUND
            && source == Source::Content
            && !self.waf.spares_induced(foreign, ctx.client_ip())
        {
            self.waf.note_not_found(&ctx);
        }
        if response.status().is_client_error() && source == Source::Content && !foreign {
            crate::adaptive::note_refused(&ctx);
        }
        // A 500 may be a payload that broke the application. Other 5xx say the backend is away.
        if (response.status().is_client_error()
            || response.status() == StatusCode::INTERNAL_SERVER_ERROR)
            && source == Source::Content
            && !foreign
        {
            self.waf.note_error_path(&ctx, path);
        }
        let held_back = response
            .extensions()
            .get::<crate::adaptive::HeldBack>()
            .map(|_| {
                WafDecision::new(
                    crate::adaptive::BACKEND_RULE_ID,
                    WafVerdict::Drop {
                        status: response.status(),
                    },
                )
            });
        (response, held_back.or(enforcement.decision), source)
    }
}

fn edge_answer(
    answer: Answer,
    decision: Option<WafDecision>,
) -> (Response<RespBody>, Option<WafDecision>, Source) {
    match answer {
        Answer::Preflight(response) => (response, decision, Source::Untouched),
        Answer::Refused(response, refusal) => (response, Some(refusal), Source::Error),
    }
}

/// Also returns how long the response may wait on its client.
pub(crate) async fn dispatch_request(
    req: Request<ReqBody>,
    connection: Arc<ConnectionMetadata>,
    live: &crate::server::live::LiveConnection,
    shared: &crate::server::tcp::Listening,
) -> (Response<RespBody>, SendLimits) {
    let mut limits = SendLimits::default();
    let response = dispatch(req, connection, live, shared, &mut limits).await;
    (response, limits)
}

async fn dispatch(
    mut req: Request<ReqBody>,
    connection: Arc<ConnectionMetadata>,
    live: &crate::server::live::LiveConnection,
    shared: &crate::server::tcp::Listening,
    limits: &mut SendLimits,
) -> Response<RespBody> {
    let config_engine = &shared.config_engine;
    let acme_challenges = shared.acme_challenges.as_ref();
    let handler = shared.handler.as_ref();
    let alt_svc = &shared.alt_svc;
    let resolver = shared.resolver.as_ref();
    let under_attack = &shared.under_attack;
    let raw_host = match extract_request_host(&req, connection.is_encrypted()) {
        Ok(raw_host) => raw_host,
        Err(reason) => return plain_status_response(StatusCode::BAD_REQUEST, reason),
    };

    let host = normalize_domain(raw_host).into_owned();
    if host.is_empty() {
        return plain_status_response(StatusCode::BAD_REQUEST, "Empty Host header\n");
    }

    if let Some(acme_response) = try_handle_acme_challenge(&req, acme_challenges) {
        return acme_response;
    }

    let runtime = shared.runtimes.current(config_engine, under_attack);
    let domain_index = runtime.domain_index(&host);
    // Under Attack never changes the listeners, and the resolver caches by the base snapshot.
    let Ok(client) = resolver.resolve(&connection, req.headers(), runtime.base()) else {
        return plain_status_response(StatusCode::BAD_REQUEST, "Unreadable forwarding header\n");
    };

    if let Some(idx) = domain_index {
        let ctx =
            RequestContext::with_runtime(connection, runtime, host, Some(idx)).with_client(client);
        let domain_cfg = &ctx.config().domains[idx];
        *limits = SendLimits::of(&domain_cfg.limits, shared.send_rate_window);
        live.saw(
            &domain_cfg.domain,
            ctx.client_ip(),
            req.version(),
            req.method(),
            req.uri().path(),
        );

        if let Some(rejection_status) = validate_transport_and_protocol_policy(&req, &ctx, idx) {
            let refused = plain_status_response(
                rejection_status,
                "Protocol or TLS policy rejected request\n",
            );
            return handler.refused_early(&req, &ctx, PROTOCOL_POLICY_RULE_ID, refused);
        }

        let http3_enabled = domain_cfg.protocols.http3;
        let bare_rejections = matches!(domain_cfg.error_pages, ErrorPageConfig::EmptyBody);

        let checked = inspect_content_length(
            req.headers(),
            req.body(),
            domain_cfg.limits.max_request_body_size,
        )
        .length_or_refusal();
        match checked {
            Ok(len) => {
                req.extensions_mut().insert(CheckedContentLength(len));
            }
            Err((status, message, rule_id)) => {
                let mut rejected = crate::proxy::early_rejection_response(
                    status,
                    message,
                    req.version(),
                    !req.body().is_end_stream(),
                );
                if http3_enabled {
                    attach_alt_svc_header(&mut rejected, alt_svc);
                }
                return handler.refused_early(&req, &ctx, rule_id, rejected);
            }
        }

        if is_ws_upgrade_request(&req) || crate::proxy::grpc::is_call(&req, domain_cfg) {
            req.extensions_mut().insert(LiveConfig {
                engine: config_engine.clone(),
                under_attack: under_attack.clone(),
            });
        }
        let mut response = handler.handle(req, ctx).await;

        let bare_rejection = bare_rejections && is_rejection(&response);
        let advertises_http3 = http3_enabled
            && !bare_rejection
            && response.extensions().get::<WithoutAltSvc>().is_none();
        if advertises_http3 && !response.headers().contains_key(ALT_SVC) {
            attach_alt_svc_header(&mut response, alt_svc);
        }

        response
    } else {
        if let Some(sni) = connection.sni()
            && normalize_domain(sni) != host
        {
            return plain_status_response(
                StatusCode::MISDIRECTED_REQUEST,
                "SNI and Host mismatch\n",
            );
        }

        let ctx = RequestContext::with_runtime(connection, runtime, host, None).with_client(client);
        handler.handle(req, ctx).await
    }
}

/// The configuration as it changes, for checks that outlive the request.
#[derive(Clone)]
struct LiveConfig {
    engine: crate::config::ConfigEngine,
    under_attack: crate::under_attack::UnderAttack,
}

/// What a tunnel was admitted under, to compare with what holds now.
fn backends(domain: &crate::config::DomainConfig) -> Vec<(String, u32, bool)> {
    match &domain.mode {
        DomainMode::Proxy(proxy) => proxy
            .members()
            .map(|(url, weight, backup)| (url.to_owned(), weight, backup))
            .collect(),
        DomainMode::Static { .. } => Vec::new(),
    }
}

fn same_backends(domain: &crate::config::DomainConfig, admitted: &[(String, u32, bool)]) -> bool {
    let admitted = admitted
        .iter()
        .map(|(url, weight, backup)| (url.as_str(), *weight, *backup));
    match &domain.mode {
        DomainMode::Proxy(proxy) => proxy.members().eq(admitted),
        DomainMode::Static { .. } => admitted.len() == 0,
    }
}

impl DefaultL7Handler {
    /// A tunnel or gRPC call closes once its client is banned, its domain is gone, paused or has other
    /// backends or another access gate, the visitor's sign-in ran out, or Under Attack came on
    /// after it opened: the client then reconnects through the checks that apply now.
    fn tunnel_check(
        &self,
        live: LiveConfig,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
    ) -> crate::proxy::websocket::TunnelCheck {
        let waf = self.waf.clone();
        let client = ctx.client().clone();
        let host = ctx.host().to_owned();
        let admitted = ctx.domain().map(|domain| {
            (
                backends(domain),
                domain.waf.active_under_attack.is_some(),
                crate::access::TunnelAccess::of(req, ctx, domain),
            )
        });
        // The domain's verdict depends on the snapshot alone; held, its `Arc` cannot be reused.
        let last = std::sync::Mutex::new(None::<(Arc<crate::config::DitchConfig>, bool)>);
        crate::proxy::websocket::TunnelCheck(Arc::new(move || {
            let Some((admitted_backends, admitted_under_attack, access)) = &admitted else {
                return false;
            };
            if access.has_expired() {
                return false;
            }
            let config = live.under_attack.derive(&live.engine.snapshot());
            let mut last = last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let domain_allows = match &*last {
                Some((seen, allows)) if Arc::ptr_eq(seen, &config) => *allows,
                _ => {
                    let allows = config.find_domain(&host).is_some_and(|domain| {
                        !domain.waf.paused
                            && same_backends(domain, admitted_backends)
                            && access.still_stands(&config, domain)
                            && (*admitted_under_attack || domain.waf.active_under_attack.is_none())
                    });
                    *last = Some((Arc::clone(&config), allows));
                    allows
                }
            };
            drop(last);
            domain_allows && waf.ban_at_l7(&client, &config).is_none()
        }))
    }
}

/// Intercepts `/.well-known/acme-challenge/{token}` from RAM before WAF, Captcha, or upstream routing.
fn try_handle_acme_challenge(
    req: &Request<ReqBody>,
    acme_challenges: &AcmeChallengeStore,
) -> Option<Response<RespBody>> {
    let token = req.uri().path().strip_prefix(ACME_CHALLENGE_PREFIX)?;

    if req.method() != Method::GET && req.method() != Method::HEAD {
        return Some(plain_status_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "Method Not Allowed\n",
        ));
    }

    let Some(key_auth) = acme_challenges.get(token) else {
        let mut not_found = plain_status_response(StatusCode::NOT_FOUND, "ACME token not found\n");
        not_found
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Some(not_found);
    };

    let body = if req.method() == Method::HEAD {
        empty_response_body()
    } else {
        full_response_body(key_auth)
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Some(resp)
}

/// Prevents HTTP/2 connection coalescing or domain fronting from bypassing per-domain TLS policy.
pub(crate) fn validate_transport_and_protocol_policy(
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    domain_idx: usize,
) -> Option<StatusCode> {
    let (connection, config, host) = (ctx.connection(), ctx.runtime(), ctx.host());
    let domain_cfg = &config.config().domains[domain_idx];
    let protocols = &domain_cfg.protocols;

    match &connection.security {
        TransportSecurity::Plaintext => {
            if !http_version_allowed(req.version(), protocols) {
                return Some(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
            }
        }
        TransportSecurity::Tls { version, sni, .. } => {
            if !version.is_permitted_by(protocols) {
                return Some(StatusCode::MISDIRECTED_REQUEST);
            }
            if let Some(sni_host) = sni.as_deref()
                && !sni_matches_target_domain(sni_host, host, config, domain_idx)
            {
                return Some(StatusCode::MISDIRECTED_REQUEST);
            }
            if !http_version_allowed(req.version(), protocols) {
                return Some(StatusCode::MISDIRECTED_REQUEST);
            }
        }
        TransportSecurity::Quic { sni, .. } => {
            if !protocols.http3 || !protocols.tls13 {
                return Some(StatusCode::MISDIRECTED_REQUEST);
            }
            if let Some(sni_host) = sni.as_deref()
                && !sni_matches_target_domain(sni_host, host, config, domain_idx)
            {
                return Some(StatusCode::MISDIRECTED_REQUEST);
            }
        }
    }

    None
}

fn sni_matches_target_domain(
    sni_host: &str,
    request_host: &str,
    config: &ConfigRuntime,
    target_domain_idx: usize,
) -> bool {
    let canonical_sni = normalize_domain(sni_host);
    if canonical_sni == request_host {
        return true;
    }
    config.domain_index(&canonical_sni) == Some(target_domain_idx)
}

const fn http_version_allowed(version: Version, protocols: &ProtocolConfig) -> bool {
    match version {
        Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11 => protocols.http1,
        Version::HTTP_2 => protocols.http2,
        Version::HTTP_3 => protocols.http3,
        _ => false,
    }
}

const MISSING_HOST: &str = "Missing Host or :authority\n";
const CONFLICTING_HOST: &str = "Host does not match the request target\n";

/// A request names its target in the URI (`:authority`, or an absolute-form target), in `Host`, or
/// in both. The policy is chosen from one and a backend may route on the other, so two that
/// disagree are refused, as is a second `Host`.
pub(crate) fn extract_request_host<B>(
    req: &Request<B>,
    encrypted: bool,
) -> Result<&str, &'static str> {
    let mut headers = req.headers().get_all(HOST).iter();
    let header = match headers.next() {
        Some(value) => Some(value.to_str().map_err(|_| CONFLICTING_HOST)?.trim()),
        None => None,
    };
    if headers.next().is_some() {
        return Err(CONFLICTING_HOST);
    }
    let header = header.filter(|raw| !raw.is_empty());

    let Some(authority) = req.uri().authority() else {
        return header.and_then(strip_host_port).ok_or(MISSING_HOST);
    };
    if let Some(header) = header {
        let default_port = if encrypted { 443 } else { 80 };
        let (host, port) = split_host_port(header).ok_or(CONFLICTING_HOST)?;
        if normalize_domain(host) != normalize_domain(authority.host())
            || port.unwrap_or(default_port) != authority.port_u16().unwrap_or(default_port)
        {
            return Err(CONFLICTING_HOST);
        }
    }
    Ok(authority.host())
}

fn split_host_port(raw: &str) -> Option<(&str, Option<u16>)> {
    let host = strip_host_port(raw)?;
    match raw[host.len()..].strip_prefix(':') {
        Some(port) => Some((host, Some(port.parse().ok()?))),
        None => (host.len() == raw.len()).then_some((host, None)),
    }
}

pub(crate) fn alt_svc_value(quic_port: u16) -> HeaderValue {
    if quic_port == 443 {
        return HeaderValue::from_static("h3=\":443\"; ma=86400");
    }
    HeaderValue::from_str(&format!("h3=\":{quic_port}\"; ma=86400")).expect("visible ASCII value")
}

fn attach_alt_svc_header(response: &mut Response<RespBody>, alt_svc: &HeaderValue) {
    response.headers_mut().insert(ALT_SVC, alt_svc.clone());
}

pub(crate) fn plain_status_response(
    status: StatusCode,
    message: &'static str,
) -> Response<RespBody> {
    let mut resp = Response::new(full_response_body(Bytes::from_static(message.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigEngine;
    use crate::config::{
        ChallengeConfig, CorsConfig, DomainConfig, DomainLimits, DomainMode, DomainWafConfig,
        HeadersConfig, OptimizationConfig, TlsCertConfig, UptimeMonitorConfig,
    };
    use crate::proxy::body_limit::{BODY_LIMIT_RULE_ID, INVALID_LENGTH_RULE_ID};
    use crate::server::connection::SEND_RATE_WINDOW;
    use crate::server::forwarded::ClientResolver;
    use tempfile::TempDir;

    #[test]
    fn a_flood_of_refusals_is_counted_in_full_and_logged_one_per_stride() {
        use crate::config::TelemetryMode;
        use crate::telemetry::test_support::{connected_telemetry, context_for, drain_requests};

        let mut connected = connected_telemetry(8192);
        let detector = AttackDetector::default();
        let handler = DefaultL7Handler::new()
            .with_telemetry(connected.telemetry.clone())
            .with_detector(detector.clone());
        let ctx = context_for(TelemetryMode::Full);
        let mut config = ctx.config().clone();
        config.notifications.attack_detection = serde_json::from_value(serde_json::json!({
            "mode": "fixed", "min_rps": 10, "start_after_secs": 1
        }))
        .expect("detection");
        let refuse = |count: usize| {
            for _ in 0..count {
                let req = Request::builder()
                    .uri("/")
                    .body(empty_response_body())
                    .expect("request");
                let refused = plain_status_response(StatusCode::BAD_REQUEST, "refused\n");
                drop(handler.refused_early(&req, &ctx, BODY_LIMIT_RULE_ID, refused));
            }
        };
        let mut logged = || drain_requests(&mut connected);

        refuse(50);
        assert_eq!(logged(), (50, 50));

        detector.tick(&config, 0, None);
        for second in 1..=3 {
            refuse(2000);
            logged();
            detector.tick(&config, second, None);
        }
        refuse(2000);
        assert_eq!(logged(), (2000, 1000));
    }

    #[derive(Default)]
    struct RecordingRefusals(std::sync::Mutex<Vec<&'static str>>);

    impl RequestHandler for RecordingRefusals {
        fn handle<'a>(
            &'a self,
            _req: Request<ReqBody>,
            _ctx: RequestContext,
        ) -> Pin<Box<dyn Future<Output = Response<RespBody>> + Send + 'a>> {
            Box::pin(async { plain_status_response(StatusCode::OK, "handled\n") })
        }

        fn refused_early(
            &self,
            _req: &Request<ReqBody>,
            _ctx: &RequestContext,
            rule_id: &'static str,
            response: Response<RespBody>,
        ) -> Response<RespBody> {
            self.0.lock().expect("lock").push(rule_id);
            response
        }
    }

    #[tokio::test]
    async fn early_refusals_keep_their_status_body_rule_and_alt_svc() {
        let tmp = TempDir::new().expect("tempdir");
        let engine = ConfigEngine::load_or_init_local(tmp.path().join("config.json")).expect("cfg");
        let mut cfg = (**engine.load()).clone();
        for (name, http3) in [("h3.example.com", true), ("noh3.example.com", false)] {
            cfg.domains.push(DomainConfig {
                access: Default::default(),
                domain: name.to_string(),
                mode: DomainMode::proxy("http://127.0.0.1:9000".to_string()),
                protocols: ProtocolConfig {
                    http1: true,
                    http2: true,
                    http3,
                    tls12: true,
                    tls13: true,
                },
                tls: TlsCertConfig::default(),
                limits: DomainLimits {
                    max_request_body_size: 10,
                    ..DomainLimits::default()
                },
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
            });
        }
        engine.save_local(cfg).expect("save");
        let handler = Arc::new(RecordingRefusals::default());
        let shared = crate::server::tcp::Listening {
            config_engine: engine,
            acme_challenges: Arc::new(AcmeChallengeStore::new()),
            handler: handler.clone(),
            limiter: Arc::new(crate::server::limits::ConnectionLimiter::new(Arc::new(
                crate::waf::NoopBanSink,
            ))),
            resolver: Arc::new(ClientResolver::default()),
            alt_svc: alt_svc_value(8443),
            handshake_timeout: Duration::from_secs(10),
            send_rate_window: SEND_RATE_WINDOW,
            under_attack: crate::under_attack::UnderAttack::default(),
            runtimes: Arc::default(),
        };
        let conn = Arc::new(ConnectionMetadata::plaintext(
            "198.51.100.10:54321".parse().expect("addr"),
            "0.0.0.0:80".parse().expect("addr"),
        ));
        let live = crate::server::live::LiveConnection::unlisted(&conn);
        let send = |host: &'static str, length: &'static str, body: &'static [u8]| {
            let req = Request::builder()
                .uri("/upload")
                .method(Method::POST)
                .header(HOST, host)
                .header(http::header::CONTENT_LENGTH, length)
                .body(
                    Full::new(Bytes::from_static(body))
                        .map_err(|e| match e {})
                        .boxed(),
                )
                .expect("req");
            dispatch_request(req, Arc::clone(&conn), &live, &shared)
        };
        let header = |resp: &Response<RespBody>, name| {
            resp.headers()
                .get(name)
                .map(|v: &HeaderValue| v.to_str().expect("ascii").to_owned())
        };

        let cases = [
            (
                "h3.example.com",
                "100",
                StatusCode::PAYLOAD_TOO_LARGE,
                "Payload Too Large\n",
                true,
            ),
            (
                "h3.example.com",
                "abc",
                StatusCode::BAD_REQUEST,
                "Invalid Content-Length header\n",
                true,
            ),
            (
                "noh3.example.com",
                "100",
                StatusCode::PAYLOAD_TOO_LARGE,
                "Payload Too Large\n",
                false,
            ),
            (
                "noh3.example.com",
                "1x",
                StatusCode::BAD_REQUEST,
                "Invalid Content-Length header\n",
                false,
            ),
        ];
        for (host, length, status, message, alt_svc) in cases {
            let (resp, _) = send(host, length, b"0123456789abcdef").await;
            assert_eq!(resp.status(), status, "{host} {length}");
            assert_eq!(
                header(&resp, ALT_SVC),
                alt_svc.then(|| "h3=\":8443\"; ma=86400".to_owned()),
                "{host} {length}"
            );
            assert_eq!(
                header(&resp, http::header::CONNECTION).as_deref(),
                Some("close")
            );
            let body = resp.into_body().collect().await.expect("body").to_bytes();
            assert_eq!(body, message.as_bytes());
        }
        assert_eq!(
            *handler.0.lock().expect("lock"),
            [
                BODY_LIMIT_RULE_ID,
                INVALID_LENGTH_RULE_ID,
                BODY_LIMIT_RULE_ID,
                INVALID_LENGTH_RULE_ID
            ]
        );

        let (resp, _) = send("h3.example.com", "4", b"data").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(handler.0.lock().expect("lock").len(), 4);
    }

    struct SwitchedBan(std::sync::atomic::AtomicBool);

    impl crate::waf::BanLookup for SwitchedBan {
        fn live_ban(&self, _ip: std::net::IpAddr) -> Option<crate::waf::BanPreset> {
            self.0
                .load(std::sync::atomic::Ordering::SeqCst)
                .then_some(crate::waf::BanPreset::RateLimit)
        }

        fn enforced_at_l3(&self) -> bool {
            false
        }
    }

    #[test]
    fn an_open_tunnel_closes_on_a_ban_a_pause_new_backends_or_under_attack() {
        use crate::under_attack::{Scope, Switch, UnderAttack};
        use std::sync::atomic::Ordering;

        let tmp = TempDir::new().expect("tempdir");
        let engine = ConfigEngine::load_or_init_local(tmp.path().join("config.json")).expect("cfg");
        let mut cfg = (**engine.load()).clone();
        cfg.domains.push(DomainConfig {
            access: Default::default(),
            domain: "ws.example.com".to_string(),
            mode: DomainMode::proxy("http://127.0.0.1:9000".to_string()),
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
        });
        engine.save_local(cfg.clone()).expect("save");
        let banned = Arc::new(SwitchedBan(std::sync::atomic::AtomicBool::new(false)));
        let handler =
            DefaultL7Handler::new().with_waf(WafEngine::new().with_ban_lookup(banned.clone()));
        let under_attack = UnderAttack::in_memory();
        let conn = Arc::new(ConnectionMetadata::plaintext(
            "198.51.100.10:54321".parse().expect("addr"),
            "0.0.0.0:80".parse().expect("addr"),
        ));
        let ctx = RequestContext::new(conn, engine.snapshot(), "ws.example.com".into(), Some(0));
        let check = handler.tunnel_check(
            LiveConfig {
                engine: engine.clone(),
                under_attack: under_attack.clone(),
            },
            &Request::new(
                Full::new(Bytes::new())
                    .map_err(|never| match never {})
                    .boxed(),
            ),
            &ctx,
        );
        let allowed = || (check.0)();
        let save = |change: &dyn Fn(&mut DomainConfig)| {
            let mut next = cfg.clone();
            change(&mut next.domains[0]);
            engine.save_local(next).expect("save");
        };

        assert!(allowed() && allowed());
        banned.0.store(true, Ordering::SeqCst);
        assert!(
            !allowed(),
            "a ban closes the tunnel without a config change"
        );
        banned.0.store(false, Ordering::SeqCst);
        assert!(allowed());

        save(&|domain| domain.waf.paused = true);
        assert!(!allowed());
        save(&|_| {});
        assert!(allowed());

        save(&|domain| domain.mode = DomainMode::proxy("http://127.0.0.1:9001".to_string()));
        assert!(!allowed());
        save(&|_| {});
        assert!(allowed());

        save(&|domain| domain.access.mode = crate::config::AccessMode::ClientCertificate);
        assert!(!allowed(), "a gate that came on asks everyone");
        save(&|_| {});
        assert!(allowed());

        let now = crate::challenge::unix_now();
        under_attack
            .set_manual(Scope::Local, "ws.example.com", Switch::On, None, None, now)
            .expect("on");
        under_attack.refresh(&engine.snapshot(), now);
        assert!(!allowed());
        under_attack
            .set_manual(Scope::Local, "ws.example.com", Switch::Off, None, None, now)
            .expect("off");
        under_attack.refresh(&engine.snapshot(), now);
        assert!(allowed());

        engine
            .save_local(crate::config::DitchConfig::default())
            .expect("save");
        assert!(!allowed(), "the domain is gone");
    }

    #[test]
    fn alt_svc_names_the_quic_port() {
        assert_eq!(alt_svc_value(443), "h3=\":443\"; ma=86400");
        assert_eq!(alt_svc_value(8443), "h3=\":8443\"; ma=86400");
        assert_eq!(alt_svc_value(1), "h3=\":1\"; ma=86400");
    }

    #[tokio::test]
    async fn attaches_exact_port_443_alt_svc_header_only_when_http3_enabled() {
        let tmp = TempDir::new().expect("tempdir");
        let engine = ConfigEngine::load_or_init_local(tmp.path().join("config.json")).expect("cfg");

        let mut cfg = (**engine.load()).clone();
        cfg.domains.push(DomainConfig {
            access: Default::default(),
            domain: "h3.example.com".to_string(),
            mode: DomainMode::proxy("http://127.0.0.1:9000".to_string()),
            protocols: ProtocolConfig {
                http1: true,
                http2: true,
                http3: true,
                tls12: true,
                tls13: true,
            },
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
        });
        cfg.domains.push(DomainConfig {
            access: Default::default(),
            domain: "noh3.example.com".to_string(),
            mode: DomainMode::proxy("http://127.0.0.1:9000".to_string()),
            protocols: ProtocolConfig {
                http1: true,
                http2: true,
                http3: false,
                tls12: true,
                tls13: true,
            },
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
        });
        engine.save_local(cfg).expect("save");

        let peer: std::net::SocketAddr = "198.51.100.10:54321".parse().expect("addr");
        let local: std::net::SocketAddr = "0.0.0.0:443".parse().expect("addr");
        let conn = Arc::new(ConnectionMetadata::plaintext(peer, local));
        let live = crate::server::live::LiveConnection::unlisted(&conn);

        let ok_handler = FnRequestHandler::new(|_req, _ctx| async {
            plain_status_response(StatusCode::OK, "DitchDDoS L7 OK\n")
        });
        let shared = crate::server::tcp::Listening {
            config_engine: engine,
            acme_challenges: Arc::new(AcmeChallengeStore::new()),
            handler: Arc::new(ok_handler),
            limiter: Arc::new(crate::server::limits::ConnectionLimiter::new(Arc::new(
                crate::waf::NoopBanSink,
            ))),
            resolver: Arc::new(ClientResolver::default()),
            alt_svc: alt_svc_value(443),
            handshake_timeout: Duration::from_secs(10),
            send_rate_window: SEND_RATE_WINDOW,
            under_attack: crate::under_attack::UnderAttack::default(),
            runtimes: Arc::default(),
        };
        let req_h3 = Request::builder()
            .uri("/")
            .header(HOST, "h3.example.com")
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed())
            .expect("req");
        let (resp_h3, _) = dispatch_request(req_h3, Arc::clone(&conn), &live, &shared).await;
        assert_eq!(resp_h3.status(), StatusCode::OK);
        assert_eq!(
            resp_h3.headers().get(ALT_SVC).and_then(|v| v.to_str().ok()),
            Some("h3=\":443\"; ma=86400")
        );

        let req_noh3 = Request::builder()
            .uri("/")
            .header(HOST, "noh3.example.com")
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed())
            .expect("req");
        let (resp_noh3, _) = dispatch_request(req_noh3, Arc::clone(&conn), &live, &shared).await;
        assert_eq!(resp_noh3.status(), StatusCode::OK);
        assert!(resp_noh3.headers().get(ALT_SVC).is_none());
    }
}
