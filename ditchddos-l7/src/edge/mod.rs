mod cors;
mod headers;
mod preview;
mod redirect;

pub use preview::{PreflightOutcome, PreflightPreview, check_domain, preview_preflight};
pub(crate) use redirect::Redirects;
pub use redirect::validate_redirects;

use crate::config::{CorsMode, DitchConfig, DomainConfig};
use crate::error_pages::rejection_ray_id;
use crate::ipset::IpSetManager;
use crate::metrics::metrics;
use crate::server::handler::{ReqBody, RespBody, empty_response_body};
use crate::server::metadata::RequestContext;
use crate::waf::{WafDecision, WafVerdict, normalized_path, rejection_response};
use arc_swap::ArcSwapOption;
use cors::{CorsPolicy, CorsRequest};
use headers::{HeaderPolicy, Matched, Var, Vars};
use http::header::{HeaderMap, HeaderName, HeaderValue, VARY};
use http::{Method, Request, Response, StatusCode};
use std::fmt;
use std::sync::{Arc, OnceLock};
use thiserror::Error;
use tracing::error;

const CORS_RULE_ID: &str = "cors:origin";

#[derive(Debug, Error)]
#[error("domain `{domain}`: {message}")]
pub struct EdgeConfigError {
    pub domain: String,
    pub message: String,
}

struct DomainEdge {
    name: String,
    cors: Option<CorsPolicy>,
    headers: HeaderPolicy,
    /// Whether a CORS path set or a header rule condition reads the request path.
    needs_path: bool,
}

impl DomainEdge {
    fn compile(domain: &DomainConfig) -> (Self, Vec<String>) {
        let (headers, mut errors) = HeaderPolicy::compile(domain);
        let cors = match domain.cors.mode {
            CorsMode::Off => None,
            CorsMode::Edge => CorsPolicy::compile(&domain.cors)
                .map_err(|err| errors.push(err))
                .ok(),
        };
        let needs_path = cors.as_ref().is_some_and(CorsPolicy::needs_path) || headers.needs_path();
        let edge = Self {
            name: domain.domain.clone(),
            cors,
            headers,
            needs_path,
        };
        (edge, errors)
    }

    fn is_inert(&self) -> bool {
        self.cors.is_none() && self.headers.is_empty()
    }
}

struct Compiled {
    config: Arc<DitchConfig>,
    domains: Box<[OnceLock<Arc<DomainEdge>>]>,
}

impl Compiled {
    fn domain(&self, index: usize) -> Option<&Arc<DomainEdge>> {
        let slot = self.domains.get(index)?;
        let domain = self.config.domains.get(index)?;
        Some(slot.get_or_init(|| {
            let (edge, errors) = DomainEdge::compile(domain);
            for err in errors {
                error!(domain = %domain.domain, %err, "Skipping an invalid CORS or header rule");
            }
            Arc::new(edge)
        }))
    }
}

/// CORS and header rules at the edge. Domains compile on first use after a configuration change.
#[derive(Clone, Default)]
pub struct Edge {
    current: Arc<ArcSwapOption<Compiled>>,
    ip_sets: Option<IpSetManager>,
}

impl fmt::Debug for Edge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Edge").finish_non_exhaustive()
    }
}

impl Edge {
    /// Without IP sets, `{country}` is empty.
    #[must_use]
    pub fn with_ip_sets(mut self, ip_sets: IpSetManager) -> Self {
        self.ip_sets = Some(ip_sets);
        self
    }

    pub fn validate(config: &DitchConfig) -> Result<(), EdgeConfigError> {
        config
            .domains
            .iter()
            .find_map(|domain| {
                let (_, errors) = DomainEdge::compile(domain);
                errors.into_iter().next().map(|message| EdgeConfigError {
                    domain: domain.domain.clone(),
                    message,
                })
            })
            .map_or(Ok(()), Err)
    }

    fn with_compiled<T>(&self, config: &Arc<DitchConfig>, f: impl FnOnce(&Compiled) -> T) -> T {
        if let Some(compiled) = &*self.current.load()
            && Arc::ptr_eq(&compiled.config, config)
        {
            return f(compiled);
        }
        let compiled = Arc::new(Compiled {
            config: Arc::clone(config),
            domains: config.domains.iter().map(|_| OnceLock::new()).collect(),
        });
        self.current.store(Some(Arc::clone(&compiled)));
        f(&compiled)
    }

    /// `None` for a domain with neither CORS nor header rules, which then costs nothing more.
    pub(crate) fn begin(
        &self,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
    ) -> Option<Arc<EdgeRequest>> {
        self.begin_if(req, ctx, |domain| !domain.is_inert())
    }

    /// For a request already refused: `None` as well when nothing here would touch an error.
    pub(crate) fn begin_refused(
        &self,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
    ) -> Option<Arc<EdgeRequest>> {
        self.begin_if(req, ctx, |domain| {
            domain.cors.is_some() || (domain.headers.apply_to_errors && !domain.headers.is_empty())
        })
    }

    fn begin_if(
        &self,
        req: &Request<ReqBody>,
        ctx: &RequestContext,
        wanted: impl FnOnce(&DomainEdge) -> bool,
    ) -> Option<Arc<EdgeRequest>> {
        let index = ctx.domain_index()?;
        let domain = self.with_compiled(ctx.config_arc(), |compiled| {
            compiled
                .domain(index)
                .filter(|domain| wanted(domain))
                .map(Arc::clone)
        })?;

        let path = if domain.needs_path {
            normalized_path(req.uri()).into_owned()
        } else {
            String::new()
        };
        let cors = domain
            .cors
            .as_ref()
            .map(|cors| cors.classify(req, ctx.host(), &path));
        let values = domain.headers.uses_any().then(|| self.values(&domain, ctx));
        Some(Arc::new(EdgeRequest {
            domain,
            method: req.method().clone(),
            path,
            encrypted: ctx.connection().is_encrypted(),
            cors,
            values,
        }))
    }

    /// Only the variables the domain's header rules use; the rest stay empty.
    fn values(&self, domain: &DomainEdge, ctx: &RequestContext) -> RequestValues {
        let uses = |var| domain.headers.uses(var);
        let client_ip = ctx.client_ip();
        let country = self
            .ip_sets
            .as_ref()
            .filter(|_| uses(Var::Country))
            .and_then(|sets| sets.load().lookup(client_ip).country().map(str::to_owned))
            .unwrap_or_default();
        let encrypted = ctx.connection().is_encrypted();
        RequestValues {
            client_ip: if uses(Var::ClientIp) {
                client_ip.to_string()
            } else {
                String::new()
            },
            country,
            ray_id: if uses(Var::RayId) {
                crate::error_pages::RayId::generate().to_string()
            } else {
                String::new()
            },
            ja4: ctx
                .connection()
                .ja4()
                .filter(|_| uses(Var::Ja4))
                .map(ToString::to_string)
                .unwrap_or_default(),
            scheme: if encrypted { "https" } else { "http" },
            host: if uses(Var::Host) {
                ctx.host().to_owned()
            } else {
                String::new()
            },
            domain: if uses(Var::Domain) {
                domain.name.clone()
            } else {
                String::new()
            },
        }
    }
}

struct RequestValues {
    client_ip: String,
    country: String,
    ray_id: String,
    ja4: String,
    scheme: &'static str,
    host: String,
    domain: String,
}

/// A rejection's own Ray ID replaces the request's, so headers and the error page agree.
struct ValuesFor<'a> {
    values: Option<&'a RequestValues>,
    ray_id: Option<String>,
}

impl Vars for ValuesFor<'_> {
    fn get(&self, var: Var) -> &str {
        if var == Var::RayId
            && let Some(ray_id) = &self.ray_id
        {
            return ray_id;
        }
        let Some(values) = self.values else {
            return "";
        };
        match var {
            Var::ClientIp => &values.client_ip,
            Var::Country => &values.country,
            Var::RayId => &values.ray_id,
            Var::Ja4 => &values.ja4,
            Var::Scheme => values.scheme,
            Var::Host => &values.host,
            Var::Domain => &values.domain,
        }
    }
}

/// Where a response came from, which decides what the edge adds to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// The backend, a static file or the cache.
    Content,
    /// A rejection or error DitchDDoS answered itself.
    Error,
    Challenge,
    /// Preflight answers and uptime monitor replies, which are complete as they are.
    Untouched,
}

pub(crate) enum Answer {
    Preflight(Response<RespBody>),
    Refused(Response<RespBody>, WafDecision),
}

pub(crate) struct EdgeRequest {
    domain: Arc<DomainEdge>,
    method: Method,
    path: String,
    encrypted: bool,
    cors: Option<CorsRequest>,
    values: Option<RequestValues>,
}

#[derive(Clone)]
struct RequestRewrite(Arc<EdgeRequest>);

impl EdgeRequest {
    fn matched(&self) -> Matched<'_> {
        Matched {
            path: &self.path,
            method: &self.method,
            encrypted: self.encrypted,
        }
    }

    const fn vars(&self, ray_id: Option<String>) -> ValuesFor<'_> {
        ValuesFor {
            values: self.values.as_ref(),
            ray_id,
        }
    }

    pub(crate) const fn is_preflight(&self) -> bool {
        matches!(
            self.cors,
            Some(
                CorsRequest::Allowed {
                    preflight: Some(_),
                    ..
                } | CorsRequest::Refused {
                    preflight: true,
                    ..
                }
            )
        )
    }

    /// Answers a preflight, or refuses an origin that `forbid` keeps from the backend.
    pub(crate) fn answer(&self, req: &Request<ReqBody>) -> Option<Answer> {
        let cors = self.domain.cors.as_ref()?;
        let refused = || {
            let status = StatusCode::FORBIDDEN;
            Answer::Refused(
                rejection_response(status, req, crate::error_pages::RayId::generate()),
                WafDecision::new(CORS_RULE_ID, WafVerdict::Drop { status }),
            )
        };
        match self.cors.as_ref()? {
            CorsRequest::Allowed {
                set,
                allow_origin,
                preflight: Some(private_network),
            } => {
                let mut resp = no_content();
                cors.write_preflight(*set, allow_origin, *private_network, resp.headers_mut());
                Some(Answer::Preflight(resp))
            }
            CorsRequest::Refused { forbid: true, .. } => Some(refused()),
            CorsRequest::Refused {
                preflight: true, ..
            } => {
                let mut resp = no_content();
                ensure_vary_origin(resp.headers_mut());
                Some(Answer::Preflight(resp))
            }
            CorsRequest::Allowed { .. } | CorsRequest::Refused { .. } | CorsRequest::SameOrigin => {
                None
            }
        }
    }

    /// Request rules run in the proxy, once the forwarding headers they must not touch are set.
    pub(crate) fn attach(self: &Arc<Self>, req: &mut Request<ReqBody>) {
        if self.domain.headers.has_request_rules() {
            req.extensions_mut()
                .insert(RequestRewrite(Arc::clone(self)));
        }
    }

    pub(crate) fn finish(
        &self,
        mut resp: Response<RespBody>,
        source: Source,
    ) -> Response<RespBody> {
        let rules_apply = match source {
            Source::Content => true,
            Source::Error => self.domain.headers.apply_to_errors,
            Source::Challenge | Source::Untouched => false,
        };
        if rules_apply {
            let status = resp.status();
            let ray_id = self
                .domain
                .headers
                .uses(Var::RayId)
                .then(|| rejection_ray_id(&resp).map(|ray_id| ray_id.to_string()))
                .flatten();
            let skipped = self.domain.headers.apply_response(
                resp.headers_mut(),
                &self.matched(),
                status,
                &self.vars(ray_id),
            );
            if skipped > 0 {
                metrics()
                    .domain(&self.domain.name)
                    .header_rules_skipped(skipped);
            }
        }

        if source != Source::Untouched
            && let (Some(cors), Some(request)) = (&self.domain.cors, &self.cors)
        {
            let headers = resp.headers_mut();
            if source == Source::Content {
                strip_access_control(headers);
            }
            ensure_vary_origin(headers);
            if let CorsRequest::Allowed {
                set, allow_origin, ..
            } = request
                && (source == Source::Content || cors.on_errors)
            {
                cors.write_actual(*set, allow_origin, headers);
            }
        }
        resp
    }
}

/// Attaches `from`'s request header rules to a request made on its behalf.
pub(crate) fn copy_rewrite<A, B>(from: &Request<A>, to: &mut Request<B>) {
    if let Some(rewrite) = from.extensions().get::<RequestRewrite>() {
        to.extensions_mut().insert(rewrite.clone());
    }
}

/// Applies the request header rules that [`EdgeRequest::attach`] left on the request.
pub(crate) fn rewrite_request(parts: &mut http::request::Parts) {
    let Some(RequestRewrite(edge)) = parts.extensions.remove::<RequestRewrite>() else {
        return;
    };
    let skipped =
        edge.domain
            .headers
            .apply_request(&mut parts.headers, &edge.matched(), &edge.vars(None));
    if skipped > 0 {
        metrics()
            .domain(&edge.domain.name)
            .header_rules_skipped(skipped);
    }
}

fn no_content() -> Response<RespBody> {
    let mut resp = Response::new(empty_response_body());
    *resp.status_mut() = StatusCode::NO_CONTENT;
    resp
}

fn strip_access_control(headers: &mut HeaderMap) {
    let names: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("access-control-"))
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}

/// A shared cache must not hand one origin's answer to another, or to a request without one.
fn ensure_vary_origin(headers: &mut HeaderMap) {
    let varies = headers
        .get_all(VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| {
            let token = token.trim();
            token == "*" || token.eq_ignore_ascii_case("origin")
        });
    if !varies {
        headers.append(VARY, HeaderValue::from_static("Origin"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::handler::empty_response_body;
    use crate::server::metadata::ConnectionMetadata;

    fn config() -> Arc<DitchConfig> {
        let domain = |name: &str, extra: serde_json::Value| -> DomainConfig {
            let mut value = serde_json::json!({
                "domain": name,
                "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:9" },
            });
            value
                .as_object_mut()
                .expect("object")
                .extend(extra.as_object().expect("object").clone());
            serde_json::from_value(value).expect("domain")
        };
        Arc::new(DitchConfig {
            domains: vec![
                domain("inert.test", serde_json::json!({})),
                domain(
                    "cors.test",
                    serde_json::json!({ "cors": {
                        "mode": "edge",
                        "allowed_origins": ["https://app.test"]
                    }}),
                ),
                domain(
                    "headers.test",
                    serde_json::json!({ "headers": {
                        "response": [{ "op": "set", "name": "X-A", "value": "1" }]
                    }}),
                ),
            ],
            ..DitchConfig::default()
        })
    }

    fn context(config: &Arc<DitchConfig>, index: Option<usize>) -> RequestContext {
        let connection = ConnectionMetadata::plaintext(
            "203.0.113.7:1000".parse().expect("peer"),
            "127.0.0.1:80".parse().expect("local"),
        );
        RequestContext::new(
            Arc::new(connection),
            Arc::clone(config),
            "host.test".into(),
            index,
        )
    }

    fn request() -> Request<ReqBody> {
        Request::builder()
            .uri("/a")
            .body(empty_response_body())
            .expect("request")
    }

    #[test]
    fn begin_skips_inert_domains_and_reuses_one_snapshots_compiled_domain() {
        let edge = Edge::default();
        let config = config();
        let req = request();
        let at = |index| context(&config, index);

        assert!(edge.begin(&req, &at(Some(0))).is_none());
        assert!(edge.begin_refused(&req, &at(Some(0))).is_none());
        assert!(edge.begin(&req, &at(Some(1))).is_some());
        assert!(edge.begin_refused(&req, &at(Some(1))).is_some());
        assert!(edge.begin(&req, &at(Some(2))).is_some());
        assert!(edge.begin_refused(&req, &at(Some(2))).is_none());
        assert!(edge.begin(&req, &at(Some(9))).is_none());
        assert!(edge.begin(&req, &at(None)).is_none());

        let first = edge.begin(&req, &at(Some(1))).expect("cors");
        let again = edge.begin(&req, &at(Some(1))).expect("cors");
        assert!(Arc::ptr_eq(&first.domain, &again.domain));

        let reloaded = Arc::new((*config).clone());
        let fresh = edge
            .begin(&req, &context(&reloaded, Some(1)))
            .expect("cors");
        assert!(!Arc::ptr_eq(&first.domain, &fresh.domain));
        assert_eq!(fresh.domain.name, "cors.test");
    }
}
