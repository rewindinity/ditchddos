//! Judges a request that every rule let through by what its client has done in the last minutes.

use super::trust::TrustTracker;
use super::unsolved::UnsolvedTracker;
use super::{WafDecision, WafRequest, WafVerdict, rate_bucket};
use crate::adaptive::{
    Admission, BEHAVIOUR_RULE_ID, COST_RULE_ID, DomainGuard, EXCESS_RULE_ID, Standing, Suspicion,
    Trait,
};
use crate::challenge::{is_verify_path, unix_now};
use crate::config::{AdaptiveMode, ChallengeType};
use http::header::{ACCEPT, HeaderValue, USER_AGENT};
use http::{Method, StatusCode};
use std::sync::Arc;

/// A page a person would open, as opposed to what a page loads.
fn is_page(request: &WafRequest<'_>) -> bool {
    let headers = request.req.headers();
    match headers.get("sec-fetch-dest").map(HeaderValue::as_bytes) {
        Some(dest) => dest == b"document",
        None => {
            *request.req.method() == Method::GET
                && headers
                    .get(ACCEPT)
                    .and_then(|accept| accept.to_str().ok())
                    .is_some_and(|accept| accept.contains("text/html"))
        }
    }
}

fn trait_of(request: &WafRequest<'_>) -> Trait {
    let agent = request.req.headers().get(USER_AGENT);
    Trait::new(
        &request.path.normalized,
        request.req.uri().query(),
        agent.map_or(&[][..], HeaderValue::as_bytes),
        request
            .ctx
            .connection()
            .ja4()
            .map(crate::tls::Ja4Fingerprint::client_stack),
        is_page(request),
    )
}

/// Addresses whose requests stand for many clients, or that an operator or a published list
/// vouches for.
pub(super) fn is_exempt(request: &WafRequest<'_>) -> bool {
    request.ctx.client().is_trusted_proxy
        || request.ctx.runtime().is_admin(request.client_ip)
        || request.ip_sets.is_some_and(|sets| sets.is_verified_bot())
        || request
            .policy
            .is_some_and(|policy| policy.under_attack.is_exempt(request))
}

fn is_cleared(request: &WafRequest<'_>, demand: Option<ChallengeType>) -> bool {
    let is_tool = |ja4: &crate::tls::Ja4Fingerprint| {
        request
            .policy
            .is_some_and(|policy| policy.anti_bot.is_tool_fingerprint(ja4))
    };
    request
        .clearance
        .passes(request.req.headers(), request.ctx, demand, &is_tool)
}

fn is_trusted(request: &WafRequest<'_>, trust: &TrustTracker) -> bool {
    request
        .policy
        .is_some_and(|policy| policy.under_attack.is_trusted(request, trust))
}

pub(super) fn evaluate(
    request: &WafRequest<'_>,
    trust: &TrustTracker,
    unsolved: &Arc<UnsolvedTracker>,
) -> Option<WafDecision> {
    let domain = request.ctx.domain()?;
    let gate = &request.policy?.under_attack;
    let guard = guard(request)?;
    // It judges what a client did over time, in a table shared with the real ones.
    if guard.settings.mode == AdaptiveMode::Off
        || request.ctx.is_dry_run()
        || is_verify_path(request.req.uri().path())
        || is_exempt(request)
    {
        return None;
    }
    let client = rate_bucket(request.client_ip);
    let suspicion = guard.note(client, &trait_of(request), unix_now());
    let (rule_id, verdict) = match suspicion {
        Suspicion::None => return None,
        Suspicion::Excess => (
            EXCESS_RULE_ID,
            WafVerdict::Drop {
                status: StatusCode::TOO_MANY_REQUESTS,
            },
        ),
        // An API client cannot solve a challenge, so only the refusal above applies to it.
        Suspicion::Cost | Suspicion::Behaviour if gate.is_api_path(request) => return None,
        Suspicion::Behaviour if is_trusted(request, trust) => return None,
        Suspicion::Cost | Suspicion::Behaviour => {
            let demand = domain
                .waf
                .active_under_attack
                .as_ref()
                .map(|active| active.challenge);
            if is_cleared(request, demand) {
                gate.forgive(request, unsolved);
                return None;
            }
            let rule_id = if suspicion == Suspicion::Cost {
                COST_RULE_ID
            } else {
                BEHAVIOUR_RULE_ID
            };
            (rule_id, WafVerdict::Challenge(demand))
        }
    };
    if guard.settings.mode == AdaptiveMode::Observe {
        request.ctx.observed(rule_id);
        return None;
    }
    Some(WafDecision::new(rule_id, verdict))
}

fn guard<'a>(request: &WafRequest<'a>) -> Option<&'a DomainGuard> {
    let (domain, runtime) = request.ctx.domain().zip(request.ctx.domain_runtime())?;
    Some(runtime.adaptive(request.ctx.config(), domain))
}

/// How the backend should treat a request the WAF let through. Finding out who the client is costs
/// a signature check, so it is only done while places are short.
pub(super) fn admission(request: &WafRequest<'_>, trust: &TrustTracker, passed: bool) -> Admission {
    let known = passed
        || guard(request).is_none_or(|guard| !guard.is_limited())
        || is_exempt(request)
        || is_trusted(request, trust)
        || is_cleared(request, None);
    Admission {
        standing: if known {
            Standing::Known
        } else {
            Standing::Unknown
        },
    }
}
