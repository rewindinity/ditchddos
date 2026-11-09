use super::path::{PathMatcher, parse_sources};
use super::policy::{IpList, WafConfigError};
use super::{WafDecision, WafRequest, WafVerdict};
use crate::challenge::is_verify_path;
use crate::config::{
    ApiPathsAction, ChallengeType, DitchConfig, DomainConfig, validate_under_attack,
};
use http::StatusCode;

pub const UNDER_ATTACK_RULE_ID: &str = "under-attack";
pub const UNDER_ATTACK_API_RULE_ID: &str = "under-attack:api";

/// What Under Attack asks of a domain's visitors, compiled whether or not it is on, so that a bad
/// bypass pattern is reported before it is needed.
pub(super) struct UnderAttackGate {
    require_fresh: bool,
    bypass_paths: Vec<PathMatcher>,
    bypass_ips: IpList,
    bypass_sets: Vec<String>,
    api_paths_action: ApiPathsAction,
}

impl UnderAttackGate {
    pub(super) fn compile(
        domain: &DomainConfig,
        config: &DitchConfig,
        errors: &mut Vec<WafConfigError>,
    ) -> Self {
        let settings = crate::under_attack::settings_for(config, domain);
        if let Err(message) = validate_under_attack(
            &settings,
            &format!("domains `{}` under_attack", domain.domain),
        ) {
            errors.push(WafConfigError::UnderAttack {
                domain: domain.domain.clone(),
                message,
            });
        }
        if settings.challenge == ChallengeType::Turnstile
            && domain.challenge.usable_turnstile_keys().is_none()
        {
            errors.push(WafConfigError::MissingTurnstileKeys {
                domain: domain.domain.clone(),
            });
        }

        let mut bypass_paths = Vec::with_capacity(settings.bypass_paths.len());
        for path in &settings.bypass_paths {
            match PathMatcher::compile(&path.match_type, &path.pattern) {
                Ok(matcher) => bypass_paths.push(matcher),
                Err(source) => errors.push(WafConfigError::InvalidRegex {
                    domain: domain.domain.clone(),
                    rule_id: format!("under_attack.bypass_paths `{}`", path.pattern),
                    source,
                }),
            }
        }
        let (bypass_ips, bypass_sets) = parse_sources(&settings.bypass_sets);
        Self {
            require_fresh: settings.require_fresh,
            bypass_paths,
            bypass_ips,
            bypass_sets,
            api_paths_action: settings.api_paths_action,
        }
    }

    /// Runs after every other rule let the request through.
    pub(super) fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        let domain = request.ctx.domain()?;
        let active = domain.waf.active_under_attack.as_ref()?;
        if is_verify_path(request.req.uri().path()) {
            return None;
        }
        if self
            .bypass_paths
            .iter()
            .any(|matcher| matcher.matches(&request.path.normalized))
        {
            return (self.api_paths_action == ApiPathsAction::Drop).then(|| {
                WafDecision::new(
                    UNDER_ATTACK_API_RULE_ID,
                    WafVerdict::Drop {
                        status: StatusCode::FORBIDDEN,
                    },
                )
            });
        }
        let bypassed_set = request
            .ip_sets
            .is_some_and(|lookup| self.bypass_sets.iter().any(|set| lookup.contains(set)));
        if bypassed_set || self.bypass_ips.contains(request.client_ip) {
            return None;
        }

        let is_tool = |ja4: &crate::tls::Ja4Fingerprint| {
            request
                .policy
                .is_some_and(|policy| policy.anti_bot.is_tool_fingerprint(ja4))
        };
        let cleared = request.clearance.passes_since(
            request.req.headers(),
            request.ctx,
            Some(active.challenge),
            &is_tool,
            self.require_fresh.then_some(active.since),
            domain.challenge.clearance_cookie_ttl_secs,
        );
        (!cleared).then(|| {
            WafDecision::new(
                UNDER_ATTACK_RULE_ID,
                WafVerdict::Challenge(Some(active.challenge)),
            )
        })
    }
}
