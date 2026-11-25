use super::path::{PathMatcher, parse_sources};
use super::policy::{IpList, WafConfigError};
use super::trust::TrustTracker;
use super::unsolved::UnsolvedTracker;
use super::{BanPreset, WafDecision, WafRequest, WafVerdict};
use crate::challenge::{is_verify_path, unix_now};
use crate::config::{
    ApiPathsAction, ChallengeType, DitchConfig, DomainConfig, NewClientPolicy,
    validate_under_attack,
};
use http::StatusCode;
use std::sync::Arc;

pub const UNDER_ATTACK_RULE_ID: &str = "under-attack";
pub const UNDER_ATTACK_API_RULE_ID: &str = "under-attack:api";
pub const UNDER_ATTACK_NEW_RULE_ID: &str = "under-attack:new-client";
pub const UNDER_ATTACK_UNSOLVED_RULE_ID: &str = "under-attack:unsolved";

/// What Under Attack asks of a domain's visitors, compiled whether or not it is on, so that a bad
/// bypass pattern is reported before it is needed.
pub(super) struct UnderAttackGate {
    require_fresh: bool,
    bypass_paths: Vec<PathMatcher>,
    bypass_ips: IpList,
    bypass_sets: Vec<String>,
    api_paths_action: ApiPathsAction,
    trusted_window_secs: u64,
    trusted_min_age_secs: u64,
    new_client_policy: NewClientPolicy,
    unsolved_challenges: u64,
    unsolved_window_secs: u64,
    unsolved_ban_secs: u64,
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
        // An API client cannot solve a challenge page: its paths are answered as Under Attack's
        // own API paths are.
        if domain.waf.api.mode != crate::config::ApiMode::Off {
            for prefix in &domain.waf.api.paths {
                if let Ok(matcher) =
                    PathMatcher::compile(&crate::config::PathMatchType::Prefix, prefix)
                {
                    bypass_paths.push(matcher);
                }
            }
        }
        let (bypass_ips, bypass_sets) = parse_sources(&settings.bypass_sets);
        Self {
            require_fresh: settings.require_fresh,
            bypass_paths,
            bypass_ips,
            bypass_sets,
            api_paths_action: settings.api_paths_action,
            trusted_window_secs: settings.trusted_window_secs,
            trusted_min_age_secs: settings.trusted_min_age_secs,
            new_client_policy: settings.new_client_policy,
            unsolved_challenges: settings.unsolved_challenges,
            unsolved_window_secs: settings.unsolved_window_secs,
            unsolved_ban_secs: settings.unsolved_ban_secs,
        }
    }

    /// Keeps each client's standing for the next attack. `decision` is what the rules decided: only a
    /// request that went through them untouched counts as clean, and only a refusal counts against.
    pub(super) fn note(
        &self,
        request: &WafRequest<'_>,
        decision: Option<&WafDecision>,
        trust: &Arc<TrustTracker>,
    ) {
        if self.trusted_window_secs == 0 || request.ctx.client().is_trusted_proxy {
            return;
        }
        let Some(domain) = request.ctx.domain() else {
            return;
        };
        let now = unix_now();
        match decision {
            None if domain.waf.active_under_attack.is_none() => {
                let config = request.ctx.config();
                trust.note_clean(
                    &domain.domain,
                    request.client_ip,
                    self.trusted_window_secs,
                    now,
                    || {
                        config
                            .domains
                            .iter()
                            .filter(|candidate| candidate.waf.active_under_attack.is_some())
                            .map(|candidate| candidate.domain.clone())
                            .collect()
                    },
                );
            }
            Some(decision) if is_violation(decision) => {
                trust.note_violation(
                    &domain.domain,
                    request.client_ip,
                    self.trusted_window_secs,
                    now,
                );
            }
            _ => {}
        }
    }

    /// Runs after every other rule let the request through.
    pub(super) fn evaluate(
        &self,
        request: &WafRequest<'_>,
        trust: &TrustTracker,
        unsolved: &Arc<UnsolvedTracker>,
    ) -> Option<WafDecision> {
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

        if self.trusted_window_secs > 0
            && trust.is_trusted(
                &domain.domain,
                request.client_ip,
                active.since,
                self.trusted_min_age_secs,
            )
        {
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
        );
        if cleared {
            unsolved.forget(
                &domain.domain,
                request.client_ip,
                self.unsolved_window_secs,
                unix_now(),
            );
            return None;
        }
        Some(match self.new_client_policy {
            NewClientPolicy::Challenge => WafDecision::new(
                UNDER_ATTACK_RULE_ID,
                WafVerdict::Challenge(Some(active.challenge)),
            ),
            NewClientPolicy::Drop => WafDecision::new(
                UNDER_ATTACK_NEW_RULE_ID,
                WafVerdict::Drop {
                    status: StatusCode::FORBIDDEN,
                },
            ),
        })
    }
}

impl UnderAttackGate {
    /// Turns a challenge, whichever rule asked for it, into a ban once the client has ignored too
    /// many of them while the domain is under attack.
    pub(super) fn escalate(
        &self,
        request: &WafRequest<'_>,
        decision: WafDecision,
        unsolved: &Arc<UnsolvedTracker>,
    ) -> WafDecision {
        if self.unsolved_challenges == 0
            || !matches!(decision.verdict, WafVerdict::Challenge(_))
            || request.ctx.client().is_trusted_proxy
            || is_verify_path(request.req.uri().path())
            || !could_answer(request)
        {
            return decision;
        }
        let Some(domain) = request
            .ctx
            .domain()
            .filter(|domain| domain.waf.active_under_attack.is_some())
        else {
            return decision;
        };
        if !unsolved.note(
            &domain.domain,
            request.client_ip,
            self.unsolved_challenges,
            self.unsolved_window_secs,
            unix_now(),
        ) {
            return decision;
        }
        BAN_LOG.note(request.client_ip, &domain.domain, unix_now());
        WafDecision::new(
            UNDER_ATTACK_UNSOLVED_RULE_ID,
            WafVerdict::FullDrop {
                status: StatusCode::FORBIDDEN,
                ban_secs: self.unsolved_ban_secs,
                preset: BanPreset::DitchDdos,
            },
        )
    }
}

const BAN_LINES_PER_MIN: u32 = 20;
const BAN_SUMMARY_PREFIXES: usize = 5;

/// A botnet of 32k addresses would otherwise write 32k lines: one line a client up to
/// [`BAN_LINES_PER_MIN`] a minute, then one line a minute with the count and the busiest prefixes.
static BAN_LOG: BanLog = BanLog {
    state: std::sync::Mutex::new(BanLogState {
        minute: 0,
        logged: 0,
        held: Vec::new(),
    }),
};

struct BanLog {
    state: std::sync::Mutex<BanLogState>,
}

struct BanLogState {
    minute: u64,
    logged: u32,
    /// Prefix and count of the bans left out this minute.
    held: Vec<(String, u64)>,
}

fn ban_prefix(ip: std::net::IpAddr) -> String {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

impl BanLog {
    fn note(&self, client: std::net::IpAddr, host: &str, now: u64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let minute = now / 60;
        if minute != state.minute {
            Self::summarize(&mut state);
            state.minute = minute;
            state.logged = 0;
        }
        if state.logged < BAN_LINES_PER_MIN {
            state.logged += 1;
            drop(state);
            tracing::warn!(
                %client,
                host,
                "Banning a client that keeps ignoring challenges under attack"
            );
            return;
        }
        let prefix = ban_prefix(client);
        match state.held.iter_mut().find(|(held, _)| *held == prefix) {
            Some((_, count)) => *count += 1,
            None => state.held.push((prefix, 1)),
        }
    }

    fn summarize(state: &mut BanLogState) {
        if state.held.is_empty() {
            return;
        }
        let mut held = std::mem::take(&mut state.held);
        let banned: u64 = held.iter().map(|(_, count)| count).sum();
        held.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let top: Vec<String> = held
            .iter()
            .take(BAN_SUMMARY_PREFIXES)
            .map(|(prefix, count)| format!("{prefix} ({count})"))
            .collect();
        tracing::warn!(
            banned,
            prefixes = held.len(),
            top = %top.join(", "),
            "Banned more clients that kept ignoring challenges under attack than were logged one by one"
        );
    }
}

/// Only a challenge the client was shown and could have solved counts as ignored: an encrypted
/// request, where a puzzle is served rather than a redirect, that is a top-level navigation not
/// sent from another site. A page elsewhere can make a visitor's browser send any number of other
/// requests, and those must not get the visitor banned; they are still challenged.
fn could_answer(request: &WafRequest<'_>) -> bool {
    let headers = request.req.headers();
    let value = |name: &str| headers.get(name).map(http::HeaderValue::as_bytes);
    request.ctx.connection().is_encrypted()
        && value("sec-fetch-mode").is_none_or(|mode| mode.eq_ignore_ascii_case(b"navigate"))
        && value("sec-fetch-site").is_none_or(|site| !site.eq_ignore_ascii_case(b"cross-site"))
}

/// A rule that refused the request, as opposed to one that asked a client to prove itself or that an
/// operator configured to refuse.
fn is_violation(decision: &WafDecision) -> bool {
    if matches!(
        decision.rule_id.as_ref(),
        UNDER_ATTACK_RULE_ID | UNDER_ATTACK_API_RULE_ID | UNDER_ATTACK_NEW_RULE_ID
    ) {
        return false;
    }
    match decision.verdict {
        WafVerdict::Drop { .. } | WafVerdict::FullDrop { .. } => true,
        WafVerdict::Challenge(_) => decision.rule_id.starts_with("rate-limit"),
        WafVerdict::Pass | WafVerdict::Bypass => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bans_past_the_first_twenty_a_minute_are_counted_by_prefix() {
        let log = BanLog {
            state: std::sync::Mutex::new(BanLogState {
                minute: 0,
                logged: 0,
                held: Vec::new(),
            }),
        };
        for host in 0..25u8 {
            log.note(
                std::net::IpAddr::from([198, 18, host / 10, host]),
                "a.example",
                600,
            );
        }
        {
            let state = log.state.lock().expect("lock");
            assert_eq!(state.logged, BAN_LINES_PER_MIN);
            assert_eq!(state.held, [("198.18.2.0/24".to_owned(), 5)]);
        }
        log.note("2001:db8:1:2::9".parse().expect("ip"), "a.example", 661);
        let state = log.state.lock().expect("lock");
        assert_eq!((state.minute, state.logged), (11, 1));
        assert!(state.held.is_empty());
    }
}
