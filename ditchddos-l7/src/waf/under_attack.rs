use super::path::{PathMatcher, parse_sources};
use super::policy::{SourceList, WafConfigError};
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
    bypass: SourceList,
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
        Self {
            require_fresh: settings.require_fresh,
            bypass_paths,
            bypass: parse_sources(&settings.bypass_sets),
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
        if self.is_api_path(request) {
            return (self.api_paths_action == ApiPathsAction::Drop).then(|| {
                WafDecision::new(
                    UNDER_ATTACK_API_RULE_ID,
                    WafVerdict::Drop {
                        status: StatusCode::FORBIDDEN,
                    },
                )
            });
        }
        if self.is_exempt(request) || self.is_trusted(request, trust) {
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
            self.forgive(request, unsolved);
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
    /// A path whose clients cannot solve a challenge page.
    pub(super) fn is_api_path(&self, request: &WafRequest<'_>) -> bool {
        self.bypass_paths
            .iter()
            .any(|matcher| matcher.matches(&request.path.normalized))
            || request
                .ctx
                .domain()
                .is_some_and(|domain| crate::proxy::grpc::is_known_call(request.req, domain))
    }

    pub(super) fn is_exempt(&self, request: &WafRequest<'_>) -> bool {
        self.bypass
            .contains(request.client_ip, request.ip_sets.as_ref())
    }

    /// Whether the client behaved for long enough before the attack, or until now without one.
    pub(super) fn is_trusted(&self, request: &WafRequest<'_>, trust: &TrustTracker) -> bool {
        self.trusted_window_secs > 0
            && request.ctx.domain().is_some_and(|domain| {
                let since = domain
                    .waf
                    .active_under_attack
                    .as_ref()
                    .map_or_else(unix_now, |active| active.since);
                trust.is_trusted(
                    &domain.domain,
                    request.client_ip,
                    since,
                    self.trusted_min_age_secs,
                )
            })
    }

    /// The client showed a clearance, so the challenges it was served no longer count.
    pub(super) fn forgive(&self, request: &WafRequest<'_>, unsolved: &Arc<UnsolvedTracker>) {
        if let Some(domain) = request.ctx.domain() {
            unsolved.forget(
                &domain.domain,
                request.client_ip,
                self.unsolved_window_secs,
                unix_now(),
            );
        }
    }

    /// Turns a challenge into a ban once the client has ignored too many of them: whichever rule
    /// asked for it while the domain is under attack, and at any time one that its own behaviour
    /// brought on.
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
        let Some(domain) = request.ctx.domain().filter(|domain| {
            domain.waf.active_under_attack.is_some()
                || decision.rule_id.starts_with(crate::adaptive::RULE_PREFIX)
        }) else {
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
        if !request.ctx.is_dry_run() {
            BAN_LOG.note(request.client_ip, &domain.domain, unix_now());
        }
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
/// Bans from more networks than this in one minute are counted without their network, so a botnet
/// spread wide cannot make the table, or the work under its lock, grow without end.
const BAN_HELD_PREFIXES: usize = 4096;
/// How soon after its minute ends a summary is written, when no later ban writes it first.
const BAN_FLUSH_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// A botnet of 32k addresses would otherwise write 32k lines: one line a client up to
/// [`BAN_LINES_PER_MIN`] a minute, then one line a minute with the count and the busiest networks.
static BAN_LOG: std::sync::LazyLock<BanLog> = std::sync::LazyLock::new(BanLog::default);

/// Writes the summary of a minute once it has ended, also when the attack has stopped and no later
/// ban would write it.
pub fn spawn_ban_log_flush() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        let mut every = tokio::time::interval(BAN_FLUSH_EVERY);
        loop {
            every.tick().await;
            BAN_LOG.flush(unix_now());
        }
    })
}

/// Writes what is held now, for a node that is stopping.
pub fn flush_ban_log() {
    BAN_LOG.flush(u64::MAX);
}

#[derive(Default)]
struct BanLog {
    state: std::sync::Mutex<BanLogState>,
}

#[derive(Default)]
struct BanLogState {
    minute: u64,
    logged: u32,
    /// Bans left out this minute, by network.
    held: std::collections::HashMap<BanPrefix, u64>,
    /// Bans left out past [`BAN_HELD_PREFIXES`] networks.
    other: u64,
}

/// The /24 or /48 a banned address belongs to, kept as bytes so that a ban allocates nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum BanPrefix {
    V4([u8; 3]),
    V6([u16; 3]),
}

impl BanPrefix {
    fn of(ip: std::net::IpAddr) -> Self {
        match ip.to_canonical() {
            std::net::IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                Self::V4([a, b, c])
            }
            std::net::IpAddr::V6(v6) => {
                let s = v6.segments();
                Self::V6([s[0], s[1], s[2]])
            }
        }
    }
}

impl std::fmt::Display for BanPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V4([a, b, c]) => write!(f, "{a}.{b}.{c}.0/24"),
            Self::V6([a, b, c]) => write!(f, "{a:x}:{b:x}:{c:x}::/48"),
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
                "Banning a client that keeps ignoring challenges"
            );
            return;
        }
        let prefix = BanPrefix::of(client);
        let room = state.held.len() < BAN_HELD_PREFIXES;
        match state.held.get_mut(&prefix) {
            Some(count) => *count += 1,
            None if room => {
                state.held.insert(prefix, 1);
            }
            None => state.other += 1,
        }
    }

    /// Summarizes a minute that has ended; `u64::MAX` summarizes the current one too.
    fn flush(&self, now: u64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let minute = now / 60;
        if minute != state.minute {
            Self::summarize(&mut state);
            state.minute = minute;
            state.logged = 0;
        }
    }

    fn summarize(state: &mut BanLogState) {
        if state.held.is_empty() && state.other == 0 {
            return;
        }
        let held = std::mem::take(&mut state.held);
        let other = std::mem::take(&mut state.other);
        let banned: u64 = held.values().sum::<u64>() + other;
        let mut busiest: Vec<(BanPrefix, u64)> = held.iter().map(|(p, c)| (*p, *c)).collect();
        busiest.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let top: Vec<String> = busiest
            .iter()
            .take(BAN_SUMMARY_PREFIXES)
            .map(|(prefix, count)| format!("{prefix} ({count})"))
            .collect();
        tracing::warn!(
            banned,
            prefixes = held.len(),
            in_more_prefixes = other,
            top = %top.join(", "),
            "Banned more clients that kept ignoring challenges than were logged one by one"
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
        let log = BanLog::default();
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
            assert_eq!(state.held.len(), 1);
            assert_eq!(state.held[&BanPrefix::V4([198, 18, 2])], 5);
        }
        log.note("2001:db8:1:2::9".parse().expect("ip"), "a.example", 661);
        let state = log.state.lock().expect("lock");
        assert_eq!((state.minute, state.logged), (11, 1));
        assert!(state.held.is_empty());
    }

    #[test]
    fn a_minute_is_summarized_without_a_later_ban() {
        let log = BanLog::default();
        for host in 0..30u8 {
            log.note(
                std::net::IpAddr::from([203, 0, 113, host]),
                "a.example",
                600,
            );
        }
        log.flush(659);
        assert_eq!(log.state.lock().expect("lock").held.len(), 1);
        log.flush(660);
        let state = log.state.lock().expect("lock");
        assert!(state.held.is_empty());
        assert_eq!((state.minute, state.logged), (11, 0));
    }

    #[test]
    fn networks_past_the_cap_are_only_counted() {
        let log = BanLog::default();
        let mut sent = 0u64;
        for network in 0..(BAN_HELD_PREFIXES as u32 + BAN_LINES_PER_MIN + 100) {
            let [_, a, b, c] = network.to_be_bytes();
            log.note(std::net::IpAddr::from([10 + a, b, c, 1]), "a.example", 600);
            sent += 1;
        }
        let state = log.state.lock().expect("lock");
        assert_eq!(state.held.len(), BAN_HELD_PREFIXES);
        assert_eq!(state.other, 100);
        assert_eq!(
            state.held.values().sum::<u64>() + state.other + u64::from(state.logged),
            sent
        );
        assert_eq!(
            BanPrefix::V6([0x2001, 0xdb8, 1]).to_string(),
            "2001:db8:1::/48"
        );
    }
}
