use super::acme::AcmeError;
use super::cert::RegisteredCert;
use crate::config::RenewalPolicy;
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(86_400);

pub(super) const FIRST_RETRY: Duration = HOUR;
pub(super) const MAX_RETRY: Duration = DAY;
/// Below this window the worker checks every [`SHORT_WINDOW_CHECK_INTERVAL`], so a failing
/// renewal still gets enough attempts before expiry.
pub(super) const SHORT_WINDOW: Duration = Duration::from_secs(3 * 86_400);
pub(super) const SHORT_WINDOW_CHECK_INTERVAL: Duration = HOUR;
/// Bounds a CA's `Retry-After` for its renewal information.
const ARI_REFRESH_MIN: Duration = HOUR;
const ARI_REFRESH_MAX: Duration = DAY;
/// When a CA reports a rate limit without saying until when.
const RATE_LIMITED_RETRY: Duration = Duration::from_secs(3 * 3600);

const RATE_LIMITED: &str = "urn:ietf:params:acme:error:rateLimited";
pub(super) const ALREADY_REPLACED: &str = "urn:ietf:params:acme:error:alreadyReplaced";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestedWindow {
    pub start: u64,
    pub end: u64,
}

/// Times are Unix seconds. Kept in memory only, so a restart forgets failures and backoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewalStatus {
    pub domain: String,
    pub auto_renew: bool,
    pub renew_before_days: u32,
    pub expires_at: Option<i64>,
    pub last_attempt: Option<u64>,
    pub last_error: Option<String>,
    /// `None` while auto-renew is off and a certificate is held.
    pub next_attempt: Option<u64>,
    pub consecutive_failures: u32,
    /// The CA's window from ACME Renewal Information, which replaces `renew_before_days`.
    pub suggested_window: Option<SuggestedWindow>,
}

#[derive(Debug, Default)]
pub(super) struct DomainRenewal {
    pub(super) last_attempt: Option<SystemTime>,
    pub(super) last_error: Option<String>,
    pub(super) failures: u32,
    pub(super) retry_at: Option<SystemTime>,
    pub(super) next_attempt: Option<SystemTime>,
    pub(super) ari: Option<AriSchedule>,
}

#[derive(Debug, Clone)]
pub(super) struct AriSchedule {
    /// The certificate the window was fetched for.
    pub(super) cert_id: String,
    pub(super) start: SystemTime,
    pub(super) end: SystemTime,
    pub(super) renew_at: SystemTime,
    pub(super) refresh_at: SystemTime,
}

pub(super) fn unix_secs(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn at_unix(secs: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).unwrap_or_default())
}

/// Never more than half the certificate's lifetime, so that a window as long as the lifetime cannot
/// renew every new certificate on the next check.
pub(super) fn renewal_window(cert: &RegisteredCert, policy: RenewalPolicy) -> Duration {
    let configured = DAY.saturating_mul(policy.renew_before_days);
    let lifetime = cert
        .not_after_unix_secs()
        .saturating_sub(cert.not_before_unix_secs());
    match u64::try_from(lifetime) {
        Ok(lifetime) if lifetime > 0 => configured.min(Duration::from_secs(lifetime / 2)),
        _ => configured,
    }
}

pub(super) fn fixed_due(cert: &RegisteredCert, policy: RenewalPolicy) -> SystemTime {
    let expiry = at_unix(cert.not_after_unix_secs());
    expiry
        .checked_sub(renewal_window(cert, policy))
        .unwrap_or(UNIX_EPOCH)
}

/// RFC 9773 §4.2: a uniformly random point, or now once the window has begun to pass.
pub(super) fn pick_in_window(
    start: SystemTime,
    end: SystemTime,
    now: SystemTime,
    random: u64,
) -> SystemTime {
    if end <= now {
        return now;
    }
    let span = end.duration_since(start).unwrap_or_default();
    let offset = if span.is_zero() {
        Duration::ZERO
    } else {
        Duration::from_secs(random % span.as_secs().max(1))
    };
    start + offset
}

pub(super) fn ari_refresh_delay(retry_after: Duration) -> Duration {
    retry_after.clamp(ARI_REFRESH_MIN, ARI_REFRESH_MAX)
}

pub(super) fn retry_delay(failures: u32, rate_limited_until: Option<Duration>) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    let backoff = FIRST_RETRY.saturating_mul(1 << doublings).min(MAX_RETRY);
    rate_limited_until.map_or(backoff, |wait| backoff.max(wait))
}

/// How long a rate limit the CA reported still holds.
pub(super) fn rate_limit_wait(err: &AcmeError, now: SystemTime) -> Option<Duration> {
    let AcmeError::Protocol(instant_acme::Error::Api(problem)) = err else {
        return None;
    };
    if problem.r#type.as_deref() != Some(RATE_LIMITED) {
        return None;
    }
    Some(
        problem
            .detail
            .as_deref()
            .and_then(parse_retry_after)
            .and_then(|until| until.duration_since(now).ok())
            .unwrap_or(RATE_LIMITED_RETRY),
    )
}

pub(super) fn problem_type(err: &instant_acme::Error) -> Option<&str> {
    match err {
        instant_acme::Error::Api(problem) => problem.r#type.as_deref(),
        _ => None,
    }
}

/// Let's Encrypt writes `retry after 2026-11-05 12:00:00 UTC` into the problem detail.
fn parse_retry_after(detail: &str) -> Option<SystemTime> {
    let (_, rest) = detail.split_once("retry after ")?;
    let mut parts = rest.split_whitespace();
    let (date, time) = (parts.next()?, parts.next()?);
    if !parts.next()?.starts_with("UTC") {
        return None;
    }

    let numbers = |text: &str, separator: char| -> Option<Vec<u32>> {
        text.split(separator)
            .map(|part| part.trim_end_matches(':').parse().ok())
            .collect()
    };
    let (date, time) = (numbers(date, '-')?, numbers(time, ':')?);
    let [year, month, day] = date[..] else {
        return None;
    };
    let [hour, minute, second] = time[..] else {
        return None;
    };
    let date = time::Date::from_calendar_date(
        i32::try_from(year).ok()?,
        time::Month::try_from(u8::try_from(month).ok()?).ok()?,
        u8::try_from(day).ok()?,
    )
    .ok()?;
    let clock = time::Time::from_hms(
        u8::try_from(hour).ok()?,
        u8::try_from(minute).ok()?,
        u8::try_from(second).ok()?,
    )
    .ok()?;
    Some(SystemTime::from(
        time::PrimitiveDateTime::new(date, clock).assume_utc(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem(r#type: &str, detail: &str) -> AcmeError {
        let problem: instant_acme::Problem = serde_json::from_value(serde_json::json!({
            "type": r#type,
            "detail": detail,
            "status": 429,
        }))
        .expect("problem");
        AcmeError::Protocol(instant_acme::Error::Api(problem))
    }

    fn cert(lived_days: i64, left_days: i64) -> RegisteredCert {
        let mut params = rcgen::CertificateParams::new(vec!["a.example".into()]).expect("params");
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(lived_days);
        params.not_after = now + time::Duration::days(left_days);
        let key = rcgen::KeyPair::generate().expect("key");
        let pem = params.self_signed(&key).expect("cert").pem();
        super::super::cert::load_registered_cert_from_pem_bytes(
            pem.as_bytes(),
            key.serialize_pem().as_bytes(),
            "a.example",
            super::super::cert::CertSource::Acme,
        )
        .expect("registered")
    }

    fn policy(renew_before_days: u32) -> RenewalPolicy {
        RenewalPolicy {
            auto_renew: true,
            renew_before_days,
        }
    }

    #[test]
    fn the_window_is_the_configured_days_but_never_over_half_the_lifetime() {
        let ninety = cert(60, 30);
        assert_eq!(renewal_window(&ninety, policy(7)), 7 * DAY);
        let due = fixed_due(&ninety, policy(7));
        let expected = SystemTime::now() + 23 * DAY;
        assert!(
            due.duration_since(expected)
                .unwrap_or_else(|e| e.duration())
                < HOUR
        );

        let short_lived = cert(1, 5);
        assert_eq!(renewal_window(&short_lived, policy(7)), 3 * DAY);
        assert!(fixed_due(&short_lived, policy(7)) > SystemTime::now());
    }

    #[test]
    fn retries_double_from_an_hour_up_to_a_day() {
        let hours: Vec<u64> = (1..=7)
            .map(|failures| retry_delay(failures, None).as_secs() / 3600)
            .collect();
        assert_eq!(hours, [1, 2, 4, 8, 16, 24, 24]);
        assert_eq!(retry_delay(u32::MAX, None), MAX_RETRY);
    }

    #[test]
    fn a_rate_limit_holds_retries_until_the_time_the_ca_names() {
        let now = SystemTime::from(
            time::Date::from_calendar_date(2026, time::Month::November, 4)
                .and_then(|date| date.with_hms(12, 0, 0))
                .expect("date")
                .assume_utc(),
        );
        let limited = problem(
            RATE_LIMITED,
            "too many certificates (5) already issued for this exact set of identifiers in the \
             last 168h0m0s, retry after 2026-11-05 18:30:00 UTC: see https://letsencrypt.org/docs/rate-limits/",
        );

        let wait = rate_limit_wait(&limited, now).expect("rate limited");
        assert_eq!(wait, Duration::from_secs(30 * 3600 + 1800));
        assert_eq!(retry_delay(1, Some(wait)), wait);
        assert_eq!(retry_delay(1, Some(Duration::from_secs(60))), FIRST_RETRY);

        let vague = problem(RATE_LIMITED, "slow down");
        assert_eq!(rate_limit_wait(&vague, now), Some(RATE_LIMITED_RETRY));
        let other = problem(
            "urn:ietf:params:acme:error:connection",
            "retry after 2026-11-05 18:30:00 UTC",
        );
        assert_eq!(rate_limit_wait(&other, now), None);
    }

    #[test]
    fn a_suggested_window_yields_a_point_inside_it_or_now_once_it_has_passed() {
        let start = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let end = start + DAY;
        let before = start - DAY;

        for random in [0, 1, 86_399, 86_400, u64::MAX] {
            let picked = pick_in_window(start, end, before, random);
            assert!(picked >= start && picked < end, "{random}");
        }
        assert_eq!(pick_in_window(start, end, end + HOUR, 7), end + HOUR);
        assert_eq!(pick_in_window(start, start, before, 7), start);
        assert_eq!(ari_refresh_delay(Duration::from_secs(5)), ARI_REFRESH_MIN);
        assert_eq!(ari_refresh_delay(Duration::from_secs(6 * 3600)), 6 * HOUR);
        assert_eq!(ari_refresh_delay(30 * DAY), ARI_REFRESH_MAX);
    }
}
