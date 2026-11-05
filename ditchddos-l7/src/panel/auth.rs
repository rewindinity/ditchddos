use dashmap::DashMap;
use ring::digest::{SHA256, digest};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// OWASP's figure for PBKDF2-HMAC-SHA256.
const PBKDF2_ITERATIONS: u32 = 600_000;
const SALT_BYTES: usize = 16;
const HASH_BYTES: usize = 32;

pub(crate) const MIN_PASSWORD_CHARS: usize = 12;
pub(super) const SESSION_COOKIE: &str = "ditch_panel";

/// Evicting the oldest keeps a stolen password from growing this without limit.
const MAX_SESSIONS: usize = 64;
const THROTTLE_WINDOW: Duration = Duration::from_secs(60);
const MAX_FAILED_LOGINS: u32 = 5;
const MAX_THROTTLED_ADDRESSES: usize = 4096;

fn to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).ok())
        .collect()
}

pub(crate) fn random_hex(bytes: usize) -> Option<String> {
    let mut buffer = vec![0u8; bytes];
    SystemRandom::new().fill(&mut buffer).ok()?;
    Some(to_hex(&buffer))
}

/// Takes around 100 ms on purpose, so it belongs off the async runtime.
pub(crate) fn hash_password(password: &str) -> Option<String> {
    let iterations = NonZeroU32::new(PBKDF2_ITERATIONS)?;
    let mut salt = [0u8; SALT_BYTES];
    SystemRandom::new().fill(&mut salt).ok()?;

    let mut hash = [0u8; HASH_BYTES];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        &salt,
        password.as_bytes(),
        &mut hash,
    );
    Some(format!(
        "pbkdf2-sha256${iterations}${}${}",
        to_hex(&salt),
        to_hex(&hash)
    ))
}

pub(crate) fn verify_password(stored: &str, password: &str) -> bool {
    let mut parts = stored.split('$');
    let (Some("pbkdf2-sha256"), Some(iterations), Some(salt), Some(hash), None) = (
        parts.next(),
        parts.next().and_then(|raw| raw.parse().ok()),
        parts.next().and_then(from_hex),
        parts.next().and_then(from_hex),
        parts.next(),
    ) else {
        return false;
    };

    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        &salt,
        password.as_bytes(),
        &hash,
    )
    .is_ok()
}

/// Only digests are kept, so a memory dump holds no usable cookie. A restart signs everyone out,
/// which is a fair price for logout taking effect at once. Each session is bound to the
/// credentials it signed in with, so a new username or password, even one set from the console,
/// ends every session.
#[derive(Default)]
pub(super) struct Sessions {
    expiries: Mutex<HashMap<Vec<u8>, Session>>,
}

const MAX_USER_AGENT_CHARS: usize = 200;

struct Session {
    expiry: Instant,
    /// The credential digest it signed in with.
    credential: Vec<u8>,
    created_at: u64,
    last_seen: u64,
    address: Option<IpAddr>,
    user_agent: String,
}

/// A session as the Account view lists it. `id` is a prefix of the token's digest, which names it
/// without giving anyone the token.
#[derive(Debug, Clone, serde::Serialize)]
pub(super) struct SessionView {
    pub(super) id: String,
    pub(super) created_at: u64,
    pub(super) last_seen: u64,
    pub(super) expires_in_secs: u64,
    pub(super) address: Option<IpAddr>,
    pub(super) user_agent: String,
    pub(super) current: bool,
}

fn session_id(digest: &[u8]) -> String {
    digest[..8].iter().fold(String::new(), |mut id, byte| {
        let _ = write!(id, "{byte:02x}");
        id
    })
}

pub(super) fn credential(panel: &crate::config::PanelConfig) -> Vec<u8> {
    let mut bound = panel.admin_username.as_bytes().to_vec();
    bound.push(0);
    bound.extend_from_slice(
        panel
            .password_hash
            .as_deref()
            .unwrap_or_default()
            .as_bytes(),
    );
    digest(&SHA256, &bound).as_ref().to_vec()
}

pub(super) fn same_text(presented: &str, expected: &str) -> bool {
    crate::cluster::key_matches(expected, presented.as_bytes())
}

fn token_digest(token: &str) -> Vec<u8> {
    digest(&SHA256, token.as_bytes()).as_ref().to_vec()
}

impl Sessions {
    #[cfg(test)]
    pub(super) fn create(&self, ttl: Duration, credential: &[u8]) -> Option<String> {
        self.create_for(ttl, credential, None, "")
    }

    pub(super) fn create_for(
        &self,
        ttl: Duration,
        credential: &[u8],
        address: Option<IpAddr>,
        user_agent: &str,
    ) -> Option<String> {
        let token = random_hex(32)?;
        let now = Instant::now();
        let wall = crate::challenge::unix_now();

        let mut expiries = self.expiries.lock().expect("session lock");
        expiries.retain(|_, session| session.expiry > now);
        if expiries.len() >= MAX_SESSIONS
            && let Some(oldest) = expiries
                .iter()
                .min_by_key(|(_, session)| session.expiry)
                .map(|(key, _)| key.clone())
        {
            expiries.remove(&oldest);
        }
        expiries.insert(
            token_digest(&token),
            Session {
                expiry: now + ttl,
                credential: credential.to_vec(),
                created_at: wall,
                last_seen: wall,
                address,
                user_agent: user_agent.chars().take(MAX_USER_AGENT_CHARS).collect(),
            },
        );
        Some(token)
    }

    pub(super) fn is_valid(&self, token: &str, credential: &[u8]) -> bool {
        let mut expiries = self.expiries.lock().expect("session lock");
        match expiries.get_mut(&token_digest(token)) {
            Some(session)
                if session.expiry > Instant::now() && session.credential == credential =>
            {
                session.last_seen = crate::challenge::unix_now();
                true
            }
            _ => false,
        }
    }

    /// Only sessions that the current credential still accepts.
    pub(super) fn list(&self, current: Option<&str>, credential: &[u8]) -> Vec<SessionView> {
        let now = Instant::now();
        let current = current.map(token_digest);
        let expiries = self.expiries.lock().expect("session lock");
        let mut sessions: Vec<SessionView> = expiries
            .iter()
            .filter(|(_, session)| session.expiry > now && session.credential == credential)
            .map(|(digest, session)| SessionView {
                id: session_id(digest),
                created_at: session.created_at,
                last_seen: session.last_seen,
                expires_in_secs: session.expiry.duration_since(now).as_secs(),
                address: session.address,
                user_agent: session.user_agent.clone(),
                current: current.as_deref() == Some(digest.as_slice()),
            })
            .collect();
        sessions.sort_by_key(|session| std::cmp::Reverse(session.last_seen));
        sessions
    }

    pub(super) fn end_by_id(&self, id: &str) -> bool {
        let mut expiries = self.expiries.lock().expect("session lock");
        let before = expiries.len();
        expiries.retain(|digest, _| session_id(digest) != id);
        expiries.len() != before
    }

    pub(super) fn end(&self, token: &str) {
        let mut expiries = self.expiries.lock().expect("session lock");
        expiries.remove(&token_digest(token));
    }

    pub(super) fn end_all(&self) {
        self.expiries.lock().expect("session lock").clear();
    }
}

#[derive(Debug, Clone, Copy)]
struct Failures {
    count: u32,
    window_start: Instant,
}

#[derive(Default)]
pub(crate) struct LoginThrottle {
    failures: DashMap<IpAddr, Failures>,
}

impl LoginThrottle {
    pub(crate) fn is_blocked(&self, client: IpAddr, now: Instant) -> bool {
        self.failures.get(&client).is_some_and(|failures| {
            now.duration_since(failures.window_start) < THROTTLE_WINDOW
                && failures.count >= MAX_FAILED_LOGINS
        })
    }

    pub(crate) fn record_failure(&self, client: IpAddr, now: Instant) {
        if self.failures.len() >= MAX_THROTTLED_ADDRESSES {
            self.failures
                .retain(|_, failures| now.duration_since(failures.window_start) < THROTTLE_WINDOW);
        }
        if self.failures.len() >= MAX_THROTTLED_ADDRESSES {
            return;
        }

        let mut failures = self.failures.entry(client).or_insert(Failures {
            count: 0,
            window_start: now,
        });
        if now.duration_since(failures.window_start) >= THROTTLE_WINDOW {
            *failures = Failures {
                count: 0,
                window_start: now,
            };
        }
        failures.count += 1;
    }

    pub(crate) fn clear(&self, client: IpAddr) {
        self.failures.remove(&client);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_secs(60);

    #[test]
    fn a_password_verifies_against_its_own_hash_only() {
        let stored = hash_password("correct horse").expect("hash");

        assert!(verify_password(&stored, "correct horse"));
        assert!(!verify_password(&stored, "correct horsf"));
        assert!(!verify_password(&stored, ""));
    }

    #[test]
    fn hashes_are_salted() {
        assert_ne!(
            hash_password("same").expect("first"),
            hash_password("same").expect("second")
        );
    }

    #[test]
    fn malformed_hashes_verify_nothing() {
        for stored in [
            "",
            "plaintext",
            "pbkdf2-sha256$1000$zz$zz",
            "pbkdf2-sha256$0$00$00",
            "pbkdf2-sha256$abc$00$00",
            "md5$1000$00$00",
            "pbkdf2-sha256$1000$00$00$extra",
        ] {
            assert!(!verify_password(stored, ""), "{stored:?}");
        }
    }

    #[test]
    fn sessions_last_until_they_are_ended() {
        let sessions = Sessions::default();
        let token = sessions.create(TTL, b"c").expect("token");

        assert!(sessions.is_valid(&token, b"c"));
        assert!(!sessions.is_valid("forged", b"c"));

        sessions.end(&token);
        assert!(!sessions.is_valid(&token, b"c"));
    }

    #[test]
    fn new_credentials_end_the_sessions_of_the_old_ones() {
        let sessions = Sessions::default();
        let mut panel = crate::config::PanelConfig {
            password_hash: Some("old".to_string()),
            ..crate::config::PanelConfig::default()
        };
        let token = sessions.create(TTL, &credential(&panel)).expect("token");
        assert!(sessions.is_valid(&token, &credential(&panel)));

        panel.totp_secret = Some("JBSWY3DPEHPK3PXP".to_string());
        assert!(sessions.is_valid(&token, &credential(&panel)));
        panel.password_hash = Some("reset from the console".to_string());
        assert!(!sessions.is_valid(&token, &credential(&panel)));
    }

    #[test]
    fn text_comparison_needs_an_exact_match() {
        assert!(same_text("admin", "admin"));
        assert!(!same_text("admin", "Admin"));
        assert!(!same_text("admin", "admin "));
    }

    #[test]
    fn expired_sessions_are_refused() {
        let sessions = Sessions::default();
        let token = sessions.create(Duration::ZERO, b"c").expect("token");

        assert!(!sessions.is_valid(&token, b"c"));
    }

    #[test]
    fn ending_all_sessions_signs_everyone_out() {
        let sessions = Sessions::default();
        let (first, second) = (
            sessions.create(TTL, b"c").expect("first"),
            sessions.create(TTL, b"c").expect("second"),
        );

        sessions.end_all();

        assert!(!sessions.is_valid(&first, b"c"));
        assert!(!sessions.is_valid(&second, b"c"));
    }

    #[test]
    fn the_session_table_stays_bounded() {
        let sessions = Sessions::default();

        for offset in 0..(MAX_SESSIONS as u64 * 2) {
            sessions
                .create(TTL + Duration::from_secs(offset), b"c")
                .expect("token");
        }

        let held = sessions.expiries.lock().expect("lock").len();
        assert_eq!(held, MAX_SESSIONS);
    }

    #[test]
    fn repeated_failures_block_one_address_for_a_while() {
        let throttle = LoginThrottle::default();
        let (client, other) = (
            "192.0.2.1".parse().expect("ip"),
            "192.0.2.2".parse().expect("ip"),
        );
        let now = Instant::now();

        for _ in 0..MAX_FAILED_LOGINS - 1 {
            throttle.record_failure(client, now);
        }
        assert!(!throttle.is_blocked(client, now));

        throttle.record_failure(client, now);
        assert!(throttle.is_blocked(client, now));
        assert!(!throttle.is_blocked(other, now));
        assert!(!throttle.is_blocked(client, now + THROTTLE_WINDOW));
    }

    #[test]
    fn a_successful_login_clears_the_count() {
        let throttle = LoginThrottle::default();
        let client = "192.0.2.1".parse().expect("ip");
        let now = Instant::now();
        for _ in 0..MAX_FAILED_LOGINS {
            throttle.record_failure(client, now);
        }

        throttle.clear(client);

        assert!(!throttle.is_blocked(client, now));
    }

    #[test]
    fn a_new_window_starts_from_zero() {
        let throttle = LoginThrottle::default();
        let client = "192.0.2.1".parse().expect("ip");
        let now = Instant::now();
        for _ in 0..MAX_FAILED_LOGINS {
            throttle.record_failure(client, now);
        }

        throttle.record_failure(client, now + THROTTLE_WINDOW);

        assert!(!throttle.is_blocked(client, now + THROTTLE_WINDOW));
    }
}
