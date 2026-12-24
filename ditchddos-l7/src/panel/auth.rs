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
/// For each panel user. Counted apart from the administrator's, whom a user must not sign out.
const MAX_USER_SESSIONS: usize = 8;
/// Past it a user waits, because every sign-in takes one of the few hashing slots.
pub(super) const MAX_USER_SIGN_INS: u32 = 10;
pub(super) const MAX_WRONG_CURRENT_PASSWORDS: u32 = 5;
const THROTTLE_WINDOW: Duration = Duration::from_secs(60);
/// Per IPv4 address or IPv6 client prefix.
const MAX_FAILED_LOGINS: u32 = 5;
/// From everyone together. Past it sign-in pauses for all but loopback, which also caps how much
/// hashing strangers can cause.
const MAX_FAILED_LOGINS_IN_ALL: u32 = 30;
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
    /// The `panel.users` id; `None` for the admin.
    user: Option<String>,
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

/// Changes with the user's name or password, which ends their sessions.
pub(super) fn user_credential(user: &crate::config::PanelUserConfig) -> Vec<u8> {
    let mut bound = b"user\0".to_vec();
    for part in [&user.id, &user.username, &user.password_hash] {
        bound.extend_from_slice(part.as_bytes());
        bound.push(0);
    }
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
        self.create_for(ttl, credential, None, "", None)
    }

    pub(super) fn create_for(
        &self,
        ttl: Duration,
        credential: &[u8],
        address: Option<IpAddr>,
        user_agent: &str,
        user: Option<String>,
    ) -> Option<String> {
        let token = random_hex(32)?;
        let now = Instant::now();
        let wall = crate::challenge::unix_now();

        let mut expiries = self.expiries.lock().expect("session lock");
        expiries.retain(|_, session| session.expiry > now);
        let most = if user.is_some() {
            MAX_USER_SESSIONS
        } else {
            MAX_SESSIONS
        };
        let own = || expiries.iter().filter(|(_, session)| session.user == user);
        if own().count() >= most
            && let Some(oldest) = own()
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
                user,
            },
        );
        Some(token)
    }

    /// Whether a live session was started from `peer`'s client network.
    pub(super) fn held_from(&self, peer: IpAddr, credential: &[u8]) -> bool {
        let network = crate::net::client_bucket(peer);
        let now = Instant::now();
        let expiries = self.expiries.lock().expect("session lock");
        expiries.values().any(|session| {
            session.expiry > now
                && session.user.is_none()
                && session.credential == credential
                && session
                    .address
                    .is_some_and(|address| crate::net::client_bucket(address) == network)
        })
    }

    #[cfg(test)]
    pub(super) fn is_valid(&self, token: &str, credential: &[u8]) -> bool {
        self.holder(token)
            .is_some_and(|(held, user)| user.is_none() && held == credential)
    }

    /// The credential a live session was bound to and the user it belongs to, `None` for the
    /// admin. The caller compares the credential with the one in force.
    pub(super) fn holder(&self, token: &str) -> Option<(Vec<u8>, Option<String>)> {
        let mut expiries = self.expiries.lock().expect("session lock");
        let session = expiries.get_mut(&token_digest(token))?;
        if session.expiry <= Instant::now() {
            return None;
        }
        session.last_seen = crate::challenge::unix_now();
        Some((session.credential.clone(), session.user.clone()))
    }

    /// Ends every session of one user, as their access changes.
    pub(super) fn end_user(&self, id: &str) {
        let mut expiries = self.expiries.lock().expect("session lock");
        expiries.retain(|_, session| session.user.as_deref() != Some(id));
    }

    /// Only sessions that the current credential still accepts.
    pub(super) fn list(&self, current: Option<&str>, credential: &[u8]) -> Vec<SessionView> {
        let now = Instant::now();
        let current = current.map(token_digest);
        let expiries = self.expiries.lock().expect("session lock");
        let mut sessions: Vec<SessionView> = expiries
            .iter()
            .filter(|(_, session)| {
                session.expiry > now && session.user.is_none() && session.credential == credential
            })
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

impl Failures {
    const fn new(now: Instant) -> Self {
        Self {
            count: 0,
            window_start: now,
        }
    }

    fn live(&self, now: Instant) -> bool {
        now.duration_since(self.window_start) < THROTTLE_WINDOW
    }

    fn count(&mut self, now: Instant) -> u32 {
        if !self.live(now) {
            *self = Self::new(now);
        }
        self.count += 1;
        self.count
    }
}

/// Counted per client network, so rotating through an IPv6 prefix gains nothing, and once the
/// table is full new networks are refused rather than left uncounted.
pub(crate) struct LoginThrottle {
    failures: DashMap<IpAddr, Failures>,
    all: Mutex<Failures>,
}

impl Default for LoginThrottle {
    fn default() -> Self {
        Self {
            failures: DashMap::new(),
            all: Mutex::new(Failures::new(Instant::now())),
        }
    }
}

impl LoginThrottle {
    /// Checked before any password is hashed.
    pub(crate) fn is_blocked(&self, client: IpAddr, now: Instant) -> bool {
        let client = client.to_canonical();
        let network = crate::net::client_bucket(client);
        if self
            .failures
            .get(&network)
            .is_some_and(|failures| failures.live(now) && failures.count >= MAX_FAILED_LOGINS)
        {
            return true;
        }
        if client.is_loopback() {
            return false;
        }
        if self
            .all
            .lock()
            .is_ok_and(|all| all.live(now) && all.count >= MAX_FAILED_LOGINS_IN_ALL)
        {
            return true;
        }
        !self.failures.contains_key(&network) && !self.has_room(now)
    }

    fn has_room(&self, now: Instant) -> bool {
        if self.failures.len() < MAX_THROTTLED_ADDRESSES {
            return true;
        }
        self.failures.retain(|_, failures| failures.live(now));
        self.failures.len() < MAX_THROTTLED_ADDRESSES
    }

    pub(crate) fn record_failure(&self, client: IpAddr, now: Instant) {
        let client = client.to_canonical();
        let network = crate::net::client_bucket(client);
        if !client.is_loopback()
            && let Ok(mut all) = self.all.lock()
            && all.count(now) == MAX_FAILED_LOGINS_IN_ALL
        {
            tracing::warn!(
                failures = MAX_FAILED_LOGINS_IN_ALL,
                "Sign-in is paused for a minute after many failed attempts; loopback still works"
            );
        }
        if !self.failures.contains_key(&network) && !self.has_room(now) {
            return;
        }
        self.failures
            .entry(network)
            .or_insert_with(|| Failures::new(now))
            .count(now);
    }

    pub(crate) fn clear(&self, client: IpAddr) {
        self.failures
            .remove(&crate::net::client_bucket(client.to_canonical()));
    }
}

/// Counts per panel user for one minute. A user without a live count holds no entry.
#[derive(Default)]
pub(super) struct UserLimiter {
    counts: Mutex<HashMap<String, Failures>>,
}

impl UserLimiter {
    pub(super) fn is_over(&self, id: &str, most: u32, now: Instant) -> bool {
        self.counts.lock().is_ok_and(|counts| {
            counts
                .get(id)
                .is_some_and(|count| count.live(now) && count.count >= most)
        })
    }

    pub(super) fn count(&self, id: &str, now: Instant) {
        let Ok(mut counts) = self.counts.lock() else {
            return;
        };
        counts.retain(|_, count| count.live(now));
        counts
            .entry(id.to_owned())
            .or_insert_with(|| Failures::new(now))
            .count(now);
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
    fn a_users_sessions_never_push_out_anyone_elses() {
        let sessions = Sessions::default();
        let admin = sessions.create(TTL, b"c").expect("admin");
        let create = |user: &str| {
            sessions
                .create_for(
                    TTL + Duration::from_secs(60),
                    b"u",
                    None,
                    "",
                    Some(user.to_owned()),
                )
                .expect("user")
        };
        let other = create("other");
        for _ in 0..MAX_SESSIONS * 2 {
            create("noisy");
        }

        assert!(sessions.is_valid(&admin, b"c"));
        assert!(sessions.holder(&other).is_some());
        let held = sessions.expiries.lock().expect("lock").len();
        assert_eq!(held, 2 + MAX_USER_SESSIONS);
    }

    #[test]
    fn a_users_count_ends_with_its_minute() {
        let limiter = UserLimiter::default();
        let now = Instant::now();
        for _ in 0..3 {
            limiter.count("u", now);
        }
        assert!(limiter.is_over("u", 3, now));
        assert!(!limiter.is_over("u", 4, now));
        assert!(!limiter.is_over("v", 3, now));
        assert!(!limiter.is_over("u", 3, now + THROTTLE_WINDOW));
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
    fn addresses_of_one_ipv6_prefix_share_a_count() {
        let throttle = LoginThrottle::default();
        let now = Instant::now();
        for host in 1..=MAX_FAILED_LOGINS {
            throttle.record_failure(format!("2001:db8::{host}").parse().expect("ip"), now);
        }

        assert!(throttle.is_blocked("2001:db8::ffff".parse().expect("ip"), now));
        assert!(!throttle.is_blocked("2001:db8:1::1".parse().expect("ip"), now));
    }

    #[test]
    fn many_failures_from_everyone_pause_sign_in_except_over_loopback() {
        let throttle = LoginThrottle::default();
        let now = Instant::now();
        for host in 0..MAX_FAILED_LOGINS_IN_ALL {
            let client: IpAddr = format!("198.51.100.{host}").parse().expect("ip");
            assert!(!throttle.is_blocked(client, now));
            throttle.record_failure(client, now);
        }

        assert!(throttle.is_blocked("203.0.113.1".parse().expect("ip"), now));
        assert!(!throttle.is_blocked("127.0.0.1".parse().expect("ip"), now));
        assert!(!throttle.is_blocked("203.0.113.1".parse().expect("ip"), now + THROTTLE_WINDOW));
    }

    #[test]
    fn a_full_table_refuses_new_networks_instead_of_forgetting_them() {
        let throttle = LoginThrottle::default();
        let now = Instant::now();
        for index in 0..MAX_THROTTLED_ADDRESSES {
            let network = u32::try_from(index).expect("index") << 16;
            throttle.failures.insert(
                IpAddr::from(std::net::Ipv4Addr::from(network)),
                Failures {
                    count: 1,
                    window_start: now,
                },
            );
        }
        let held = IpAddr::from(std::net::Ipv4Addr::from(0));

        assert!(throttle.is_blocked("203.0.113.1".parse().expect("ip"), now));
        assert!(!throttle.is_blocked(held, now));
        assert!(!throttle.is_blocked("127.0.0.1".parse().expect("ip"), now));
        assert!(!throttle.is_blocked("203.0.113.1".parse().expect("ip"), now + THROTTLE_WINDOW));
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
