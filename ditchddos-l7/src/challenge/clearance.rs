use crate::config::DitchConfig;
use crate::server::metadata::RequestContext;
use http::header::{COOKIE, HeaderMap, HeaderValue, USER_AGENT};
use ring::{aead, hkdf, hmac};
use std::cell::OnceCell;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

pub const CLEARANCE_COOKIE: &str = "__ditch_clearance";

/// Keeps a clearance signature from ever verifying as another token signed with the server key.
pub(super) const SIGNING_CONTEXT: &[u8] = b"ditchddos-clearance-v1\0";
const SIGNATURE_BYTES: usize = 32;
const SEALING_KEY_INFO: &[u8] = b"ditchddos-captcha-sealing-v1";

#[must_use]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[must_use]
pub(super) fn unix_now_ms() -> u64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
    elapsed.map_or(0, |elapsed| {
        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientBinding<'a> {
    pub ip: IpAddr,
    pub domain: &'a str,
    pub user_agent: &'a [u8],
    /// [`crate::tls::Ja4Fingerprint::client_stack`], not the full JA4, which changes on resumption.
    pub tls_stack: &'a str,
}

impl<'a> ClientBinding<'a> {
    /// `None` without a TLS fingerprint: an unbound cookie is exactly what a bot could reuse, and
    /// plain HTTP could not carry a `Secure` cookie anyway.
    #[must_use]
    pub fn capture(headers: &'a HeaderMap, ctx: &'a RequestContext) -> Option<Self> {
        let connection = ctx.connection();
        Some(Self {
            ip: connection.peer_addr.ip().to_canonical(),
            domain: ctx.host(),
            user_agent: headers.get(USER_AGENT).map_or(&[], HeaderValue::as_bytes),
            tls_stack: connection.ja4()?.client_stack(),
        })
    }

    /// Length prefixes stop bytes moving between adjacent fields from producing the same message,
    /// as a plain concatenation would allow.
    pub(super) fn signed_message(&self, context: &[u8], trailer: &[u8]) -> Vec<u8> {
        let fields = [
            self.domain.as_bytes(),
            self.user_agent,
            self.tls_stack.as_bytes(),
        ];
        let fields_len: usize = fields.iter().map(|field| field.len() + 8).sum();
        let mut message = Vec::with_capacity(context.len() + 17 + fields_len + trailer.len());

        message.extend_from_slice(context);
        match self.ip {
            IpAddr::V4(ip) => {
                message.push(4);
                message.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                message.push(6);
                message.extend_from_slice(&ip.octets());
            }
        }
        for field in fields {
            message.extend_from_slice(&(field.len() as u64).to_be_bytes());
            message.extend_from_slice(field);
        }
        message.extend_from_slice(trailer);
        message
    }
}

/// Holds the expanded HMAC key, so that a request does not pay for two extra SHA-256 blocks.
#[derive(Debug, Clone)]
pub struct ClearanceKey {
    signing: hmac::Key,
    sealing: aead::LessSafeKey,
}

impl ClearanceKey {
    /// `None` for a secret an attacker could know, which would let them forge any clearance.
    #[must_use]
    pub fn from_config(config: &DitchConfig) -> Option<Self> {
        let secret = config.server_secret_key.as_bytes();
        config.has_strong_server_secret().then(|| Self {
            signing: hmac::Key::new(hmac::HMAC_SHA256, secret),
            sealing: derive_sealing_key(secret),
        })
    }

    pub(super) const fn sealing_key(&self) -> &aead::LessSafeKey {
        &self.sealing
    }

    pub(super) fn sign(
        &self,
        context: &[u8],
        binding: &ClientBinding<'_>,
        trailer: &[u8],
    ) -> hmac::Tag {
        hmac::sign(&self.signing, &binding.signed_message(context, trailer))
    }

    pub(super) fn signature_matches(
        &self,
        context: &[u8],
        binding: &ClientBinding<'_>,
        trailer: &[u8],
        signature: &[u8],
    ) -> bool {
        let message = binding.signed_message(context, trailer);
        hmac::verify(&self.signing, &message, signature).is_ok()
    }

    #[must_use]
    pub fn mint(&self, binding: &ClientBinding<'_>, expires_at: u64) -> String {
        let tag = self.sign(SIGNING_CONTEXT, binding, &expires_at.to_be_bytes());

        let mut cookie = String::with_capacity(20 + 1 + SIGNATURE_BYTES * 2);
        let _ = write!(cookie, "{expires_at}.");
        push_hex(&mut cookie, tag.as_ref());
        cookie
    }

    /// Checks everything that costs nothing first, so garbage cookies never reach the HMAC.
    #[must_use]
    pub fn verify(&self, cookie: &str, binding: &ClientBinding<'_>, now: u64) -> bool {
        let Some((expires_at, signature)) = cookie.split_once('.') else {
            return false;
        };
        let Some(expires_at) = parse_digits::<u64>(expires_at) else {
            return false;
        };
        if expires_at <= now {
            return false;
        }
        let Some(signature) = decode_hex::<SIGNATURE_BYTES>(signature) else {
            return false;
        };

        self.signature_matches(
            SIGNING_CONTEXT,
            binding,
            &expires_at.to_be_bytes(),
            &signature,
        )
    }

    #[must_use]
    pub fn verify_request(&self, headers: &HeaderMap, ctx: &RequestContext, now: u64) -> bool {
        let Some(cookie) = clearance_cookie(headers) else {
            return false;
        };
        ClientBinding::capture(headers, ctx)
            .is_some_and(|binding| self.verify(cookie, &binding, now))
    }

    /// Returns the `Set-Cookie` value for a client that just solved a challenge, or `None` for one
    /// that cannot be bound. `Path=/` matters: the default would scope it to the verify endpoint.
    #[must_use]
    pub fn issue(
        &self,
        headers: &HeaderMap,
        ctx: &RequestContext,
        now: u64,
    ) -> Option<HeaderValue> {
        let ttl = ctx.domain()?.challenge.clearance_cookie_ttl_secs;
        let binding = ClientBinding::capture(headers, ctx)?;
        let cookie = self.mint(&binding, now.saturating_add(ttl));

        HeaderValue::from_str(&format!(
            "{CLEARANCE_COOKIE}={cookie}; Path=/; Max-Age={ttl}; HttpOnly; Secure; SameSite=Lax"
        ))
        .ok()
    }
}

/// The HMAC key is never reused for encryption, so that neither use can weaken the other.
fn derive_sealing_key(secret: &[u8]) -> aead::LessSafeKey {
    let info = [SEALING_KEY_INFO];
    let extracted = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(secret);
    let material = extracted
        .expand(&info, &aead::CHACHA20_POLY1305)
        .expect("the key length is valid for HKDF-SHA256");
    aead::LessSafeKey::new(aead::UnboundKey::from(material))
}

/// Only the first match is considered, so that a request stuffed with fake cookies costs one HMAC.
/// HTTP/2 and HTTP/3 clients may split cookies across several header fields.
#[must_use]
pub fn clearance_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| {
            pair.trim()
                .strip_prefix(CLEARANCE_COOKIE)?
                .strip_prefix('=')
        })
}

/// The integer `FromStr` implementations also accept a leading `+`.
pub(super) fn parse_digits<T: FromStr>(digits: &str) -> Option<T> {
    digits
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| digits.parse().ok())
        .flatten()
}

pub(super) fn push_hex(out: &mut String, bytes: &[u8]) {
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
}

pub(super) fn decode_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let hex = hex.as_bytes();
    if hex.len() != N * 2 {
        return None;
    }

    let mut decoded = [0; N];
    for (byte, [high, low]) in decoded.iter_mut().zip(hex.as_chunks().0) {
        *byte = (hex_value(*high)? << 4) | hex_value(*low)?;
    }
    Some(decoded)
}

const fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// Verifies at most once per request, and only when a rule actually challenges it, so traffic that
/// no rule challenges never pays for an HMAC.
#[derive(Debug, Default)]
pub struct ClearanceCheck<'a> {
    key: Option<&'a ClearanceKey>,
    cleared: OnceCell<bool>,
}

impl<'a> ClearanceCheck<'a> {
    #[must_use]
    pub fn new(key: Option<&'a ClearanceKey>) -> Self {
        Self {
            key,
            cleared: OnceCell::new(),
        }
    }

    /// For a request that needs no clearance to go where it is going.
    #[must_use]
    pub fn waived() -> Self {
        Self {
            key: None,
            cleared: OnceCell::from(true),
        }
    }

    #[must_use]
    pub fn passes(&self, headers: &HeaderMap, ctx: &RequestContext) -> bool {
        *self.cleared.get_or_init(|| {
            self.key
                .is_some_and(|key| key.verify_request(headers, ctx, unix_now()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DomainConfig, normalize_domain};
    use crate::server::metadata::ConnectionMetadata;
    use crate::tls::{Ja4Fingerprint, TlsProtocolVersion};
    use std::net::SocketAddr;
    use std::sync::Arc;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_800_000_000;
    const EXPIRES: u64 = NOW + 1800;
    const STACK: &str = "8daaf6152771_02713d6af862";
    const JA4: &str = "t13d1516h2_8daaf6152771_02713d6af862";

    fn config_with_secret(secret: &str) -> DitchConfig {
        DitchConfig {
            server_secret_key: secret.to_string(),
            ..DitchConfig::default()
        }
    }

    fn key() -> ClearanceKey {
        ClearanceKey::from_config(&config_with_secret(SECRET)).expect("strong secret")
    }

    fn binding() -> ClientBinding<'static> {
        ClientBinding {
            ip: "203.0.113.7".parse().expect("ip"),
            domain: "example.com",
            user_agent: b"Mozilla/5.0 Chrome/130.0",
            tls_stack: STACK,
        }
    }

    fn signature_of(cookie: &str) -> &str {
        cookie.split_once('.').expect("two parts").1
    }

    #[test]
    fn a_cookie_has_the_planned_format() {
        let cookie = key().mint(&binding(), EXPIRES);

        let (expires_at, signature) = cookie.split_once('.').expect("two parts");
        assert_eq!(expires_at, EXPIRES.to_string());
        assert_eq!(signature.len(), 64);
        assert!(signature.bytes().all(|byte| hex_value(byte).is_some()));
    }

    #[test]
    fn the_signature_matches_an_independent_hmac_sha256() {
        let binding = binding();
        let mut message = b"ditchddos-clearance-v1\0\x04".to_vec();
        message.extend_from_slice(&[203, 0, 113, 7]);
        for field in [
            binding.domain.as_bytes(),
            binding.user_agent,
            STACK.as_bytes(),
        ] {
            message.extend_from_slice(&(field.len() as u64).to_be_bytes());
            message.extend_from_slice(field);
        }
        message.extend_from_slice(&EXPIRES.to_be_bytes());

        let expected = {
            use sha2::{Digest, Sha256};
            let block = |pad: u8| -> Vec<u8> {
                let mut block = [pad; 64];
                for (slot, byte) in block.iter_mut().zip(SECRET.bytes()) {
                    *slot ^= byte;
                }
                block.to_vec()
            };
            let inner = Sha256::digest([block(0x36), message].concat());
            let outer = Sha256::digest([block(0x5c), inner.to_vec()].concat());
            outer.iter().fold(String::new(), |mut hex, byte| {
                let _ = write!(hex, "{byte:02x}");
                hex
            })
        };

        assert_eq!(signature_of(&key().mint(&binding, EXPIRES)), expected);
    }

    #[test]
    fn a_cookie_verifies_for_the_client_it_was_minted_for() {
        let cookie = key().mint(&binding(), EXPIRES);

        assert!(key().verify(&cookie, &binding(), NOW));
    }

    #[test]
    fn a_cookie_stops_working_at_its_expiry() {
        let cookie = key().mint(&binding(), EXPIRES);

        assert!(key().verify(&cookie, &binding(), EXPIRES - 1));
        assert!(!key().verify(&cookie, &binding(), EXPIRES));
        assert!(!key().verify(&cookie, &binding(), EXPIRES + 1));
    }

    #[test]
    fn every_bound_field_invalidates_a_copied_cookie() {
        let cookie = key().mint(&binding(), EXPIRES);
        let other_ip = "203.0.113.8".parse().expect("ip");

        let copies = [
            ClientBinding {
                ip: other_ip,
                ..binding()
            },
            ClientBinding {
                domain: "other.example.com",
                ..binding()
            },
            ClientBinding {
                user_agent: b"python-requests/2.32",
                ..binding()
            },
            ClientBinding {
                tls_stack: "ab0a1bf427ad_ecd0401ec68b",
                ..binding()
            },
        ];

        for copy in copies {
            assert!(!key().verify(&cookie, &copy, NOW), "{copy:?}");
        }
    }

    #[test]
    fn moving_bytes_between_fields_changes_the_signature() {
        let split = |domain, user_agent: &'static [u8], tls_stack| ClientBinding {
            domain,
            user_agent,
            tls_stack,
            ..binding()
        };
        let cookie = key().mint(&split("example.com", b"agent", "stack"), EXPIRES);

        for shifted in [
            split("example.coma", b"gent", "stack"),
            split("example.co", b"magent", "stack"),
            split("example.com", b"agents", "tack"),
            split("example.com", b"agen", "tstack"),
        ] {
            assert!(!key().verify(&cookie, &shifted, NOW), "{shifted:?}");
        }
    }

    #[test]
    fn an_ipv4_address_never_matches_the_ipv6_with_the_same_leading_bytes() {
        let v4 = binding();
        let v6 = ClientBinding {
            ip: "cb00:7107::".parse().expect("ip"),
            ..binding()
        };

        assert_ne!(
            v4.signed_message(SIGNING_CONTEXT, &[]),
            v6.signed_message(SIGNING_CONTEXT, &[])
        );
    }

    #[test]
    fn a_different_server_key_rejects_the_cookie() {
        let other = ClearanceKey::from_config(&config_with_secret(&"x".repeat(32))).expect("key");

        assert!(!other.verify(&key().mint(&binding(), EXPIRES), &binding(), NOW));
    }

    #[test]
    fn extending_the_expiry_breaks_the_signature() {
        let cookie = key().mint(&binding(), EXPIRES);
        let forged = format!("{}.{}", EXPIRES + 3600, signature_of(&cookie));

        assert!(!key().verify(&forged, &binding(), NOW));
    }

    #[test]
    fn malformed_cookies_are_rejected() {
        let valid = key().mint(&binding(), EXPIRES);
        let signature = signature_of(&valid);
        let uppercase = signature.to_ascii_uppercase();

        for cookie in [
            String::new(),
            ".".to_string(),
            EXPIRES.to_string(),
            format!("{EXPIRES}."),
            format!(".{signature}"),
            format!("+{EXPIRES}.{signature}"),
            format!("-{EXPIRES}.{signature}"),
            format!("{EXPIRES}.{uppercase}"),
            format!("{EXPIRES}.{}", &signature[..62]),
            format!("{EXPIRES}.{signature}00"),
            format!("{EXPIRES}.{}zz", &signature[..62]),
            format!("{EXPIRES}.{signature}.extra"),
            format!("99999999999999999999999.{signature}"),
        ] {
            assert!(!key().verify(&cookie, &binding(), NOW), "{cookie:?}");
        }
    }

    #[test]
    fn the_shipped_placeholder_and_short_secrets_cannot_sign() {
        assert!(ClearanceKey::from_config(&DitchConfig::default()).is_none());
        assert!(ClearanceKey::from_config(&config_with_secret("")).is_none());
        assert!(ClearanceKey::from_config(&config_with_secret(&SECRET[1..])).is_none());
    }

    fn cookie_headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(COOKIE, HeaderValue::from_str(value).expect("header"));
        }
        headers
    }

    #[test]
    fn the_cookie_is_found_among_others_and_across_split_header_fields() {
        for headers in [
            cookie_headers(&["__ditch_clearance=1.ab"]),
            cookie_headers(&["a=1; __ditch_clearance=1.ab; b=2"]),
            cookie_headers(&["a=1;__ditch_clearance=1.ab;b=2"]),
            cookie_headers(&["a=1", "b=2", "__ditch_clearance=1.ab"]),
        ] {
            assert_eq!(clearance_cookie(&headers), Some("1.ab"), "{headers:?}");
        }
    }

    #[test]
    fn lookalike_and_duplicate_cookies_do_not_multiply_the_work() {
        let lookalikes = cookie_headers(&["__ditch_clearance2=1; x__ditch_clearance=2"]);
        let duplicates = cookie_headers(&["__ditch_clearance=first; __ditch_clearance=second"]);

        assert_eq!(clearance_cookie(&lookalikes), None);
        assert_eq!(clearance_cookie(&HeaderMap::new()), None);
        assert_eq!(clearance_cookie(&duplicates), Some("first"));
    }

    fn domain(ttl: u64) -> DomainConfig {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "*.example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
        }))
        .expect("domain config");
        domain.challenge.clearance_cookie_ttl_secs = ttl;
        domain
    }

    fn context(peer: &str, ja4: Option<&str>, host: &str, ttl: u64) -> RequestContext {
        let peer: SocketAddr = peer.parse().expect("peer");
        let local: SocketAddr = "127.0.0.1:443".parse().expect("local");
        let connection = match ja4 {
            Some(ja4) => ConnectionMetadata::tls(
                peer,
                local,
                TlsProtocolVersion::Tls13,
                Some(host.to_string()),
                None,
                Some(Ja4Fingerprint::from(ja4.to_string())),
            ),
            None => ConnectionMetadata::plaintext(peer, local),
        };
        let config = DitchConfig {
            domains: vec![domain(ttl)],
            ..config_with_secret(SECRET)
        };
        RequestContext::new(
            Arc::new(connection),
            Arc::new(config),
            normalize_domain(host).into_owned(),
            Some(0),
        )
    }

    fn agent(value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static(value));
        headers
    }

    fn cookie_from(set_cookie: &HeaderValue) -> HeaderMap {
        let pair = set_cookie.to_str().expect("ascii").split(';').next();
        cookie_headers(&[pair.expect("name=value")])
    }

    #[test]
    fn issue_sets_the_required_attributes_and_the_domain_ttl() {
        let ctx = context("203.0.113.7:1000", Some(JA4), "a.example.com", 900);

        let set_cookie = key().issue(&agent("ua"), &ctx, NOW).expect("issued");

        let set_cookie = set_cookie.to_str().expect("ascii");
        let (pair, attributes) = set_cookie.split_once("; ").expect("attributes");
        let value = pair
            .strip_prefix("__ditch_clearance=")
            .expect("cookie name");
        assert!(value.starts_with(&format!("{}.", NOW + 900)));
        assert_eq!(
            attributes,
            "Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Lax"
        );
    }

    #[test]
    fn an_issued_cookie_verifies_on_the_next_request() {
        let ctx = context("203.0.113.7:1000", Some(JA4), "a.example.com", 900);
        let set_cookie = key().issue(&agent("ua"), &ctx, NOW).expect("issued");

        let mut headers = cookie_from(&set_cookie);
        headers.insert(USER_AGENT, HeaderValue::from_static("ua"));

        assert!(key().verify_request(&headers, &ctx, NOW + 899));
        assert!(!key().verify_request(&headers, &ctx, NOW + 900));
    }

    #[test]
    fn a_mapped_ipv4_peer_binds_to_the_same_client_as_plain_ipv4() {
        let plain = context("203.0.113.7:1000", Some(JA4), "a.example.com", 900);
        let mapped = context("[::ffff:203.0.113.7]:1000", Some(JA4), "a.example.com", 900);
        let set_cookie = key().issue(&agent("ua"), &plain, NOW).expect("issued");

        let mut headers = cookie_from(&set_cookie);
        headers.insert(USER_AGENT, HeaderValue::from_static("ua"));

        assert!(key().verify_request(&headers, &mapped, NOW));
    }

    #[test]
    fn a_wildcard_domain_still_binds_to_the_exact_host() {
        let issued_on = context("203.0.113.7:1000", Some(JA4), "a.example.com", 900);
        let sent_to = context("203.0.113.7:1000", Some(JA4), "b.example.com", 900);
        let set_cookie = key().issue(&agent("ua"), &issued_on, NOW).expect("issued");

        let mut headers = cookie_from(&set_cookie);
        headers.insert(USER_AGENT, HeaderValue::from_static("ua"));

        assert!(!key().verify_request(&headers, &sent_to, NOW));
    }

    #[test]
    fn plaintext_clients_can_neither_earn_nor_present_a_clearance() {
        let tls = context("203.0.113.7:1000", Some(JA4), "a.example.com", 900);
        let plain = context("203.0.113.7:1000", None, "a.example.com", 900);
        let set_cookie = key().issue(&agent("ua"), &tls, NOW).expect("issued");

        let mut headers = cookie_from(&set_cookie);
        headers.insert(USER_AGENT, HeaderValue::from_static("ua"));

        assert!(key().issue(&agent("ua"), &plain, NOW).is_none());
        assert!(!key().verify_request(&headers, &plain, NOW));
    }

    #[test]
    fn a_request_without_the_cookie_is_not_cleared() {
        let ctx = context("203.0.113.7:1000", Some(JA4), "a.example.com", 900);

        assert!(!key().verify_request(&agent("ua"), &ctx, NOW));
    }

    #[test]
    fn an_extreme_ttl_saturates_instead_of_wrapping_into_the_past() {
        let ctx = context("203.0.113.7:1000", Some(JA4), "a.example.com", u64::MAX);
        let set_cookie = key().issue(&agent("ua"), &ctx, NOW).expect("issued");

        let mut headers = cookie_from(&set_cookie);
        headers.insert(USER_AGENT, HeaderValue::from_static("ua"));

        assert!(key().verify_request(&headers, &ctx, NOW));
    }

    #[test]
    fn the_check_verifies_once_and_remembers_the_answer() {
        let ctx = context("203.0.113.7:1000", Some(JA4), "a.example.com", 900);
        let key = key();
        let set_cookie = key.issue(&agent("ua"), &ctx, unix_now()).expect("issued");
        let mut headers = cookie_from(&set_cookie);
        headers.insert(USER_AGENT, HeaderValue::from_static("ua"));

        let check = ClearanceCheck::new(Some(&key));

        assert!(check.passes(&headers, &ctx));
        assert!(
            check.passes(&HeaderMap::new(), &ctx),
            "first answer is kept"
        );
        assert!(!ClearanceCheck::default().passes(&headers, &ctx));
        assert!(ClearanceCheck::waived().passes(&HeaderMap::new(), &ctx));
    }
}
