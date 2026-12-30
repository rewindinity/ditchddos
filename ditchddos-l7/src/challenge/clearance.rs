use crate::config::{ChallengeType, DitchConfig};
use crate::server::metadata::{RequestContext, TransportSecurity};
use crate::tls::Ja4Fingerprint;
use http::header::{COOKIE, HeaderMap, HeaderValue, USER_AGENT};
use ring::{aead, hkdf, hmac};
use std::cell::OnceCell;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

pub const CLEARANCE_COOKIE: &str = "__ditch_clearance";

/// Keeps a clearance signature from ever verifying as another token signed with the server key.
pub(super) const SIGNING_CONTEXT: &[u8] = b"ditchddos-clearance-v2\0";
const SIGNATURE_BYTES: usize = 32;
const SEALING_KEY_INFO: &[u8] = b"ditchddos-captcha-sealing-v1";
const NO_STACK: &str = "-";
const MAX_STACK_CHARS: usize = 64;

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
            ip: ctx.client_ip(),
            domain: ctx.host(),
            user_agent: headers.get(USER_AGENT).map_or(&[], HeaderValue::as_bytes),
            tls_stack: connection.ja4()?.client_stack(),
        })
    }

    pub(super) fn signed_message(&self, context: &[u8], trailer: &[u8]) -> Vec<u8> {
        let fields = [
            self.domain.as_bytes(),
            self.user_agent,
            self.tls_stack.as_bytes(),
        ];
        signed_message(context, self.ip, &fields, trailer)
    }
}

/// Length prefixes stop bytes moving between adjacent fields from producing the same message,
/// as a plain concatenation would allow.
fn signed_message(context: &[u8], ip: IpAddr, fields: &[&[u8]], trailer: &[u8]) -> Vec<u8> {
    let fields_len: usize = fields.iter().map(|field| field.len() + 8).sum();
    let mut message = Vec::with_capacity(context.len() + 17 + fields_len + trailer.len());

    message.extend_from_slice(context);
    match ip {
        IpAddr::V4(ip) => {
            message.push(4);
            message.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            // Privacy extensions rotate the lower half of a phone's address within its /64.
            message.push(6);
            message.extend_from_slice(&ip.octets()[..8]);
            message.extend_from_slice(&[0; 8]);
        }
    }
    for field in fields {
        message.extend_from_slice(&(field.len() as u64).to_be_bytes());
        message.extend_from_slice(field);
    }
    message.extend_from_slice(trailer);
    message
}

/// JA4 fingerprints the transport too, so each one has a stack of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Quic,
}

impl Transport {
    #[must_use]
    pub fn of(ctx: &RequestContext) -> Option<Self> {
        match ctx.connection().security {
            TransportSecurity::Plaintext => None,
            TransportSecurity::Tls { .. } => Some(Self::Tcp),
            TransportSecurity::Quic { .. } => Some(Self::Quic),
        }
    }
}

/// The signed content of a cookie: `{expires_at}-{issued_at}.{tier}.{tcp_stack}.{quic_stack}.{signature}`,
/// with `-` for a transport it was never used on. The stacks are sent in the clear so that the
/// signature can be checked on a transport whose stack the cookie does not hold yet. Cookies from
/// before Under Attack's `require_fresh` carry no `-{issued_at}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clearance<'a> {
    pub expires_at: u64,
    pub issued_at: Option<u64>,
    /// The challenge that was solved, compared against the domain's tiers when it is presented.
    pub tier: ChallengeType,
    pub tcp_stack: Option<&'a str>,
    pub quic_stack: Option<&'a str>,
}

impl<'a> Clearance<'a> {
    #[must_use]
    pub const fn earned(
        transport: Transport,
        stack: &'a str,
        tier: ChallengeType,
        expires_at: u64,
    ) -> Self {
        Self {
            expires_at,
            issued_at: None,
            tier,
            tcp_stack: None,
            quic_stack: None,
        }
        .with_stack(transport, stack)
    }

    #[must_use]
    pub const fn issued(mut self, issued_at: u64) -> Self {
        self.issued_at = Some(issued_at);
        self
    }

    #[must_use]
    pub const fn with_stack(mut self, transport: Transport, stack: &'a str) -> Self {
        match transport {
            Transport::Tcp => self.tcp_stack = Some(stack),
            Transport::Quic => self.quic_stack = Some(stack),
        }
        self
    }

    #[must_use]
    pub const fn stack(&self, transport: Transport) -> Option<&'a str> {
        match transport {
            Transport::Tcp => self.tcp_stack,
            Transport::Quic => self.quic_stack,
        }
    }

    pub(crate) fn parse(cookie: &'a str) -> Option<(Self, [u8; SIGNATURE_BYTES])> {
        let mut fields = cookie.split('.');
        let (Some(expires_at), Some(tier), Some(tcp), Some(quic), Some(signature), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return None;
        };
        let (expires_at, issued_at) = match expires_at.split_once('-') {
            Some((expires_at, issued_at)) => (expires_at, Some(parse_digits(issued_at)?)),
            None => (expires_at, None),
        };
        let clearance = Self {
            expires_at: parse_digits(expires_at)?,
            issued_at,
            tier: ChallengeType::from_id(parse_digits(tier)?)?,
            tcp_stack: parse_stack(tcp)?,
            quic_stack: parse_stack(quic)?,
        };
        if clearance.tcp_stack.is_none() && clearance.quic_stack.is_none() {
            return None;
        }
        Some((clearance, decode_hex(signature)?))
    }

    /// The stacks the client presents are not part of `binding` here: the cookie names them.
    fn signed_message(&self, binding: &ClientBinding<'_>) -> Vec<u8> {
        let present = u8::from(self.tcp_stack.is_some())
            | u8::from(self.quic_stack.is_some()) << 1
            | u8::from(self.issued_at.is_some()) << 2;
        let mut trailer = Vec::with_capacity(1 + 8 + 1 + 8);
        trailer.push(present);
        trailer.extend_from_slice(&self.expires_at.to_be_bytes());
        trailer.push(self.tier.id());
        if let Some(issued_at) = self.issued_at {
            trailer.extend_from_slice(&issued_at.to_be_bytes());
        }

        let fields = [
            binding.domain.as_bytes(),
            binding.user_agent,
            self.tcp_stack.unwrap_or_default().as_bytes(),
            self.quic_stack.unwrap_or_default().as_bytes(),
        ];
        signed_message(SIGNING_CONTEXT, binding.ip, &fields, &trailer)
    }

    fn is_mintable(&self) -> bool {
        [self.tcp_stack, self.quic_stack]
            .into_iter()
            .flatten()
            .all(|stack| parse_stack(stack).flatten().is_some())
    }
}

/// `None` marks a malformed field, `Some(None)` a transport the cookie was never used on.
fn parse_stack(field: &str) -> Option<Option<&str>> {
    if field == NO_STACK {
        return Some(None);
    }
    let valid = !field.is_empty()
        && field.len() <= MAX_STACK_CHARS
        && field
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase() || byte == b'_');
    valid.then_some(Some(field))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified<'a> {
    pub clearance: Clearance<'a>,
    /// Accepted on the transport whose stack the cookie did not hold.
    pub crossed_transport: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cleared {
    pub tier: ChallengeType,
    /// The cookie bound to both transports, for a client that just crossed to the other one.
    pub refresh: Option<HeaderValue>,
    pub issued_at: Option<u64>,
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

    /// Takes the client from `binding` and the stacks from `clearance`.
    #[must_use]
    pub fn mint(&self, binding: &ClientBinding<'_>, clearance: &Clearance<'_>) -> String {
        let tag = hmac::sign(&self.signing, &clearance.signed_message(binding));

        let mut cookie =
            String::with_capacity(41 + 3 + 2 * MAX_STACK_CHARS + 4 + SIGNATURE_BYTES * 2);
        let _ = write!(cookie, "{}", clearance.expires_at);
        if let Some(issued_at) = clearance.issued_at {
            let _ = write!(cookie, "-{issued_at}");
        }
        let _ = write!(
            cookie,
            ".{}.{}.{}.",
            clearance.tier.id(),
            clearance.tcp_stack.unwrap_or(NO_STACK),
            clearance.quic_stack.unwrap_or(NO_STACK),
        );
        push_hex(&mut cookie, tag.as_ref());
        cookie
    }

    /// `binding.tls_stack` must be the one the cookie holds for `transport`. Without one, the
    /// cookie is taken only if `accept_other_transport`, on the strength of the IP and User-Agent
    /// its signature covers. Checks everything that costs nothing first, so garbage cookies never
    /// reach the HMAC.
    #[must_use]
    pub fn verify<'c>(
        &self,
        cookie: &'c str,
        binding: &ClientBinding<'_>,
        transport: Transport,
        accept_other_transport: bool,
        now: u64,
    ) -> Option<Verified<'c>> {
        let (clearance, signature) = Clearance::parse(cookie)?;
        if clearance.expires_at <= now {
            return None;
        }
        let crossed_transport = match clearance.stack(transport) {
            Some(stack) if stack == binding.tls_stack => false,
            Some(_) => return None,
            None if accept_other_transport => true,
            None => return None,
        };

        hmac::verify(
            &self.signing,
            &clearance.signed_message(binding),
            &signature,
        )
        .ok()?;
        Some(Verified {
            clearance,
            crossed_transport,
        })
    }

    /// `is_tool` vets a stack the cookie has not seen. A domain's `clearance_strict_transport`
    /// refuses such stacks outright.
    #[must_use]
    pub fn verify_request(
        &self,
        headers: &HeaderMap,
        ctx: &RequestContext,
        is_tool: &dyn Fn(&Ja4Fingerprint) -> bool,
        now: u64,
    ) -> Option<Cleared> {
        let cookie = clearance_cookie(headers)?;
        let binding = ClientBinding::capture(headers, ctx)?;
        let transport = Transport::of(ctx)?;
        let strict = ctx.domain()?.challenge.clearance_strict_transport;
        let accept_other = !strict && ctx.connection().ja4().is_some_and(|ja4| !is_tool(ja4));

        let Verified {
            clearance,
            crossed_transport,
        } = self.verify(cookie, &binding, transport, accept_other, now)?;
        let refresh = if crossed_transport {
            let both = clearance.with_stack(transport, binding.tls_stack);
            both.is_mintable()
                .then(|| {
                    set_cookie(
                        &self.mint(&binding, &both),
                        both.expires_at.saturating_sub(now),
                    )
                })
                .flatten()
        } else {
            None
        };
        Some(Cleared {
            tier: clearance.tier,
            refresh,
            issued_at: clearance.issued_at,
        })
    }

    /// Returns the `Set-Cookie` value for a client that just solved `tier`, or `None` for one that
    /// cannot be bound.
    #[must_use]
    pub fn issue(
        &self,
        headers: &HeaderMap,
        ctx: &RequestContext,
        tier: ChallengeType,
        now: u64,
    ) -> Option<HeaderValue> {
        let ttl = ctx.domain()?.challenge.clearance_cookie_ttl_secs;
        let binding = ClientBinding::capture(headers, ctx)?;
        let transport = Transport::of(ctx)?;
        let clearance =
            Clearance::earned(transport, binding.tls_stack, tier, now.saturating_add(ttl))
                .issued(now);
        if !clearance.is_mintable() {
            return None;
        }
        set_cookie(&self.mint(&binding, &clearance), ttl)
    }
}

/// `Path=/` matters: the default would scope it to the verify endpoint.
fn set_cookie(cookie: &str, max_age: u64) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!(
        "{CLEARANCE_COOKIE}={cookie}; Path=/; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax"
    ))
    .ok()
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
/// HTTP/2 and HTTP/3 clients may split cookies across several header fields, and an application's
/// cookie beside this one may hold bytes outside ASCII.
#[must_use]
pub fn clearance_cookie(headers: &HeaderMap) -> Option<&str> {
    cookie_value(headers, CLEARANCE_COOKIE)
}

pub(super) fn cookie_value<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers
        .get_all(COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        .find_map(|pair| {
            pair.trim_ascii()
                .strip_prefix(name.as_bytes())?
                .strip_prefix(b"=")
        })
        .and_then(|value| std::str::from_utf8(value).ok())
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
    waived: bool,
    cleared: OnceCell<Option<Cleared>>,
}

impl<'a> ClearanceCheck<'a> {
    #[must_use]
    pub fn new(key: Option<&'a ClearanceKey>) -> Self {
        Self {
            key,
            waived: false,
            cleared: OnceCell::new(),
        }
    }

    /// For a request that needs no clearance to go where it is going.
    #[must_use]
    pub fn waived() -> Self {
        Self {
            key: None,
            waived: true,
            cleared: OnceCell::new(),
        }
    }

    /// `demand` is the type a rule names, or `None` for the domain's `active_type`.
    #[must_use]
    pub fn passes(
        &self,
        headers: &HeaderMap,
        ctx: &RequestContext,
        demand: Option<ChallengeType>,
        is_tool: &dyn Fn(&Ja4Fingerprint) -> bool,
    ) -> bool {
        if self.waived {
            return true;
        }
        let Some(challenge) = ctx.domain().map(|domain| &domain.challenge) else {
            return false;
        };
        let cleared = self.cleared.get_or_init(|| {
            self.key
                .and_then(|key| key.verify_request(headers, ctx, is_tool, unix_now()))
        });
        cleared.as_ref().is_some_and(|cleared| {
            challenge.satisfies(cleared.tier, demand.unwrap_or(challenge.active_type))
        })
    }

    /// Like [`Self::passes`], and also refuses a clearance issued before `issued_after`, or one
    /// that does not say when it was issued.
    #[must_use]
    pub fn passes_since(
        &self,
        headers: &HeaderMap,
        ctx: &RequestContext,
        demand: Option<ChallengeType>,
        is_tool: &dyn Fn(&Ja4Fingerprint) -> bool,
        issued_after: Option<u64>,
    ) -> bool {
        if !self.passes(headers, ctx, demand, is_tool) {
            return false;
        }
        let Some(issued_after) = issued_after.filter(|_| !self.waived) else {
            return true;
        };
        self.cleared
            .get()
            .and_then(Option::as_ref)
            .and_then(|cleared| cleared.issued_at)
            .is_some_and(|issued_at| issued_at >= issued_after)
    }

    /// Set once a cookie was accepted on a transport it was not earned on.
    #[must_use]
    pub fn refresh(&self) -> Option<HeaderValue> {
        self.cleared.get()?.as_ref()?.refresh.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DomainConfig, normalize_domain};
    use crate::server::metadata::ConnectionMetadata;
    use crate::tls::TlsProtocolVersion;
    use std::net::SocketAddr;
    use std::sync::Arc;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_800_000_000;
    const EXPIRES: u64 = NOW + 1800;
    const STACK: &str = "8daaf6152771_02713d6af862";
    const QUIC_STACK: &str = "55b375c5d22e_06cda9e17597";
    const JA4: &str = "t13d1516h2_8daaf6152771_02713d6af862";
    const QUIC_JA4: &str = "q13d0310h3_55b375c5d22e_06cda9e17597";
    const TIER: ChallengeType = ChallengeType::Math;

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

    fn earned() -> Clearance<'static> {
        Clearance::earned(Transport::Tcp, STACK, TIER, EXPIRES)
    }

    fn minted() -> String {
        key().mint(&binding(), &earned())
    }

    fn verify_tcp(cookie: &str, binding: &ClientBinding<'_>, now: u64) -> bool {
        key()
            .verify(cookie, binding, Transport::Tcp, false, now)
            .is_some()
    }

    fn signature_of(cookie: &str) -> &str {
        cookie.rsplit_once('.').expect("signature").1
    }

    #[test]
    fn a_cookie_names_its_expiry_tier_and_stacks_before_the_signature() {
        let cookie = minted();

        let fields: Vec<&str> = cookie.split('.').collect();
        assert_eq!(fields[..4], [&EXPIRES.to_string(), "2", STACK, "-"]);
        assert_eq!(fields[4].len(), 64);
        assert!(fields[4].bytes().all(|byte| hex_value(byte).is_some()));
    }

    #[test]
    fn the_signature_matches_an_independent_hmac_sha256() {
        let binding = binding();
        let mut message = b"ditchddos-clearance-v2\0\x04".to_vec();
        message.extend_from_slice(&[203, 0, 113, 7]);
        for field in [
            binding.domain.as_bytes(),
            binding.user_agent,
            STACK.as_bytes(),
            b"",
        ] {
            message.extend_from_slice(&(field.len() as u64).to_be_bytes());
            message.extend_from_slice(field);
        }
        message.push(0b01);
        message.extend_from_slice(&EXPIRES.to_be_bytes());
        message.push(TIER.id());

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

        assert_eq!(signature_of(&minted()), expected);
    }

    fn golden_shapes() -> [(ClientBinding<'static>, Clearance<'static>); 4] {
        let v6 = ClientBinding {
            ip: "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().expect("ip"),
            ..binding()
        };
        [
            (binding(), earned()),
            (
                binding(),
                Clearance::earned(Transport::Quic, QUIC_STACK, TIER, EXPIRES),
            ),
            (
                binding(),
                Clearance {
                    expires_at: EXPIRES,
                    issued_at: Some(EXPIRES - 600),
                    tier: ChallengeType::JsPow,
                    tcp_stack: Some(STACK),
                    quic_stack: Some(QUIC_STACK),
                },
            ),
            (v6, earned()),
        ]
    }

    #[test]
    fn minted_cookies_keep_their_exact_signatures_and_verify() {
        let expected = [
            "1800001800.2.8daaf6152771_02713d6af862.-.2e5698afc6e64902d83d27a6566251f68f5205ed4bbdbdb0df77bf32428b2003",
            "1800001800.2.-.55b375c5d22e_06cda9e17597.52fb1c22b7f2026a55fd69656991a651c23cc88d788efd6753915bcc71966d85",
            "1800001800-1800001200.0.8daaf6152771_02713d6af862.55b375c5d22e_06cda9e17597.8e425436e33bb61eb51a896b65b56b56dc1477fb2fcf677aabff35dfffcd232e",
            "1800001800.2.8daaf6152771_02713d6af862.-.6853e8caf4c115189eff0ae27d103ca0f0ab7bf5b6a6310a5218a8560baf7f74",
        ];
        for ((binding, clearance), expected) in golden_shapes().into_iter().zip(expected) {
            let cookie = key().mint(&binding, &clearance);
            assert_eq!(cookie, expected);
            let transport = if clearance.tcp_stack.is_some() {
                Transport::Tcp
            } else {
                Transport::Quic
            };
            let binding = ClientBinding {
                tls_stack: clearance.stack(transport).expect("stack"),
                ..binding
            };
            assert!(
                key()
                    .verify(&cookie, &binding, transport, false, EXPIRES - 1)
                    .is_some(),
                "{expected}"
            );
        }
    }

    #[test]
    fn a_cookie_verifies_for_the_client_it_was_minted_for() {
        let cookie = minted();
        let verified = key()
            .verify(&cookie, &binding(), Transport::Tcp, false, NOW)
            .expect("verified");

        assert_eq!(verified.clearance, earned());
        assert!(!verified.crossed_transport);
    }

    #[test]
    fn a_cookie_stops_working_at_its_expiry() {
        let cookie = minted();

        assert!(verify_tcp(&cookie, &binding(), EXPIRES - 1));
        assert!(!verify_tcp(&cookie, &binding(), EXPIRES));
        assert!(!verify_tcp(&cookie, &binding(), EXPIRES + 1));
    }

    #[test]
    fn every_bound_field_invalidates_a_copied_cookie() {
        let cookie = minted();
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
            assert!(!verify_tcp(&cookie, &copy, NOW), "{copy:?}");
            assert!(
                key()
                    .verify(&cookie, &copy, Transport::Tcp, true, NOW)
                    .is_none(),
                "{copy:?}"
            );
        }
    }

    #[test]
    fn moving_bytes_between_fields_changes_the_signature() {
        let split = |domain, user_agent: &'static [u8]| ClientBinding {
            domain,
            user_agent,
            ..binding()
        };
        let cookie = key().mint(&split("example.com", b"agent"), &earned());

        for shifted in [
            split("example.coma", b"gent"),
            split("example.co", b"magent"),
        ] {
            assert!(!verify_tcp(&cookie, &shifted, NOW), "{shifted:?}");
        }
    }

    #[test]
    fn an_ipv4_address_never_matches_the_ipv6_with_the_same_leading_bytes() {
        let v4 = binding();
        let v6 = ClientBinding {
            ip: "cb00:7107::".parse().expect("ip"),
            ..binding()
        };

        assert_ne!(earned().signed_message(&v4), earned().signed_message(&v6));
    }

    #[test]
    fn a_different_server_key_rejects_the_cookie() {
        let other = ClearanceKey::from_config(&config_with_secret(&"x".repeat(32))).expect("key");

        assert!(
            other
                .verify(&minted(), &binding(), Transport::Tcp, false, NOW)
                .is_none()
        );
    }

    #[test]
    fn rewriting_the_expiry_tier_or_stacks_breaks_the_signature() {
        let cookie = minted();
        let signature = signature_of(&cookie);
        let turnstile = ChallengeType::Turnstile.id();

        for forged in [
            format!("{}.2.{STACK}.-.{signature}", EXPIRES + 3600),
            format!("{EXPIRES}.{turnstile}.{STACK}.-.{signature}"),
            format!("{EXPIRES}.2.{STACK}.{QUIC_STACK}.{signature}"),
            format!("{EXPIRES}.2.-.{STACK}.{signature}"),
        ] {
            for transport in [Transport::Tcp, Transport::Quic] {
                let binding = ClientBinding {
                    tls_stack: match transport {
                        Transport::Tcp => STACK,
                        Transport::Quic => QUIC_STACK,
                    },
                    ..binding()
                };
                assert!(
                    key()
                        .verify(&forged, &binding, transport, true, NOW)
                        .is_none(),
                    "{forged}"
                );
            }
        }
    }

    #[test]
    fn malformed_cookies_are_rejected() {
        let valid = minted();
        let signature = signature_of(&valid);
        let uppercase = signature.to_ascii_uppercase();
        let head = format!("{EXPIRES}.2.{STACK}.-");

        for cookie in [
            String::new(),
            "....".to_string(),
            head.clone(),
            format!("{head}."),
            format!("{EXPIRES}.{signature}"),
            format!("+{head}.{signature}"),
            format!("{EXPIRES}.6.{STACK}.-.{signature}"),
            format!("{EXPIRES}.2.-.-.{signature}"),
            format!("{EXPIRES}.2..-.{signature}"),
            format!("{EXPIRES}.2.ABC_DEF.-.{signature}"),
            format!("{EXPIRES}.2.{}.-.{signature}", "a".repeat(65)),
            format!("{head}.{uppercase}"),
            format!("{head}.{}", &signature[..62]),
            format!("{head}.{signature}00"),
            format!("{head}.{signature}.extra"),
            format!("99999999999999999999999.2.{STACK}.-.{signature}"),
        ] {
            assert!(!verify_tcp(&cookie, &binding(), NOW), "{cookie:?}");
        }
    }

    #[test]
    fn the_shipped_placeholder_and_short_secrets_cannot_sign() {
        assert!(ClearanceKey::from_config(&DitchConfig::default()).is_none());
        assert!(ClearanceKey::from_config(&config_with_secret("")).is_none());
        assert!(ClearanceKey::from_config(&config_with_secret(&SECRET[1..])).is_none());
    }

    #[test]
    fn another_transport_is_accepted_only_when_allowed_and_only_where_no_stack_is_bound() {
        let cookie = minted();
        let on_quic = ClientBinding {
            tls_stack: QUIC_STACK,
            ..binding()
        };

        assert!(
            key()
                .verify(&cookie, &on_quic, Transport::Quic, false, NOW)
                .is_none()
        );
        let crossed = key()
            .verify(&cookie, &on_quic, Transport::Quic, true, NOW)
            .expect("crossed");
        assert!(crossed.crossed_transport);

        let both = key().mint(&on_quic, &earned().with_stack(Transport::Quic, QUIC_STACK));
        let other_quic = ClientBinding {
            tls_stack: "ab0a1bf427ad_ecd0401ec68b",
            ..binding()
        };
        assert!(
            key()
                .verify(&both, &other_quic, Transport::Quic, true, NOW)
                .is_none(),
            "a bound transport accepts only its own stack"
        );
        for (transport, binding) in [(Transport::Tcp, binding()), (Transport::Quic, on_quic)] {
            let verified = key()
                .verify(&both, &binding, transport, false, NOW)
                .expect("bound on both");
            assert!(!verified.crossed_transport);
        }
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
    fn a_neighbour_with_bytes_outside_ascii_does_not_hide_the_cookie() {
        let mut headers = HeaderMap::new();
        let field = [
            b"name=Zo\xc3\xab\xff; ",
            CLEARANCE_COOKIE.as_bytes(),
            b"=token",
        ]
        .concat();
        headers.insert(COOKIE, HeaderValue::from_bytes(&field).expect("value"));
        assert_eq!(clearance_cookie(&headers), Some("token"));
    }

    #[test]
    fn lookalike_and_duplicate_cookies_do_not_multiply_the_work() {
        let lookalikes = cookie_headers(&["__ditch_clearance2=1; x__ditch_clearance=2"]);
        let duplicates = cookie_headers(&["__ditch_clearance=first; __ditch_clearance=second"]);

        assert_eq!(clearance_cookie(&lookalikes), None);
        assert_eq!(clearance_cookie(&HeaderMap::new()), None);
        assert_eq!(clearance_cookie(&duplicates), Some("first"));
    }

    fn domain(ttl: u64, strict: bool) -> DomainConfig {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "*.example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
        }))
        .expect("domain config");
        domain.challenge.clearance_cookie_ttl_secs = ttl;
        domain.challenge.clearance_strict_transport = strict;
        domain
    }

    #[derive(Clone, Copy)]
    enum Link {
        Plain,
        Tcp,
        Quic,
    }

    struct Setup {
        peer: &'static str,
        link: Link,
        host: &'static str,
        ttl: u64,
        strict: bool,
    }

    impl Default for Setup {
        fn default() -> Self {
            Self {
                peer: "203.0.113.7:1000",
                link: Link::Tcp,
                host: "a.example.com",
                ttl: 900,
                strict: false,
            }
        }
    }

    fn context(setup: Setup) -> RequestContext {
        let peer: SocketAddr = setup.peer.parse().expect("peer");
        let local: SocketAddr = "127.0.0.1:443".parse().expect("local");
        let sni = Some(setup.host.to_string());
        let connection = match setup.link {
            Link::Plain => ConnectionMetadata::plaintext(peer, local),
            Link::Tcp => ConnectionMetadata::tls(
                peer,
                local,
                TlsProtocolVersion::Tls13,
                sni,
                None,
                Some(Ja4Fingerprint::from(JA4.to_string())),
            ),
            Link::Quic => ConnectionMetadata::quic(
                peer,
                local,
                sni,
                None,
                Some(Ja4Fingerprint::from(QUIC_JA4.to_string())),
            ),
        };
        let config = DitchConfig {
            domains: vec![domain(setup.ttl, setup.strict)],
            ..config_with_secret(SECRET)
        };
        RequestContext::new(
            Arc::new(connection),
            Arc::new(config),
            normalize_domain(setup.host).into_owned(),
            Some(0),
        )
    }

    fn agent(value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static(value));
        headers
    }

    fn presenting(set_cookie: &HeaderValue, user_agent: &'static str) -> HeaderMap {
        let pair = set_cookie.to_str().expect("ascii").split(';').next();
        let mut headers = cookie_headers(&[pair.expect("name=value")]);
        headers.insert(USER_AGENT, HeaderValue::from_static(user_agent));
        headers
    }

    const NO_TOOLS: &dyn Fn(&Ja4Fingerprint) -> bool = &|_| false;
    const ALL_TOOLS: &dyn Fn(&Ja4Fingerprint) -> bool = &|_| true;

    fn cleared(headers: &HeaderMap, ctx: &RequestContext, now: u64) -> Option<Cleared> {
        key().verify_request(headers, ctx, NO_TOOLS, now)
    }

    #[test]
    fn issue_sets_the_required_attributes_and_the_domain_ttl() {
        let ctx = context(Setup::default());

        let set_cookie = key().issue(&agent("ua"), &ctx, TIER, NOW).expect("issued");

        let set_cookie = set_cookie.to_str().expect("ascii");
        let (pair, attributes) = set_cookie.split_once("; ").expect("attributes");
        let value = pair
            .strip_prefix("__ditch_clearance=")
            .expect("cookie name");
        assert!(value.starts_with(&format!("{}-{NOW}.2.{STACK}.-.", NOW + 900)));
        assert_eq!(
            attributes,
            "Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Lax"
        );
    }

    #[test]
    fn a_fresh_clearance_is_one_issued_since_the_given_time() {
        let ctx = context(Setup::default());
        let set_cookie = key()
            .issue(&agent("ua"), &ctx, TIER, unix_now())
            .expect("issued");
        let headers = presenting(&set_cookie, "ua");
        let issued = unix_now();
        let check = |headers: &HeaderMap, issued_after| {
            ClearanceCheck::new(Some(&key())).passes_since(
                headers,
                &ctx,
                Some(TIER),
                &|_| false,
                issued_after,
            )
        };

        assert!(check(&headers, None));
        assert!(check(&headers, Some(issued.saturating_sub(5))));
        assert!(!check(&headers, Some(issued + 5)));
        assert!(ClearanceCheck::waived().passes_since(
            &headers,
            &ctx,
            Some(TIER),
            &|_| false,
            Some(u64::MAX),
        ));

        let binding = ClientBinding::capture(&headers, &ctx).expect("bound");
        let undated = Clearance::earned(Transport::Tcp, binding.tls_stack, TIER, issued + 3600);
        let legacy = cookie_headers(&[&format!(
            "{CLEARANCE_COOKIE}={}",
            key().mint(&binding, &undated)
        )]);
        let mut legacy = legacy;
        legacy.insert(USER_AGENT, HeaderValue::from_static("ua"));
        assert!(check(&legacy, None));
        assert!(!check(&legacy, Some(issued.saturating_sub(5))));
    }

    #[test]
    fn the_issue_time_is_signed() {
        let ctx = context(Setup::default());
        let set_cookie = key().issue(&agent("ua"), &ctx, TIER, NOW).expect("issued");
        let pair = set_cookie
            .to_str()
            .expect("ascii")
            .split(';')
            .next()
            .expect("pair");
        let forged = pair.replacen(&format!("-{NOW}."), &format!("-{}.", NOW + 60), 1);
        assert_ne!(forged, pair);
        let undated = pair.replacen(&format!("-{NOW}."), ".", 1);
        for cookie in [forged, undated] {
            let mut headers = cookie_headers(&[&cookie]);
            headers.insert(USER_AGENT, HeaderValue::from_static("ua"));
            assert_eq!(cleared(&headers, &ctx, NOW + 1), None, "{cookie}");
        }
    }

    #[test]
    fn an_issued_cookie_verifies_on_the_next_request_with_its_tier() {
        let ctx = context(Setup::default());
        let set_cookie = key().issue(&agent("ua"), &ctx, TIER, NOW).expect("issued");
        let headers = presenting(&set_cookie, "ua");

        assert_eq!(
            cleared(&headers, &ctx, NOW + 899),
            Some(Cleared {
                tier: TIER,
                refresh: None,
                issued_at: Some(NOW),
            })
        );
        assert_eq!(cleared(&headers, &ctx, NOW + 900), None);
    }

    #[test]
    fn a_mapped_ipv4_peer_binds_to_the_same_client_as_plain_ipv4() {
        let plain = context(Setup::default());
        let mapped = context(Setup {
            peer: "[::ffff:203.0.113.7]:1000",
            ..Setup::default()
        });
        let set_cookie = key()
            .issue(&agent("ua"), &plain, TIER, NOW)
            .expect("issued");

        assert!(cleared(&presenting(&set_cookie, "ua"), &mapped, NOW).is_some());
    }

    #[test]
    fn a_wildcard_domain_still_binds_to_the_exact_host() {
        let issued_on = context(Setup::default());
        let sent_to = context(Setup {
            host: "b.example.com",
            ..Setup::default()
        });
        let set_cookie = key()
            .issue(&agent("ua"), &issued_on, TIER, NOW)
            .expect("issued");

        assert!(cleared(&presenting(&set_cookie, "ua"), &sent_to, NOW).is_none());
    }

    #[test]
    fn plaintext_clients_can_neither_earn_nor_present_a_clearance() {
        let tls = context(Setup::default());
        let plain = context(Setup {
            link: Link::Plain,
            ..Setup::default()
        });
        let set_cookie = key().issue(&agent("ua"), &tls, TIER, NOW).expect("issued");

        assert!(key().issue(&agent("ua"), &plain, TIER, NOW).is_none());
        assert!(cleared(&presenting(&set_cookie, "ua"), &plain, NOW).is_none());
    }

    #[test]
    fn a_request_without_the_cookie_is_not_cleared() {
        let ctx = context(Setup::default());

        assert!(cleared(&agent("ua"), &ctx, NOW).is_none());
    }

    #[test]
    fn an_extreme_ttl_saturates_instead_of_wrapping_into_the_past() {
        let ctx = context(Setup {
            ttl: u64::MAX,
            ..Setup::default()
        });
        let set_cookie = key().issue(&agent("ua"), &ctx, TIER, NOW).expect("issued");

        assert!(cleared(&presenting(&set_cookie, "ua"), &ctx, NOW).is_some());
    }

    fn quic(strict: bool) -> RequestContext {
        context(Setup {
            link: Link::Quic,
            strict,
            ..Setup::default()
        })
    }

    #[test]
    fn moving_to_http3_keeps_the_clearance_and_refreshes_it_for_both_transports() {
        let tcp = context(Setup::default());
        let set_cookie = key().issue(&agent("ua"), &tcp, TIER, NOW).expect("issued");

        let moved = cleared(&presenting(&set_cookie, "ua"), &quic(false), NOW + 100)
            .expect("accepted on QUIC");
        assert_eq!(moved.tier, TIER);
        let refresh = moved.refresh.expect("refreshed");
        let refreshed = refresh.to_str().expect("ascii");
        assert!(
            refreshed.contains(&format!("={}-{NOW}.2.{STACK}.{QUIC_STACK}.", NOW + 900)),
            "{refreshed}"
        );
        assert!(refreshed.contains("; Max-Age=800;"), "{refreshed}");

        for ctx in [&tcp, &quic(false), &quic(true)] {
            let again = cleared(&presenting(&refresh, "ua"), ctx, NOW + 200).expect("bound");
            assert_eq!(again.refresh, None);
        }
    }

    #[test]
    fn the_other_transport_still_needs_the_same_address_and_agent() {
        let set_cookie = key()
            .issue(&agent("ua"), &context(Setup::default()), TIER, NOW)
            .expect("issued");
        let elsewhere = context(Setup {
            peer: "203.0.113.8:1000",
            link: Link::Quic,
            ..Setup::default()
        });

        assert!(cleared(&presenting(&set_cookie, "other"), &quic(false), NOW).is_none());
        assert!(cleared(&presenting(&set_cookie, "ua"), &elsewhere, NOW).is_none());
    }

    #[test]
    fn strict_domains_and_tool_stacks_never_cross_transports() {
        let set_cookie = key()
            .issue(&agent("ua"), &context(Setup::default()), TIER, NOW)
            .expect("issued");
        let headers = presenting(&set_cookie, "ua");

        assert!(cleared(&headers, &quic(true), NOW).is_none());
        assert!(
            key()
                .verify_request(&headers, &quic(false), ALL_TOOLS, NOW)
                .is_none()
        );
        assert!(
            key()
                .verify_request(&headers, &context(Setup::default()), ALL_TOOLS, NOW)
                .is_some(),
            "the tool check applies only to an unseen stack"
        );
    }

    #[test]
    fn the_check_verifies_once_and_compares_tiers() {
        let ctx = context(Setup::default());
        let key = key();
        let set_cookie = key
            .issue(&agent("ua"), &ctx, TIER, unix_now())
            .expect("issued");
        let headers = presenting(&set_cookie, "ua");

        let check = ClearanceCheck::new(Some(&key));

        assert!(check.passes(&headers, &ctx, Some(ChallengeType::Color), NO_TOOLS));
        assert!(
            check.passes(&headers, &ctx, None, NO_TOOLS),
            "js_pow is lower"
        );
        assert!(!check.passes(&headers, &ctx, Some(ChallengeType::Turnstile), NO_TOOLS));
        assert!(
            check.passes(&HeaderMap::new(), &ctx, Some(ChallengeType::Math), NO_TOOLS),
            "first answer is kept"
        );
        assert_eq!(check.refresh(), None);
        assert!(!ClearanceCheck::default().passes(&headers, &ctx, None, NO_TOOLS));
        assert!(ClearanceCheck::waived().passes(
            &HeaderMap::new(),
            &ctx,
            Some(ChallengeType::Turnstile),
            NO_TOOLS
        ));
    }

    #[test]
    fn the_check_hands_over_the_refresh_of_a_crossed_cookie() {
        let key = key();
        let set_cookie = key
            .issue(&agent("ua"), &context(Setup::default()), TIER, unix_now())
            .expect("issued");
        let headers = presenting(&set_cookie, "ua");
        let ctx = quic(false);

        let check = ClearanceCheck::new(Some(&key));

        assert_eq!(check.refresh(), None, "nothing verified yet");
        assert!(check.passes(&headers, &ctx, None, NO_TOOLS));
        assert!(check.refresh().is_some());
    }
}
