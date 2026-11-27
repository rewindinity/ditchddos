use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ring::digest::{SHA256, digest};
use ring::signature::{self, UnparsedPublicKey};
use serde::Deserialize;

pub(super) const ES256: i64 = -7;
pub(super) const EDDSA: i64 = -8;
pub(super) const RS256: i64 = -257;
pub(super) const ALGORITHMS: [i64; 3] = [ES256, EDDSA, RS256];

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_ATTESTED: u8 = 0x40;
const FLAG_EXTENSIONS: u8 = 0x80;
const MAX_DEPTH: usize = 8;
const MAX_ITEMS: u64 = 256;
pub(super) const MAX_CREDENTIAL_ID: usize = 1023;

pub(super) fn encode(bytes: &[u8]) -> String {
    B64URL.encode(bytes)
}

pub(super) fn decode(text: &str) -> Result<Vec<u8>, String> {
    B64URL
        .decode(text.trim_end_matches('='))
        .map_err(|_| "a field is not base64url".to_string())
}

/// The relying party is the host the browser reached the panel at, which the browser itself
/// checks against the page's origin; WebAuthn takes no IP address there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RelyingParty {
    pub id: String,
    pub origin: String,
}

impl RelyingParty {
    pub(super) fn from_host(host: &str, tls: bool) -> Result<Self, String> {
        let host = host.trim().to_ascii_lowercase();
        let name = match host.strip_prefix('[') {
            Some(_) => return Err(Self::needs_name()),
            None => host.rsplit_once(':').map_or(host.as_str(), |(name, port)| {
                if port.bytes().all(|b| b.is_ascii_digit()) {
                    name
                } else {
                    host.as_str()
                }
            }),
        };
        if name.is_empty()
            || name.parse::<std::net::IpAddr>().is_ok()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(Self::needs_name());
        }
        if !tls && name != "localhost" && !name.ends_with(".localhost") {
            return Err("passkeys need the panel over HTTPS".to_string());
        }
        Ok(Self {
            id: name.to_owned(),
            origin: format!("{}://{host}", if tls { "https" } else { "http" }),
        })
    }

    fn needs_name() -> String {
        "passkeys need the panel reached by a host name, not an IP address".to_string()
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Cbor {
    Unsigned(u64),
    Negative(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Simple,
}

impl Cbor {
    fn get(&self, key: &Cbor) -> Option<&Cbor> {
        match self {
            Self::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn int(&self) -> Option<i128> {
        match self {
            Self::Unsigned(value) => Some(i128::from(*value)),
            Self::Negative(value) => Some(*value),
            _ => None,
        }
    }

    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }
}

fn int_key(key: i64) -> Cbor {
    if key >= 0 {
        Cbor::Unsigned(key.unsigned_abs())
    } else {
        Cbor::Negative(i128::from(key))
    }
}

/// Definite-length items only, as CTAP2's canonical encoding is. Returns the item and the bytes it
/// took, so that what follows a COSE key can be found.
fn parse_cbor(input: &[u8], depth: usize) -> Result<(Cbor, usize), String> {
    let malformed = || "malformed CBOR".to_string();
    if depth > MAX_DEPTH {
        return Err(malformed());
    }
    let first = *input.first().ok_or_else(malformed)?;
    let (major, info) = (first >> 5, first & 0x1f);
    let (argument, mut used) = match info {
        0..=23 => (u64::from(info), 1),
        24..=27 => {
            let width = 1usize << (info - 24);
            let bytes = input.get(1..1 + width).ok_or_else(malformed)?;
            let mut value = 0u64;
            for byte in bytes {
                value = (value << 8) | u64::from(*byte);
            }
            (value, 1 + width)
        }
        _ => return Err(malformed()),
    };
    let length = |value: u64| usize::try_from(value).map_err(|_| malformed());
    let item = match major {
        0 => Cbor::Unsigned(argument),
        1 => Cbor::Negative(-1 - i128::from(argument)),
        2 | 3 => {
            let end = used.checked_add(length(argument)?).ok_or_else(malformed)?;
            let bytes = input.get(used..end).ok_or_else(malformed)?.to_vec();
            used = end;
            if major == 2 {
                Cbor::Bytes(bytes)
            } else {
                Cbor::Text(String::from_utf8(bytes).map_err(|_| malformed())?)
            }
        }
        4 | 5 => {
            if argument > MAX_ITEMS {
                return Err(malformed());
            }
            let mut items = Vec::new();
            let mut entries = Vec::new();
            for _ in 0..argument {
                let (first, took) =
                    parse_cbor(input.get(used..).ok_or_else(malformed)?, depth + 1)?;
                used += took;
                if major == 4 {
                    items.push(first);
                } else {
                    let (value, took) =
                        parse_cbor(input.get(used..).ok_or_else(malformed)?, depth + 1)?;
                    used += took;
                    entries.push((first, value));
                }
            }
            if major == 4 {
                Cbor::Array(items)
            } else {
                Cbor::Map(entries)
            }
        }
        6 => {
            let (inner, took) = parse_cbor(input.get(used..).ok_or_else(malformed)?, depth + 1)?;
            used += took;
            inner
        }
        _ => Cbor::Simple,
    };
    Ok((item, used))
}

/// A public key in the form `ring` verifies with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PublicKey {
    pub algorithm: i64,
    /// An uncompressed P-256 point, a raw Ed25519 key, or a DER `RSAPublicKey`.
    pub bytes: Vec<u8>,
}

fn der_length(length: usize, out: &mut Vec<u8>) {
    if length < 0x80 {
        out.push(u8::try_from(length).unwrap_or_default());
    } else {
        let bytes = length.to_be_bytes();
        let skip = bytes.iter().take_while(|byte| **byte == 0).count();
        out.push(0x80 | u8::try_from(bytes.len() - skip).unwrap_or_default());
        out.extend_from_slice(&bytes[skip..]);
    }
}

fn der_integer(value: &[u8], out: &mut Vec<u8>) {
    let value = &value[value
        .iter()
        .take_while(|byte| **byte == 0)
        .count()
        .min(value.len().saturating_sub(1))..];
    let pad = value.first().is_some_and(|byte| byte & 0x80 != 0);
    out.push(0x02);
    der_length(value.len() + usize::from(pad), out);
    if pad {
        out.push(0);
    }
    out.extend_from_slice(value);
}

fn cose_key(key: &Cbor) -> Result<PublicKey, String> {
    let field = |label: i64| key.get(&int_key(label));
    let unsupported = || "the passkey uses a key type this panel does not support".to_string();
    let algorithm = field(3)
        .and_then(Cbor::int)
        .and_then(|alg| i64::try_from(alg).ok())
        .ok_or_else(unsupported)?;
    let kty = field(1).and_then(Cbor::int).ok_or_else(unsupported)?;
    let bytes = match (algorithm, kty) {
        (ES256, 2) => {
            let (x, y) = (
                field(-2).and_then(Cbor::bytes),
                field(-3).and_then(Cbor::bytes),
            );
            match (field(-1).and_then(Cbor::int), x, y) {
                (Some(1), Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => {
                    [&[0x04][..], x, y].concat()
                }
                _ => return Err(unsupported()),
            }
        }
        (EDDSA, 1) => match (
            field(-1).and_then(Cbor::int),
            field(-2).and_then(Cbor::bytes),
        ) {
            (Some(6), Some(x)) if x.len() == 32 => x.to_vec(),
            _ => return Err(unsupported()),
        },
        (RS256, 3) => {
            let (Some(n), Some(e)) = (
                field(-1).and_then(Cbor::bytes),
                field(-2).and_then(Cbor::bytes),
            ) else {
                return Err(unsupported());
            };
            let mut body = Vec::with_capacity(n.len() + e.len() + 16);
            der_integer(n, &mut body);
            der_integer(e, &mut body);
            let mut der = vec![0x30];
            der_length(body.len(), &mut der);
            der.extend_from_slice(&body);
            der
        }
        _ => return Err(unsupported()),
    };
    Ok(PublicKey { algorithm, bytes })
}

struct AuthenticatorData<'a> {
    raw: &'a [u8],
    flags: u8,
    sign_count: u32,
    credential: Option<(Vec<u8>, PublicKey)>,
}

fn authenticator_data<'a>(
    raw: &'a [u8],
    rp: &RelyingParty,
) -> Result<AuthenticatorData<'a>, String> {
    let short = || "the authenticator data is too short".to_string();
    if raw.len() < 37 {
        return Err(short());
    }
    if raw[..32] != *digest(&SHA256, rp.id.as_bytes()).as_ref() {
        return Err(format!(
            "the passkey belongs to another site than {}",
            rp.id
        ));
    }
    let flags = raw[32];
    if flags & FLAG_USER_PRESENT == 0 {
        return Err("the authenticator did not see a user".to_string());
    }
    let sign_count = u32::from_be_bytes([raw[33], raw[34], raw[35], raw[36]]);
    let mut credential = None;
    if flags & FLAG_ATTESTED != 0 {
        let length = raw.get(53..55).ok_or_else(short)?;
        let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
        if length == 0 || length > MAX_CREDENTIAL_ID {
            return Err("the credential ID has an impossible length".to_string());
        }
        let id = raw.get(55..55 + length).ok_or_else(short)?.to_vec();
        let rest = &raw[55 + length..];
        let (key, used) = parse_cbor(rest, 0)?;
        if used != rest.len() && flags & FLAG_EXTENSIONS == 0 {
            return Err("unexpected bytes after the credential key".to_string());
        }
        credential = Some((id, cose_key(&key)?));
    }
    Ok(AuthenticatorData {
        raw,
        flags,
        sign_count,
        credential,
    })
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

/// Returns the challenge the browser signed, which the caller must have issued and not yet used.
pub(super) fn client_data(json: &[u8], kind: &str, rp: &RelyingParty) -> Result<Vec<u8>, String> {
    let data: ClientData =
        serde_json::from_slice(json).map_err(|_| "the client data is not valid".to_string())?;
    if data.kind != kind {
        return Err("the client data is for another ceremony".to_string());
    }
    if data.origin != rp.origin || data.cross_origin {
        return Err(format!("the passkey was used from {}", data.origin));
    }
    decode(&data.challenge)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Registered {
    pub id: Vec<u8>,
    pub key: PublicKey,
    pub sign_count: u32,
    pub user_verified: bool,
}

/// Attestation is not checked, as the options ask for none: the panel trusts whoever is signed in
/// with the password to choose their own authenticator.
pub(super) fn register(rp: &RelyingParty, attestation_object: &[u8]) -> Result<Registered, String> {
    let (object, _) = parse_cbor(attestation_object, 0)?;
    let raw = object
        .get(&Cbor::Text("authData".to_string()))
        .and_then(Cbor::bytes)
        .ok_or_else(|| "the attestation holds no authenticator data".to_string())?;
    let data = authenticator_data(raw, rp)?;
    let (id, key) = data
        .credential
        .ok_or_else(|| "the authenticator returned no credential".to_string())?;
    Ok(Registered {
        id,
        key,
        sign_count: data.sign_count,
        user_verified: data.flags & FLAG_USER_VERIFIED != 0,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Asserted {
    pub sign_count: u32,
    pub user_verified: bool,
}

pub(super) fn assert(
    rp: &RelyingParty,
    key: &PublicKey,
    stored_count: u32,
    client_data_json: &[u8],
    authenticator: &[u8],
    signature_bytes: &[u8],
) -> Result<Asserted, String> {
    let data = authenticator_data(authenticator, rp)?;
    let mut signed = data.raw.to_vec();
    signed.extend_from_slice(digest(&SHA256, client_data_json).as_ref());
    let algorithm: &dyn signature::VerificationAlgorithm = match key.algorithm {
        ES256 => &signature::ECDSA_P256_SHA256_ASN1,
        EDDSA => &signature::ED25519,
        RS256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        _ => return Err("the stored passkey has an unknown algorithm".to_string()),
    };
    UnparsedPublicKey::new(algorithm, &key.bytes)
        .verify(&signed, signature_bytes)
        .map_err(|_| "the passkey signature does not verify".to_string())?;
    // A counter that stands still or goes back means a cloned authenticator, unless it never counts.
    if (data.sign_count != 0 || stored_count != 0) && data.sign_count <= stored_count {
        return Err("the passkey's signature counter went backwards".to_string());
    }
    Ok(Asserted {
        sign_count: data.sign_count,
        user_verified: data.flags & FLAG_USER_VERIFIED != 0,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};

    /// A 2048-bit key made with `openssl genpkey -algorithm RSA`, since `ring` makes none.
    const RSA_PKCS8: &str = include_str!("../../tests/data/rsa2048.pk8.b64");

    fn cbor_head(major: u8, value: u64, out: &mut Vec<u8>) {
        if value < 24 {
            out.push((major << 5) | u8::try_from(value).expect("small"));
        } else if value < 256 {
            out.push((major << 5) | 24);
            out.push(u8::try_from(value).expect("byte"));
        } else {
            out.push((major << 5) | 25);
            out.extend_from_slice(&u16::try_from(value).expect("short").to_be_bytes());
        }
    }

    fn cbor_int(value: i64, out: &mut Vec<u8>) {
        if value >= 0 {
            cbor_head(0, value.unsigned_abs(), out);
        } else {
            cbor_head(1, (-1 - value).unsigned_abs(), out);
        }
    }

    fn cbor_bytes(bytes: &[u8], out: &mut Vec<u8>) {
        cbor_head(2, bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }

    fn cbor_text(text: &str, out: &mut Vec<u8>) {
        cbor_head(3, text.len() as u64, out);
        out.extend_from_slice(text.as_bytes());
    }

    /// A software authenticator, the way a browser's virtual one behaves.
    pub(in crate::panel) enum Software {
        Es256(EcdsaKeyPair),
        Ed25519(Ed25519KeyPair),
        Rs256(RsaKeyPair),
    }

    impl Software {
        pub(in crate::panel) fn es256() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                    .expect("key");
            Self::Es256(
                EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                    pkcs8.as_ref(),
                    &rng,
                )
                .expect("key"),
            )
        }

        fn ed25519() -> Self {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("key");
            Self::Ed25519(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key"))
        }

        fn rs256() -> Self {
            let der = base64::engine::general_purpose::STANDARD
                .decode(RSA_PKCS8.split_whitespace().collect::<String>())
                .expect("base64");
            Self::Rs256(RsaKeyPair::from_pkcs8(&der).expect("rsa"))
        }

        fn cose(&self) -> Vec<u8> {
            let mut out = Vec::new();
            match self {
                Self::Es256(key) => {
                    let point = key.public_key().as_ref();
                    cbor_head(5, 5, &mut out);
                    for (label, value) in [(1, 2), (3, ES256), (-1, 1)] {
                        cbor_int(label, &mut out);
                        cbor_int(value, &mut out);
                    }
                    cbor_int(-2, &mut out);
                    cbor_bytes(&point[1..33], &mut out);
                    cbor_int(-3, &mut out);
                    cbor_bytes(&point[33..], &mut out);
                }
                Self::Ed25519(key) => {
                    cbor_head(5, 4, &mut out);
                    for (label, value) in [(1, 1), (3, EDDSA), (-1, 6)] {
                        cbor_int(label, &mut out);
                        cbor_int(value, &mut out);
                    }
                    cbor_int(-2, &mut out);
                    cbor_bytes(key.public_key().as_ref(), &mut out);
                }
                Self::Rs256(key) => {
                    let components = key.public().modulus_len();
                    let public: ring::rsa::PublicKeyComponents<Vec<u8>> = key.public().into();
                    assert_eq!(public.n.len(), components);
                    cbor_head(5, 4, &mut out);
                    for (label, value) in [(1, 3), (3, RS256)] {
                        cbor_int(label, &mut out);
                        cbor_int(value, &mut out);
                    }
                    cbor_int(-1, &mut out);
                    cbor_bytes(&public.n, &mut out);
                    cbor_int(-2, &mut out);
                    cbor_bytes(&public.e, &mut out);
                }
            }
            out
        }

        fn sign(&self, message: &[u8]) -> Vec<u8> {
            let rng = SystemRandom::new();
            match self {
                Self::Es256(key) => key.sign(&rng, message).expect("sign").as_ref().to_vec(),
                Self::Ed25519(key) => key.sign(message).as_ref().to_vec(),
                Self::Rs256(key) => {
                    let mut out = vec![0; key.public().modulus_len()];
                    key.sign(&signature::RSA_PKCS1_SHA256, &rng, message, &mut out)
                        .expect("sign");
                    out
                }
            }
        }

        pub(in crate::panel) fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
            serde_json::to_vec(&serde_json::json!({
                "type": kind, "challenge": encode(challenge), "origin": origin, "crossOrigin": false,
            }))
            .expect("json")
        }

        fn auth_data(
            rp_id: &str,
            flags: u8,
            count: u32,
            attested: Option<(&[u8], &[u8])>,
        ) -> Vec<u8> {
            let mut data = digest(&SHA256, rp_id.as_bytes()).as_ref().to_vec();
            data.push(flags);
            data.extend_from_slice(&count.to_be_bytes());
            if let Some((id, cose)) = attested {
                data.extend_from_slice(&[0; 16]);
                data.extend_from_slice(&u16::try_from(id.len()).expect("id").to_be_bytes());
                data.extend_from_slice(id);
                data.extend_from_slice(cose);
            }
            data
        }

        /// The attestation object of a new credential, in the `none` format.
        pub(in crate::panel) fn attestation(
            &self,
            rp_id: &str,
            id: &[u8],
            verified: bool,
        ) -> Vec<u8> {
            let flags =
                FLAG_USER_PRESENT | FLAG_ATTESTED | if verified { FLAG_USER_VERIFIED } else { 0 };
            let auth = Self::auth_data(rp_id, flags, 0, Some((id, &self.cose())));
            let mut out = Vec::new();
            cbor_head(5, 3, &mut out);
            cbor_text("fmt", &mut out);
            cbor_text("none", &mut out);
            cbor_text("attStmt", &mut out);
            cbor_head(5, 0, &mut out);
            cbor_text("authData", &mut out);
            cbor_bytes(&auth, &mut out);
            out
        }

        /// Authenticator data and signature over it and the client data.
        pub(in crate::panel) fn assertion(
            &self,
            rp_id: &str,
            count: u32,
            verified: bool,
            client_data: &[u8],
        ) -> (Vec<u8>, Vec<u8>) {
            let flags = FLAG_USER_PRESENT | if verified { FLAG_USER_VERIFIED } else { 0 };
            let auth = Self::auth_data(rp_id, flags, count, None);
            let mut signed = auth.clone();
            signed.extend_from_slice(digest(&SHA256, client_data).as_ref());
            let signature = self.sign(&signed);
            (auth, signature)
        }
    }

    fn rp() -> RelyingParty {
        RelyingParty::from_host("panel.example.com:8998", true).expect("rp")
    }

    #[test]
    fn the_relying_party_is_the_host_name_and_needs_https_off_localhost() {
        assert_eq!(
            rp(),
            RelyingParty {
                id: "panel.example.com".into(),
                origin: "https://panel.example.com:8998".into()
            }
        );
        assert_eq!(
            RelyingParty::from_host("localhost:8998", false)
                .expect("local")
                .origin,
            "http://localhost:8998"
        );
        for (host, tls) in [
            ("203.0.113.7:8998", true),
            ("[::1]:8998", true),
            ("panel.example.com", false),
            ("a b", true),
        ] {
            assert!(RelyingParty::from_host(host, tls).is_err(), "{host}");
        }
    }

    #[test]
    fn every_supported_algorithm_registers_and_signs() {
        for authenticator in [Software::es256(), Software::ed25519(), Software::rs256()] {
            let registered = register(
                &rp(),
                &authenticator.attestation("panel.example.com", b"cred-1", true),
            )
            .expect("register");
            assert_eq!(registered.id, b"cred-1");
            assert!(registered.user_verified);

            let client = Software::client_data("webauthn.get", b"challenge", &rp().origin);
            let (auth, signature) = authenticator.assertion("panel.example.com", 5, false, &client);
            let asserted =
                assert(&rp(), &registered.key, 4, &client, &auth, &signature).expect("assert");
            assert_eq!(
                asserted,
                Asserted {
                    sign_count: 5,
                    user_verified: false
                }
            );

            let mut forged = signature.clone();
            let last = forged.len() - 1;
            forged[last] ^= 1;
            assert!(assert(&rp(), &registered.key, 4, &client, &auth, &forged).is_err());
            assert!(
                assert(&rp(), &registered.key, 5, &client, &auth, &signature).is_err(),
                "a counter that stood still"
            );
        }
    }

    #[test]
    fn another_site_or_ceremony_is_refused() {
        let authenticator = Software::es256();
        assert!(
            register(
                &rp(),
                &authenticator.attestation("evil.example", b"id", true)
            )
            .is_err()
        );

        let issued = b"challenge";
        let good = Software::client_data("webauthn.create", issued, &rp().origin);
        assert_eq!(
            client_data(&good, "webauthn.create", &rp()).expect("ok"),
            issued
        );
        let other_origin = Software::client_data("webauthn.create", issued, "https://evil.example");
        assert!(client_data(&other_origin, "webauthn.create", &rp()).is_err());
        assert!(client_data(&good, "webauthn.get", &rp()).is_err());
    }

    #[test]
    fn hostile_cbor_is_refused_without_panicking() {
        for input in [
            &[][..],
            &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
            &[0x9f][..],
            &[0xa1; 64][..],
            &[
                0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x00,
            ][..],
        ] {
            assert!(parse_cbor(input, 0).is_err(), "{input:?}");
        }
    }
}
