//! Bearer tokens signed with HS256, or with RS256 or ES256 under a key from a JWKS URL.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use ring::{hmac, signature};
use serde::Deserialize;
use serde_json::Value;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const MAX_TOKEN_BYTES: usize = 8 * 1024;
const MAX_JWKS_BYTES: u64 = 256 * 1024;
const JWKS_FRESH: Duration = Duration::from_secs(600);
/// Keys whose set could not be fetched again for this long are no longer trusted, as the provider
/// may have withdrawn them.
const JWKS_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
/// Each key tried for a token without `kid` costs a signature check, and the client chooses to
/// leave the `kid` out.
const MAX_KEYS_TRIED: usize = 16;
/// A token naming an unknown key fetches the set again, but not more often than this.
const JWKS_RETRY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// The uncompressed point of a P-256 key.
    P256(Vec<u8>),
}

#[derive(Debug, Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

fn decode(part: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(part.trim_end_matches('=')).ok()
}

/// The keys of a JWKS document by their `kid`; keys of other types are left out.
#[must_use]
pub fn parse_jwks(bytes: &[u8]) -> Vec<(Option<String>, PublicKey)> {
    let Ok(set) = serde_json::from_slice::<Jwks>(bytes) else {
        return Vec::new();
    };
    set.keys
        .into_iter()
        .filter_map(|key| {
            let public = match key.kty.as_str() {
                "RSA" => PublicKey::Rsa {
                    n: decode(key.n.as_deref()?)?,
                    e: decode(key.e.as_deref()?)?,
                },
                "EC" if key.crv.as_deref() == Some("P-256") => {
                    let (x, y) = (decode(key.x.as_deref()?)?, decode(key.y.as_deref()?)?);
                    if x.len() != 32 || y.len() != 32 {
                        return None;
                    }
                    let mut point = vec![4];
                    point.extend(x);
                    point.extend(y);
                    PublicKey::P256(point)
                }
                _ => return None,
            };
            Some((key.kid, public))
        })
        .collect()
}

struct Fetched {
    at: Instant,
    keys: Vec<(Option<String>, PublicKey)>,
}

static JWKS: LazyLock<DashMap<String, Fetched>> = LazyLock::new(DashMap::new);
static FETCHING: LazyLock<DashMap<String, Instant>> = LazyLock::new(DashMap::new);

/// Puts a key set in place, for tests and for a fetch.
pub fn store_jwks(url: &str, keys: Vec<(Option<String>, PublicKey)>) {
    JWKS.insert(
        url.to_owned(),
        Fetched {
            at: Instant::now(),
            keys,
        },
    );
}

/// Fetches `url` through the guarded fetcher feeds use, and keeps the keys it holds.
pub async fn refresh(url: &str) -> Result<usize, String> {
    let feed = crate::feeds::FeedUrl::parse(url)?;
    let fetcher = crate::feeds::Fetcher::new()?;
    let mut body = Vec::new();
    fetcher
        .fetch_accepting(
            "application/json",
            &feed,
            url.starts_with("http://"),
            &crate::feeds::Validators::default(),
            MAX_JWKS_BYTES,
            &mut |chunk| body.extend_from_slice(chunk),
        )
        .await?;
    let keys = parse_jwks(&body);
    if keys.is_empty() {
        return Err("the JWKS document holds no RS256 or ES256 key".to_string());
    }
    let count = keys.len();
    store_jwks(url, keys);
    Ok(count)
}

/// Starts a fetch of `url` in the background unless one ran within [`JWKS_RETRY`].
fn refresh_soon(url: &str) {
    let now = Instant::now();
    if FETCHING
        .get(url)
        .is_some_and(|at| now.duration_since(*at) < JWKS_RETRY)
    {
        return;
    }
    FETCHING.insert(url.to_owned(), now);
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let url = url.to_owned();
        handle.spawn(async move {
            if let Err(err) = refresh(&url).await {
                tracing::warn!(url, %err, "Could not fetch the JWKS of an API");
            }
        });
    }
}

impl PublicKey {
    fn fits(&self, alg: &str) -> bool {
        matches!(
            (alg, self),
            ("RS256", Self::Rsa { .. }) | ("ES256", Self::P256(_))
        )
    }

    fn verifies(&self, signed: &[u8], tag: &[u8]) -> bool {
        match self {
            Self::Rsa { n, e } => signature::RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, signed, tag)
                .is_ok(),
            Self::P256(point) => {
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(signed, tag)
                    .is_ok()
            }
        }
    }
}

/// The key `kid` names, or without one every key that fits `alg`.
fn find_keys(url: &str, kid: Option<&str>, alg: &str) -> Vec<PublicKey> {
    let fetched = JWKS.get(url);
    let stale = fetched
        .as_ref()
        .is_none_or(|fetched| fetched.at.elapsed() > JWKS_FRESH);
    let keys: Vec<PublicKey> = fetched
        .as_ref()
        .filter(|fetched| fetched.at.elapsed() <= JWKS_MAX_AGE)
        .map(|fetched| {
            let keys = fetched.keys.iter();
            match kid {
                Some(_) => keys
                    .filter(|(id, _)| id.as_deref() == kid)
                    .take(1)
                    .map(|(_, key)| key.clone())
                    .collect(),
                None => keys
                    .filter(|(_, key)| key.fits(alg))
                    .take(MAX_KEYS_TRIED)
                    .map(|(_, key)| key.clone())
                    .collect(),
            }
        })
        .unwrap_or_default();
    drop(fetched);
    if stale || keys.is_empty() {
        refresh_soon(url);
    }
    keys
}

#[derive(Debug, Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// What a token is checked against.
pub struct Expect<'a> {
    pub hs256_key: Option<&'a hmac::Key>,
    pub jwks_url: Option<&'a str>,
    pub issuer: Option<&'a str>,
    pub audience: Option<&'a str>,
    pub leeway_secs: u64,
    pub require_exp: bool,
}

/// A NumericDate, which RFC 7519 lets hold a fraction. `None` when the claim is absent.
fn claim_secs(claims: &Value, name: &str) -> Result<Option<u64>, String> {
    let Some(value) = claims.get(name).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    value
        .as_u64()
        .or_else(|| value.as_f64().map(|secs| secs as u64))
        .map(Some)
        .ok_or_else(|| format!("bad {name}"))
}

/// Checks `token` and returns its subject, `sub` or the empty string without one.
///
/// # Errors
/// A malformed token, an algorithm or key this setup does not allow, a bad signature, or a claim
/// that does not hold.
pub fn verify(token: &str, expect: &Expect<'_>, now: u64) -> Result<String, String> {
    let claims = verify_claims(token, expect, now)?;
    Ok(claims
        .get("sub")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned())
}

/// [`verify_claims`], fetching the key set first if it lacks the token's key.
pub(crate) async fn verify_fetching(
    token: &str,
    expect: &Expect<'_>,
    now: u64,
) -> Result<Value, String> {
    match (verify_claims(token, expect, now), expect.jwks_url) {
        (Err(why), Some(url)) if why == UNKNOWN_KEY => {
            refresh(url).await?;
            verify_claims(token, expect, now)
        }
        (checked, _) => checked,
    }
}

const UNKNOWN_KEY: &str = "unknown key";

fn verify_claims(token: &str, expect: &Expect<'_>, now: u64) -> Result<Value, String> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err("token too long".to_string());
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature_part), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("not a JWT".to_string());
    };
    let header: Header = decode(header)
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or("bad header")?;
    let signature_bytes = decode(signature_part).ok_or("bad signature encoding")?;
    let signed = &token[..header_len(token)];

    match header.alg.as_str() {
        "HS256" => {
            let key = expect.hs256_key.ok_or("HS256 is not accepted here")?;
            hmac::verify(key, signed.as_bytes(), &signature_bytes)
                .map_err(|_| "bad signature".to_string())?;
        }
        "RS256" | "ES256" => {
            let url = expect.jwks_url.ok_or("no key set for this algorithm")?;
            let alg = header.alg.as_str();
            let keys = find_keys(url, header.kid.as_deref(), alg);
            if keys.is_empty() {
                return Err(UNKNOWN_KEY.to_string());
            }
            if !keys
                .iter()
                .any(|key| key.fits(alg) && key.verifies(signed.as_bytes(), &signature_bytes))
            {
                return Err("bad signature".to_string());
            }
        }
        other => return Err(format!("algorithm {other} is not accepted")),
    }

    let claims: Value = decode(payload)
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or("bad claims")?;
    match claim_secs(&claims, "exp")? {
        Some(exp) if exp.saturating_add(expect.leeway_secs) < now => {
            return Err("expired".to_string());
        }
        None if expect.require_exp => return Err("no expiry".to_string()),
        _ => {}
    }
    if claim_secs(&claims, "nbf")?.is_some_and(|nbf| nbf > now.saturating_add(expect.leeway_secs)) {
        return Err("not yet valid".to_string());
    }
    if let Some(issuer) = expect.issuer
        && claims.get("iss").and_then(Value::as_str) != Some(issuer)
    {
        return Err("wrong issuer".to_string());
    }
    if let Some(audience) = expect.audience {
        let holds = match claims.get("aud") {
            Some(Value::String(aud)) => aud == audience,
            Some(Value::Array(list)) => list.iter().any(|aud| aud.as_str() == Some(audience)),
            _ => false,
        };
        if !holds {
            return Err("wrong audience".to_string());
        }
    }
    Ok(claims)
}

/// The length of `header.payload`, what the signature covers.
fn header_len(token: &str) -> usize {
    token.rfind('.').unwrap_or(token.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair};

    const RS256_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InIxIn0.eyJzdWIiOiJzdmMtMSIsImlzcyI6Imh0dHBzOi8vaXNzdWVyLmV4YW1wbGUiLCJhdWQiOiJzaG9wIiwiZXhwIjo0MTAyNDQ0ODAwLCJuYmYiOjE3MDAwMDAwMDB9.hDvahUZLUwYGWj5hvIa0Zu1p_e27KpFfy0phZHPvp7nWYT7yJRsWSdDq-s2NxkiTRWfQZcK6dI5oIgJkuAiraTfPrXMmKyF5LC2oR-IXpsP4bugVM_HzFbrDLMv8-eOa5z6X-cNOcKEk2ftZukuiX6CG-hIQWrBbdKgV01cN5dy9XTexS6bV0i4XyvYv9rnD6HoMBDbqhx4ca-DZPplOfn57ZPjmOmoEJWRza_rUvLQaj7PANJ94um3whqhjaSRnYADxkpiy1epQjGvT9RTGXM0MixUBstAyd0qaEHYhpyEhZ8AwQwZH_YNa5pOkMBFWT2bQiqSErcF-RoPEJ2pt0Q";
    const RS256_N: &str = "t4QZg78TwmcWKLeDDdXb8lxvw-cz1vtwXJH5kolTWmwaGenjlvzbX894X70PBwqAVktanp4HOsauRPry6zZdhwuRN6pxYJHSxzve29Er7jTLNoAR7NZeapDQrcVKegeBBm5Lss982E6MoKPDMbnTfmsCoXBhXCkp-j_AaVsYPXIqWO14Uv2UUyT0Xtj6QKHSogo78XKUduxuiEhyFrvHHDe2ptF9f9rXT5_-m6-s5sos0u_wi_VOhH_83e3tTMttTIlXZGy1hI3Uoenakc1P-IF_Nhm1nR8NXhSsqM45hv0rruDOAymNUjbMMGCPkR2UWS-I9nyfvWtMzRiGGVDrDw";

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn expect<'a>(url: Option<&'a str>, key: Option<&'a hmac::Key>) -> Expect<'a> {
        Expect {
            hs256_key: key,
            jwks_url: url,
            issuer: Some("https://issuer.example"),
            audience: Some("shop"),
            leeway_secs: 60,
            require_exp: true,
        }
    }

    #[test]
    fn rs256_verifies_with_its_jwks_key() {
        let url = "https://keys.example/rs";
        let jwks = format!(r#"{{"keys":[{{"kty":"RSA","kid":"r1","n":"{RS256_N}","e":"AQAB"}}]}}"#);
        store_jwks(url, parse_jwks(jwks.as_bytes()));
        assert_eq!(
            verify(RS256_TOKEN, &expect(Some(url), None), 1_763_000_000).unwrap(),
            "svc-1"
        );
        assert_eq!(
            verify(RS256_TOKEN, &expect(Some(url), None), 4_102_444_800 + 120),
            Err("expired".to_string())
        );
        let mut tampered = RS256_TOKEN.to_string();
        tampered.pop();
        tampered.push('A');
        assert!(verify(&tampered, &expect(Some(url), None), 1_763_000_000).is_err());
        let mut other = expect(Some(url), None);
        other.audience = Some("other");
        assert!(verify(RS256_TOKEN, &other, 1_763_000_000).is_err());
    }

    fn es256<'a>(pair: &EcdsaKeyPair, kid: impl Into<Option<&'a str>>, claims: &Value) -> String {
        let header = b64(serde_json::json!({ "alg": "ES256", "kid": kid.into() })
            .to_string()
            .as_bytes());
        let payload = b64(claims.to_string().as_bytes());
        let signed = format!("{header}.{payload}");
        let sig = pair.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
        format!("{signed}.{}", b64(sig.as_ref()))
    }

    fn p256(kid: &str) -> (EcdsaKeyPair, String) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let point = pair.public_key().as_ref();
        let jwk = format!(
            r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","x":"{}","y":"{}"}}"#,
            b64(&point[1..33]),
            b64(&point[33..65])
        );
        (pair, jwk)
    }

    #[test]
    fn a_rotated_jwks_accepts_the_new_key_and_drops_the_old() {
        let url = "https://keys.example/es";
        let claims = serde_json::json!({ "sub": "user-7", "iss": "https://issuer.example", "aud": ["x", "shop"], "exp": 4_102_444_800u64 });
        let (old, old_jwk) = p256("k1");
        let (new, new_jwk) = p256("k2");
        store_jwks(
            url,
            parse_jwks(format!(r#"{{"keys":[{old_jwk}]}}"#).as_bytes()),
        );
        let old_token = es256(&old, "k1", &claims);
        let new_token = es256(&new, "k2", &claims);
        assert_eq!(
            verify(&old_token, &expect(Some(url), None), 1_763_000_000).unwrap(),
            "user-7"
        );
        assert!(verify(&new_token, &expect(Some(url), None), 1_763_000_000).is_err());
        store_jwks(
            url,
            parse_jwks(format!(r#"{{"keys":[{new_jwk}]}}"#).as_bytes()),
        );
        assert!(verify(&new_token, &expect(Some(url), None), 1_763_000_000).is_ok());
        assert!(verify(&old_token, &expect(Some(url), None), 1_763_000_000).is_err());
    }

    #[test]
    fn a_token_without_a_kid_is_checked_against_every_key_that_fits() {
        let url = "https://keys.example/no-kid";
        let claims = serde_json::json!({ "sub": "u", "iss": "https://issuer.example", "aud": "shop", "exp": 4_102_444_800u64 });
        let ((_, first), (second, second_jwk), (stranger, _)) = (p256("a"), p256("b"), p256("c"));
        let rsa = format!(r#"{{"kty":"RSA","kid":"r1","n":"{RS256_N}","e":"AQAB"}}"#);
        let set = format!(r#"{{"keys":[{rsa},{first},{second_jwk}]}}"#);
        store_jwks(url, parse_jwks(set.as_bytes()));
        let check = |pair| {
            verify(
                &es256(pair, None, &claims),
                &expect(Some(url), None),
                1_763_000_000,
            )
        };
        assert_eq!(check(&second), Ok("u".to_string()));
        assert_eq!(check(&stranger), Err("bad signature".to_string()));
    }

    #[test]
    fn dates_with_a_fraction_hold_and_other_values_are_refused() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"an-hs256-secret-of-thirty-two-bytes!");
        let check = |dates: &str| {
            let payload =
                format!(r#"{{"sub":"k","iss":"https://issuer.example","aud":"shop",{dates}}}"#);
            let signed = format!("{}.{}", b64(br#"{"alg":"HS256"}"#), b64(payload.as_bytes()));
            let tag = hmac::sign(&key, signed.as_bytes());
            let lenient = Expect {
                require_exp: false,
                ..expect(None, Some(&key))
            };
            verify(&format!("{signed}.{}", b64(tag.as_ref())), &lenient, 1_000).err()
        };
        assert_eq!(check(r#""exp":10.5"#).as_deref(), Some("expired"));
        assert_eq!(
            check(r#""nbf":9999999999.5"#).as_deref(),
            Some("not yet valid")
        );
        assert_eq!(check(r#""exp":"never""#).as_deref(), Some("bad exp"));
        assert_eq!(check(r#""nbf":true"#).as_deref(), Some("bad nbf"));
        assert_eq!(check(r#""exp":2000.25,"nbf":999.75"#), None);
        assert_eq!(check(r#""exp":null"#), None);
    }

    #[test]
    fn hs256_needs_its_secret_and_no_other_algorithm_slips_through() {
        let secret = "an-hs256-secret-of-thirty-two-bytes!";
        let header = b64(br#"{"alg":"HS256"}"#);
        let payload = b64(br#"{"sub":"k","iss":"https://issuer.example","aud":"shop"}"#);
        let signed = format!("{header}.{payload}");
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
            signed.as_bytes(),
        );
        let token = format!("{signed}.{}", b64(tag.as_ref()));
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let other = hmac::Key::new(hmac::HMAC_SHA256, b"another-secret-of-thirty-two-bytes");
        assert_eq!(
            verify(&token, &expect(None, Some(&key)), 1).unwrap_err(),
            "no expiry"
        );
        let lenient = Expect {
            require_exp: false,
            ..expect(None, Some(&key))
        };
        assert_eq!(verify(&token, &lenient, 1).unwrap(), "k");
        assert!(verify(&token, &expect(None, Some(&other)), 1).is_err());
        assert!(
            verify(&token, &expect(Some("https://k"), None), 1).is_err(),
            "HS256 without a secret"
        );
        let none = format!("{}.{payload}.", b64(br#"{"alg":"none"}"#));
        assert!(verify(&none, &lenient, 1).is_err());
    }
}
