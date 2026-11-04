use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use qrcodegen::{QrCode, QrCodeEcc};
use ring::digest::{SHA256, digest};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::fmt::Write as _;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const SECRET_BYTES: usize = 20;
const MIN_SECRET_BYTES: usize = 10;
const STEP_SECS: u64 = 30;
const DIGITS: u32 = 6;
/// Accepts the neighbouring steps too, for clocks a little apart.
const DRIFT_STEPS: u64 = 1;
pub(crate) const RECOVERY_CODES: usize = 10;
/// No `0`, `o`, `1`, `l` or `i`, which are easy to misread off paper.
const RECOVERY_ALPHABET: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyz";
const RECOVERY_CHARS: usize = 10;
pub(crate) const ISSUER: &str = "DitchDDoS";

fn encode_base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Ignores case, spaces and padding, as authenticator apps show secrets in groups.
pub(crate) fn decode_secret(secret: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(secret.len() * 5 / 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for ch in secret.bytes().filter(|b| !matches!(b, b' ' | b'=' | b'-')) {
        let value = BASE32
            .iter()
            .position(|known| *known == ch.to_ascii_uppercase())?;
        buffer = (buffer << 5) | u32::try_from(value).ok()?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xFF).ok()?);
        }
    }
    (out.len() >= MIN_SECRET_BYTES).then_some(out)
}

pub(crate) fn new_secret() -> Option<String> {
    let mut bytes = [0u8; SECRET_BYTES];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(encode_base32(&bytes))
}

fn code_at(secret: &[u8], step: u64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let mac = tag.as_ref();
    let offset = usize::from(mac[mac.len() - 1] & 0x0F);
    let truncated = u32::from_be_bytes([
        mac[offset] & 0x7F,
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]);
    truncated % 10u32.pow(DIGITS)
}

/// The step the code belongs to. A step at or before `last_used` is refused, so a code read over
/// someone's shoulder cannot be replayed.
pub(crate) fn verify(
    secret: &str,
    code: &str,
    now_secs: u64,
    last_used: Option<u64>,
) -> Option<u64> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let presented: u32 = code.parse().ok()?;
    let secret = decode_secret(secret)?;
    let now = now_secs / STEP_SECS;
    (now.saturating_sub(DRIFT_STEPS)..=now + DRIFT_STEPS)
        .filter(|step| last_used.is_none_or(|last| *step > last))
        .find(|step| {
            let expected = format!("{:06}", code_at(&secret, *step));
            crate::cluster::key_matches(&expected, format!("{presented:06}").as_bytes())
        })
}

pub(crate) fn otpauth_uri(account: &str, secret: &str) -> String {
    let label = utf8_percent_encode(&format!("{ISSUER}:{account}"), NON_ALPHANUMERIC).to_string();
    format!(
        "otpauth://totp/{label}?secret={secret}&issuer={ISSUER}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}"
    )
}

/// A path over a `size` by `size` grid with a four-module quiet zone, for an SVG `viewBox`.
pub(crate) fn qr_path(text: &str) -> Option<(i32, String)> {
    let code = QrCode::encode_text(text, QrCodeEcc::Medium).ok()?;
    let border = 4;
    let mut path = String::new();
    for y in 0..code.size() {
        for x in 0..code.size() {
            if code.get_module(x, y) {
                let _ = write!(path, "M{} {}h1v1h-1z", x + border, y + border);
            }
        }
    }
    Some((code.size() + 2 * border, path))
}

pub(crate) fn recovery_codes() -> Option<Vec<String>> {
    let random = SystemRandom::new();
    let limit = 256 - 256 % RECOVERY_ALPHABET.len();
    (0..RECOVERY_CODES)
        .map(|_| {
            let mut code = String::with_capacity(RECOVERY_CHARS + 1);
            while code.len() < RECOVERY_CHARS + 1 {
                let mut byte = [0u8; 1];
                random.fill(&mut byte).ok()?;
                if usize::from(byte[0]) >= limit {
                    continue;
                }
                if code.len() == RECOVERY_CHARS / 2 {
                    code.push('-');
                }
                code.push(char::from(
                    RECOVERY_ALPHABET[usize::from(byte[0]) % RECOVERY_ALPHABET.len()],
                ));
            }
            Some(code)
        })
        .collect()
}

/// A plain SHA-256 is enough: each code holds about 50 random bits and is used once.
pub(crate) fn recovery_digest(code: &str) -> String {
    let normalized: String = code
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    let hash = digest(&SHA256, normalized.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in hash.as_ref() {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

pub(crate) fn is_recovery_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238, appendix B, with the SHA-1 seed and six digits.
    #[test]
    fn codes_match_the_rfc_test_vectors() {
        let secret = encode_base32(b"12345678901234567890");
        for (time, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_234_567_890, "005924"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(
                verify(&secret, code, time, None),
                Some(time / STEP_SECS),
                "{time}"
            );
        }
    }

    #[test]
    fn neighbouring_steps_pass_and_replays_do_not() {
        let secret = encode_base32(b"12345678901234567890");

        let step = verify(&secret, "287082", 59 + 30, None).expect("one step late");
        assert_eq!(verify(&secret, "287082", 59 + 30, Some(step)), None);
        assert_eq!(verify(&secret, "287082", 59 + 90, None), None);
        assert_eq!(verify(&secret, "28708", 59, None), None);
        assert_eq!(verify(&secret, "28708a", 59, None), None);
    }

    #[test]
    fn secrets_round_trip_through_base32() {
        let secret = new_secret().expect("secret");
        assert_eq!(secret.len(), 32);
        assert_eq!(decode_secret(&secret).expect("decode").len(), SECRET_BYTES);
        assert_eq!(
            decode_secret(&secret.to_lowercase()),
            decode_secret(&secret)
        );
        assert_eq!(encode_base32(b"foobar"), "MZXW6YTBOI");
        assert!(decode_secret("MZXW6").is_none());
        assert!(decode_secret("not base32!").is_none());
    }

    #[test]
    fn the_uri_names_the_issuer_and_the_account() {
        let uri = otpauth_uri("ops admin", "ABC");
        assert!(
            uri.starts_with("otpauth://totp/DitchDDoS%3Aops%20admin?secret=ABC&issuer=DitchDDoS")
        );
    }

    #[test]
    fn recovery_codes_are_distinct_and_match_however_they_are_typed() {
        let codes = recovery_codes().expect("codes");
        assert_eq!(codes.len(), RECOVERY_CODES);
        assert!(
            codes
                .iter()
                .all(|code| code.len() == 11 && code.as_bytes()[5] == b'-')
        );
        let first = &codes[0];
        assert_eq!(
            recovery_digest(first),
            recovery_digest(&first.replace('-', " ").to_uppercase())
        );
        assert!(is_recovery_digest(&recovery_digest(first)));
        let mut unique = codes.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), RECOVERY_CODES);
    }

    #[test]
    fn the_qr_code_fits_an_otpauth_uri() {
        let (size, path) =
            qr_path(&otpauth_uri("admin", &new_secret().expect("secret"))).expect("qr");
        assert!(size > 21 + 8);
        assert!(
            path.starts_with("M4 4h1v1h-1z"),
            "the finder pattern's corner"
        );
    }
}
