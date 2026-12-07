use std::borrow::Cow;

/// Bounded because a path of nested `%25` would otherwise cost quadratic time to decode. Anything
/// encoded deeper is reported as over-encoded, since no legitimate URL is.
pub(crate) const MAX_DECODE_PASSES: usize = 3;

/// `Strict` is what a standards-following backend decodes. `Lenient` also takes what sloppy
/// decoders accept: `%qf` read with letters past `f` as digits, and overlong lead bytes followed by
/// any byte. It is only used to look for attacks, never to route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Leniency {
    Strict,
    Lenient,
}

pub(crate) fn fully_decoded(raw: &[u8], leniency: Leniency) -> Cow<'_, [u8]> {
    Decoded::new(raw, leniency).bytes
}

pub(crate) struct Decoded<'a> {
    pub(crate) bytes: Cow<'a, [u8]>,
    /// A well-formed overlong sequence was collapsed, which no honest client sends.
    pub(crate) overlong: bool,
    /// Something only decoded through a lenient rule.
    pub(crate) sloppy: bool,
    pub(crate) passes: usize,
}

impl<'a> Decoded<'a> {
    pub(crate) fn new(raw: &'a [u8], leniency: Leniency) -> Self {
        let mut decoded = Self {
            bytes: Cow::Borrowed(raw),
            overlong: false,
            sloppy: false,
            passes: 0,
        };
        while decoded.passes < MAX_DECODE_PASSES {
            match percent_decode_pass(&decoded.bytes, leniency, &mut decoded.sloppy) {
                Some(next) => decoded.bytes = Cow::Owned(decoded.collapse(&next, leniency)),
                None => break,
            }
            decoded.passes += 1;
        }
        if decoded.passes == 0 && !raw.is_ascii() {
            decoded.bytes = Cow::Owned(decoded.collapse(raw, leniency));
        }
        decoded
    }

    fn collapse(&mut self, bytes: &[u8], leniency: Leniency) -> Vec<u8> {
        let mut lookalikes = Lookalikes::default();
        let collapsed = collapse_lookalikes(bytes, leniency, &mut lookalikes);
        self.overlong |= lookalikes.overlong;
        self.sloppy |= lookalikes.sloppy;
        collapsed
    }
}

pub(crate) fn percent_decoded_once(raw: &[u8], leniency: Leniency) -> Option<Vec<u8>> {
    percent_decode_pass(raw, leniency, &mut false)
}

/// Returns `None` when there is nothing to decode. Invalid escapes stay as they are. `%uXXXX` is
/// IIS's escape for a UTF-16 unit; it is decoded to UTF-8, and lone surrogates are left encoded.
fn percent_decode_pass(raw: &[u8], leniency: Leniency, sloppy: &mut bool) -> Option<Vec<u8>> {
    if !raw.contains(&b'%') {
        return None;
    }
    let mut decoded = Vec::with_capacity(raw.len());
    let mut changed = false;
    let mut index = 0;
    while index < raw.len() {
        if raw[index] == b'%' {
            if let Some(character) = unicode_escape(&raw[index + 1..]) {
                let mut buffer = [0; 4];
                decoded.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                changed = true;
                index += 6;
                continue;
            }
            if let (Some(&high), Some(&low)) = (raw.get(index + 1), raw.get(index + 2))
                && let Some((byte, strict)) = hex_pair(high, low, leniency)
            {
                *sloppy |= !strict;
                decoded.push(byte);
                changed = true;
                index += 3;
                continue;
            }
        }
        decoded.push(raw[index]);
        index += 1;
    }
    changed.then_some(decoded)
}

fn unicode_escape(rest: &[u8]) -> Option<char> {
    let (b'u' | b'U', digits) = rest.split_first()? else {
        return None;
    };
    let digits = digits.get(..4)?;
    let mut value = 0u32;
    for &digit in digits {
        value = (value << 4) | char::from(digit).to_digit(16)?;
    }
    char::from_u32(value)
}

/// Also reports whether the pair was valid hex.
fn hex_pair(high: u8, low: u8, leniency: Leniency) -> Option<(u8, bool)> {
    let strict = |byte: u8| char::from(byte).to_digit(16);
    if let (Some(high), Some(low)) = (strict(high), strict(low)) {
        return Some((((high << 4) | low) as u8, true));
    }
    if leniency == Leniency::Strict {
        return None;
    }
    // Decoders that subtract `'a' - 10` without a range check read `%qf` as 0xaf.
    let sloppy = |byte: u8| match byte.to_ascii_lowercase() {
        digit @ b'0'..=b'9' => Some(u32::from(digit - b'0')),
        letter @ b'a'..=b'z' => Some(u32::from(letter - b'a') + 10),
        _ => None,
    };
    Some((((sloppy(high)? << 4) + sloppy(low)?) as u8, false))
}

#[derive(Default)]
pub(crate) struct Lookalikes {
    pub(crate) overlong: bool,
    pub(crate) sloppy: bool,
}

/// Collapses overlong UTF-8 forms of ASCII, such as `%c0%ae` for `.`, which are invalid but some
/// decoders accept, and maps the full-width and division-slash look-alikes of `.`, `/` and `\`,
/// which Windows' best-fit conversion turns into the ASCII character. The overlong lead bytes start
/// no valid sequence, so real text is left unchanged.
pub(crate) fn collapse_lookalikes(
    bytes: &[u8],
    leniency: Leniency,
    found: &mut Lookalikes,
) -> Vec<u8> {
    let continuation = |index: usize| {
        bytes
            .get(index)
            .filter(|&&byte| byte & 0xc0 == 0x80)
            .map(|&byte| byte & 0x3f)
    };
    let zeros =
        |from: usize, count: usize| (from..from + count).all(|i| continuation(i) == Some(0));

    let mut collapsed = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let lead = bytes[index];
        let (byte, width) = match (lead, continuation(index + 1), continuation(index + 2)) {
            (0xc0 | 0xc1, Some(low), _) => (((lead & 0x01) << 6) | low, 2),
            // Decoders that skip the lead byte read `%c0%5c` as `\`; those that mask the second
            // byte read `%c1%1c` as `\` and `%c0%6e` as `.`.
            (0xc0 | 0xc1, None, _) if leniency == Leniency::Lenient && index + 1 < bytes.len() => {
                match bytes[index + 1] {
                    next @ (b'.' | b'/' | b'\\') => (next, 2),
                    next => (((lead & 0x01) << 6) | (next & 0x3f), 2),
                }
            }
            (0xe0, Some(high @ 0..=1), Some(low)) => ((high << 6) | low, 3),
            (0xef, Some(0x3c), Some(0x0e)) => (b'.', 3),
            (0xef, Some(0x3c), Some(0x0f)) => (b'/', 3),
            (0xef, Some(0x3c), Some(0x3c)) => (b'\\', 3),
            (0xe2, Some(0x08), Some(0x15)) => (b'/', 3),
            (0xe2, Some(0x08), Some(0x16)) => (b'\\', 3),
            (0xf0, Some(0), Some(0)) => match continuation(index + 3) {
                Some(low) => (low, 4),
                None => (lead, 1),
            },
            (0xf8, ..) if zeros(index + 1, 3) => match continuation(index + 4) {
                Some(low) => (low, 5),
                None => (lead, 1),
            },
            (0xfc, ..) if zeros(index + 1, 4) => match continuation(index + 5) {
                Some(low) => (low, 6),
                None => (lead, 1),
            },
            (byte, ..) => (byte, 1),
        };
        if width > 1 && !matches!(lead, 0xef | 0xe2) {
            if (index + 1..index + width).all(|i| bytes[i] & 0xc0 == 0x80) {
                found.overlong = true;
            } else {
                found.sloppy = true;
            }
        }
        collapsed.push(byte);
        index += width;
    }
    collapsed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lenient(raw: &str) -> Vec<u8> {
        fully_decoded(raw.as_bytes(), Leniency::Lenient).into_owned()
    }

    fn strict(raw: &str) -> Vec<u8> {
        fully_decoded(raw.as_bytes(), Leniency::Strict).into_owned()
    }

    #[test]
    fn a_pass_decodes_only_valid_escapes() {
        let plain = ["", "v=1", "page=2&sort=asc", "/static/app.js", "żółć"];
        let invalid = ["%", "a%zz", "%u12", "%ud800"];
        for (leniency, raw) in [Leniency::Strict, Leniency::Lenient]
            .into_iter()
            .flat_map(|leniency| plain.map(|raw| (leniency, raw)))
            .chain(invalid.map(|raw| (Leniency::Strict, raw)))
        {
            let mut sloppy = false;
            assert_eq!(
                percent_decode_pass(raw.as_bytes(), leniency, &mut sloppy),
                None,
                "{raw}"
            );
            assert!(!sloppy, "{raw}");
        }
        assert_eq!(
            percent_decoded_once(b"a%2fb", Leniency::Strict),
            Some(b"a/b".to_vec())
        );
        assert_eq!(
            percent_decoded_once(b"x%u002Fy%", Leniency::Strict),
            Some(b"x/y%".to_vec())
        );
    }

    #[test]
    fn valid_utf8_is_left_alone() {
        let collapse = |bytes: &[u8], leniency| {
            let mut found = Lookalikes::default();
            let collapsed = collapse_lookalikes(bytes, leniency, &mut found);
            (collapsed, found.overlong)
        };
        for text in [
            "/żółć",
            "/日本語",
            "/हिन्दी",
            "/ไทย",
            "/🙂",
            "/\u{e000}",
            "/ｆｕｌｌ",
        ] {
            for leniency in [Leniency::Strict, Leniency::Lenient] {
                assert_eq!(
                    collapse(text.as_bytes(), leniency),
                    (text.as_bytes().to_vec(), false)
                );
            }
        }
        assert_eq!(collapse(&[0xc0], Leniency::Strict).0, [0xc0]);
        assert_eq!(collapse(&[0xc0, 0x41], Leniency::Strict).0, [0xc0, 0x41]);
        assert_eq!(collapse(&[0xe0, 0x80], Leniency::Strict).0, [0xe0, 0x80]);
        assert_eq!(
            collapse(&[0xc0, 0xae, 0xc1, 0x9c], Leniency::Strict),
            (b".\\".to_vec(), true)
        );
        assert_eq!(
            collapse(&[0xc0, 0x2f], Leniency::Lenient),
            (b"/".to_vec(), false)
        );
    }

    #[test]
    fn iis_unicode_escapes_and_lookalikes_decode_to_ascii() {
        assert_eq!(strict("%u002e%u002E%u2215"), b"../");
        assert_eq!(strict("%uff0e%uff0e%u2216"), b"..\\");
        assert_eq!(strict("%EF%BC%8E%EF%BC%8E%EF%BC%8F"), b"../");
        assert_eq!(strict("%ef%bc%bc"), b"\\");
        assert_eq!(strict("%u0061dmin"), b"admin");
        assert_eq!(strict("%ud800"), b"%ud800");
        assert_eq!(strict("%u12"), b"%u12");
    }

    #[test]
    fn longer_overlong_forms_collapse() {
        assert_eq!(strict("%f0%80%80%ae"), b".");
        assert_eq!(strict("%f8%80%80%80%af"), b"/");
        assert_eq!(strict("%fc%80%80%80%80%ae"), b".");
        assert_eq!(strict("%f0%9f%99%82"), "🙂".as_bytes());
    }

    #[test]
    fn sloppy_escapes_decode_only_when_lenient() {
        assert_eq!(lenient("%c0%qf"), b"/");
        assert_eq!(lenient("%bg%qf"), b"/");
        assert_eq!(lenient("%c1%pc"), b"\\");
        assert_eq!(lenient("%c0%2f"), b"/");
        assert_eq!(strict("%c0%qf"), b"\xc0%qf");
        assert_eq!(strict("%zz"), b"%zz");
    }
}
