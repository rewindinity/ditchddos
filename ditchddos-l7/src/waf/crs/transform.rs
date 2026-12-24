//! ModSecurity transformations, on bytes.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unsupported;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Transform {
    Lowercase,
    UrlDecode,
    UrlDecodeUni,
    HtmlEntityDecode,
    CompressWhitespace,
    RemoveWhitespace,
    RemoveNulls,
    ReplaceComments,
    NormalizePath,
    CmdLine,
    Trim,
}

impl Transform {
    /// `Ok(None)` for `none` and for transformations that change nothing on UTF-8 input;
    /// `Err` for one this subset does not have.
    pub fn parse(name: &str) -> Result<Option<Self>, Unsupported> {
        Ok(Some(match name {
            "lowercase" => Self::Lowercase,
            "urlDecode" => Self::UrlDecode,
            "urlDecodeUni" => Self::UrlDecodeUni,
            "htmlEntityDecode" => Self::HtmlEntityDecode,
            "compressWhitespace" => Self::CompressWhitespace,
            "removeWhitespace" => Self::RemoveWhitespace,
            "removeNulls" => Self::RemoveNulls,
            "replaceComments" => Self::ReplaceComments,
            "normalizePath" | "normalisePath" => Self::NormalizePath,
            "cmdLine" => Self::CmdLine,
            "trim" => Self::Trim,
            // Values are already UTF-8 here, which is what this would produce for a regex.
            "none" | "utf8toUnicode" => return Ok(None),
            _ => return Err(Unsupported),
        }))
    }

    #[must_use]
    pub fn apply(self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Lowercase => input.to_ascii_lowercase(),
            Self::UrlDecode => url_decode(input, false),
            Self::UrlDecodeUni => url_decode(input, true),
            Self::HtmlEntityDecode => html_entity_decode(input),
            Self::CompressWhitespace => compress_whitespace(input),
            Self::RemoveWhitespace => input.iter().copied().filter(|b| !is_space(*b)).collect(),
            Self::RemoveNulls => input.iter().copied().filter(|b| *b != 0).collect(),
            Self::ReplaceComments => replace_comments(input),
            Self::NormalizePath => normalize_path(input),
            Self::CmdLine => cmd_line(input),
            Self::Trim => input.trim_ascii().to_vec(),
        }
    }
}

impl Transform {
    /// Whether `apply` could change `input`; most values need few of a chain's steps.
    fn changes(self, input: &[u8]) -> bool {
        match self {
            Self::Lowercase => input.iter().any(u8::is_ascii_uppercase),
            Self::UrlDecode | Self::UrlDecodeUni => input.iter().any(|b| matches!(b, b'%' | b'+')),
            Self::HtmlEntityDecode => input.contains(&b'&'),
            Self::CompressWhitespace => {
                input.windows(2).any(|pair| {
                    (is_space(pair[0]) || pair[0] == 0xa0) && (is_space(pair[1]) || pair[1] == 0xa0)
                }) || input
                    .iter()
                    .any(|b| is_space(*b) && *b != b' ' || *b == 0xa0)
            }
            Self::RemoveWhitespace => input.iter().any(|b| is_space(*b)),
            Self::RemoveNulls => input.contains(&0),
            Self::ReplaceComments => input.windows(2).any(|pair| pair == b"/*"),
            Self::NormalizePath => input.contains(&b'/'),
            Self::CmdLine => true,
            Self::Trim => {
                input.first().is_some_and(|b| is_space(*b))
                    || input.last().is_some_and(|b| is_space(*b))
            }
        }
    }
}

#[must_use]
pub fn apply_all<'a>(chain: &[Transform], input: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
    let mut value = std::borrow::Cow::Borrowed(input);
    for transform in chain {
        if transform.changes(&value) {
            value = std::borrow::Cow::Owned(transform.apply(&value));
        }
    }
    value
}

const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn hex(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

fn url_decode(input: &[u8], unicode: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        match input[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if unicode
                && matches!(input.get(index + 1), Some(b'u' | b'U'))
                && input.len() >= index + 6 =>
            {
                let digits = &input[index + 2..index + 6];
                match digits
                    .iter()
                    .try_fold(0u32, |acc, b| Some(acc * 16 + u32::from(hex(*b)?)))
                {
                    Some(code) => {
                        let ch = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        index += 6;
                    }
                    None => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            b'%' => match (
                input.get(index + 1).and_then(|b| hex(*b)),
                input.get(index + 2).and_then(|b| hex(*b)),
            ) {
                (Some(high), Some(low)) => {
                    out.push(high * 16 + low);
                    index += 3;
                }
                _ => {
                    out.push(b'%');
                    index += 1;
                }
            },
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    out
}

fn html_entity_decode(input: &[u8]) -> Vec<u8> {
    const NAMED: [(&[u8], u8); 6] = [
        (b"lt", b'<'),
        (b"gt", b'>'),
        (b"amp", b'&'),
        (b"quot", b'"'),
        (b"apos", b'\''),
        (b"nbsp", b' '),
    ];
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index] != b'&' {
            out.push(input[index]);
            index += 1;
            continue;
        }
        let rest = &input[index + 1..];
        if let Some(digits) = rest.strip_prefix(b"#") {
            let (radix, digits, skip) = match digits.first() {
                Some(b'x' | b'X') => (16, &digits[1..], 2),
                _ => (10, digits, 1),
            };
            let len = digits
                .iter()
                .take(8)
                .take_while(|b| char::from(**b).is_digit(radix))
                .count();
            if len > 0 {
                let text = std::str::from_utf8(&digits[..len]).unwrap_or("0");
                let code = u32::from_str_radix(text, radix).unwrap_or(0xfffd);
                let ch = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                index += 1 + skip + len;
                if input.get(index) == Some(&b';') {
                    index += 1;
                }
                continue;
            }
        }
        if let Some((name, byte)) = NAMED.iter().find(|(name, _)| {
            rest.len() >= name.len() && rest[..name.len()].eq_ignore_ascii_case(name)
        }) {
            out.push(*byte);
            index += 1 + name.len();
            if input.get(index) == Some(&b';') {
                index += 1;
            }
            continue;
        }
        out.push(b'&');
        index += 1;
    }
    out
}

fn compress_whitespace(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut last_space = false;
    for &byte in input {
        let space = is_space(byte) || byte == 0xa0;
        if space {
            if !last_space {
                out.push(b' ');
            }
        } else {
            out.push(byte);
        }
        last_space = space;
    }
    out
}

/// The value without its comments and, on a line of its own, with only their marks taken out: a
/// comment hides nothing inside a string of the backend's language, and one never closed would
/// take the rest of the value with it.
fn replace_comments(input: &[u8]) -> Vec<u8> {
    let mut out = without_comments(input);
    if let Some(uncommented) = crate::waf::inject::uncommented(input) {
        out.push(b'\n');
        out.extend_from_slice(&uncommented);
    }
    out
}

fn without_comments(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index..].starts_with(b"/*") {
            out.push(b' ');
            match input[index + 2..].windows(2).position(|pair| pair == b"*/") {
                Some(end) => index += 2 + end + 2,
                None => break,
            }
        } else {
            out.push(input[index]);
            index += 1;
        }
    }
    out
}

fn normalize_path(input: &[u8]) -> Vec<u8> {
    let absolute = input.first() == Some(&b'/');
    let trailing = input.last() == Some(&b'/');
    let mut parts: Vec<&[u8]> = Vec::new();
    for segment in input.split(|b| *b == b'/') {
        match segment {
            b"" | b"." => {}
            b".." => {
                if parts.last().is_some_and(|last| *last != b"..") {
                    parts.pop();
                } else if !absolute {
                    parts.push(segment);
                }
            }
            _ => parts.push(segment),
        }
    }
    let mut out = Vec::with_capacity(input.len());
    if absolute {
        out.push(b'/');
    }
    out.extend(parts.join(&b'/'));
    if trailing && !out.ends_with(b"/") {
        out.push(b'/');
    }
    out
}

/// As ModSecurity's: drops `\ " ' ^`, turns `,` and `;` into spaces, compresses spaces, drops
/// a space before `/` or `(`, and lowercases.
fn cmd_line(input: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut space = false;
    for &byte in input {
        match byte {
            b'\\' | b'"' | b'\'' | b'^' => {}
            b',' | b';' | b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => {
                if !space {
                    out.push(b' ');
                    space = true;
                }
            }
            b'/' | b'(' => {
                if space {
                    out.pop();
                }
                out.push(byte);
                space = false;
            }
            other => {
                out.push(other.to_ascii_lowercase());
                space = false;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(transform: Transform, input: &str) -> String {
        String::from_utf8_lossy(&transform.apply(input.as_bytes())).into_owned()
    }

    #[test]
    fn transformations_match_modsecurity() {
        assert_eq!(
            run(Transform::UrlDecodeUni, "a%20b+c%u0041%zz"),
            "a b cA%zz"
        );
        assert_eq!(run(Transform::UrlDecode, "%u0041"), "%u0041");
        assert_eq!(
            run(Transform::HtmlEntityDecode, "&lt;script&GT;&#x41;&#66&amp"),
            "<script>AB&"
        );
        assert_eq!(run(Transform::CompressWhitespace, "a \t\n b"), "a b");
        assert_eq!(run(Transform::RemoveNulls, "a\0b"), "ab");
        assert_eq!(
            run(Transform::ReplaceComments, "un/**/ion/* x"),
            "un ion \nun ion x"
        );
        assert_eq!(
            run(Transform::NormalizePath, "/a/./b/../../../etc//passwd"),
            "/etc/passwd"
        );
        assert_eq!(run(Transform::CmdLine, "C^a\"T /E'tc ; ID"), "cat/etc id");
        assert_eq!(run(Transform::Lowercase, "SeLeCt"), "select");
        assert_eq!(Transform::parse("jsDecode"), Err(Unsupported));
        assert_eq!(Transform::parse("none"), Ok(None));
    }
}
