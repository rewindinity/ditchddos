//! JSON read as leniently as any backend might read it: a document that is cut off, repeats a
//! name, nests too deep or breaks a rule of the grammar still gives up every text it holds.

use std::borrow::Cow;

/// Longer paths are cut, so a long name repeated by every element of a list costs little.
const MAX_PATH_BYTES: usize = 1024;
/// Deeper containers share the path of this one.
const MAX_TRACKED_DEPTH: usize = 256;

pub(super) enum Token<'a> {
    /// The name of a member of the object at the path.
    Name(Cow<'a, [u8]>),
    Text(Cow<'a, [u8]>),
    /// A number, `true`, `false` or `null`.
    Bare(&'a [u8]),
}

/// Calls `visit` with each name and value and the path it is at, where members are joined with `.`
/// and the elements of an array stay at the path of the array. `whole` tells that `body` is not
/// the start of a longer one. Returns whether it looks like JSON: only strings, numbers, literals
/// and punctuation, with every string closed.
pub(super) fn scan<'a>(
    body: &'a [u8],
    whole: bool,
    visit: &mut impl FnMut(&str, Token<'a>),
) -> bool {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let mut well_formed = true;
    let mut path = String::new();
    // The length of the path of each open container.
    let mut open: Vec<usize> = Vec::new();
    let mut untracked = 0_usize;
    let mut at = 0;
    while at < body.len() {
        let byte = body[at];
        match byte {
            b'{' | b'[' => {
                if open.len() < MAX_TRACKED_DEPTH {
                    open.push(path.len());
                } else {
                    untracked += 1;
                }
                at += 1;
            }
            b'}' | b']' => {
                if untracked > 0 {
                    untracked -= 1;
                } else {
                    // A member that ends here was the last of its container.
                    path.truncate(open.pop().unwrap_or(0));
                }
                at += 1;
            }
            b'"' => {
                let (text, end) = string(body, at + 1);
                well_formed &= end.is_some() || !whole;
                at = end.unwrap_or(body.len());
                let next = body[at..].iter().find(|byte| !byte.is_ascii_whitespace());
                if next == Some(&b':') {
                    path.truncate(open.last().copied().unwrap_or(0));
                    let name = String::from_utf8_lossy(&text).into_owned();
                    visit(&path, Token::Name(text));
                    if path.len() < MAX_PATH_BYTES {
                        if !path.is_empty() {
                            path.push('.');
                        }
                        path.push_str(&name[..name.floor_char_boundary(MAX_PATH_BYTES)]);
                    }
                } else {
                    visit(&path, Token::Text(text));
                }
            }
            b',' | b':' => at += 1,
            _ if byte.is_ascii_whitespace() => at += 1,
            _ if is_bare(byte) => {
                let length = body[at..].iter().take_while(|byte| is_bare(**byte)).count();
                visit(&path, Token::Bare(&body[at..at + length]));
                at += length;
            }
            _ => {
                well_formed = false;
                at += 1;
            }
        }
    }
    well_formed
}

const fn is_bare(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

/// The string whose content starts at `start`, and where the text after its closing quote starts.
fn string(body: &[u8], start: usize) -> (Cow<'_, [u8]>, Option<usize>) {
    let rest = &body[start..];
    let mut length = 0;
    let mut escaped = false;
    let closed = loop {
        match memchr::memchr2(b'"', b'\\', &rest[length..]) {
            None => break false,
            Some(found) => {
                length += found;
                if rest[length] == b'"' {
                    break true;
                }
                escaped = true;
                length += 2;
                if length > rest.len() {
                    break false;
                }
            }
        }
    };
    let raw = if closed { &rest[..length] } else { rest };
    let text = if escaped {
        Cow::Owned(unescaped(raw))
    } else {
        Cow::Borrowed(raw)
    };
    (text, closed.then_some(start + length + 1))
}

fn unescaped(raw: &[u8]) -> Vec<u8> {
    let unit = |at: usize| {
        let digits = std::str::from_utf8(raw.get(at..at + 4)?).ok()?;
        u16::from_str_radix(digits, 16).ok()
    };
    let mut out = Vec::with_capacity(raw.len());
    let mut at = 0;
    while at < raw.len() {
        if raw[at] != b'\\' {
            out.push(raw[at]);
            at += 1;
            continue;
        }
        let Some(&kind) = raw.get(at + 1) else { break };
        at += 2;
        match kind {
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'u' => {
                let Some(first) = unit(at) else {
                    out.push(b'u');
                    continue;
                };
                at += 4;
                let mut units = vec![first];
                if (0xd800..0xdc00).contains(&first)
                    && raw[at..].starts_with(b"\\u")
                    && let Some(second) = unit(at + 2)
                    && (0xdc00..0xe000).contains(&second)
                {
                    units.push(second);
                    at += 6;
                }
                out.extend_from_slice(String::from_utf16_lossy(&units).as_bytes());
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(body: &str, whole: bool) -> (bool, Vec<String>) {
        let mut seen = Vec::new();
        let ok = scan(body.as_bytes(), whole, &mut |path, token| {
            let (kind, text) = match token {
                Token::Name(name) => ("name", name),
                Token::Text(text) => ("text", text),
                Token::Bare(text) => ("bare", Cow::Borrowed(text)),
            };
            seen.push(format!("{path}|{kind}|{}", String::from_utf8_lossy(&text)));
        });
        (ok, seen)
    }

    #[test]
    fn members_and_elements_are_read_at_their_path() {
        let (ok, seen) = read(
            r#"{"a":{"b":"x\u0041\n","c":[1,"y",{"d":true}]},"e":"\ud83d\ude00\ud83d"}"#,
            true,
        );
        assert!(ok);
        assert_eq!(
            seen,
            [
                "|name|a",
                "a|name|b",
                "a.b|text|xA\n",
                "a|name|c",
                "a.c|bare|1",
                "a.c|text|y",
                "a.c|name|d",
                "a.c.d|bare|true",
                "|name|e",
                "e|text|\u{1f600}\u{fffd}",
            ]
        );
    }

    #[test]
    fn what_a_strict_parser_refuses_is_still_read() {
        for body in [
            r#"{"q":"x","n":1e999}"#,
            r#"{"p":"\ud800","q":"x"}"#,
            "{\"q\":\"x\",\"p\":\"a\nb\"}",
            r#"{"q":"x"}{"q":"y"}"#,
        ] {
            let (ok, seen) = read(body, true);
            assert!(ok, "{body}");
            assert!(seen.contains(&"q|text|x".to_string()), "{body}");
        }
        let deep = format!(r#"{}"x"{}"#, r#"{"a":"#.repeat(5_000), "}".repeat(5_000));
        assert!(read(&deep, true).1.last().unwrap().ends_with("|text|x"));
        for body in ["{'q':'x'}", r#"{"q":"x"#, "q=x", "{} // \"", "<a/>"] {
            assert!(!read(body, true).0, "{body}");
        }
        let (ok, seen) = read(r#"{"q":"x"#, false);
        assert!(ok, "the rest was cut off");
        assert_eq!(seen, ["|name|q", "q|text|x"]);
        for body in ["\"", "\"\\", "\"\\u12", "}}]", ""] {
            read(body, false);
        }
    }
}
