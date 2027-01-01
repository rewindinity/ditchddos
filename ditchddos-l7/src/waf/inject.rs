use super::decode::{Leniency, fully_decoded};
use regex::bytes::{RegexSet, RegexSetBuilder};
use std::borrow::Cow;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InjectionKind {
    Sqli,
    Xss,
}

impl InjectionKind {
    #[must_use]
    pub const fn config_name(self) -> &'static str {
        match self {
            Self::Sqli => "sqli",
            Self::Xss => "xss",
        }
    }
}

/// Each pattern runs on a value that is percent-decoded, lower case, with SQL comments and runs of
/// whitespace turned into one space. Patterns stay specific to code shapes, since a plain word
/// such as `select` or `script` is honest text far more often than an attack.
const SQLI_PATTERNS: &[(&str, &str)] = &[
    (
        "sqli-tautology",
        r#"['"`)]\s*(or|and|xor|\|\||&&)\s*\(?\s*['"`]?[\w.]*['"`]?\s*(=|<>|!=|<=|>=|<|>|\blike\b|\bis\b|\bregexp\b)\s*\(?\s*['"`]?[\w.]*"#,
    ),
    ("sqli-tautology", r"\b(or|and)\s+\(?\d+\s*(=|<>|!=)\s*\d+\b"),
    (
        "sqli-union",
        r"\bunion(\s+(all|distinct))?\s*\(?\s*select\b",
    ),
    (
        "sqli-stacked",
        r";\s*(drop|delete|insert|update|alter|create|truncate|exec|execute|declare|shutdown|grant|revoke)\s+[\w\[(@`]",
    ),
    (
        "sqli-time",
        r"\b(sleep|pg_sleep|benchmark|randomblob)\s*\(\s*\d|\bwaitfor\s+(delay|time)\s+'",
    ),
    ("sqli-comment", r"'\s*\)*\s*(--|#|/\*)|\x22\s*\)*\s*--"),
    (
        "sqli-function",
        r"\b(load_file|extractvalue|updatexml|group_concat|make_set|xp_cmdshell|sp_executesql|dbms_pipe\.receive_message|utl_inaddr|exp\(~)\s*\(|\binto\s+(out|dump)file\b",
    ),
    (
        "sqli-schema",
        r"\b(information_schema|pg_catalog|pg_shadow|sysobjects|syscolumns|sqlite_master|mysql\.user|all_tables|sys\.tables)\b|@@(version|datadir|hostname)\b",
    ),
    (
        "sqli-function",
        r"\b(select|values)\s*\(?\s*(char|chr|concat|ascii|substring|substr|mid|version|database|user|current_user)\s*\(",
    ),
];

const URI_RULE_ID: &str = "xss-uri";
const XSS_PATTERNS: &[(&str, &str)] = &[
    ("xss-script", r"<\s*/?\s*script\b"),
    ("xss-handler", r#"<\s*[a-z!][^>]*[\s/"'`]on[a-z]{3,}\s*="#),
    (
        URI_RULE_ID,
        r#"(^|["'`=(])\s*(javascript|vbscript|livescript)\s*:|data\s*:\s*text/(html|xml)|data\s*:[^,]*;\s*base64.*<"#,
    ),
    (
        "xss-tag",
        r"<\s*(iframe|frame|frameset|object|embed|applet|meta|base|svg|math|isindex|xss|template)\b|<\s*(link|style)\b[^>]*>|<\s*form\b[^>]*\baction\s*=",
    ),
    (
        "xss-dom",
        r"document\s*\.\s*(cookie|domain|write|location)|window\s*\.\s*(location|name|open)\s*[=(]|\b(eval|settimeout|setinterval|execscript)\s*\(|fromcharcode\s*\(|\b(alert|prompt|confirm)\s*(\(|`)",
    ),
    (
        "xss-attribute",
        r"\b(srcdoc|formaction|xlink:href)\s*=|\bexpression\s*\(|-moz-binding\s*:",
    ),
];

struct Matcher {
    set: RegexSet,
    rule_ids: Vec<&'static str>,
}

impl Matcher {
    fn new(patterns: &[(&'static str, &str)]) -> Self {
        Self {
            set: RegexSetBuilder::new(patterns.iter().map(|(_, pattern)| *pattern))
                .unicode(false)
                .size_limit(32 * 1024 * 1024)
                .build()
                .expect("built-in injection patterns are valid"),
            rule_ids: patterns.iter().map(|(id, _)| *id).collect(),
        }
    }

    fn has(&self, text: &[u8], rule_id: &str) -> bool {
        self.set
            .matches(text)
            .iter()
            .any(|index| self.rule_ids[index] == rule_id)
    }

    fn first(&self, text: &[u8]) -> Option<&'static str> {
        self.set
            .matches(text)
            .iter()
            .next()
            .map(|index| self.rule_ids[index])
    }
}

static SQLI: LazyLock<Matcher> = LazyLock::new(|| Matcher::new(SQLI_PATTERNS));
static XSS: LazyLock<Matcher> = LazyLock::new(|| Matcher::new(XSS_PATTERNS));

/// The cheap test that spares nearly every value the regex: names, numbers, slugs and tokens.
fn is_plain(raw: &[u8]) -> bool {
    raw.iter().all(|&byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b',')
    })
}

/// The named entities that stand for what the patterns look for.
const NAMED_ENTITIES: [(&[u8], u8); 6] = [
    (b"&colon;", b':'),
    (b"&lpar;", b'('),
    (b"&rpar;", b')'),
    (b"&grave;", b'`'),
    (b"&Tab;", b'\t'),
    (b"&NewLine;", b'\n'),
];

/// `&#106;` and `&#x6a;`, with or without the `;`, and some named ones, which browsers decode inside
/// attributes.
fn decode_entities(input: &[u8]) -> Option<Vec<u8>> {
    if !input
        .windows(2)
        .any(|pair| matches!(pair, [b'&', b'#' | b'c' | b'l' | b'r' | b'g' | b'T' | b'N']))
    {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        let named = |(name, _): &&(&[u8], u8)| input[index..].starts_with(name);
        if input[index] == b'&'
            && let Some((name, byte)) = NAMED_ENTITIES.iter().find(named)
        {
            out.push(*byte);
            index += name.len();
            continue;
        }
        if input[index] == b'&' && input.get(index + 1) == Some(&b'#') {
            let hex = matches!(input.get(index + 2), Some(b'x' | b'X'));
            let start = index + if hex { 3 } else { 2 };
            let zeros = input[start..].iter().take_while(|&&byte| byte == b'0');
            let start = start + zeros.count();
            let digits = input[start..]
                .iter()
                .take_while(|byte| {
                    if hex {
                        byte.is_ascii_hexdigit()
                    } else {
                        byte.is_ascii_digit()
                    }
                })
                .count()
                .min(8);
            let value = std::str::from_utf8(&input[start..start + digits])
                .ok()
                .and_then(|text| u32::from_str_radix(text, if hex { 16 } else { 10 }).ok())
                .and_then(char::from_u32);
            if let Some(ch) = value {
                let mut buffer = [0; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
                index = start + digits;
                if input.get(index) == Some(&b';') {
                    index += 1;
                }
                continue;
            }
        }
        out.push(input[index]);
        index += 1;
    }
    Some(out)
}

/// Lower case, `/* … */` and control characters as one space, and runs of whitespace (including
/// `+`, which form encoding uses for a space) as one space.
fn normalize(decoded: &[u8]) -> Vec<u8> {
    folded(decoded, true)
}

fn collapse_spaces(decoded: &[u8]) -> Vec<u8> {
    folded(decoded, false)
}

fn folded(decoded: &[u8], drop_comments: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(decoded.len());
    let mut index = 0;
    let mut last_space = false;
    while index < decoded.len() {
        let byte = decoded[index];
        if drop_comments && byte == b'/' && decoded.get(index + 1) == Some(&b'*') {
            let end = memchr::memmem::find(&decoded[index + 2..], b"*/")
                .map_or(decoded.len(), |at| index + 2 + at + 2);
            index = end;
            if !last_space {
                out.push(b' ');
                last_space = true;
            }
            continue;
        }
        let space = byte.is_ascii_whitespace() || byte == b'+' || byte < 0x20 || byte == 0x7f;
        if space {
            if !last_space {
                out.push(b' ');
                last_space = true;
            }
        } else {
            out.push(byte.to_ascii_lowercase());
            last_space = false;
        }
        index += 1;
    }
    out
}

/// The rule a value breaks, if any. `raw` is still percent-encoded, as it came off the wire.
#[must_use]
pub fn scan(raw: &[u8], kind: InjectionKind) -> Option<&'static str> {
    prepare(raw)?.first(kind)
}

/// A value decoded and normalized once, for scanning it with both kinds.
pub(crate) struct Prepared<'a> {
    decoded: Cow<'a, [u8]>,
    normalized: Vec<u8>,
    /// Only for a value with a comment.
    uncommented: Option<Vec<u8>>,
}

/// The value with only the marks of its comments taken out. A comment hides nothing in HTML or
/// inside an SQL string, and MySQL runs what `/*! … */` holds.
pub(super) fn uncommented(decoded: &[u8]) -> Option<Vec<u8>> {
    memchr::memmem::find(decoded, b"/*")?;
    let mut out = Vec::with_capacity(decoded.len());
    let mut rest = decoded;
    while let Some((&byte, tail)) = rest.split_first() {
        if let Some(inner) = rest.strip_prefix(b"/*") {
            out.push(b' ');
            rest = inner;
            if let Some(version) = inner.strip_prefix(b"!").or_else(|| {
                inner
                    .strip_prefix(b"M!")
                    .or_else(|| inner.strip_prefix(b"m!"))
            }) {
                let digits = version
                    .iter()
                    .take(6)
                    .take_while(|byte| byte.is_ascii_digit())
                    .count();
                rest = &version[digits..];
            }
        } else if let Some(after) = rest.strip_prefix(b"*/") {
            out.push(b' ');
            rest = after;
        } else {
            out.push(byte);
            rest = tail;
        }
    }
    Some(collapse_spaces(&out))
}

/// `None` for a value no rule can match.
pub(crate) fn prepare(raw: &[u8]) -> Option<Prepared<'_>> {
    if raw.is_empty() || is_plain(raw) {
        return None;
    }
    let decoded = fully_decoded(raw, Leniency::Lenient);
    let normalized = normalize(&decoded);
    let uncommented = uncommented(&decoded);
    Some(Prepared {
        decoded,
        normalized,
        uncommented,
    })
}

impl Prepared<'_> {
    pub(crate) fn first(&self, kind: InjectionKind) -> Option<&'static str> {
        let matcher = match kind {
            InjectionKind::Sqli => &*SQLI,
            InjectionKind::Xss => &*XSS,
        };
        let forms = |normalized: &[u8], uncommented: Option<&Vec<u8>>| {
            matcher
                .first(normalized)
                .or_else(|| uncommented.and_then(|text| matcher.first(text)))
        };
        if let Some(rule) = forms(&self.normalized, self.uncommented.as_ref()) {
            return Some(rule);
        }
        if kind != InjectionKind::Xss {
            return None;
        }
        let entities = decode_entities(&self.decoded);
        if let Some(entities) = &entities
            && let Some(rule) = forms(&normalize(entities), uncommented(entities).as_ref())
        {
            return Some(rule);
        }
        // Browsers drop these from anywhere in an address, so `java\tscript:` runs.
        let dropped = |byte: &u8| matches!(byte, b'\t' | b'\r' | b'\n');
        let text = entities.as_deref().unwrap_or(&self.decoded);
        if !text.iter().any(dropped) {
            return None;
        }
        let joined: Vec<u8> = text.iter().copied().filter(|byte| !dropped(byte)).collect();
        matcher
            .has(&normalize(&joined), URI_RULE_ID)
            .then_some(URI_RULE_ID)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sqli(value: &str) -> Option<&'static str> {
        scan(value.as_bytes(), InjectionKind::Sqli)
    }

    fn xss(value: &str) -> Option<&'static str> {
        scan(value.as_bytes(), InjectionKind::Xss)
    }

    #[test]
    fn common_sql_injections_are_caught() {
        for (value, rule) in [
            ("1' OR '1'='1", "sqli-tautology"),
            ("admin'--", "sqli-comment"),
            ("1%27%20or%201%3D1--", "sqli-tautology"),
            ("1 AND 1=1", "sqli-tautology"),
            ("x') or ('a'='a", "sqli-tautology"),
            (
                "-1 UNION ALL SELECT username,password FROM users",
                "sqli-union",
            ),
            ("1/**/UnIoN/**/SeLeCt/**/1,2", "sqli-union"),
            ("1+union+select+null", "sqli-union"),
            ("1; DROP TABLE users", "sqli-stacked"),
            ("1 AND SLEEP(5)", "sqli-time"),
            ("1'; WAITFOR DELAY '0:0:5'--", "sqli-time"),
            (
                "1 and extractvalue(1,concat(0x7e,version()))",
                "sqli-function",
            ),
            ("1 from information_schema.tables", "sqli-schema"),
            ("%2527%2520or%25201%253D1", "sqli-tautology"),
            ("/*' or 1=1-- -", "sqli-tautology"),
            ("1 /*!union*/ /*!select*/ 1,2", "sqli-union"),
            (
                "1/*!50000union*//*!50000all*//*M!100201select*/1,2",
                "sqli-union",
            ),
            ("/*x*/' or 1=1/*", "sqli-tautology"),
        ] {
            assert_eq!(sqli(value), Some(rule), "{value}");
        }
    }

    #[test]
    fn ordinary_input_passes_the_sql_filter() {
        for value in [
            "o'reilly",
            "rock 'n' roll",
            "select a size from the list",
            "union station",
            "2024-01-01",
            "what is sql injection",
            "tom & jerry",
            "price >= 10",
            "Don't stop; believe",
            "email%40example.com",
            "\"quoted\" title",
            "a-b_c.d/e",
            "image/*,*/*;q=0.8",
            "cp src/* 'my docs'/*",
            "/* union rules: select a size, or 2 */ see page 3",
            "/* TODO: don't drop; tables */ int x = 1;",
        ] {
            assert_eq!(sqli(value), None, "{value}");
        }
    }

    #[test]
    fn common_xss_payloads_are_caught() {
        for (value, rule) in [
            ("<script>alert(1)</script>", "xss-script"),
            ("%3Cscript%3Ealert(1)%3C%2Fscript%3E", "xss-script"),
            ("<img src=x onerror=alert(1)>", "xss-handler"),
            ("<svg/onload=alert(1)>", "xss-handler"),
            ("\"><body onload=x>", "xss-handler"),
            ("javascript:alert(document.cookie)", "xss-uri"),
            ("&#x6a;avascript:void(0)", "xss-uri"),
            (
                "&#106&#97&#118&#97&#115&#99&#114&#105&#112&#116&#58void(0)",
                "xss-uri",
            ),
            ("<iframe src=//evil>", "xss-tag"),
            ("x\" autofocus onfocus=alert`1`", "xss-dom"),
            ("data:text/html,<b>hi</b>", "xss-uri"),
            ("%253Cscript%253E", "xss-script"),
            ("/*<script>alert(1)</script>", "xss-script"),
            ("/* a */<img src=x/*onerror=alert(1)>", "xss-handler"),
            ("/*&#x6a;avascript:void(0)", "xss-uri"),
            ("<a href=\"&#00000000106;avascript:top[1]\">", "xss-uri"),
            ("<a href=\"&#x000000000006a;avascript:top[1]\">", "xss-uri"),
            ("<a href=\"javascript&colon;top[1]\">", "xss-uri"),
            ("<a href=\"java%0ascript:top[1]\">", "xss-uri"),
            ("<a href=\"jav&#x09;ascript:top[1]\">", "xss-uri"),
            ("<a href=\"jav&Tab;ascript&colon;top[1]\">", "xss-uri"),
        ] {
            assert_eq!(xss(value), Some(rule), "{value}");
        }
    }

    #[test]
    fn ordinary_input_passes_the_xss_filter() {
        for value in [
            "javascript tutorial",
            "learn javascript: the good parts",
            "a < b and c > d",
            "I <3 cats",
            "description of onion=good",
            "https://example.com/path?x=1",
            "price: 10",
            "the scripture",
            "<b>bold</b>",
            "/* width: 10px */ .a > .b { color: red }",
            "text/*;q=0.5, */*",
            "R&D department",
            "learn java\nscript: the good parts",
            "one &#0; two &#x; three &colon four",
            "first line\nsecond on\nload=3",
        ] {
            assert_eq!(xss(value), None, "{value}");
        }
    }

    #[test]
    fn comments_and_whitespace_collapse() {
        assert_eq!(normalize(b"UNION/**/SELECT\t\n+x"), b"union select x");
        assert_eq!(normalize(b"a/* never closed"), b"a ");
    }
}
