use super::decode::{Decoded, Leniency};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::HeaderMap;
use http::header::COOKIE;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::LazyLock;

static BUILTIN_TARGETS: LazyLock<HashSet<&'static str, foldhash::fast::RandomState>> =
    LazyLock::new(|| {
        include_str!("lfi_targets.txt")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect()
    });

static BUILTIN_MAX_LEN: LazyLock<usize> = LazyLock::new(|| {
    BUILTIN_TARGETS
        .iter()
        .map(|target| target.len())
        .max()
        .unwrap_or(0)
});

/// Names that are attacks even without a directory part, as no site serves them from a root or
/// reaches them by traversal for a good reason. Anything shorter would block `?next=/index.php`.
const BARE_TARGETS: &[&str] = &["boot.ini", "win.ini", "system.ini"];

const WRAPPERS: &[&str] = &[
    "php://",
    "file:/",
    "phar://",
    "zip://",
    "expect://",
    "glob://",
    "compress.zlib://",
    "compress.bzip2://",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LfiRule {
    Traversal,
    Target,
    Wrapper,
    Nul,
}

impl LfiRule {
    #[must_use]
    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::Traversal => "lfi-traversal",
            Self::Target => "lfi-target",
            Self::Wrapper => "lfi-wrapper",
            Self::Nul => "lfi-nul",
        }
    }
}

/// Where a scanned value came from. A request path is always absolute, so in a path a target only
/// counts when it is the whole path or something else is wrong with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    Value,
    Path,
}

#[derive(Debug, Clone, Default)]
pub struct LfiTargets {
    extra: HashSet<String>,
    extra_max_len: usize,
}

impl LfiTargets {
    /// Entries that normalize to nothing, such as a bare `..`, are skipped.
    #[must_use]
    pub fn with_extra<'a>(extra: impl IntoIterator<Item = &'a str>) -> Self {
        let extra: HashSet<String> = extra.into_iter().filter_map(normalize_target).collect();
        let extra_max_len = extra.iter().map(String::len).max().unwrap_or(0);
        Self {
            extra,
            extra_max_len,
        }
    }

    fn max_len(&self) -> usize {
        (*BUILTIN_MAX_LEN).max(self.extra_max_len)
    }

    fn contains(&self, target: &str) -> bool {
        target.len() <= self.max_len()
            && (BUILTIN_TARGETS.contains(target) || self.extra.contains(target))
    }
}

/// First segments of operating system and server locations. Outside them, a target that names a
/// page or a route is left out, because sites serve `/admin/install.php` and `/wp-content/plugins`.
const SYSTEM_ROOTS: &[&str] = &[
    "etc",
    "var",
    "usr",
    "proc",
    "opt",
    "root",
    "boot",
    "bin",
    "sbin",
    "dev",
    "sys",
    "srv",
    "home",
    "private",
    "volumes",
    "library",
    "windows",
    "winnt",
    "system32",
    "program files",
    "programfiles",
    "program files (x86)",
    "documents and settings",
    "users",
    "xampp",
    "wamp",
    "inetpub",
    "appserv",
    "apache",
    "apache2",
    "mysql",
    "nginx",
    "php",
    ".ssh",
];

/// Longer names come from overflow probes such as `/aaaa…a/../boot.ini`, not from real files.
const MAX_NAME_BYTES: usize = 100;

/// No file system accepts a longer name, so one only serves to overflow a buffer and cut the path.
const MAX_FS_NAME_BYTES: usize = 255;

const PAGE_EXTENSIONS: &[&str] = &[
    ".php", ".asp", ".aspx", ".jsp", ".html", ".htm", ".cgi", ".pl", ".py", ".js",
];

/// Reduces a corpus line or a configured target to the dictionary form: decoded, lower case, `/`
/// separated, with leading traversal, roots, drive letters and home markers stripped. Lines that
/// only decode with evasions are skipped, as their targets also appear plainly. Returns `None` when
/// no directory part is left, unless the name is in [`BARE_TARGETS`].
#[must_use]
pub fn normalize_target(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let decoded = Decoded::new(line.as_bytes(), Leniency::Strict);
    if decoded.overlong {
        return None;
    }
    let decoded = expand_hex_literals(&decoded.bytes);
    let decoded = decoded.split(|&byte| byte == 0).next().unwrap_or_default();
    let text = std::str::from_utf8(decoded)
        .ok()?
        .to_lowercase()
        .replace('\\', "/");
    if text.chars().any(|c| {
        !matches!(
            Class::of(c),
            Class::Word | Class::Dot | Class::Space | Class::Sep | Class::Colon
        )
    }) {
        return None;
    }

    let rooted = text.trim_start().starts_with(['/', '~']);
    let mut segments: Vec<&str> = text
        .split('/')
        .map(|segment| segment.split("::$").next().unwrap_or_default())
        .map(|segment| segment.trim_matches(' ').trim_end_matches(['.', ' ']))
        .skip_while(|segment| {
            segment.is_empty() || *segment == "~" || !segment.chars().any(char::is_alphanumeric)
        })
        .collect();
    let drive = segments
        .first()
        .is_some_and(|first| first.len() == 2 && first.ends_with(':'));
    if drive {
        segments.remove(0);
    }
    segments.retain(|segment| !segment.is_empty());
    if segments.iter().any(|segment| {
        segment.contains("..")
            || segment.contains(':')
            || segment.starts_with('{')
            || segment.len() > MAX_NAME_BYTES
    }) {
        return None;
    }

    let target = segments.join("/");
    if is_structural_target(&target) {
        return None;
    }
    let last = *segments.last()?;
    let looks_like_page = PAGE_EXTENSIONS
        .iter()
        .any(|extension| last.ends_with(extension))
        || !last.contains(['.', '_']);
    if segments.len() == 1 {
        let hidden_at_root = rooted && last.starts_with('.') && last.len() > 1;
        let file_at_drive_root = drive && !looks_like_page;
        return (hidden_at_root || file_at_drive_root || BARE_TARGETS.contains(&last))
            .then_some(target);
    }
    let in_system_root = drive || SYSTEM_ROOTS.contains(&segments[0]);
    (in_system_root || !looks_like_page).then_some(target)
}

/// Targets the dictionary cannot list: anything under `/proc/self` or a process ID, and PHP
/// session files, which hold whatever the attacker stored in their session.
fn is_structural_target(canon: &str) -> bool {
    is_proc_target(canon) || is_session_file(canon)
}

fn is_session_file(canon: &str) -> bool {
    let mut segments = canon.rsplit('/');
    let (Some(file), Some(directory)) = (segments.next(), segments.next()) else {
        return false;
    };
    file.strip_prefix("sess_").is_some_and(|id| {
        !id.is_empty()
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) && matches!(directory, "tmp" | "session" | "sessions")
}

fn is_proc_target(canon: &str) -> bool {
    let mut segments = canon.split('/');
    segments.next() == Some("proc")
        && segments.next().is_some_and(|process| {
            process == "self"
                || process == "thread-self"
                || (!process.is_empty() && process.bytes().all(|byte| byte.is_ascii_digit()))
        })
        && segments.next().is_some_and(|name| !name.is_empty())
}

#[must_use]
pub fn scan(raw: &[u8], placement: Placement, targets: &LfiTargets) -> Option<LfiRule> {
    let unrooted = match placement {
        Placement::Value => raw,
        Placement::Path => raw.strip_prefix(b"/").unwrap_or(raw),
    };
    if let Some(payload) = base64_payload(unrooted)
        && let Some(rule) = scan_decoded(&payload, Placement::Value, targets)
    {
        return Some(rule);
    }
    scan_decoded(raw, placement, targets)
}

fn scan_decoded(raw: &[u8], placement: Placement, targets: &LfiTargets) -> Option<LfiRule> {
    if is_plain(raw) {
        return None;
    }
    if placement == Placement::Path
        && let Some(path) = simple_path(raw)
    {
        let path = path.to_ascii_lowercase();
        return (targets.contains(&path) || is_structural_target(&path)).then_some(LfiRule::Target);
    }
    if placement == Placement::Value
        && let Some(name) = simple_name(raw)
    {
        return super::path::is_sensitive_segment(name.trim_end_matches('.'))
            .then_some(LfiRule::Target);
    }
    analyse(raw, placement, targets)
}

fn analyse(raw: &[u8], placement: Placement, targets: &LfiTargets) -> Option<LfiRule> {
    let analysis = Analysis::new(raw);
    if analysis.wrapper {
        return Some(LfiRule::Wrapper);
    }
    if analysis.reaches_target(placement, targets) {
        return Some(LfiRule::Target);
    }
    // A share reaches a remote file the way a stream wrapper does, past `allow_url_include`.
    if placement == Placement::Value && analysis.unc {
        return Some(LfiRule::Wrapper);
    }
    if analysis.traversal {
        return Some(LfiRule::Traversal);
    }
    (analysis.nul && analysis.path_like).then_some(LfiRule::Nul)
}

/// Splits on `&` and `=`. A component without `=` is scanned whole, as some applications read the
/// raw query.
pub(crate) fn query_fields(query: &[u8]) -> impl Iterator<Item = &[u8]> {
    query.split(|&byte| byte == b'&').map(|component| {
        component
            .iter()
            .position(|&byte| byte == b'=')
            .map_or(component, |equals| &component[equals + 1..])
    })
}

pub(crate) fn cookie_fields(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(COOKIE)
        .iter()
        .flat_map(|header| header.as_bytes().split(|&byte| byte == b';'))
        .map(|pair| {
            pair.iter()
                .position(|&byte| byte == b'=')
                .map_or(pair, |equals| &pair[equals + 1..])
        })
}

/// Text fields of a `multipart/form-data` body. File parts are skipped: their content is data, not
/// a parameter. A part is a file only when its Content-Disposition carries a `filename` or
/// `filename*` parameter, as backends decide. A part cut off by the inspection limit is scanned as
/// far as it goes, and one whose header block has no end is scanned whole. A part marked as base64
/// gives its decoded text as well, since backends such as Django decode it.
pub(crate) fn multipart_fields<'a>(
    body: &'a [u8],
    boundary: &str,
) -> impl Iterator<Item = Cow<'a, [u8]>> + 'a {
    multipart_parts(body, format!("--{boundary}").as_bytes())
        .filter(|part| !part.is_file())
        .flat_map(|part| {
            let decoded = part.decoded().map(Cow::Owned);
            [Some(Cow::Borrowed(part.value)), decoded]
        })
        .flatten()
}

pub(crate) struct Part<'a> {
    /// Empty when the header block has no end; `value` then holds the whole part.
    head: &'a [u8],
    pub(crate) value: &'a [u8],
}

/// The parts of a multipart body between its delimiters, `--` and the boundary.
pub(crate) fn multipart_parts<'a>(
    body: &'a [u8],
    delimiter: &[u8],
) -> impl Iterator<Item = Part<'a>> + use<'a> {
    let parts: Vec<&'a [u8]> = split_on(body, delimiter).skip(1).collect();
    parts.into_iter().map(|part| {
        let part = part
            .strip_prefix(b"\r\n")
            .or_else(|| part.strip_prefix(b"\n"))
            .unwrap_or(part);
        let Some((head_end, value_start)) = header_block_end(part) else {
            return Part {
                head: &[],
                value: part,
            };
        };
        let value = &part[value_start..];
        Part {
            head: &part[..head_end],
            value: value
                .strip_suffix(b"\r\n")
                .or_else(|| value.strip_suffix(b"\n"))
                .unwrap_or(value),
        }
    })
}

impl Part<'_> {
    pub(crate) fn is_file(&self) -> bool {
        is_file_part(self.head)
    }

    fn header<'h>(&'h self, wanted: &'h str) -> impl Iterator<Item = Cow<'h, str>> {
        self.head
            .split(|&byte| byte == b'\n')
            .filter_map(move |line| {
                let colon = line.iter().position(|&byte| byte == b':')?;
                line[..colon]
                    .trim_ascii()
                    .eq_ignore_ascii_case(wanted.as_bytes())
                    .then(|| String::from_utf8_lossy(line[colon + 1..].trim_ascii()))
            })
    }

    /// Every name the part gives its field; more than one only in a header made to confuse.
    pub(crate) fn names(&self) -> Vec<String> {
        self.header("content-disposition")
            .flat_map(|value| {
                header_parameters(&value)
                    .skip(1)
                    .filter_map(|parameter| {
                        let (name, value) = parameter.split_once('=')?;
                        name.trim()
                            .eq_ignore_ascii_case("name")
                            .then(|| value.trim().trim_matches('"').to_owned())
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The value of a part marked as base64, read past what is not base64.
    pub(crate) fn decoded(&self) -> Option<Vec<u8>> {
        use base64::Engine as _;
        use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
        const LENIENT: GeneralPurpose = GeneralPurpose::new(
            &base64::alphabet::STANDARD,
            GeneralPurposeConfig::new()
                .with_decode_allow_trailing_bits(true)
                .with_decode_padding_mode(DecodePaddingMode::Indifferent),
        );
        if !self
            .header("content-transfer-encoding")
            .any(|coding| coding.eq_ignore_ascii_case("base64"))
        {
            return None;
        }
        let mut digits: Vec<u8> = self
            .value
            .iter()
            .copied()
            .filter(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
            .collect();
        if digits.len() % 4 == 1 {
            digits.pop();
        }
        LENIENT.decode(digits).ok()
    }
}

/// Where a part's headers end, at the first empty line. Backends such as PHP accept lines that end
/// in a bare LF, so a value hidden behind `\n\n` must still be found.
fn header_block_end(part: &[u8]) -> Option<(usize, usize)> {
    let mut start = 0;
    while let Some(newline) = part[start..].iter().position(|&byte| byte == b'\n') {
        let line = &part[start..start + newline];
        if line.is_empty() || line == b"\r" {
            return Some((start, start + newline + 1));
        }
        start += newline + 1;
    }
    None
}

/// A header block that cannot be read is scanned, not skipped.
fn is_file_part(head: &[u8]) -> bool {
    head.split(|&byte| byte == b'\n')
        .filter_map(|line| {
            let line = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-disposition")
                .then_some(value)
        })
        .any(|value| {
            header_parameters(value).skip(1).any(|parameter| {
                parameter.split_once('=').is_some_and(|(name, _)| {
                    let name = name.trim();
                    name.eq_ignore_ascii_case("filename") || name.eq_ignore_ascii_case("filename*")
                })
            })
        })
}

/// Splits on `;` outside quoted strings, so a quoted value cannot carry a parameter of its own.
fn header_parameters(value: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(value);
    std::iter::from_fn(move || {
        let current = rest?;
        let (mut quoted, mut escaped) = (false, false);
        for (at, byte) in current.bytes().enumerate() {
            match byte {
                _ if escaped => escaped = false,
                b'\\' if quoted => escaped = true,
                b'"' => quoted = !quoted,
                b';' if !quoted => {
                    rest = Some(&current[at + 1..]);
                    return Some(&current[..at]);
                }
                _ => {}
            }
        }
        rest = None;
        Some(current)
    })
}

#[must_use]
pub fn scan_query(query: &[u8], targets: &LfiTargets) -> Option<LfiRule> {
    query_fields(query).find_map(|value| scan(value, Placement::Value, targets))
}

#[must_use]
pub fn scan_cookies(headers: &HeaderMap, targets: &LfiTargets) -> Option<LfiRule> {
    cookie_fields(headers).find_map(|value| scan(value, Placement::Value, targets))
}

#[cfg(test)]
#[must_use]
pub fn scan_multipart(body: &[u8], boundary: &str, targets: &LfiTargets) -> Option<LfiRule> {
    multipart_fields(body, boundary).find_map(|value| scan(&value, Placement::Value, targets))
}

/// At most this many boundaries are tried per body. The ones common parsers pick come first, so a
/// longer list only drops choices no common backend makes.
pub const MAX_MULTIPART_BOUNDARIES: usize = 4;

/// Every boundary a backend might split the body on, so that an ambiguous header cannot hide the
/// fields one backend sees: the first `boundary` parameter (most parsers), PHP's pick (the first
/// case-sensitive `boundary` substring anywhere, then the next `=`), Rack's (the last
/// `boundary=`), then any other occurrence. Empty when there is none.
#[must_use]
pub fn multipart_boundaries(content_type: &str) -> Vec<&str> {
    fn value_after(rest: &str) -> &str {
        match rest.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next().unwrap_or(quoted),
            None => rest.split([';', ',']).next().unwrap_or(rest).trim(),
        }
    }
    fn add<'a>(found: &mut Vec<&'a str>, boundary: &'a str) {
        if !boundary.is_empty()
            && !found.contains(&boundary)
            && found.len() < MAX_MULTIPART_BOUNDARIES
        {
            found.push(boundary);
        }
    }
    let mut found: Vec<&str> = Vec::new();
    if let Some(parsed) = header_parameters(content_type)
        .skip(1)
        .find_map(|parameter| {
            let (name, value) = parameter.trim().split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case("boundary")
                .then_some(value.trim())
        })
    {
        add(&mut found, value_after(parsed));
    }
    if let Some(at) = content_type.find("boundary")
        && let Some(equals) = content_type[at..].find('=')
    {
        add(&mut found, value_after(&content_type[at + equals + 1..]));
    }
    let lower = content_type.to_ascii_lowercase();
    let occurrences: Vec<usize> = lower.match_indices("boundary=").map(|(at, _)| at).collect();
    for at in occurrences.last().into_iter().chain(&occurrences) {
        add(
            &mut found,
            value_after(&content_type[at + "boundary=".len()..]),
        );
    }
    found
}

fn split_on<'a>(haystack: &'a [u8], needle: &[u8]) -> impl Iterator<Item = &'a [u8]> {
    let mut rest = Some(haystack);
    std::iter::from_fn(move || {
        let current = rest?;
        match find(current, needle) {
            Some(at) => {
                rest = Some(&current[at + needle.len()..]);
                Some(&current[..at])
            }
            None => {
                rest = None;
                Some(current)
            }
        }
    })
}

/// Linear in both lengths, as the client chooses the needle when it is a multipart boundary.
pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

/// A path with nothing to decode, no dot segments and no roots can only be a target as a whole.
/// Returns it without its slashes at either end.
fn simple_path(raw: &[u8]) -> Option<&str> {
    let safe = raw
        .iter()
        .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'));
    let path = std::str::from_utf8(raw).ok()?;
    let simple = safe
        && !path.starts_with('.')
        && !path.contains("/.")
        && !path.contains("./")
        && !path.contains("//")
        && !path.ends_with('.')
        && !has_hex_prefix(raw);
    simple.then(|| path.trim_matches('/'))
}

fn has_hex_prefix(raw: &[u8]) -> bool {
    raw.windows(2)
        .any(|pair| pair[0] == b'0' && pair[1] | 0x20 == b'x')
}

/// Nothing to decode and nothing that could separate, climb or name a scheme: most parameters.
fn is_plain(raw: &[u8]) -> bool {
    const PLAIN: [bool; 256] = {
        let mut table = [false; 256];
        let mut byte = 1;
        while byte < 128 {
            table[byte] = !matches!(byte as u8, b'%' | b'/' | b'\\' | b'.' | b':');
            byte += 1;
        }
        table
    };
    raw.iter().all(|&byte| PLAIN[usize::from(byte)]) && !has_hex_prefix(raw)
}

/// A value of names and single dots, such as a version, a JWT or a file name. With no separator,
/// escape, scheme or `..` in it, all it can name is one file.
fn simple_name(raw: &[u8]) -> Option<&str> {
    let simple = raw.len() <= MAX_FS_NAME_BYTES
        && raw.iter().enumerate().all(|(index, &byte)| match byte {
            b'.' => raw.get(index + 1) != Some(&b'.'),
            b'_' | b'-' => true,
            _ => byte.is_ascii_alphanumeric(),
        })
        && !has_hex_prefix(raw);
    simple.then(|| std::str::from_utf8(raw).ok())?
}

/// For includes that decode their argument first: `Li4vLi4v` is `../../`, `L2V0Yy9wYXNzd2Q=` is
/// `/etc/passwd`. Only text payloads count, so random tokens rarely qualify.
fn base64_payload(raw: &[u8]) -> Option<Vec<u8>> {
    let base64_shaped = raw.len() >= 8
        && raw.len() <= 4096
        && raw.len().is_multiple_of(4)
        && raw
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
    if !base64_shaped {
        return None;
    }
    STANDARD
        .decode(raw)
        .ok()
        .filter(|payload| std::str::from_utf8(payload).is_ok())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Sep,
    Colon,
    Dot,
    Question,
    Control,
    Junk,
    Space,
    Word,
}

impl Class {
    fn of(character: char) -> Self {
        match character {
            '/' | '\\' => Self::Sep,
            ':' => Self::Colon,
            '.' => Self::Dot,
            '?' => Self::Question,
            ' ' => Self::Space,
            c if c.is_control() => Self::Control,
            '%' | '*' | '<' | '>' | '|' | '"' | '^' | '`' => Self::Junk,
            c if c.is_ascii() || c.is_alphanumeric() => Self::Word,
            _ => Self::Junk,
        }
    }

    const fn separates(self) -> bool {
        matches!(
            self,
            Self::Sep | Self::Colon | Self::Junk | Self::Control | Self::Question
        )
    }
}

thread_local! {
    /// Reused across values, as a value can be a form field of up to a megabyte.
    static CHARS: RefCell<Vec<(char, Class)>> = const { RefCell::new(Vec::new()) };
}

/// A larger buffer is dropped after use rather than kept by every worker.
const KEPT_CHARS: usize = 1 << 14;

struct Analysis {
    /// Lower-case names joined by `/`, without empty segments.
    canon: String,
    /// Lengths of `canon` at each NUL that ends a name, where a C string would be cut.
    cuts: Vec<usize>,
    /// Length of a leading drive letter or `~`, and its `/`, in `canon`.
    root_len: usize,
    traversal: bool,
    junk: bool,
    nul: bool,
    absolute: bool,
    path_like: bool,
    wrapper: bool,
    unc: bool,
}

impl Analysis {
    fn new(raw: &[u8]) -> Self {
        let expanded = expand_hex_literals(raw);
        let decoded = Decoded::new(&expanded, Leniency::Lenient);
        let bytes = expand_hex_literals(&decoded.bytes);
        let evasive_encoding = decoded.sloppy
            || decoded.passes > 1
            || matches!(expanded, Cow::Owned(_))
            || matches!(bytes, Cow::Owned(_));
        let text = String::from_utf8_lossy(&bytes);
        CHARS.with_borrow_mut(|chars| {
            chars.clear();
            chars.extend(text.chars().map(|c| (c, Class::of(c))));
            let analysis = Self::of_chars(raw, &decoded, evasive_encoding, &text, chars);
            if chars.capacity() > KEPT_CHARS {
                *chars = Vec::new();
            }
            analysis
        })
    }

    fn of_chars(
        raw: &[u8],
        decoded: &Decoded,
        evasive_encoding: bool,
        text: &str,
        chars: &[(char, Class)],
    ) -> Self {
        let start = chars
            .iter()
            .position(|&(_, class)| !matches!(class, Class::Space | Class::Control))
            .unwrap_or(chars.len());
        let lead = |offset: usize| chars.get(start + offset).map(|&(c, class)| (c, class));
        let rooted = usize::from(matches!(lead(0), Some((_, Class::Sep))));
        let drive = matches!(
            (lead(rooted), lead(rooted + 1)),
            (Some((letter, _)), Some((':', _))) if letter.is_ascii_alphabetic()
        );
        let absolute = drive
            || matches!(lead(0), Some((_, Class::Sep)))
            || matches!((lead(0), lead(1)), (Some(('~', _)), Some((_, Class::Sep))));

        let mut analysis = Self {
            canon: String::with_capacity(text.len()),
            cuts: Vec::new(),
            root_len: 0,
            traversal: decoded.overlong || has_nibble_escapes(raw) || has_traversal(chars),
            junk: evasive_encoding
                || chars.iter().any(|&(_, class)| {
                    matches!(class, Class::Junk | Class::Control | Class::Question)
                })
                || chars.windows(2).any(|pair| {
                    pair[0].1 == Class::Sep && pair[1].1 == Class::Sep && pair[0].0 != pair[1].0
                }),
            nul: text.contains('\0'),
            absolute,
            path_like: false,
            wrapper: is_wrapper(text.trim_start_matches(|c: char| c.is_whitespace() || c == '/')),
            unc: is_unc(text.trim_start_matches(|c: char| c.is_whitespace() || c.is_control())),
        };
        analysis.build_canon(chars);
        analysis.junk |= analysis
            .canon
            .split('/')
            .any(|segment| segment.len() > MAX_FS_NAME_BYTES);
        if drive || analysis.canon == "~" || analysis.canon.starts_with("~/") {
            analysis.root_len = analysis
                .canon
                .find('/')
                .map_or(analysis.canon.len(), |slash| slash + 1);
        }
        analysis
    }

    fn build_canon(&mut self, chars: &[(char, Class)]) {
        let mut segment = String::new();
        let mut index = 0;
        while index < chars.len() {
            let (character, class) = chars[index];
            match class {
                Class::Dot | Class::Word | Class::Space => {
                    if class == Class::Dot
                        && chars
                            .get(index + 1)
                            .is_some_and(|&(next, _)| next.is_alphanumeric())
                    {
                        self.path_like = true;
                    }
                    segment.extend(character.to_lowercase());
                }
                Class::Colon if chars[index..].starts_with(&[(':', Class::Colon); 2]) => {
                    self.flush(&mut segment);
                    while index < chars.len() && chars[index].1 != Class::Sep {
                        index += 1;
                    }
                    continue;
                }
                _ => {
                    if class == Class::Sep {
                        self.path_like = true;
                    }
                    let ends_name = character == '\0' && !segment.is_empty();
                    self.flush(&mut segment);
                    if ends_name {
                        self.cuts.push(self.canon.len());
                    }
                }
            }
            index += 1;
        }
        self.flush(&mut segment);
    }

    /// Windows drops trailing dots and spaces from a name, so `boot.ini.` opens `boot.ini`.
    fn flush(&mut self, segment: &mut String) {
        let all_dots = segment.chars().all(|c| c == '.');
        let name = if all_dots {
            segment.trim()
        } else {
            segment.trim_matches(' ').trim_end_matches(['.', ' '])
        };
        if !name.is_empty() && name != "." {
            if !self.canon.is_empty() {
                self.canon.push('/');
            }
            self.canon.push_str(name);
        }
        segment.clear();
    }

    /// Every NUL cut is checked, so padding cannot hide a later target, and each costs bounded
    /// work beyond the names it adds.
    fn reaches_target(&self, placement: Placement, targets: &LfiTargets) -> bool {
        let suspicious =
            self.traversal || self.junk || (placement == Placement::Value && self.absolute);
        let any_proc_end = segment_starts(&self.canon)
            .filter_map(|start| proc_target_end(&self.canon, start))
            .min();
        let rooted_proc_end = proc_target_end(&self.canon, self.root_len);
        let ends = self.cuts.iter().copied().chain([self.canon.len()]);
        for end in ends {
            let canon = &self.canon[..end];
            if placement == Placement::Value
                && canon
                    .rsplit('/')
                    .next()
                    .is_some_and(super::path::is_sensitive_segment)
            {
                return true;
            }
            if placement == Placement::Path {
                let unrooted = &canon[self.root_len.min(canon.len())..];
                if targets.contains(unrooted)
                    || is_session_file(unrooted)
                    || rooted_proc_end.is_some_and(|needed| end >= needed)
                {
                    return true;
                }
            }
            if suspicious
                && (any_proc_end.is_some_and(|needed| end >= needed)
                    || ends_in_target(canon, targets))
            {
                return true;
            }
        }
        false
    }
}

/// Only the tail no longer than the longest target is searched, and a session file depends only on
/// the last two names. `/proc` targets are found once per value by [`proc_target_end`].
fn ends_in_target(canon: &str, targets: &LfiTargets) -> bool {
    let max_len = targets.max_len();
    let mut tail = canon.len().saturating_sub(max_len + 1);
    while !canon.is_char_boundary(tail) {
        tail += 1;
    }
    let from_start = (canon.len() <= max_len).then_some(0);
    canon[tail..]
        .match_indices('/')
        .map(|(slash, _)| tail + slash + 1)
        .chain(from_start)
        .any(|start| targets.contains(&canon[start..]))
        || is_session_file(canon)
}

fn segment_starts(canon: &str) -> impl Iterator<Item = usize> + '_ {
    std::iter::once(0).chain(canon.match_indices('/').map(|(slash, _)| slash + 1))
}

/// The shortest prefix of `canon` in which the names from `start` on make a `/proc` target.
fn proc_target_end(canon: &str, start: usize) -> Option<usize> {
    let rest = canon.get(start..)?.strip_prefix("proc/")?;
    let (process, _) = rest.split_once('/')?;
    let name_start = start + "proc/".len() + process.len() + 1;
    (name_start < canon.len() && is_proc_target(&canon[start..])).then_some(name_start + 1)
}

/// `%%32%%66` splits an escape into nibbles, which only serves to slip `.` and `/` past a filter.
fn has_nibble_escapes(raw: &[u8]) -> bool {
    raw.windows(4).any(|window| {
        window[..2] == *b"%%" && window[2].is_ascii_hexdigit() && window[3].is_ascii_hexdigit()
    })
}

/// A run of at least two dots, which may hide `?`, controls, trailing spaces and backslashes a
/// filter would strip, standing between separators. `?` counts as a dot because fuzzers spell `..`
/// as `.?` and `??`, and junk counts as a separator because they spell `/` with escapes that only
/// some decoders turn into one. `..2f` and `..5c` are escapes with the `%` dropped.
fn has_traversal(chars: &[(char, Class)]) -> bool {
    let is_mark = |index: usize| {
        chars
            .get(index)
            .is_some_and(|&(_, class)| matches!(class, Class::Dot | Class::Question))
    };
    let mut index = 0;
    while index < chars.len() {
        if !is_mark(index) {
            index += 1;
            continue;
        }
        let start = index;
        let mut marks = 0;
        while let Some(&(character, class)) = chars.get(index) {
            match class {
                Class::Dot | Class::Question => marks += 1,
                Class::Control | Class::Space => {}
                Class::Sep
                    if character == '\\'
                        && (is_mark(index + 1) || {
                            chars.get(index + 1).is_some_and(|&(next, _)| next == '\\')
                                && is_mark(index + 2)
                        }) => {}
                _ => break,
            }
            index += 1;
        }
        let left = start.checked_sub(1).map(|before| chars[before].1);
        let right = chars.get(index).map(|&(_, class)| class);
        let left_open = left.is_none_or(Class::separates);
        let right_open = match right {
            Some(Class::Word) => {
                let next: String = chars[index..]
                    .iter()
                    .take(2)
                    .map(|&(c, _)| c.to_ascii_lowercase())
                    .collect();
                next == "2f" || next == "5c"
            }
            Some(class) => class.separates(),
            None => left.is_some_and(Class::separates),
        };
        if marks >= 2 && left_open && right_open {
            return true;
        }
    }
    false
}

/// Fuzzers write `.`, `/` and `\` as the text `0x2e`, `0x2f` and `0x5c`.
fn expand_hex_literals(bytes: &[u8]) -> Cow<'_, [u8]> {
    if !has_hex_prefix(bytes) {
        return Cow::Borrowed(bytes);
    }
    let mut expanded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let literal = bytes.get(index..index + 4).and_then(|window| {
            let lower = window.to_ascii_lowercase();
            match lower.as_slice() {
                b"0x2e" => Some(b'.'),
                b"0x2f" => Some(b'/'),
                b"0x5c" => Some(b'\\'),
                _ => None,
            }
        });
        match literal {
            Some(byte) => {
                expanded.push(byte);
                index += 4;
            }
            None => {
                expanded.push(bytes[index]);
                index += 1;
            }
        }
    }
    Cow::Owned(expanded)
}

/// `\\host\share`, and the `\\?\` and `\\.\` device forms. Windows also reads `//host/share` as a
/// share, but values carry protocol-relative URLs in that form, so one backslash is required.
fn is_unc(text: &str) -> bool {
    let mut chars = text.chars();
    let (Some(first), Some(second)) = (chars.next(), chars.next()) else {
        return false;
    };
    if !matches!((first, second), ('\\', '\\' | '/') | ('/', '\\')) {
        return false;
    }
    let Some((host, share)) = chars.as_str().split_once(['\\', '/']) else {
        return false;
    };
    let host_like = matches!(host, "?" | ".")
        || (!host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')));
    host_like
        && share
            .chars()
            .next()
            .is_some_and(|c| !matches!(c, '\\' | '/'))
}

fn is_wrapper(text: &str) -> bool {
    let head: String = text.chars().take(64).flat_map(char::to_lowercase).collect();
    if WRAPPERS.iter().any(|wrapper| head.starts_with(wrapper)) {
        return true;
    }
    // `data:` names a namespace on wikis, so it only counts with a media type and a payload.
    let Some(rest) = head.strip_prefix("data:") else {
        return false;
    };
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let Some(end) = rest.find([';', ',']) else {
        return false;
    };
    let token = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '.'))
    };
    rest[..end]
        .split_once('/')
        .is_some_and(|(kind, subtype)| token(kind) && token(subtype) && kind != "image")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(raw: &str) -> Option<LfiRule> {
        scan(raw.as_bytes(), Placement::Value, &LfiTargets::default())
    }

    fn path(raw: &str) -> Option<LfiRule> {
        scan(raw.as_bytes(), Placement::Path, &LfiTargets::default())
    }

    /// The short cuts must decide exactly as the full analysis would.
    #[test]
    fn short_cuts_agree_with_the_analysis() {
        const PIECES: &[&str] = &[
            ".",
            ".",
            "..",
            "-",
            "_",
            "a",
            "Z9",
            "0x2e",
            "0X",
            "0",
            "x",
            "env",
            ".env",
            ".git",
            "wp-config",
            ".php",
            ".bak",
            "sess_ab",
            "tmp",
            "etc",
            "passwd",
            "/",
            "\\",
            "%2e",
            ":",
            "~",
            " ",
            "boot.ini",
            "proc",
            "data:",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        let targets = LfiTargets::with_extra(["secret/one.txt"]);
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % bound as u64).expect("small")
        };
        let mut found = 0;
        for _ in 0..200_000 {
            // Mostly from the harmless pieces, so that the short cuts are what is tested.
            let pool = if next(4) == 0 { PIECES.len() } else { 21 };
            let raw: String = (0..=next(7)).map(|_| PIECES[next(pool)]).collect();
            let short = scan_decoded(raw.as_bytes(), Placement::Value, &targets);
            assert_eq!(
                short,
                analyse(raw.as_bytes(), Placement::Value, &targets),
                "{raw}"
            );
            found += usize::from(short.is_some());
        }
        assert!(found > 1000, "the pieces must also make attacks: {found}");
    }

    #[test]
    fn absolute_targets_need_no_traversal() {
        for raw in [
            "/etc/passwd",
            "%2Fetc%2Fpasswd",
            "C:\\boot.ini",
            "c:/xampp/php/php.ini",
            "\\\\server\\share\\windows\\win.ini",
            "/proc/self/environ",
            "/etc/passwd%00.jpg",
            "/etc/passwd.",
        ] {
            assert_eq!(value(raw), Some(LfiRule::Target), "{raw}");
        }
    }

    #[test]
    fn relative_and_ordinary_values_pass() {
        for raw in [
            "/account/settings",
            "/docs/etc/guide",
            "etc/passwd",
            "/index.php",
            "/blog/2024/01/hello-world",
            "https://example.com/a/b?c=d",
            "1..5",
            "wait...",
            "...",
            "100%25",
            "File:Example.jpg",
            "Data:Sets",
            "data:image/png;base64,iVBORw0KGgo=",
            "żółć/日本語",
            "0xdeadbeef",
            "a%00b",
        ] {
            assert_eq!(value(raw), None, "{raw}");
        }
    }

    #[test]
    fn wrappers_are_recognized() {
        for raw in [
            "php://filter/convert.base64-encode/resource=index.php",
            "PHP://input",
            "file:///etc/passwd",
            "phar://uploads/x.jpg/shell",
            "zip://shell.jpg%23payload.php",
            "data://text/plain;base64,PD9waHA=",
            "data:text/plain,<?php phpinfo(); ?>",
            "expect://id",
            "glob://*",
            " %20php://input",
        ] {
            assert_eq!(value(raw), Some(LfiRule::Wrapper), "{raw}");
        }
    }

    #[test]
    fn shares_are_remote_includes() {
        for raw in [
            "\\\\evil.example\\share\\shell.php",
            "%5C%5C10.0.0.1%5Cpub%5Cx",
            "\\/evil/share",
            "%uff3c%uff3cevil%uff3cshare",
            "\\\\?\\GLOBALROOT\\Device",
            "\\\\.\\pipe\\x",
        ] {
            assert_eq!(value(raw), Some(LfiRule::Wrapper), "{raw}");
        }
        assert_eq!(
            value("\\\\host\\c$\\windows\\win.ini"),
            Some(LfiRule::Target)
        );
        for raw in [
            "//cdn.example.com/lib.js",
            "\\\\d+\\\\s",
            "\\\\host",
            "\\\\host\\",
        ] {
            assert_eq!(value(raw), None, "{raw}");
        }
        assert_eq!(path("/%5C%5Chost%5Cshare"), None);
    }

    #[test]
    fn nul_counts_only_in_path_like_values() {
        assert_eq!(value("uploads/avatar.png%00"), Some(LfiRule::Nul));
        assert_eq!(value("report.pdf%00.txt"), Some(LfiRule::Nul));
        assert_eq!(value("name%00"), None);
    }

    #[test]
    fn disguised_traversal_is_found() {
        for raw in [
            "..%2f..%2fx",
            "%uff0e%uff0e%u2215x",
            "%c0%ae%c0%ae%c0%afx",
            ".%00./.%00./x",
            "....//....//x",
            ".?/.?/x",
            "0x2e0x2e0x2fx",
            "..%2%f..%2%fx",
            "%c0%5e%c0%5e%c0%qfetc%c0%qfpasswd",
            "Li4vLi4vZXRjL3Bhc3N3ZA==",
            "x/..",
        ] {
            assert!(
                matches!(value(raw), Some(LfiRule::Traversal | LfiRule::Target)),
                "{raw}"
            );
        }
    }

    #[test]
    fn a_path_counts_as_a_target_only_whole() {
        assert_eq!(path("/etc/passwd"), Some(LfiRule::Target));
        assert_eq!(path("/C:/boot.ini"), Some(LfiRule::Target));
        assert_eq!(path("/blog/etc/passwd"), None);
        assert_eq!(path("/docs/etc/guide"), None);
        assert_eq!(path("/static/app.js"), None);
    }

    #[test]
    fn a_simple_path_matches_targets_in_any_case() {
        for raw in [
            "/ETC/PASSWD",
            "/Etc/Passwd/",
            "/PROC/SELF/ENVIRON",
            "/proc/1234/Cmdline",
            "/TMP/sess_ABC-123",
            "/var/lib/php/Sessions/SESS_abc",
        ] {
            assert_eq!(path(raw), Some(LfiRule::Target), "{raw}");
        }
        for raw in ["/Static/App.js", "/Blog/Etc/Passwd", "/API/v1/Users/42"] {
            assert_eq!(path(raw), None, "{raw}");
        }
    }

    #[test]
    fn targets_normalize_like_the_values_they_match() {
        assert_eq!(
            normalize_target("../../etc/passwd").as_deref(),
            Some("etc/passwd")
        );
        assert_eq!(
            normalize_target("C:\\Windows\\System32\\drivers\\etc\\hosts").as_deref(),
            Some("windows/system32/drivers/etc/hosts")
        );
        assert_eq!(
            normalize_target("../../../../etc/issue%00index.htm").as_deref(),
            Some("etc/issue")
        );
        assert_eq!(
            normalize_target("~/.bash_history").as_deref(),
            Some(".bash_history")
        );
        assert_eq!(normalize_target(".bash_history"), None);
        assert_eq!(normalize_target("/proc/self/environ"), None);
        assert_eq!(normalize_target("index.php"), None);
        assert_eq!(
            normalize_target("..\\boot.ini").as_deref(),
            Some("boot.ini")
        );
        assert_eq!(normalize_target("/{FILE}"), None);
    }

    #[test]
    fn extra_targets_extend_the_dictionary() {
        let targets = LfiTargets::with_extra(["/srv/app/secrets.yml"]);
        let raw = b"/srv/app/secrets.yml";
        assert_eq!(scan(raw, Placement::Value, &targets), Some(LfiRule::Target));
        assert_eq!(scan(raw, Placement::Value, &LfiTargets::default()), None);
    }

    #[test]
    fn query_values_and_cookies_are_split() {
        let targets = LfiTargets::default();
        assert_eq!(
            scan_query(b"a=1&page=%2Fetc%2Fpasswd", &targets),
            Some(LfiRule::Target)
        );
        assert_eq!(scan_query(b"/etc/passwd", &targets), Some(LfiRule::Target));
        assert_eq!(
            scan_query(b"next=%2Faccount%2Fsettings&id=5", &targets),
            None
        );

        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, "theme=dark; tpl=../../etc/passwd".parse().unwrap());
        assert_eq!(scan_cookies(&headers, &targets), Some(LfiRule::Target));
    }

    #[test]
    fn a_base64_part_is_scanned_as_sent_and_decoded() {
        let targets = LfiTargets::default();
        let body = |value: &str| {
            format!(
                "--b\r\nContent-Disposition: form-data; name=\"tpl\"\r\nContent-Transfer-Encoding: BASE64\r\n\r\n{value}\r\n--b--\r\n"
            )
        };
        for value in ["L2V0Yy9wYXNzd2Q=", "L2V0Yy9w\r\nYXNzd2Q", "/etc/passwd"] {
            assert_eq!(
                scan_multipart(body(value).as_bytes(), "b", &targets),
                Some(LfiRule::Target),
                "{value}"
            );
        }
        assert_eq!(
            scan_multipart(body("aGVsbG8=").as_bytes(), "b", &targets),
            None
        );
    }

    #[test]
    fn a_long_boundary_costs_no_more_than_a_short_one() {
        let body = vec![b'a'; 1 << 20];
        let boundary = format!("{}b{}", "a".repeat(35_000), "a".repeat(35_000));
        let started = std::time::Instant::now();
        assert!(find(&body, boundary.as_bytes()).is_none());
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn multipart_text_fields_are_scanned_and_files_skipped() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n\
--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\n/etc/passwd\r\n\
--b\r\nContent-Disposition: form-data; name=\"tpl\"\r\n\r\nphp://input\r\n--b--\r\n";
        let targets = LfiTargets::default();
        assert_eq!(scan_multipart(body, "b", &targets), Some(LfiRule::Wrapper));
        let without = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\n/etc/passwd\r\n--b--";
        assert_eq!(scan_multipart(without, "b", &targets), None);
        assert_eq!(
            multipart_boundaries("multipart/form-data; boundary=\"abc\""),
            ["abc"]
        );
        assert_eq!(
            multipart_boundaries("multipart/form-data; xboundary=AAA; boundary=BBB"),
            ["BBB", "AAA"]
        );
        assert_eq!(
            multipart_boundaries("multipart/form-data; boundary=BBB; boundary=CCC"),
            ["BBB", "CCC"]
        );
        assert_eq!(
            multipart_boundaries("multipart/form-data; name=\"x boundary=AAA\"; boundary=BBB"),
            ["BBB", "AAA\""]
        );
        assert_eq!(
            multipart_boundaries("multipart/form-data; BOUNDARY=AAA; boundary=BBB; x=boundary=CCC"),
            ["AAA", "BBB", "CCC"]
        );
        assert!(multipart_boundaries("multipart/form-data").is_empty());
    }

    #[test]
    fn a_part_with_bare_lf_headers_or_no_header_end_is_still_scanned() {
        let targets = LfiTargets::default();
        let bare =
            b"--b\nContent-Disposition: form-data; name=\"f\"\n\n../../../../etc/passwd\n--b--\n";
        assert_eq!(scan_multipart(bare, "b", &targets), Some(LfiRule::Target));
        let file = b"--b\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\n\n../../../../etc/passwd\n--b--";
        assert_eq!(scan_multipart(file, "b", &targets), None);
        let headless = b"--b\r\nX: y\r\n../../../../etc/passwd";
        assert_eq!(
            scan_multipart(headless, "b", &targets),
            Some(LfiRule::Target)
        );
    }

    #[test]
    fn only_a_content_disposition_filename_makes_a_part_a_file() {
        let targets = LfiTargets::default();
        for head in [
            "Content-Disposition: form-data; name=\"page\"\r\nX-Note: filename=",
            "Content-Disposition: form-data; name=\"page\"; xfilename=\"a\"",
            "Content-Disposition: form-data; name=\"page; filename=x\"",
        ] {
            let body = format!("--b\r\n{head}\r\n\r\n../../../../etc/passwd\r\n--b--\r\n");
            assert_eq!(
                scan_multipart(body.as_bytes(), "b", &targets),
                Some(LfiRule::Target),
                "{head}"
            );
        }
        let file = "--b\r\nContent-Disposition: form-data; name=\"f\"; FileName*=UTF-8''x\r\n\r\n\
../../../../etc/passwd\r\n--b--\r\n";
        assert_eq!(scan_multipart(file.as_bytes(), "b", &targets), None);
    }

    #[test]
    fn hostile_values_cost_linear_work() {
        let targets = LfiTargets::default();
        for value in [
            "a%00*".repeat(13_000),
            format!("*{}", "a/".repeat(32_000)),
            format!("*{}", "proc/".repeat(13_000)),
            format!("{}%00*", "proc/".repeat(13_000)).repeat(2),
            format!("../{}{}", "x".repeat(30_000), "/a%00*".repeat(5_000)),
        ] {
            let started = std::time::Instant::now();
            let _ = scan(value.as_bytes(), Placement::Value, &targets);
            let _ = scan(value.as_bytes(), Placement::Path, &targets);
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "{} bytes took {:?}",
                value.len(),
                started.elapsed()
            );
        }
    }

    #[test]
    fn a_target_after_many_nul_cuts_is_still_found() {
        let targets = LfiTargets::default();
        let padded = format!("{}..%2f..%2fetc%2fpasswd%00.png", "a%00*".repeat(50));
        assert_eq!(
            scan(padded.as_bytes(), Placement::Value, &targets),
            Some(LfiRule::Target)
        );
        let proc = format!(
            "{}..%2f..%2fproc%2fself%2fenviron%00.png",
            "a%00*".repeat(50)
        );
        assert_eq!(
            scan(proc.as_bytes(), Placement::Value, &targets),
            Some(LfiRule::Target)
        );
    }
}
