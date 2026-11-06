use super::policy::{IpList, WafConfigError};
use super::{WafDecision, WafRequest, WafRule, WafVerdict};
use crate::config::{DomainConfig, PathMatchType};
use crate::ipset::parse_cidr_entry;
use http::Uri;
use regex::{Regex, RegexBuilder};
use std::borrow::Cow;

/// Bounded because a path of nested `%25` would otherwise cost quadratic time to decode. Anything
/// encoded deeper is reported as [`RequestPath::over_encoded`], since no legitimate URL is.
const MAX_DECODE_PASSES: usize = 3;

/// The start of an NTFS alternate data stream, which reads the file named before it.
const NTFS_STREAM: &str = "::$";

const SENSITIVE_NAMES: &[&str] = &[
    ".env",
    ".git",
    ".htaccess",
    ".htpasswd",
    "wp-config.php",
    "backup.sql",
];

/// The path as the most lenient backend would resolve it. Matching the raw path would let
/// `/%61dmin`, `//admin`, `/public/../admin`, and `/admin%00` slip past a rule on `/admin`.
pub struct RequestPath<'a> {
    pub normalized: Cow<'a, str>,
    pub traversal: bool,
    pub over_encoded: bool,
}

impl<'a> RequestPath<'a> {
    #[must_use]
    pub fn parse(uri: &'a Uri) -> Self {
        let raw = uri.path();
        if is_canonical(raw) || !raw.starts_with('/') {
            return Self {
                normalized: Cow::Borrowed(raw),
                traversal: uri.query().is_some_and(query_has_traversal),
                over_encoded: false,
            };
        }

        let decoded = fully_decoded(raw.as_bytes());
        let over_encoded = percent_decoded_once(&decoded).is_some();
        let decoded = String::from_utf8_lossy(&decoded).replace('\\', "/");

        let mut traversal = uri.query().is_some_and(query_has_traversal);
        let mut segments: Vec<&str> = Vec::new();
        for segment in decoded.split('/') {
            match canonical_segment(segment) {
                "" | "." => {}
                ".." => {
                    traversal = true;
                    segments.pop();
                }
                segment => segments.push(segment),
            }
        }

        let mut normalized = String::with_capacity(decoded.len());
        for segment in &segments {
            normalized.push('/');
            normalized.push_str(segment);
        }
        if normalized.is_empty() || decoded.ends_with('/') {
            normalized.push('/');
        }

        Self {
            normalized: Cow::Owned(normalized),
            traversal,
            over_encoded,
        }
    }
}

fn is_canonical(raw: &str) -> bool {
    !raw.contains(['%', '\\', ';'])
        && !raw.contains("//")
        && !raw.contains("/.")
        && !raw.contains("./")
        && !raw.contains(NTFS_STREAM)
        && !raw.ends_with('.')
}

/// Removes what backends ignore: `;` parameters, everything after a NUL for C string handling, and
/// the trailing dots and spaces that Windows drops from file names. All-dot names keep their dots,
/// because `..` must still read as traversal.
fn canonical_segment(segment: &str) -> &str {
    let is_blank = |c: char| c.is_whitespace() || c.is_control();

    let name = segment.split([';', '\0']).next().unwrap_or_default();
    let name = name.split(NTFS_STREAM).next().unwrap_or_default();
    let name = name.trim_end_matches(is_blank);

    match name.trim_end_matches(|c| c == '.' || is_blank(c)) {
        "" => name,
        trimmed => trimmed,
    }
}

fn query_has_traversal(query: &str) -> bool {
    let decoded = fully_decoded(query.as_bytes());
    decoded
        .windows(3)
        .any(|window| matches!(window, b"../" | b"..\\"))
}

fn fully_decoded(raw: &[u8]) -> Cow<'_, [u8]> {
    let mut decoded = Cow::Borrowed(raw);
    for _ in 0..MAX_DECODE_PASSES {
        match percent_decoded_once(&decoded) {
            Some(next) => decoded = Cow::Owned(collapse_overlong(&next)),
            None => break,
        }
    }
    decoded
}

/// Returns `None` when there is nothing to decode. Invalid escapes stay as they are.
fn percent_decoded_once(raw: &[u8]) -> Option<Vec<u8>> {
    let hex = |byte: u8| char::from(byte).to_digit(16).map(|digit| digit as u8);

    let mut decoded = Vec::with_capacity(raw.len());
    let mut changed = false;
    let mut index = 0;
    while index < raw.len() {
        if raw[index] == b'%'
            && let (Some(&high), Some(&low)) = (raw.get(index + 1), raw.get(index + 2))
            && let (Some(high), Some(low)) = (hex(high), hex(low))
        {
            decoded.push((high << 4) | low);
            changed = true;
            index += 3;
        } else {
            decoded.push(raw[index]);
            index += 1;
        }
    }
    changed.then_some(decoded)
}

/// Overlong UTF-8 forms of ASCII, such as `%c0%ae` for `.`, are invalid but some decoders accept
/// them. The lead bytes used here start no valid sequence, so real text is left unchanged.
fn collapse_overlong(bytes: &[u8]) -> Vec<u8> {
    let continuation = |index: usize| {
        bytes
            .get(index)
            .filter(|&&byte| byte & 0xc0 == 0x80)
            .map(|&byte| byte & 0x3f)
    };

    let mut collapsed = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let (byte, width) = match (
            bytes[index],
            continuation(index + 1),
            continuation(index + 2),
        ) {
            (lead @ (0xc0 | 0xc1), Some(low), _) => (((lead & 0x01) << 6) | low, 2),
            (0xe0, Some(high @ 0..=1), Some(low)) => ((high << 6) | low, 3),
            (byte, ..) => (byte, 1),
        };
        collapsed.push(byte);
        index += width;
    }
    collapsed
}

/// Also catches backups such as `.env.local`, `wp-config.php.bak`, and the editor's `.env~`.
fn is_sensitive_segment(segment: &str) -> bool {
    let segment = segment.as_bytes();
    SENSITIVE_NAMES.iter().any(|name| {
        let name = name.as_bytes();
        segment.len() >= name.len()
            && segment[..name.len()].eq_ignore_ascii_case(name)
            && segment
                .get(name.len())
                .is_none_or(|&next| matches!(next, b'.' | b'~'))
    })
}

pub(crate) enum PathMatcher {
    Exact(String),
    Prefix(String),
    Regex(Regex),
}

impl PathMatcher {
    pub(crate) fn compile(match_type: &PathMatchType, pattern: &str) -> Result<Self, regex::Error> {
        Ok(match match_type {
            PathMatchType::Exact => Self::Exact(pattern.to_owned()),
            PathMatchType::Prefix => Self::Prefix(pattern.trim_end_matches('*').to_owned()),
            PathMatchType::Regex => {
                Self::Regex(RegexBuilder::new(pattern).case_insensitive(true).build()?)
            }
        })
    }

    /// Ignores case, because Express, ASP.NET, and Windows file systems serve `/ADMIN` as `/admin`.
    /// `/admin/*` must cover `/admin` too, or the page it protects stays reachable without the slash.
    pub(crate) fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(exact) => {
                path.eq_ignore_ascii_case(exact)
                    || path.trim_end_matches('/').eq_ignore_ascii_case(exact)
            }
            Self::Prefix(prefix) => {
                path.as_bytes()
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
                    || path.eq_ignore_ascii_case(prefix.trim_end_matches('/'))
            }
            Self::Regex(regex) => regex.is_match(path),
        }
    }
}

struct CustomRule {
    rule_id: String,
    matcher: PathMatcher,
    allowed_ips: IpList,
    allowed_sets: Vec<String>,
    verdict: WafVerdict,
}

impl CustomRule {
    fn allows(&self, request: &WafRequest<'_>) -> bool {
        self.allowed_ips.contains(request.client_ip)
            || request
                .ip_sets
                .is_some_and(|lookup| self.allowed_sets.iter().any(|set| lookup.contains(set)))
    }
}

pub(super) struct PathPolicy {
    builtin: Option<WafVerdict>,
    custom_rules: Vec<CustomRule>,
}

impl PathPolicy {
    pub(super) fn compile(domain: &DomainConfig, errors: &mut Vec<WafConfigError>) -> Self {
        let waf = &domain.waf;
        let filter = &waf.path_filter;
        let verdict = |rule| WafVerdict::from_rule(rule, waf.full_drop_ban_secs);

        let mut custom_rules = Vec::with_capacity(filter.custom_rules.len());
        for rule in &filter.custom_rules {
            let matcher = match PathMatcher::compile(&rule.match_type, &rule.pattern) {
                Ok(matcher) => matcher,
                Err(source) => {
                    errors.push(WafConfigError::InvalidRegex {
                        domain: domain.domain.clone(),
                        rule_id: rule.id.clone(),
                        source,
                    });
                    continue;
                }
            };

            // An entry that is not a valid network is taken for a set name, which fails closed:
            // a typo matches nobody rather than everybody.
            let mut allowed_ips = IpList::new();
            let mut allowed_sets = Vec::new();
            for source in &rule.allowed_sources {
                let source = source.trim();
                match parse_cidr_entry(source) {
                    Some(network) => allowed_ips.insert(network),
                    None if source.starts_with("group:") || source.starts_with("AS") => {
                        allowed_sets.push(
                            crate::ipset::asn_set_name(source).unwrap_or_else(|| source.to_owned()),
                        );
                    }
                    None => allowed_sets.push(source.to_owned()),
                }
            }

            custom_rules.push(CustomRule {
                rule_id: format!("path:{}", rule.id),
                matcher,
                allowed_ips,
                allowed_sets,
                verdict: verdict(rule.action),
            });
        }

        Self {
            builtin: filter
                .builtin_security_filters
                .then(|| verdict(filter.builtin_action))
                .filter(|verdict| verdict.stops_pipeline()),
            custom_rules,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PathFilter;

impl WafRule for PathFilter {
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        let policy = &request.policy?.path;
        let path = &request.path;

        if let Some(verdict) = policy.builtin {
            let rule_id = if path.traversal {
                Some("path:traversal")
            } else if path.over_encoded {
                Some("path:over-encoded")
            } else if path.normalized.split('/').any(is_sensitive_segment) {
                Some("path:sensitive-file")
            } else {
                None
            };

            if let Some(rule_id) = rule_id
                && request.settle(verdict).stops_pipeline()
            {
                return Some(WafDecision::new(rule_id, verdict));
            }
        }

        let rule = policy
            .custom_rules
            .iter()
            .find(|rule| rule.matcher.matches(&path.normalized))?;

        (!rule.allows(request)).then(|| WafDecision::new(rule.rule_id.clone(), rule.verdict))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> (String, bool) {
        let uri: Uri = raw.parse().expect("uri");
        let path = RequestPath::parse(&uri);
        (path.normalized.into_owned(), path.traversal)
    }

    fn normalized(raw: &str) -> String {
        parse(raw).0
    }

    fn matcher(match_type: PathMatchType, pattern: &str) -> PathMatcher {
        PathMatcher::compile(&match_type, pattern).expect("valid pattern")
    }

    #[test]
    fn clean_paths_are_borrowed_unchanged() {
        let uri: Uri = "/assets/app.min.js?v=1".parse().expect("uri");
        let path = RequestPath::parse(&uri);

        assert!(matches!(
            path.normalized,
            Cow::Borrowed("/assets/app.min.js")
        ));
        assert!(!path.traversal);
    }

    #[test]
    fn evasive_spellings_normalize_to_the_path_a_backend_serves() {
        for raw in [
            "/admin",
            "//admin",
            "///admin",
            "/./admin",
            "/%61dmin",
            "/%2561dmin",
            "/%252561dmin",
            "/public/../admin",
            "/public/%2e%2e/admin",
            "/public%2f..%2fadmin",
            "/public/..%5cadmin",
            "/admin;jsessionid=1",
        ] {
            assert_eq!(normalized(raw), "/admin", "{raw}");
        }
    }

    #[test]
    fn trailing_slash_and_root_survive_normalization() {
        assert_eq!(normalized("/admin//"), "/admin/");
        assert_eq!(normalized("//"), "/");
        assert_eq!(normalized("/a/.."), "/");
        assert_eq!(normalized("/../.."), "/");
    }

    #[test]
    fn traversal_is_detected_in_every_encoding() {
        for raw in [
            "/../etc/passwd",
            "/a/../../etc/passwd",
            "/a/..",
            "/%2e%2e/etc/passwd",
            "/%2E%2E/etc/passwd",
            "/.%2e/etc/passwd",
            "/%2e./etc/passwd",
            "/..%2fetc%2fpasswd",
            "/..%2Fetc",
            "/..%5cwindows",
            "/%252e%252e/etc/passwd",
            "/%25252e%25252e%25252fetc",
            "/download?file=../../etc/passwd",
            "/download?file=..%2f..%2fetc%2fpasswd",
            "/download?file=%2e%2e%2fetc",
            "/download?file=..%5cwindows",
            "/my%20files?file=../../etc/passwd",
        ] {
            assert!(parse(raw).1, "{raw}");
        }
    }

    #[test]
    fn dots_that_are_not_traversal_are_left_alone() {
        for raw in [
            "/",
            "/file..txt",
            "/v1..2/api",
            "/...",
            "/.well-known/security.txt",
            "/a.b/c.d",
            "/search?q=wait..what",
            "/search?range=1..5",
        ] {
            assert!(!parse(raw).1, "{raw}");
        }
    }

    #[test]
    fn invalid_or_truncated_escapes_do_not_panic() {
        for raw in ["/%", "/%2", "/%zz", "/%e2%82", "/a%", "/?q=%", "/?q=%2"] {
            let _ = parse(raw);
        }
        assert_eq!(normalized("/%zz"), "/%zz");
    }

    #[test]
    fn what_backends_ignore_at_the_end_of_a_name_is_removed() {
        for raw in [
            "/admin%00",
            "/admin%00.txt",
            "/admin%20",
            "/admin%09",
            "/admin%0a",
            "/admin.",
            "/admin..",
            "/admin.%20.",
            "/admin::$DATA",
            "/admin::$INDEX_ALLOCATION",
        ] {
            assert_eq!(normalized(raw), "/admin", "{raw}");
        }
        assert_eq!(normalized("/admin%00/users"), "/admin/users");
        assert_eq!(normalized("/admin./users"), "/admin/users");
        assert_eq!(normalized("/admin%20/users"), "/admin/users");
    }

    #[test]
    fn traversal_cannot_hide_behind_ignored_suffixes_or_overlong_utf8() {
        for raw in [
            "/..%00/etc/passwd",
            "/..%20/etc/passwd",
            "/%2e%2e%00/etc/passwd",
            "/..::$DATA/etc",
            "/%c0%ae%c0%ae/etc/passwd",
            "/%C0%AE%C0%AE/etc/passwd",
            "/%e0%80%ae%e0%80%ae/etc/passwd",
            "/..%c0%afetc/passwd",
            "/..%c1%9cwindows",
            "/%25c0%25ae%25c0%25ae/etc/passwd",
            "/download?file=%c0%ae%c0%ae%c0%afetc",
        ] {
            assert!(parse(raw).1, "{raw}");
        }
    }

    #[test]
    fn overlong_collapsing_leaves_valid_utf8_alone() {
        for text in ["/żółć", "/日本語", "/हिन्दी", "/ไทย", "/🙂", "/\u{e000}"]
        {
            assert_eq!(collapse_overlong(text.as_bytes()), text.as_bytes());
        }
        assert_eq!(collapse_overlong(&[0xc0]), [0xc0]);
        assert_eq!(collapse_overlong(&[0xc0, 0x41]), [0xc0, 0x41]);
        assert_eq!(collapse_overlong(&[0xe0, 0x80]), [0xe0, 0x80]);
        assert_eq!(collapse_overlong(&[0xc0, 0xae, 0xc1, 0x9c]), *b".\\");
    }

    #[test]
    fn encoding_deeper_than_the_decode_limit_is_flagged() {
        let over_encoded = |raw: &str| {
            let uri: Uri = raw.parse().expect("uri");
            RequestPath::parse(&uri).over_encoded
        };

        for raw in ["/%25252561dmin", "/%2525252eenv", "/%2525252525252e"] {
            assert!(over_encoded(raw), "{raw}");
        }
        for raw in [
            "/plain",
            "/%61dmin",
            "/%2561dmin",
            "/%252561dmin",
            "/100%25",
            "/100%2525",
            "/%zz",
            "/my%20files/",
            "/search?q=%25252561",
        ] {
            assert!(!over_encoded(raw), "{raw}");
        }
    }

    #[test]
    fn a_long_chain_of_nested_escapes_stays_cheap() {
        let raw = format!("/%{}61", "25".repeat(32_000));
        let uri: Uri = raw.parse().expect("uri");
        let started = std::time::Instant::now();

        let path = RequestPath::parse(&uri);

        assert!(path.over_encoded);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn asterisk_request_target_is_left_alone() {
        assert_eq!(normalized("*"), "*");
    }

    #[test]
    fn sensitive_names_match_as_whole_segments_in_any_case() {
        for segment in [
            ".env",
            ".ENV",
            ".env.local",
            ".env.production.bak",
            ".git",
            ".htaccess",
            ".htpasswd",
            "wp-config.php",
            "WP-CONFIG.PHP",
            "wp-config.php.bak",
            "backup.sql",
            "backup.sql.gz",
            ".env~",
            ".git~",
            "wp-config.php~",
            "backup.sql~",
        ] {
            assert!(is_sensitive_segment(segment), "{segment}");
        }
    }

    #[test]
    fn similar_names_are_not_sensitive() {
        for segment in [
            "",
            "env",
            ".envelope",
            ".gitignore",
            ".github",
            "wp-config-sample.php",
            "my-backup.sql",
            "backup.sqlite",
            "żółć",
        ] {
            assert!(!is_sensitive_segment(segment), "{segment}");
        }
    }

    #[test]
    fn sensitive_files_are_found_behind_every_ignored_suffix() {
        for raw in [
            "/.env%00",
            "/.env%00.txt",
            "/.env%20",
            "/.env%09",
            "/.env.",
            "/.env::$DATA",
            "/.git%00/config",
            "/.git./config",
            "/wp-config.php%00.txt",
            "/wp-config.php%20",
            "/backup.sql%00",
        ] {
            assert!(
                normalized(raw).split('/').any(is_sensitive_segment),
                "{raw}"
            );
        }
    }

    #[test]
    fn dots_inside_names_still_count_as_part_of_the_name() {
        assert_eq!(normalized("/v1.2/./api"), "/v1.2/api");
        assert_eq!(normalized("/.well-known/"), "/.well-known/");
        assert_eq!(normalized("/a..b/./c"), "/a..b/c");
        assert_eq!(normalized("/my%20files/x"), "/my files/x");
    }

    #[test]
    fn path_rules_ignore_case_in_every_match_type() {
        let exact = matcher(PathMatchType::Exact, "/login");
        let prefix = matcher(PathMatchType::Prefix, "/admin/*");
        let regex = matcher(PathMatchType::Regex, r"^/api/v\d+/admin");

        assert!(exact.matches("/LOGIN") && exact.matches("/Login/"));
        assert!(prefix.matches("/ADMIN") && prefix.matches("/Admin/users"));
        assert!(regex.matches("/API/V2/ADMIN"));
    }

    #[test]
    fn a_regex_can_opt_back_into_case_sensitive_matching() {
        let regex = matcher(PathMatchType::Regex, "(?-i)^/Admin");

        assert!(regex.matches("/Admin"));
        assert!(!regex.matches("/admin"));
    }

    #[test]
    fn case_insensitive_prefixes_survive_multibyte_paths() {
        let prefix = matcher(PathMatchType::Prefix, "/adm/*");

        assert!(!prefix.matches("/a🙂"));
        assert!(!prefix.matches("/ż"));
        assert!(!prefix.matches("/"));
    }

    #[test]
    fn exact_rule_ignores_a_trailing_slash_only() {
        let exact = matcher(PathMatchType::Exact, "/login");

        assert!(exact.matches("/login"));
        assert!(exact.matches("/login/"));
        assert!(!exact.matches("/login/x"));
        assert!(!exact.matches("/log"));
    }

    #[test]
    fn prefix_wildcard_covers_the_directory_itself() {
        let prefix = matcher(PathMatchType::Prefix, "/admin/*");

        assert!(prefix.matches("/admin"));
        assert!(prefix.matches("/admin/"));
        assert!(prefix.matches("/admin/users"));
        assert!(!prefix.matches("/administrator"));
        assert!(!prefix.matches("/public/admin"));
    }

    #[test]
    fn plain_prefix_is_a_string_prefix() {
        let prefix = matcher(PathMatchType::Prefix, "/admin");

        assert!(prefix.matches("/admin"));
        assert!(prefix.matches("/administrator"));
    }

    #[test]
    fn regex_rule_matches_the_normalized_path() {
        let regex = matcher(PathMatchType::Regex, r"^/api/v\d+/admin");

        assert!(regex.matches("/api/v2/admin/users"));
        assert!(!regex.matches("/api/vX/admin"));
        assert!(PathMatcher::compile(&PathMatchType::Regex, "(").is_err());
    }
}
