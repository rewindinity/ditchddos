use super::policy::{IpList, WafConfigError};
use super::{WafDecision, WafRequest, WafRule, WafVerdict};
use crate::config::{DomainConfig, PathMatchType};
use crate::ipset::parse_cidr_entry;
use http::Uri;
use regex::Regex;
use std::borrow::Cow;

/// Covers double and triple encoding, which is as deep as a chain of proxies realistically decodes.
const MAX_DECODE_PASSES: usize = 3;

const SENSITIVE_NAMES: &[&str] = &[
    ".env",
    ".git",
    ".htaccess",
    ".htpasswd",
    "wp-config.php",
    "backup.sql",
];

/// The path as a backend would resolve it. Matching the raw path would let `/%61dmin`, `//admin`,
/// and `/public/../admin` slip past a rule on `/admin`.
pub struct RequestPath<'a> {
    pub normalized: Cow<'a, str>,
    pub traversal: bool,
}

impl<'a> RequestPath<'a> {
    #[must_use]
    pub fn parse(uri: &'a Uri) -> Self {
        let raw = uri.path();
        let is_clean =
            !raw.contains(['%', '\\', ';']) && !raw.contains("//") && !raw.contains("/.");
        if is_clean || !raw.starts_with('/') {
            return Self {
                normalized: Cow::Borrowed(raw),
                traversal: uri.query().is_some_and(query_has_traversal),
            };
        }

        let decoded = fully_decoded(raw.as_bytes());
        let decoded = String::from_utf8_lossy(&decoded).replace('\\', "/");

        let mut traversal = uri.query().is_some_and(query_has_traversal);
        let mut segments: Vec<&str> = Vec::new();
        for segment in decoded.split('/') {
            let segment = segment.split(';').next().unwrap_or_default();
            match segment {
                "" | "." => {}
                ".." => {
                    traversal = true;
                    segments.pop();
                }
                _ => segments.push(segment),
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
        }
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
            Some(next) => decoded = Cow::Owned(next),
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

/// Also catches backups such as `.env.local` and `wp-config.php.bak`.
fn is_sensitive_segment(segment: &str) -> bool {
    let segment = segment.as_bytes();
    SENSITIVE_NAMES.iter().any(|name| {
        let name = name.as_bytes();
        segment.len() >= name.len()
            && segment[..name.len()].eq_ignore_ascii_case(name)
            && segment.get(name.len()).is_none_or(|&next| next == b'.')
    })
}

pub(super) enum PathMatcher {
    Exact(String),
    Prefix(String),
    Regex(Regex),
}

impl PathMatcher {
    pub(super) fn compile(match_type: &PathMatchType, pattern: &str) -> Result<Self, regex::Error> {
        Ok(match match_type {
            PathMatchType::Exact => Self::Exact(pattern.to_owned()),
            PathMatchType::Prefix => Self::Prefix(pattern.trim_end_matches('*').to_owned()),
            PathMatchType::Regex => Self::Regex(Regex::new(pattern)?),
        })
    }

    /// `/admin/*` must cover `/admin` too, or the page it protects stays reachable without the slash.
    pub(super) fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(exact) => path == exact || path.trim_end_matches('/') == exact,
            Self::Prefix(prefix) => {
                path.starts_with(prefix.as_str()) || path == prefix.trim_end_matches('/')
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
        let verdict = |action| WafVerdict::from_action(action, waf.full_drop_ban_secs);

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
                match parse_cidr_entry(source.trim()) {
                    Some(network) => allowed_ips.insert(network),
                    None => allowed_sets.push(source.trim().to_owned()),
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
            if path.traversal {
                return Some(WafDecision::new("path:traversal", verdict));
            }
            if path.normalized.split('/').any(is_sensitive_segment) {
                return Some(WafDecision::new("path:sensitive-file", verdict));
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
