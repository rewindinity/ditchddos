use super::decode::{Leniency, fully_decoded, percent_decoded_once};
use super::inject::{self, InjectionKind};
use super::lfi::{self, LfiRule, LfiTargets, Placement};
use super::policy::{IpList, SourceList, WafConfigError};
use super::{WafDecision, WafRequest, WafRule, WafVerdict};
use crate::config::{DomainConfig, InjectionConfig, MAX_LFI_BODY_BYTES, PathMatchType, RuleAction};
use crate::ipset::parse_cidr_entry;
use http::Uri;
use regex::{Regex, RegexBuilder};
use std::borrow::Cow;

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
    /// In the path or in the query.
    pub traversal: bool,
    pub path_traversal: bool,
    pub query_traversal: bool,
    pub over_encoded: bool,
}

impl<'a> RequestPath<'a> {
    #[must_use]
    pub fn parse(uri: &'a Uri) -> Self {
        let query_traversal = uri.query().is_some_and(query_has_traversal);
        let ResolvedPath {
            normalized,
            traversal: path_traversal,
            over_encoded,
        } = ResolvedPath::of(uri);
        Self {
            normalized,
            traversal: path_traversal || query_traversal,
            path_traversal,
            query_traversal,
            over_encoded,
        }
    }
}

/// [`RequestPath::normalized`] alone, for callers that have no use for the query, which
/// [`RequestPath::parse`] decodes.
pub(crate) fn normalized_path(uri: &Uri) -> Cow<'_, str> {
    ResolvedPath::of(uri).normalized
}

/// What [`RequestPath`] says about the path, without a look at the query.
pub(crate) struct ResolvedPath<'a> {
    pub(crate) normalized: Cow<'a, str>,
    pub(crate) traversal: bool,
    pub(crate) over_encoded: bool,
}

impl<'a> ResolvedPath<'a> {
    pub(crate) fn of(uri: &'a Uri) -> Self {
        let raw = uri.path();
        if is_canonical(raw) || !raw.starts_with('/') {
            return Self {
                normalized: Cow::Borrowed(raw),
                traversal: false,
                over_encoded: false,
            };
        }

        let decoded = fully_decoded(raw.as_bytes(), Leniency::Strict);
        let over_encoded = percent_decoded_once(&decoded, Leniency::Strict).is_some();
        let decoded = String::from_utf8_lossy(&decoded);

        let mut traversal = false;
        let mut segments: Vec<&str> = Vec::new();
        for segment in decoded.split(['/', '\\']) {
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
        if normalized.is_empty() || decoded.ends_with(['/', '\\']) {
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
    let decoded = fully_decoded(query.as_bytes(), Leniency::Strict);
    decoded
        .windows(3)
        .any(|window| matches!(window, b"../" | b"..\\"))
}

/// Also catches backups such as `.env.local`, `wp-config.php.bak`, and the editor's `.env~`.
pub(super) fn is_sensitive_segment(segment: &str) -> bool {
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

/// How [`PathMatcher::Prefix`] compares, for a prefix without its trailing `*`.
pub(crate) fn prefix_matches(prefix: &str, path: &str) -> bool {
    path.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
        || path.eq_ignore_ascii_case(prefix.trim_end_matches('/'))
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

    /// The memory this pattern may take once compiled, up to a power of two apart, or `None` when
    /// it is over what a new rule may use.
    pub(crate) fn cost(match_type: &PathMatchType, pattern: &str) -> Option<usize> {
        if *match_type != PathMatchType::Regex {
            return Some(pattern.len());
        }
        [1 << 16, 1 << 18, 1 << 20].into_iter().find(|limit| {
            RegexBuilder::new(pattern)
                .case_insensitive(true)
                .size_limit(*limit)
                .build()
                .is_ok()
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
            Self::Prefix(prefix) => prefix_matches(prefix, path),
            Self::Regex(regex) => regex.is_match(path),
        }
    }
}

struct CustomRule {
    rule_id: super::RuleId,
    matcher: PathMatcher,
    allowed: SourceList,
    verdict: WafVerdict,
}

impl CustomRule {
    fn allows(&self, request: &WafRequest<'_>) -> bool {
        self.allowed
            .contains(request.client_ip, request.ip_sets.as_ref())
    }
}

pub(super) struct PathPolicy {
    builtin: Option<WafVerdict>,
    lfi: Option<LfiPolicy>,
    injections: Vec<InjectionPolicy>,
    custom_rules: Vec<CustomRule>,
}

pub(super) struct InjectionPolicy {
    pub(super) kind: InjectionKind,
    pub(super) verdict: WafVerdict,
    inspect_path: bool,
    inspect_query: bool,
    inspect_cookies: bool,
    pub(super) body_bytes: usize,
}

impl InjectionPolicy {
    fn compile(
        kind: InjectionKind,
        config: &InjectionConfig,
        domain: &DomainConfig,
        verdict: impl Fn(RuleAction) -> WafVerdict,
        errors: &mut Vec<WafConfigError>,
    ) -> Option<Self> {
        if !config.enabled {
            return None;
        }
        if config.inspect_form_body_bytes > MAX_LFI_BODY_BYTES {
            errors.push(WafConfigError::InjectionBodyTooLarge {
                domain: domain.domain.clone(),
                filter: kind.config_name(),
                bytes: config.inspect_form_body_bytes,
                max: MAX_LFI_BODY_BYTES,
            });
        }
        let body_limit = config
            .inspect_form_body_bytes
            .min(MAX_LFI_BODY_BYTES)
            .min(domain.limits.max_request_body_size);
        Some(Self {
            kind,
            verdict: verdict(config.action),
            inspect_path: config.inspect_path,
            inspect_query: config.inspect_query,
            inspect_cookies: config.inspect_cookies,
            body_bytes: usize::try_from(body_limit).unwrap_or(usize::MAX),
        })
        .filter(|policy| policy.verdict.stops_pipeline())
    }

    fn inspect<'a>(
        &self,
        request: &WafRequest<'a>,
        shared: &mut SharedValues<'a>,
    ) -> Option<&'static str> {
        let uri = request.req.uri();
        let kind = self.kind;
        let keep = shared.keep;
        let path = self
            .inspect_path
            .then(|| scan_at(&mut shared.path, keep, 0, uri.path().as_bytes(), kind))
            .flatten();
        path.or_else(|| {
            uri.query()
                .filter(|_| self.inspect_query)
                .and_then(|query| {
                    lfi::query_fields(query.as_bytes())
                        .enumerate()
                        .find_map(|(at, value)| scan_at(&mut shared.query, keep, at, value, kind))
                })
        })
        .or_else(|| {
            self.inspect_cookies
                .then(|| {
                    lfi::cookie_fields(request.req.headers())
                        .enumerate()
                        .find_map(|(at, value)| scan_at(&mut shared.cookies, keep, at, value, kind))
                })
                .flatten()
        })
    }
}

/// The request's values as the injection policies prepare them, so that SQLi and XSS decode and
/// normalize each value once. Policies walk the values in the same order, so each list only grows.
struct SharedValues<'a> {
    keep: bool,
    path: Vec<Option<inject::Prepared<'a>>>,
    query: Vec<Option<inject::Prepared<'a>>>,
    cookies: Vec<Option<inject::Prepared<'a>>>,
}

fn scan_at<'a>(
    prepared: &mut Vec<Option<inject::Prepared<'a>>>,
    keep: bool,
    at: usize,
    value: &'a [u8],
    kind: InjectionKind,
) -> Option<&'static str> {
    if !keep {
        return inject::scan(value, kind);
    }
    if let Some(value) = prepared.get(at) {
        return value.as_ref()?.first(kind);
    }
    let value = inject::prepare(value);
    let rule = value.as_ref().and_then(|value| value.first(kind));
    prepared.push(value);
    rule
}

pub(super) struct LfiPolicy {
    pub(super) verdict: WafVerdict,
    inspect_query: bool,
    inspect_cookies: bool,
    pub(super) body_bytes: usize,
    pub(super) targets: LfiTargets,
}

impl LfiPolicy {
    fn inspect(&self, request: &WafRequest<'_>) -> Option<LfiRule> {
        inspect_request_line(request.req.uri(), &self.targets, self.inspect_query).or_else(|| {
            self.inspect_cookies
                .then(|| lfi::scan_cookies(request.req.headers(), &self.targets))
                .flatten()
        })
    }
}

impl PathPolicy {
    pub(super) fn lfi(&self) -> Option<&LfiPolicy> {
        self.lfi.as_ref()
    }

    pub(super) fn injections(&self) -> &[InjectionPolicy] {
        &self.injections
    }
}

/// What the LFI filter finds in a request line: the path, and with `inspect_query` each query value.
#[must_use]
pub fn inspect_request_line(
    uri: &Uri,
    targets: &LfiTargets,
    inspect_query: bool,
) -> Option<LfiRule> {
    lfi::scan(uri.path().as_bytes(), Placement::Path, targets).or_else(|| {
        uri.query()
            .filter(|_| inspect_query)
            .and_then(|query| lfi::scan_query(query.as_bytes(), targets))
    })
}

/// The built-in filter's verdict on a parsed path: traversal, deeper encoding than any client
/// needs, or a sensitive file. With `lfi_covers_query`, traversal that is only in the query is left
/// to the LFI filter, which reports it per value.
#[must_use]
pub fn builtin_rule(path: &RequestPath<'_>, lfi_covers_query: bool) -> Option<&'static str> {
    let traversal = if lfi_covers_query {
        path.path_traversal
    } else {
        path.traversal
    };
    if traversal {
        Some("path:traversal")
    } else if path.over_encoded {
        Some("path:over-encoded")
    } else if path.normalized.split('/').any(is_sensitive_segment) {
        Some("path:sensitive-file")
    } else {
        None
    }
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

            custom_rules.push(CustomRule {
                rule_id: format!("path:{}", rule.id).into(),
                matcher,
                allowed: parse_sources(&rule.allowed_sources),
                verdict: verdict(rule.action),
            });
        }

        let lfi = &filter.lfi;
        if lfi.inspect_form_body_bytes > MAX_LFI_BODY_BYTES {
            errors.push(WafConfigError::LfiBodyTooLarge {
                domain: domain.domain.clone(),
                bytes: lfi.inspect_form_body_bytes,
                max: MAX_LFI_BODY_BYTES,
            });
        }
        let body_limit = lfi
            .inspect_form_body_bytes
            .min(MAX_LFI_BODY_BYTES)
            .min(domain.limits.max_request_body_size);

        let injections = [
            (InjectionKind::Sqli, &filter.sqli),
            (InjectionKind::Xss, &filter.xss),
        ]
        .into_iter()
        .filter_map(|(kind, config)| {
            InjectionPolicy::compile(kind, config, domain, verdict, errors)
        })
        .collect();

        Self {
            injections,
            builtin: filter
                .builtin_security_filters
                .then(|| verdict(filter.builtin_action))
                .filter(|verdict| verdict.stops_pipeline()),
            lfi: lfi
                .enabled
                .then(|| LfiPolicy {
                    verdict: verdict(lfi.action),
                    inspect_query: lfi.inspect_query,
                    inspect_cookies: lfi.inspect_cookies,
                    body_bytes: usize::try_from(body_limit).unwrap_or(usize::MAX),
                    targets: LfiTargets::with_extra(lfi.extra_targets.iter().map(String::as_str)),
                })
                .filter(|policy| policy.verdict.stops_pipeline()),
            custom_rules,
        }
    }
}

/// An entry that is not a valid network is taken for a set name, which fails closed: a typo
/// matches nobody rather than everybody.
pub(super) fn parse_sources(sources: &[String]) -> SourceList {
    let mut ips = IpList::new();
    let mut sets = Vec::new();
    for source in sources {
        let source = source.trim();
        match parse_cidr_entry(source) {
            Some(network) => ips.insert(network),
            None if source.starts_with("group:") || source.starts_with("AS") => {
                sets.push(crate::ipset::asn_set_name(source).unwrap_or_else(|| source.to_owned()));
            }
            None => sets.push(source.to_owned()),
        }
    }
    SourceList { ips, sets }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PathFilter;

impl WafRule for PathFilter {
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        let policy = &request.policy?.path;
        let path = &request.path;

        let lfi_covers_query = policy.lfi.as_ref().is_some_and(|lfi| lfi.inspect_query);
        if let Some(verdict) = policy.builtin
            && let Some(rule_id) = builtin_rule(path, lfi_covers_query)
            && request.settle(verdict).stops_pipeline()
        {
            return Some(WafDecision::new(rule_id, verdict));
        }

        if let Some(lfi) = &policy.lfi
            && let Some(rule) = lfi.inspect(request)
            && request.settle(lfi.verdict).stops_pipeline()
        {
            return Some(WafDecision::new(rule.rule_id(), lfi.verdict));
        }

        let mut shared = SharedValues {
            keep: policy.injections.len() > 1,
            path: Vec::new(),
            query: Vec::new(),
            cookies: Vec::new(),
        };
        for injection in &policy.injections {
            if let Some(rule_id) = injection.inspect(request, &mut shared)
                && request.settle(injection.verdict).stops_pipeline()
            {
                return Some(WafDecision::new(rule_id, injection.verdict));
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
    fn backslashes_separate_segments_like_slashes() {
        for (raw, normalized, traversal, over_encoded) in [
            ("/a%5cb", "/a/b", false, false),
            ("/a%5c", "/a/", false, false),
            ("/a%5c..%5cb", "/b", true, false),
            ("/x/%5c%5c/y", "/x/y", false, false),
            ("/a%5c%2e%2e%5cetc%5cpasswd", "/etc/passwd", true, false),
            ("/dir%5c%2f", "/dir/", false, false),
            ("/%u005cadmin%u005c", "/admin/", false, false),
            ("/a%255cb", "/a/b", false, false),
            ("/%ff/x%5c", "/\u{FFFD}/x/", false, false),
            ("/a;b%5c/.", "/a", false, false),
            ("/%5c", "/", false, false),
            ("/a//b%5c%5c", "/a/b/", false, false),
            ("/a%25%5c", "/a%/", false, false),
        ] {
            let uri: Uri = raw.parse().expect("uri");
            let path = RequestPath::parse(&uri);
            assert_eq!(
                (path.normalized.as_ref(), path.traversal, path.over_encoded),
                (normalized, traversal, over_encoded),
                "{raw}"
            );
        }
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
