//! A domain's redirect rules, as nginx `return 301` and `rewrite … permanent` write them.

use crate::config::{DomainConfig, MAX_REDIRECTS, RedirectRule, RouteMatch};
use crate::server::handler::{ReqBody, RespBody, empty_response_body};
use crate::waf::normalized_path;
use http::header::{HeaderValue, LOCATION};
use http::{Request, Response, StatusCode};
use regex::Regex;
use std::borrow::Cow;
use std::fmt::Write as _;

const STATUSES: [u16; 5] = [301, 302, 303, 307, 308];

enum Matcher {
    Exact(String),
    Prefix(String),
    Regex(Regex),
}

impl Matcher {
    fn compile(rule: &RedirectRule) -> Result<Self, String> {
        let from = rule.from.trim();
        match rule.match_type {
            RouteMatch::Regex => regex::RegexBuilder::new(from)
                .size_limit(1 << 20)
                .build()
                .map(Self::Regex)
                .map_err(|err| err.to_string()),
            _ if !from.starts_with('/') => Err("`from` starts with `/`".to_string()),
            RouteMatch::Exact => Ok(Self::Exact(from.to_string())),
            RouteMatch::Prefix => Ok(Self::Prefix(from.trim_end_matches('/').to_string())),
        }
    }
}

struct Rule {
    matcher: Matcher,
    to: String,
    status: StatusCode,
    keep_query: bool,
}

/// A domain's rules, compiled once per configuration.
#[derive(Default)]
pub(crate) struct Redirects {
    rules: Vec<Rule>,
}

pub fn validate_redirects(rules: &[RedirectRule], domain: &str) -> Result<(), String> {
    if rules.len() > MAX_REDIRECTS {
        return Err(format!("{domain}: more than {MAX_REDIRECTS} redirects"));
    }
    for rule in rules {
        let from = &rule.from;
        Matcher::compile(rule).map_err(|err| format!("{domain}: redirect `{from}`: {err}"))?;
        if rule.to.trim().is_empty() {
            return Err(format!("{domain}: redirect `{from}` has no `to`"));
        }
        if !STATUSES.contains(&rule.status) {
            return Err(format!(
                "{domain}: redirect `{from}`: status {} is not one of 301, 302, 303, 307 or 308",
                rule.status
            ));
        }
    }
    Ok(())
}

impl Redirects {
    /// Rules that do not compile are left out here; `check-config` and the panel refuse them.
    pub(crate) fn compile(domain: &DomainConfig) -> Self {
        let rules = domain
            .redirects
            .iter()
            .filter_map(|rule| {
                Some(Rule {
                    matcher: Matcher::compile(rule).ok()?,
                    to: rule.to.trim().to_string(),
                    status: StatusCode::from_u16(rule.status)
                        .ok()
                        .filter(|status| status.is_redirection())?,
                    keep_query: rule.keep_query,
                })
            })
            .collect();
        Self { rules }
    }

    /// The first rule that matches answers.
    pub(crate) fn answer(&self, req: &Request<ReqBody>, host: &str) -> Option<Response<RespBody>> {
        if self.rules.is_empty() {
            return None;
        }
        let uri = req.uri();
        let normalized = normalized_path(uri);
        let raw = uri.path();
        let query = uri.query();
        self.rules.iter().find_map(|rule| {
            let location = rule.location(&normalized, raw, query, host)?;
            let value = HeaderValue::from_str(&location).ok()?;
            let mut resp = Response::new(empty_response_body());
            *resp.status_mut() = rule.status;
            resp.headers_mut().insert(LOCATION, value);
            Some(resp)
        })
    }
}

impl Rule {
    fn location(&self, path: &str, raw: &str, query: Option<&str>, host: &str) -> Option<String> {
        let mut target = match &self.matcher {
            Matcher::Exact(exact) => (path == exact).then(|| self.to.clone())?,
            Matcher::Prefix(prefix) => {
                let rest = path.strip_prefix(prefix.as_str())?;
                if !(rest.is_empty() || rest.starts_with('/')) {
                    return None;
                }
                // The raw path keeps the client's escapes; the normalized one is the fallback when
                // the prefix was spelled with escapes or does not end at a slash there: after
                // `https://host`, a rest such as `;@other` would name another host.
                let rest = raw
                    .strip_prefix(prefix.as_str())
                    .filter(|raw| raw.is_empty() || raw.starts_with('/'))
                    .map_or_else(|| encode_path(rest), Cow::Borrowed);
                join(&self.to, &rest)
            }
            Matcher::Regex(regex) => {
                let captures = regex.captures(path)?;
                let mut out = String::with_capacity(self.to.len());
                let mut chars = self.to.chars().peekable();
                while let Some(c) = chars.next() {
                    if c == '$'
                        && let Some(digit) = chars.peek().and_then(|d| d.to_digit(10))
                    {
                        chars.next();
                        let group = captures.get(digit as usize).map_or("", |m| m.as_str());
                        if changes_host(&out, group, chars.peek()) {
                            out.push('/');
                        }
                        out.push_str(&encode_path(group));
                    } else {
                        out.push(c);
                    }
                }
                out
            }
        };
        let request_uri = match query {
            Some(query) => format!("{raw}?{query}"),
            None => raw.to_string(),
        };
        target = target
            .replace("{request_uri}", &request_uri)
            .replace("{host}", host)
            .replace("{path}", raw)
            .replace("{query}", query.unwrap_or_default());
        if self.keep_query
            && let Some(query) = query
            && !target.contains('?')
        {
            target.push('?');
            target.push_str(query);
        }
        // What the client sent must not turn a local target into `//host` or `/\\host`, which
        // browsers follow to another site. A rule meant for another site names it in `to`.
        if !is_network_path(&self.to) && is_network_path(&target) {
            target = format!("/{}", target.trim_start_matches(['/', '\\']));
        }
        Some(target)
    }
}

/// Whether a capture put right after a host that `to` names, as in `https://example.com$1`, would
/// go on with the host instead of starting the path: `@evil.com` or `.evil.com`. Plain letters and
/// digits stay part of it, as `https://shop$1/` means them to.
fn changes_host(before: &str, group: &str, after: Option<&char>) -> bool {
    let in_host = before
        .split_once("//")
        .is_some_and(|(_, host)| !host.is_empty() && !host.contains(['/', '?', '#', '\\']));
    in_host
        && after.is_none_or(|c| matches!(c, '/' | '?' | '#' | '$'))
        && !group.starts_with(['/', '?', '#'])
        && !group
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_network_path(location: &str) -> bool {
    let mut bytes = location.bytes();
    bytes.next() == Some(b'/') && matches!(bytes.next(), Some(b'/' | b'\\'))
}

/// `to` plus what followed the prefix, with one slash between them.
fn join(to: &str, rest: &str) -> String {
    match (to.ends_with('/'), rest.strip_prefix('/')) {
        (true, Some(tail)) => format!("{to}{tail}"),
        _ => format!("{to}{rest}"),
    }
}

/// Escapes what a `Location` header cannot carry, so a decoded path still makes a valid header.
fn encode_path(text: &str) -> Cow<'_, str> {
    if text.bytes().all(|b| b.is_ascii_graphic()) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() * 3);
    for b in text.bytes() {
        if b.is_ascii_graphic() {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(from: &str, match_type: RouteMatch, to: &str) -> RedirectRule {
        RedirectRule {
            from: from.to_string(),
            match_type,
            to: to.to_string(),
            status: 301,
            keep_query: true,
        }
    }

    fn redirects(rules: Vec<RedirectRule>) -> Redirects {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
        }))
        .expect("domain");
        domain.redirects = rules;
        Redirects::compile(&domain)
    }

    fn location(redirects: &Redirects, uri: &str) -> Option<(u16, String)> {
        let req = Request::builder()
            .uri(uri)
            .body(empty_response_body())
            .expect("request");
        redirects.answer(&req, "example.com").map(|resp| {
            (
                resp.status().as_u16(),
                resp.headers()[LOCATION]
                    .to_str()
                    .expect("ascii")
                    .to_string(),
            )
        })
    }

    #[test]
    fn a_local_target_never_becomes_another_site() {
        let rules = redirects(vec![
            rule("/old", RouteMatch::Prefix, "/"),
            rule("^/re(/.*)$", RouteMatch::Regex, "/$1"),
        ]);
        let at = |uri| location(&rules, uri).map(|(_, to)| to);
        assert_eq!(at("/old//evil.com"), Some("/evil.com".to_string()));
        assert_eq!(at("/old///evil.com?x=1"), Some("/evil.com?x=1".to_string()));
        assert_eq!(at("/old/a"), Some("/a".to_string()));
        assert_eq!(at("/re/evil.com"), Some("/evil.com".to_string()));

        let cdn = redirects(vec![rule("/cdn", RouteMatch::Prefix, "//cdn.example.com/")]);
        assert_eq!(
            location(&cdn, "/cdn/x").map(|(_, to)| to),
            Some("//cdn.example.com/x".to_string())
        );
    }

    #[test]
    fn a_prefix_redirect_keeps_the_host_it_names() {
        let rules = redirects(vec![rule(
            "/blog",
            RouteMatch::Prefix,
            "https://blog.example.com",
        )]);
        for uri in [
            "/blog;@evil.example/x",
            "/blog;@evil.example",
            "/blog%2f@evil.example/",
            "/blog;.evil.example/x",
            "/blog/a%20b",
            "/blog",
        ] {
            let (_, to) = location(&rules, uri).expect(uri);
            let host = to.parse::<http::Uri>().expect("uri");
            assert_eq!(
                host.authority().map(|a| a.as_str()),
                Some("blog.example.com"),
                "{uri} -> {to}"
            );
        }
        assert_eq!(
            location(&rules, "/blog/a%20b").map(|(_, to)| to),
            Some("https://blog.example.com/a%20b".to_string())
        );
    }

    #[test]
    fn a_capture_after_a_host_starts_the_path() {
        let to = |from: &str, to: &str, uri: &str| {
            let rules = redirects(vec![rule(from, RouteMatch::Regex, to)]);
            location(&rules, uri).expect(uri).1
        };
        let site = "https://new.example.com$1";
        for (uri, expected) in [
            ("/old/a", "https://new.example.com/a"),
            ("/old", "https://new.example.com"),
            ("/old@evil.com", "https://new.example.com/@evil.com"),
            ("/old.evil.com", "https://new.example.com/.evil.com"),
            ("/old:80@evil.com", "https://new.example.com/:80@evil.com"),
        ] {
            assert_eq!(to("^/old(.*)$", site, uri), expected);
        }
        assert_eq!(
            to(r"^/s(\d+)/", "https://srv$1.example.com/", "/s12/x"),
            "https://srv12.example.com/"
        );
        assert_eq!(
            to("^/to/(.*)$", "https://$1", "/to/other.example"),
            "https://other.example"
        );
    }

    #[test]
    fn prefixes_carry_the_rest_of_the_path_and_the_query() {
        let rules = redirects(vec![
            rule("/old", RouteMatch::Prefix, "/new"),
            rule("/blog/", RouteMatch::Prefix, "https://blog.example.com/"),
        ]);
        let at = |uri| location(&rules, uri).map(|(_, to)| to);
        assert_eq!(at("/old"), Some("/new".to_string()));
        assert_eq!(at("/old/a/b?x=1"), Some("/new/a/b?x=1".to_string()));
        assert_eq!(at("/older"), None);
        assert_eq!(
            at("/blog/2024/post"),
            Some("https://blog.example.com/2024/post".to_string())
        );
        assert_eq!(at("/elsewhere"), None);
    }

    #[test]
    fn a_whole_domain_moves_with_one_rule() {
        let rules = redirects(vec![rule(
            "/",
            RouteMatch::Prefix,
            "https://new.example.com",
        )]);
        assert_eq!(
            location(&rules, "/a/b?c=d"),
            Some((301, "https://new.example.com/a/b?c=d".to_string()))
        );
        assert_eq!(
            location(&rules, "/"),
            Some((301, "https://new.example.com/".to_string()))
        );
    }

    #[test]
    fn regexes_fill_in_their_groups_and_placeholders() {
        let mut moved = rule(
            r"^/item/(\d+)$",
            RouteMatch::Regex,
            "/products/$1?from={host}",
        );
        moved.status = 308;
        let rules = redirects(vec![moved, rule("/exact", RouteMatch::Exact, "/{query}")]);
        assert_eq!(
            location(&rules, "/item/42?x=1"),
            Some((308, "/products/42?from=example.com".to_string()))
        );
        assert_eq!(location(&rules, "/item/x"), None);
        let mut whole = rule(
            "^/",
            RouteMatch::Regex,
            "https://new.example.com{request_uri}",
        );
        whole.keep_query = false;
        let moved = redirects(vec![whole]);
        assert_eq!(
            location(&moved, "/a?b=c").map(|(_, to)| to),
            Some("https://new.example.com/a?b=c".to_string())
        );
        assert_eq!(location(&rules, "/exact/"), None);
        assert_eq!(
            location(&rules, "/exact?a=b").map(|(_, to)| to),
            Some("/a=b?a=b".to_string())
        );
    }

    #[test]
    fn keep_query_off_drops_it() {
        let mut plain = rule("/old", RouteMatch::Prefix, "/new");
        plain.keep_query = false;
        let rules = redirects(vec![plain]);
        assert_eq!(
            location(&rules, "/old?x=1").map(|(_, to)| to),
            Some("/new".to_string())
        );
    }

    #[test]
    fn bad_rules_are_named() {
        let check = |rules: Vec<RedirectRule>| validate_redirects(&rules, "example.com");
        assert_eq!(check(vec![rule("/a", RouteMatch::Prefix, "/b")]), Ok(()));
        assert!(check(vec![rule("a", RouteMatch::Prefix, "/b")]).is_err());
        assert!(check(vec![rule("(", RouteMatch::Regex, "/b")]).is_err());
        assert!(check(vec![rule("/a", RouteMatch::Prefix, " ")]).is_err());
        let mut odd = rule("/a", RouteMatch::Prefix, "/b");
        odd.status = 200;
        assert!(check(vec![odd]).is_err_and(|err| err.contains("200")));
    }
}
