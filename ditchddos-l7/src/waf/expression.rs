use super::antibot::SOURCE_CATEGORIES;
use super::inject::{self, InjectionKind};
use super::lfi::{self, LfiTargets};
use super::login::form_decoded;
use super::path::{builtin_rule, inspect_request_line};
use super::policy::{IpList, WafConfigError};
use super::{WafDecision, WafRequest, WafRule, WafVerdict};
use crate::config::{Condition, DomainConfig, ExprAction, ExprField, ExprOp, Predicate, WafMode};
use crate::ipset::{asn_set_name, parse_cidr_entry, strip_cidr_suffix};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use http::header::{HeaderName, ORIGIN, REFERER, USER_AGENT};
use http::{StatusCode, Version};
use regex::{Regex, RegexBuilder};
use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Suspect {
    Path,
    Lfi,
    Sqli,
    Xss,
}

enum Text {
    Agent,
    Path,
    Referer,
    RefererHost,
    Method,
    Host,
    HttpVersion,
    Header(HeaderName),
    Cookie(String),
    Query(Option<String>),
    Ja4,
    Http2Fingerprint,
}

enum Check {
    Ips(Box<IpList>),
    Sets(Vec<String>),
    Asns(Vec<String>),
    Countries(Vec<String>),
    Sources(Vec<Source>),
    Agents(Vec<String>),
    Suspects(Vec<Suspect>),
    Equals(Text, Vec<String>),
    Contains(Text, AhoCorasick),
    Prefix(Text, String),
    Suffix(Text, String),
    Pattern(Text, Regex),
}

#[derive(Debug, Clone, Copy)]
enum Source {
    BadNetwork,
    UptimeMonitor,
    VerifiedBot,
    KnownBot,
    Agent(usize),
}

impl Source {
    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "bad_network" => Self::BadNetwork,
            "uptime_monitor" => Self::UptimeMonitor,
            "verified_bot" => Self::VerifiedBot,
            "known_bot" => Self::KnownBot,
            _ => Self::Agent(
                SOURCE_CATEGORIES
                    .iter()
                    .find(|(_, category)| *category == name)?
                    .0,
            ),
        })
    }
}

enum Node {
    All(Vec<Node>),
    Any(Vec<Node>),
    Not(Box<Node>),
    Test { negate: bool, check: Check },
}

struct Rule {
    id: super::RuleId,
    observe: bool,
    reads_path: bool,
    when: Node,
    then: ExprAction,
    otherwise: Option<ExprAction>,
}

/// The ordered rules of a domain in `advanced` mode.
pub(super) struct ExpressionPolicy {
    advanced: bool,
    rules: Vec<Rule>,
    lfi: LfiTargets,
}

impl ExpressionPolicy {
    pub(super) fn compile(domain: &DomainConfig, errors: &mut Vec<WafConfigError>) -> Self {
        let waf = &domain.waf;
        let advanced = waf.mode == WafMode::Advanced;
        let mut rules = Vec::new();
        if advanced {
            for rule in waf.expression_rules.iter().filter(|rule| rule.enabled) {
                match compile_node(&rule.when) {
                    Ok(when) => rules.push(Rule {
                        id: format!("expr:{}", rule.name.trim()).into(),
                        observe: rule.observe,
                        reads_path: reads_path(&rule.when),
                        when,
                        then: rule.then,
                        otherwise: rule.otherwise,
                    }),
                    Err(message) => errors.push(WafConfigError::Expression {
                        domain: domain.domain.clone(),
                        rule: rule.name.clone(),
                        message,
                    }),
                }
            }
        }
        Self {
            advanced,
            rules,
            lfi: LfiTargets::with_extra(
                waf.path_filter.lfi.extra_targets.iter().map(String::as_str),
            ),
        }
    }

    /// The expression rules take over from the network, geo and bot rules.
    pub(super) const fn replaces_basic(&self) -> bool {
        self.advanced
    }
}

fn list(predicate: &Predicate) -> Vec<String> {
    // Its values hold commas.
    let separators: &[char] = if predicate.field == ExprField::Http2Fingerprint {
        &[' ', '\n']
    } else {
        &[',', '\n']
    };
    match predicate.op {
        ExprOp::In | ExprOp::NotIn => predicate
            .values
            .iter()
            .chain(std::iter::once(&predicate.value))
            .flat_map(|raw| raw.split(separators))
            .map(|item| item.trim().to_owned())
            .filter(|item| !item.is_empty())
            .collect(),
        _ => vec![predicate.value.trim().to_owned()],
    }
}

/// Read literally, `ip is not A OR ip is not B` holds for every client, since A is not B. Whoever
/// writes it means "is none of A, B", so negated tests of one field in an OR group are joined into
/// one `not_in` over all their values, in place of the first of them.
fn merge_negations(of: &[Condition]) -> Vec<Condition> {
    let negated = |condition: &Condition| match condition {
        Condition::Match(predicate) if matches!(predicate.op, ExprOp::Ne | ExprOp::NotIn) => {
            Some((predicate.field, predicate.name.to_ascii_lowercase()))
        }
        _ => None,
    };
    let mut merged: Vec<Condition> = Vec::with_capacity(of.len());
    for condition in of {
        let Some(tested) = negated(condition) else {
            merged.push(condition.clone());
            continue;
        };
        let Condition::Match(predicate) = condition else {
            continue;
        };
        match merged
            .iter_mut()
            .find(|earlier| negated(earlier).as_ref() == Some(&tested))
        {
            Some(Condition::Match(first)) => {
                let mut values = list(first);
                values.extend(list(predicate));
                *first = Predicate {
                    field: first.field,
                    name: first.name.clone(),
                    op: ExprOp::NotIn,
                    value: String::new(),
                    values,
                };
            }
            _ => merged.push(condition.clone()),
        }
    }
    merged
}

fn reads_path(condition: &Condition) -> bool {
    match condition {
        Condition::All { of } | Condition::Any { of } => of.iter().any(reads_path),
        Condition::Not { of } => reads_path(of),
        Condition::Match(predicate) => predicate.field == ExprField::UriPath,
    }
}

fn compile_node(condition: &Condition) -> Result<Node, String> {
    Ok(match condition {
        Condition::All { of } => Node::All(of.iter().map(compile_node).collect::<Result<_, _>>()?),
        Condition::Any { of } => Node::Any(
            merge_negations(of)
                .iter()
                .map(compile_node)
                .collect::<Result<_, _>>()?,
        ),
        Condition::Not { of } => Node::Not(Box::new(compile_node(of)?)),
        Condition::Match(predicate) => compile_predicate(predicate)?,
    })
}

fn compile_predicate(predicate: &Predicate) -> Result<Node, String> {
    let items = list(predicate);
    if items.is_empty() {
        return Err("a condition has no value".into());
    }
    let name = predicate.name.trim();
    match predicate.field.takes_name() {
        Some(true) if name.is_empty() => {
            return Err(format!("{:?} needs a name", predicate.field));
        }
        None if !name.is_empty() => {
            return Err(format!("{:?} takes no name", predicate.field));
        }
        _ => {}
    }
    let negate = matches!(predicate.op, ExprOp::Ne | ExprOp::NotIn);
    let membership = matches!(
        predicate.op,
        ExprOp::Eq | ExprOp::Ne | ExprOp::In | ExprOp::NotIn
    );
    let check = match predicate.field {
        ExprField::ClientIp
        | ExprField::IpSet
        | ExprField::Asn
        | ExprField::Country
        | ExprField::Source
        | ExprField::AgentSet
        | ExprField::Suspect
            if !membership =>
        {
            return Err(format!(
                "{:?} takes is, is not, in or not in",
                predicate.field
            ));
        }
        ExprField::ClientIp => {
            let mut ips = IpList::new();
            for item in &items {
                ips.insert(
                    parse_cidr_entry(item)
                        .ok_or_else(|| format!("`{item}` is not an IP or CIDR"))?,
                );
            }
            Check::Ips(Box::new(ips))
        }
        ExprField::IpSet => Check::Sets(
            items
                .iter()
                .map(|item| strip_cidr_suffix(item.strip_prefix("set:").unwrap_or(item)).to_owned())
                .collect(),
        ),
        ExprField::Asn => Check::Asns(
            items
                .iter()
                .map(|item| {
                    asn_set_name(item).ok_or_else(|| format!("`{item}` is not an AS number"))
                })
                .collect::<Result<_, _>>()?,
        ),
        ExprField::Country => Check::Countries(
            items
                .iter()
                .map(|item| {
                    let code = item.to_ascii_uppercase();
                    if code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_alphabetic()) {
                        Ok(code)
                    } else {
                        Err(format!("`{item}` is not a two-letter country code"))
                    }
                })
                .collect::<Result<_, _>>()?,
        ),
        ExprField::Source => Check::Sources(
            items
                .iter()
                .map(|item| {
                    let name = item.to_ascii_lowercase();
                    crate::config::SOURCES
                        .contains(&name.as_str())
                        .then(|| Source::named(&name))
                        .flatten()
                        .ok_or_else(|| format!("`{item}` is not a known source"))
                })
                .collect::<Result<_, _>>()?,
        ),
        ExprField::AgentSet => Check::Agents(
            items
                .iter()
                .map(|item| {
                    let name = item.to_ascii_lowercase();
                    crate::agents::check_category(&name)
                        .map(|()| name)
                        .map_err(|reason| format!("`{item}`: {reason}"))
                })
                .collect::<Result<_, _>>()?,
        ),
        ExprField::Suspect => Check::Suspects(
            items
                .iter()
                .map(|item| match item.to_ascii_lowercase().as_str() {
                    "suspect_path" | "path" => Ok(vec![Suspect::Path]),
                    "lfi" => Ok(vec![Suspect::Lfi]),
                    "sqli" => Ok(vec![Suspect::Sqli]),
                    "xss" => Ok(vec![Suspect::Xss]),
                    "any" => Ok(vec![
                        Suspect::Path,
                        Suspect::Lfi,
                        Suspect::Sqli,
                        Suspect::Xss,
                    ]),
                    other => Err(format!("`{other}` is not a suspect kind")),
                })
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .flatten()
                .collect(),
        ),
        ExprField::UserAgent
        | ExprField::UriPath
        | ExprField::Referer
        | ExprField::RefererHost
        | ExprField::Method
        | ExprField::Host
        | ExprField::HttpVersion
        | ExprField::Header
        | ExprField::Cookie
        | ExprField::Query
        | ExprField::Ja4
        | ExprField::Http2Fingerprint => {
            let compiled = match predicate.field {
                ExprField::UserAgent => Text::Agent,
                ExprField::Referer => Text::Referer,
                ExprField::RefererHost => Text::RefererHost,
                ExprField::Method => Text::Method,
                ExprField::Host => Text::Host,
                ExprField::HttpVersion => Text::HttpVersion,
                ExprField::Header => Text::Header(
                    HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes())
                        .map_err(|_| format!("`{name}` is not a header name"))?,
                ),
                ExprField::Cookie => Text::Cookie(name.to_owned()),
                ExprField::Query => Text::Query((!name.is_empty()).then(|| name.to_owned())),
                ExprField::Ja4 => Text::Ja4,
                ExprField::Http2Fingerprint => Text::Http2Fingerprint,
                _ => Text::Path,
            };
            let text = move || compiled;
            let items: Vec<String> = if predicate.field == ExprField::HttpVersion && membership {
                items
                    .iter()
                    .map(|item| http_version(item))
                    .collect::<Result<_, _>>()?
            } else {
                items
            };
            let first = items[0].clone();
            match predicate.op {
                ExprOp::Eq | ExprOp::Ne | ExprOp::In | ExprOp::NotIn => Check::Equals(
                    text(),
                    items.iter().map(|item| item.to_ascii_lowercase()).collect(),
                ),
                ExprOp::Contains => Check::Contains(
                    text(),
                    AhoCorasickBuilder::new()
                        .ascii_case_insensitive(true)
                        .build([first.as_bytes()])
                        .map_err(|err| format!("invalid text `{first}`: {err}"))?,
                ),
                ExprOp::StartsWith => Check::Prefix(text(), first.to_ascii_lowercase()),
                ExprOp::EndsWith => Check::Suffix(text(), first.to_ascii_lowercase()),
                ExprOp::Matches => Check::Pattern(
                    text(),
                    RegexBuilder::new(&first)
                        .case_insensitive(true)
                        .size_limit(1 << 20)
                        .build()
                        .map_err(|err| format!("invalid regex `{first}`: {err}"))?,
                ),
            }
        }
    };
    Ok(Node::Test { negate, check })
}

impl Check {
    fn holds(&self, request: &WafRequest<'_>, lfi: &LfiTargets) -> bool {
        let lookup = request.ip_sets.as_ref();
        match self {
            Self::Ips(ips) => ips.contains(request.client_ip),
            Self::Sets(names) => {
                lookup.is_some_and(|lookup| names.iter().any(|name| lookup.contains(name)))
            }
            Self::Asns(names) => lookup.is_some_and(|lookup| {
                lookup.asn_sets().any(|set| {
                    names
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(&set.name))
                })
            }),
            Self::Countries(codes) => lookup
                .and_then(|lookup| lookup.country())
                .is_some_and(|country| codes.iter().any(|code| code.eq_ignore_ascii_case(country))),
            Self::Agents(names) => {
                let (sets, found) = (request.agent_sets(), request.agent_match());
                names.iter().any(|name| sets.has(found, name))
            }
            Self::Sources(wanted) => wanted.iter().any(|source| match *source {
                Source::BadNetwork => lookup.is_some_and(|lookup| lookup.is_malicious()),
                Source::UptimeMonitor => lookup.is_some_and(|lookup| lookup.is_uptime_monitor()),
                Source::VerifiedBot => lookup.is_some_and(|lookup| lookup.is_verified_bot()),
                Source::KnownBot => {
                    let found = request.agent_match();
                    SOURCE_CATEGORIES.iter().any(|&(bit, _)| found.has(bit))
                }
                Source::Agent(bit) => request.agent_match().has(bit),
            }),
            Self::Suspects(kinds) => kinds.iter().any(|kind| suspect(*kind, request, lfi)),
            Self::Equals(text, items) => any_text(text, request, |value| {
                let trimmed = value.trim_end_matches('/');
                items.iter().any(|item| {
                    item.eq_ignore_ascii_case(value)
                        || (matches!(text, Text::Path)
                            && item.trim_end_matches('/').eq_ignore_ascii_case(trimmed))
                })
            }),
            Self::Contains(text, needle) => {
                any_text(text, request, |value| needle.is_match(value.as_bytes()))
            }
            Self::Prefix(text, needle) => any_text(text, request, |value| {
                value
                    .as_bytes()
                    .get(..needle.len())
                    .is_some_and(|start| start.eq_ignore_ascii_case(needle.as_bytes()))
            }),
            Self::Suffix(text, needle) => any_text(text, request, |value| {
                value.len().checked_sub(needle.len()).is_some_and(|from| {
                    value.as_bytes()[from..].eq_ignore_ascii_case(needle.as_bytes())
                })
            }),
            Self::Pattern(text, pattern) => {
                any_text(text, request, |value| pattern.is_match(value))
            }
        }
    }
}

/// `1.1` for `HTTP/1.1`, and `2` for `2.0`.
fn http_version(raw: &str) -> Result<String, String> {
    let lower = raw.to_ascii_lowercase();
    let number = lower.strip_prefix("http/").unwrap_or(&lower);
    match number {
        "1.0" | "1.1" | "2" | "3" => Ok(number.to_owned()),
        "2.0" | "3.0" => Ok(number[..1].to_owned()),
        _ => Err(format!("`{raw}` is not 1.0, 1.1, 2 or 3")),
    }
}

/// Tests every value of a cookie or parameter sent more than once, since which one a backend reads
/// differs. One that was not sent is tested as an empty text.
fn any_text(text: &Text, request: &WafRequest<'_>, mut test: impl FnMut(&str) -> bool) -> bool {
    let mut found = false;
    let mut hit = false;
    match text {
        Text::Cookie(name) => {
            for (_, value) in super::cookies(request.req.headers()).filter(|(n, _)| n == name) {
                found = true;
                hit |= test(&value);
            }
        }
        Text::Query(Some(name)) => {
            let query = request.req.uri().query().unwrap_or("");
            for pair in query.split('&') {
                let (field, value) = pair.split_once('=').unwrap_or((pair, ""));
                if form_decoded(field) == *name {
                    found = true;
                    hit |= test(&form_decoded(value));
                }
            }
        }
        _ => return test(&text_of(text, request)),
    }
    if found { hit } else { test("") }
}

fn text_of<'r>(text: &Text, request: &'r WafRequest<'_>) -> Cow<'r, str> {
    match text {
        Text::Agent => request
            .req
            .headers()
            .get(USER_AGENT)
            .map_or(Cow::Borrowed(""), |agent| {
                String::from_utf8_lossy(agent.as_bytes())
            }),
        Text::Path => Cow::Borrowed(&request.path.normalized),
        Text::Referer => header_text(request, REFERER),
        Text::RefererHost => {
            let origin = header_text(request, ORIGIN);
            let source = if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
                header_text(request, REFERER)
            } else {
                origin
            };
            Cow::Owned(url_host(&source))
        }
        Text::Method => Cow::Borrowed(request.req.method().as_str()),
        Text::Host => Cow::Borrowed(request.ctx.host()),
        Text::HttpVersion => Cow::Borrowed(match request.req.version() {
            Version::HTTP_09 | Version::HTTP_10 => "1.0",
            Version::HTTP_2 => "2",
            Version::HTTP_3 => "3",
            _ => "1.1",
        }),
        Text::Header(name) => {
            let mut values = request.req.headers().get_all(name).iter();
            let first = values.next().map_or(&[][..], http::HeaderValue::as_bytes);
            let mut joined = String::from_utf8_lossy(first);
            for value in values {
                let joined = joined.to_mut();
                joined.push_str(", ");
                joined.push_str(&String::from_utf8_lossy(value.as_bytes()));
            }
            joined
        }
        Text::Query(_) => Cow::Borrowed(request.req.uri().query().unwrap_or("")),
        Text::Cookie(_) => Cow::Borrowed(""),
        Text::Ja4 => Cow::Borrowed(
            request
                .ctx
                .connection()
                .ja4()
                .map_or("", crate::tls::Ja4Fingerprint::as_str),
        ),
        Text::Http2Fingerprint => Cow::Borrowed(
            request
                .ctx
                .connection()
                .http2_fingerprint()
                .unwrap_or_default(),
        ),
    }
}

fn header_text<'r>(request: &'r WafRequest<'_>, name: HeaderName) -> Cow<'r, str> {
    request
        .req
        .headers()
        .get(name)
        .map_or(Cow::Borrowed(""), |value| {
            String::from_utf8_lossy(value.as_bytes())
        })
}

/// The host of an absolute URL; empty for anything without a `scheme://` part, so a relative or
/// mangled header never names a host.
fn url_host(url: &str) -> String {
    let Some((scheme, rest)) = url.trim().split_once("://") else {
        return String::new();
    };
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return String::new();
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = match host_port.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or(""),
        None => host_port.split(':').next().unwrap_or(""),
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn suspect(kind: Suspect, request: &WafRequest<'_>, lfi: &LfiTargets) -> bool {
    let uri = request.req.uri();
    match kind {
        Suspect::Path => builtin_rule(&request.path, false).is_some(),
        Suspect::Lfi => inspect_request_line(uri, lfi, true).is_some(),
        Suspect::Sqli | Suspect::Xss => {
            let which = if kind == Suspect::Sqli {
                InjectionKind::Sqli
            } else {
                InjectionKind::Xss
            };
            inject::scan(uri.path().as_bytes(), which).is_some()
                || uri.query().is_some_and(|query| {
                    lfi::query_fields(query.as_bytes())
                        .any(|value| inject::scan(value, which).is_some())
                })
        }
    }
}

impl Node {
    fn holds(&self, request: &WafRequest<'_>, lfi: &LfiTargets) -> bool {
        match self {
            Self::All(nodes) => nodes.iter().all(|node| node.holds(request, lfi)),
            Self::Any(nodes) => nodes.iter().any(|node| node.holds(request, lfi)),
            Self::Not(node) => !node.holds(request, lfi),
            Self::Test { negate, check } => check.holds(request, lfi) != *negate,
        }
    }
}

fn verdict(action: ExprAction) -> Option<WafVerdict> {
    match action {
        ExprAction::Pass => Some(WafVerdict::Bypass),
        ExprAction::Allow => None,
        ExprAction::Block => Some(WafVerdict::Drop {
            status: StatusCode::FORBIDDEN,
        }),
        ExprAction::Challenge => Some(WafVerdict::Challenge(None)),
    }
}

/// Only a verdict that would have stopped the request is counted.
fn observe(rule: &Rule, action: ExprAction, request: &WafRequest<'_>) {
    let stops = verdict(action).is_some_and(|verdict| {
        verdict != WafVerdict::Bypass && request.settle(verdict).stops_pipeline()
    });
    if stops && let Some(metrics) = request.ctx.domain_metrics() {
        metrics.observed(&rule.id);
    }
}

/// Runs first, so a `pass` rule skips every later stage and a `block` is the first thing to answer.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExpressionFilter;

impl WafRule for ExpressionFilter {
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        let policy = &request.policy?.expression;
        // The normalized path is the most lenient reading, which is right for blocking and wrong
        // for letting past: `/login.php/%252e%252e/hook` reads as `/hook` and may run `login.php`.
        let ambiguous = request.path.path_traversal || request.path.over_encoded;
        for rule in &policy.rules {
            let action = if rule.when.holds(request, &policy.lfi) {
                Some(rule.then)
            } else {
                rule.otherwise
            };
            let Some(action) = action else { continue };
            if action == ExprAction::Pass && ambiguous && rule.reads_path {
                continue;
            }
            if rule.observe {
                observe(rule, action, request);
                continue;
            }
            let verdict = verdict(action)?;
            if request.settle(verdict).stops_pipeline() {
                return Some(WafDecision::new(rule.id.clone(), verdict));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DitchConfig;
    use crate::server::handler::empty_response_body;
    use crate::server::metadata::{ConnectionMetadata, RequestContext};
    use crate::waf::RequestPath;
    use crate::waf::policy::PolicyCache;
    use http::Request;
    use serde_json::json;
    use std::sync::Arc;

    fn run(rules: serde_json::Value, uri: &str, agent: &str, peer: &str) -> Option<WafDecision> {
        run_with(rules, uri, agent, peer, &[])
    }

    fn run_with(
        rules: serde_json::Value,
        uri: &str,
        agent: &str,
        peer: &str,
        headers: &[(&str, &str)],
    ) -> Option<WafDecision> {
        let domain = serde_json::from_value(json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
            "waf": { "mode": "advanced", "expression_rules": rules }
        }))
        .expect("domain");
        let config = Arc::new(DitchConfig {
            domains: vec![domain],
            ..DitchConfig::default()
        });
        let cache = PolicyCache::default();
        let compiled = cache.for_config(&config);
        let policy = compiled.domain(0).expect("policy");
        let mut req = Request::builder().uri(uri).header(USER_AGENT, agent);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let req = req.body(empty_response_body()).expect("request");
        let peer: std::net::SocketAddr = peer.parse().expect("peer");
        let local = "127.0.0.1:443".parse().expect("local");
        let ctx = RequestContext::new(
            Arc::new(ConnectionMetadata::plaintext(peer, local)),
            Arc::clone(&config),
            "example.com".to_string(),
            Some(0),
        );
        ExpressionFilter.evaluate(&WafRequest {
            req: &req,
            ctx: &ctx,
            client_ip: peer.ip(),
            ip_sets: None,
            policy: Some(policy),
            path: RequestPath::parse(req.uri()),
            clearance: crate::challenge::ClearanceCheck::default(),
            agent: crate::waf::AgentCategories::default(),
        })
    }

    fn m(field: &str, op: &str, value: serde_json::Value) -> serde_json::Value {
        let key = if op == "in" || op == "not_in" {
            "values"
        } else {
            "value"
        };
        json!({ "type": "match", "field": field, "op": op, key: value })
    }

    fn named(field: &str, name: &str, op: &str, value: serde_json::Value) -> serde_json::Value {
        let mut test = m(field, op, value);
        test["name"] = json!(name);
        test
    }

    #[test]
    fn request_parts_are_matched_by_name() {
        let blocks = |when: serde_json::Value, uri: &str, headers: &[(&str, &str)]| {
            let rules = json!([{ "name": "r", "when": when, "then": "block" }]);
            run_with(rules, uri, "x", "203.0.113.5:1", headers).is_some()
        };
        let yes = [
            (m("method", "eq", json!("get")), "/", vec![]),
            (m("host", "eq", json!("example.com")), "/", vec![]),
            (
                m("http_version", "in", json!(["HTTP/2", "HTTP/1.1"])),
                "/",
                vec![],
            ),
            (
                named("header", "X-Api", "eq", json!("one, two")),
                "/",
                vec![("x-api", "one"), ("X-Api", "two")],
            ),
            (named("header", "x-api", "eq", json!("")), "/", vec![]),
            (
                named("cookie", "sid", "starts_with", json!("ab")),
                "/",
                vec![("cookie", "a=1; sid=abc")],
            ),
            (
                named("cookie", "sid", "eq", json!("two")),
                "/",
                vec![("cookie", "sid=one"), ("cookie", "sid=two")],
            ),
            (
                named("query", "q", "eq", json!("a b/c")),
                "/?x=1&%71=a+b%2Fc",
                vec![],
            ),
            (named("query", "q", "eq", json!("2")), "/?q=1&q=2", vec![]),
            (
                m("query", "contains", json!("debug=1")),
                "/?debug=1",
                vec![],
            ),
            (m("ja4", "eq", json!("")), "/", vec![]),
            (m("http2_fingerprint", "eq", json!("")), "/", vec![]),
        ];
        for (when, uri, headers) in yes {
            assert!(blocks(when.clone(), uri, &headers), "{when}");
        }
        let no = [
            (
                named("cookie", "sid", "ne", json!("two")),
                "/",
                vec![("cookie", "sid=one; sid=two")],
            ),
            (
                named("cookie", "sid", "eq", json!("1")),
                "/",
                vec![("cookie", "xsid=1")],
            ),
            (
                named("query", "q", "matches", json!("^1$")),
                "/?qq=1",
                vec![],
            ),
            (m("http_version", "eq", json!("3")), "/", vec![]),
        ];
        for (when, uri, headers) in no {
            assert!(!blocks(when.clone(), uri, &headers), "{when}");
        }
    }

    #[test]
    fn a_name_is_asked_for_where_it_means_something() {
        for (when, valid) in [
            (m("header", "eq", json!("x")), false),
            (named("header", "bad name", "eq", json!("x")), false),
            (named("cookie", "sid", "eq", json!("x")), true),
            (named("method", "x", "eq", json!("GET")), false),
            (m("query", "contains", json!("x")), true),
            (m("http_version", "eq", json!("4")), false),
            (
                json!({ "type": "any", "of": [
                    named("cookie", "a", "ne", json!("1")),
                    named("cookie", "b", "ne", json!("1")),
                ] }),
                true,
            ),
        ] {
            let parsed: Condition = serde_json::from_value(when.clone()).expect("condition");
            let compiled = compile_node(&parsed);
            assert_eq!(compiled.is_ok(), valid, "{when}");
            if let Ok(Node::Any(nodes)) = compiled {
                assert_eq!(nodes.len(), 2, "different cookies are not one negated list");
            }
        }
    }

    #[test]
    fn a_fingerprint_list_keeps_the_commas_of_its_values() {
        let one = "1:65536|00|0|m,a,s,p";
        let predicate = Predicate {
            field: ExprField::Http2Fingerprint,
            name: String::new(),
            op: ExprOp::In,
            value: String::new(),
            values: vec![format!("{one} 4:1|00|0|m")],
        };
        assert_eq!(list(&predicate), [one, "4:1|00|0|m"]);
    }

    #[test]
    fn an_observed_rule_is_counted_and_stops_nothing() {
        let rules = json!([
            { "name": "watched", "observe": true, "when": m("uri_path", "eq", json!("/x")), "then": "block" },
            { "name": "real", "when": m("uri_path", "eq", json!("/x")), "then": "challenge" },
        ]);
        let before = crate::metrics::metrics()
            .observed_requests("example.com")
            .get("expr:watched")
            .copied()
            .unwrap_or(0);
        let decision = run(rules, "/x", "x", "203.0.113.5:1").expect("the next rule decides");
        assert_eq!(decision.rule_id, "expr:real");
        let after = crate::metrics::metrics().observed_requests("example.com")["expr:watched"];
        assert_eq!(after, before + 1);
    }

    fn plan_rules() -> serde_json::Value {
        json!([
            { "name": "bypass", "when": { "type": "any", "of": [
                m("client_ip", "eq", json!("122.133.144.155")),
                m("user_agent", "eq", json!("ZaufanyUA")),
                m("source", "in", json!(["uptime_monitor", "seo_bot"])),
            ] }, "then": "pass" },
            { "name": "bad blocking", "when": { "type": "any", "of": [
                m("source", "in", json!(["bad_network"])),
                m("suspect", "eq", json!("any")),
            ] }, "then": "block" },
            { "name": "suspect", "when": m("country", "ne", json!("PL")), "then": "challenge" },
            { "name": "admin only", "when": { "type": "all", "of": [
                m("client_ip", "eq", json!("123.43.56.76")),
                m("uri_path", "eq", json!("/admin")),
            ] }, "then": "pass", "else": "block" },
        ])
    }

    #[test]
    fn sources_hold_exactly_for_the_categories_they_name() {
        fn claimed(found: crate::agents::AgentMatch) -> Vec<&'static str> {
            use crate::agents::{AI_CRAWLER, MALICIOUS, OTHER_BOT, SEARCH_CRAWLER, SEO, TOOL};
            let mut claimed: Vec<&'static str> = [
                (SEARCH_CRAWLER, "search_crawler"),
                (MALICIOUS, "scanner"),
                (SEO, "seo_bot"),
                (AI_CRAWLER, "ai_scraper"),
                (TOOL, "cli_tool"),
                (OTHER_BOT, "other_bot"),
            ]
            .into_iter()
            .filter(|(bit, _)| found.has(*bit))
            .map(|(_, name)| name)
            .collect();
            if !claimed.is_empty() {
                claimed.push("known_bot");
            }
            claimed
        }
        let config = Arc::new(DitchConfig::default());
        let req = Request::builder()
            .uri("/")
            .body(empty_response_body())
            .expect("request");
        let peer: std::net::SocketAddr = "198.51.100.1:1".parse().expect("peer");
        let ctx = RequestContext::new(
            Arc::new(ConnectionMetadata::plaintext(
                peer,
                "127.0.0.1:443".parse().expect("local"),
            )),
            config,
            "example.com".to_string(),
            None,
        );
        let lfi = LfiTargets::with_extra([]);
        for name in crate::config::SOURCES {
            for op in ["eq", "ne"] {
                let predicate = serde_json::from_value(m("source", op, json!(name))).expect("rule");
                let Condition::Match(predicate) = predicate else {
                    panic!("a match");
                };
                let node = compile_predicate(&predicate).expect("compiles");
                for bits in 0..1u64 << 9 {
                    let found = crate::agents::AgentMatch::from_bits(bits);
                    let request = WafRequest {
                        req: &req,
                        ctx: &ctx,
                        client_ip: peer.ip(),
                        ip_sets: None,
                        policy: None,
                        path: RequestPath::parse(req.uri()),
                        clearance: crate::challenge::ClearanceCheck::default(),
                        agent: crate::waf::AgentCategories(std::cell::OnceCell::from(found)),
                    };
                    assert_eq!(
                        node.holds(&request, &lfi),
                        claimed(found).contains(&name) != (op == "ne"),
                        "{name} {op} {bits:#b}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_bypass_rule_matches_an_ip_an_agent_or_an_seo_bot() {
        for (agent, peer) in [
            ("curl/8", "122.133.144.155:1"),
            ("ZaufanyUA", "198.51.100.1:1"),
            ("Mozilla/5.0 (compatible; AhrefsBot/7.0)", "198.51.100.1:1"),
        ] {
            let decision = run(plan_rules(), "/", agent, peer).expect(agent);
            assert_eq!(
                (decision.rule_id.as_ref(), decision.verdict),
                ("expr:bypass", WafVerdict::Bypass)
            );
        }
    }

    #[test]
    fn a_suspect_path_is_blocked_and_an_unknown_country_is_challenged() {
        let blocked = run(plan_rules(), "/.env", "Mozilla", "198.51.100.1:1").expect("blocked");
        assert_eq!(blocked.rule_id, "expr:bad blocking");
        assert!(matches!(blocked.verdict, WafVerdict::Drop { .. }));

        let challenged = run(plan_rules(), "/", "Mozilla", "198.51.100.1:1").expect("challenged");
        assert_eq!(challenged.rule_id, "expr:suspect");
        assert_eq!(challenged.verdict, WafVerdict::Challenge(None));
    }

    #[test]
    fn a_pass_by_path_needs_a_path_with_one_meaning() {
        let hook = json!([{ "name": "hook", "when": m("uri_path", "starts_with", json!("/api/hook")), "then": "pass" }]);
        let not_admin = json!([{ "name": "public", "when": m("uri_path", "ne", json!("/admin")), "then": "pass" }]);
        let office = json!([{ "name": "office", "when": m("client_ip", "eq", json!("203.0.113.5")), "then": "pass" }]);
        let passes = |rules: &serde_json::Value, uri: &str| {
            run(rules.clone(), uri, "x", "203.0.113.5:1")
                .is_some_and(|decision| decision.verdict == WafVerdict::Bypass)
        };
        assert!(passes(&hook, "/api/hook"));
        assert!(passes(&hook, "/%61pi//hook"));
        let around = "/wp-login.php/%252e%252e/%252e%252e/api/hook";
        assert!(!passes(&hook, around));
        assert!(!passes(&hook, "/wp-login.php/../api/hook"));
        assert!(!passes(&not_admin, "/admin/x/%2e%2e/%2e%2e/y"));
        assert!(
            passes(&office, around),
            "a pass by address holds for any path"
        );
    }

    #[test]
    fn allow_ends_the_rules_without_skipping_later_checks() {
        let rules = json!([
            { "name": "only PL", "when": m("client_ip", "in", json!(["198.51.100.0/24"])),
              "then": "allow", "else": "block" },
            { "name": "never reached", "when": m("uri_path", "eq", json!("/")), "then": "block" },
        ]);
        assert!(run(rules.clone(), "/", "Mozilla", "198.51.100.1:1").is_none());
        let other = run(rules, "/", "Mozilla", "203.0.113.1:1").expect("blocked");
        assert_eq!(other.rule_id, "expr:only PL");
        assert!(matches!(other.verdict, WafVerdict::Drop { .. }));
    }

    #[test]
    fn the_else_branch_blocks_everyone_who_is_not_the_admin() {
        let rules = json!([plan_rules()[3].clone()]);
        let admin = run(rules.clone(), "/admin", "Mozilla", "123.43.56.76:1").expect("admin");
        assert_eq!(admin.verdict, WafVerdict::Bypass);
        for (uri, peer) in [("/admin", "198.51.100.1:1"), ("/", "123.43.56.76:1")] {
            let other = run(rules.clone(), uri, "Mozilla", peer).expect("blocked");
            assert!(
                matches!(other.verdict, WafVerdict::Drop { .. }),
                "{uri} {peer}"
            );
        }
    }

    #[test]
    fn negated_tests_of_one_field_joined_by_or_block_only_other_clients() {
        let rules = json!([{ "name": "only office", "when": { "type": "any", "of": [
            m("client_ip", "ne", json!("2001:db8:5::7/64")),
            m("client_ip", "ne", json!("193.0.2.10")),
        ] }, "then": "block" }]);
        for peer in [
            "[2001:db8:5::99]:1",
            "193.0.2.10:1",
            "[::ffff:193.0.2.10]:1",
        ] {
            assert!(run(rules.clone(), "/", "Mozilla", peer).is_none(), "{peer}");
        }
        for peer in ["198.51.100.1:1", "[2001:db8:6::1]:1"] {
            let decision = run(rules.clone(), "/", "Mozilla", peer).expect(peer);
            assert!(
                matches!(decision.verdict, WafVerdict::Drop { .. }),
                "{peer}"
            );
        }
    }

    #[test]
    fn an_or_group_keeps_negations_of_different_fields_apart() {
        let rules = json!([{ "name": "either", "when": { "type": "any", "of": [
            m("client_ip", "ne", json!("193.0.2.10")),
            m("uri_path", "ne", json!("/open")),
        ] }, "then": "block" }]);
        assert!(run(rules.clone(), "/open", "Mozilla", "193.0.2.10:1").is_none());
        assert!(run(rules.clone(), "/open", "Mozilla", "198.51.100.1:1").is_some());
        assert!(run(rules, "/x", "Mozilla", "193.0.2.10:1").is_some());
    }

    #[test]
    fn a_bad_regex_or_value_is_reported_and_the_rule_left_out() {
        let domain: DomainConfig = serde_json::from_value(json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
            "waf": { "mode": "advanced", "expression_rules": [
                { "name": "x", "when": m("user_agent", "matches", json!("(")), "then": "block" },
                { "name": "y", "when": m("country", "eq", json!("Poland")), "then": "block" }
            ] }
        }))
        .expect("domain");
        let mut errors = Vec::new();
        let policy = ExpressionPolicy::compile(&domain, &mut errors);
        assert_eq!(errors.len(), 2);
        assert!(policy.rules.is_empty());
    }

    #[test]
    fn an_api_answers_only_requests_its_own_frontend_sent() {
        let rules = json!([{ "name": "frontend only",
            "when": m("referer_host", "not_in", json!(["panel.some.pl"])), "then": "block" }]);
        let peer = "198.51.100.1:1";
        for (headers, blocked) in [
            (vec![("origin", "https://panel.some.pl")], false),
            (vec![("origin", "https://PANEL.some.pl:8443")], false),
            (
                vec![("referer", "https://panel.some.pl/settings?tab=1")],
                false,
            ),
            (
                vec![("origin", "null"), ("referer", "https://panel.some.pl/")],
                false,
            ),
            (vec![("referer", "https://user@panel.some.pl./x")], false),
            (vec![], true),
            (vec![("origin", "https://evil.example")], true),
            (
                vec![
                    ("origin", "https://evil.example"),
                    ("referer", "https://panel.some.pl/"),
                ],
                true,
            ),
            (
                vec![("referer", "https://panel.some.pl.evil.example/")],
                true,
            ),
            (vec![("referer", "panel.some.pl")], true),
        ] {
            assert_eq!(
                run_with(rules.clone(), "/api", "Mozilla", peer, &headers).is_some(),
                blocked,
                "{headers:?}"
            );
        }
    }

    #[test]
    fn hosts_come_from_absolute_urls_only() {
        assert_eq!(url_host("https://[2001:db8::1]:443/x"), "2001:db8::1");
        assert_eq!(url_host("http://a.example?x=1"), "a.example");
        assert_eq!(url_host("//a.example/x"), "");
        assert_eq!(url_host("not a url"), "");
    }

    #[test]
    fn the_referer_field_reads_the_whole_header() {
        let rules = json!([{ "name": "hotlink",
            "when": m("referer", "contains", json!("forum.example")), "then": "block" }]);
        let headers = [("referer", "https://forum.example/thread/1")];
        assert!(
            run_with(
                rules.clone(),
                "/img.png",
                "Mozilla",
                "198.51.100.1:1",
                &headers
            )
            .is_some()
        );
        assert!(run_with(rules, "/img.png", "Mozilla", "198.51.100.1:1", &[]).is_none());
    }
}
