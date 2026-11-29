//! A subset of OWASP CRS: `SecRule` text compiled into regex and phrase sets per transformation
//! chain, scored per request as CRS's anomaly mode does.

pub mod parse;
pub mod transform;

use self::parse::{Condition, Operator, Rule, Target, Variable};
use self::transform::Transform;
use super::{WafDecision, WafRequest, WafRule, WafVerdict};
use crate::config::{CrsConfig, CrsMode};
use crate::server::handler::ReqBody;
use crate::server::metadata::RequestContext;
use aho_corasick::AhoCorasick;
use arc_swap::ArcSwap;
use http::{Request, StatusCode};
use regex::bytes::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

/// Rules in the format of an OWASP CRS release, covering the families this subset runs.
pub const BUNDLED: &str = include_str!("rules.conf");
pub const BUNDLED_VERSION: &str = "ditchddos-crs-subset/1";
const REGEX_SIZE: usize = 2 * 1024 * 1024;
const MAX_VALUES: usize = 1024;
const MAX_VALUE_BYTES: usize = 16 * 1024;
const MAX_JSON_DEPTH: usize = 32;
const MAX_FEED_BYTES: u64 = 8 * 1024 * 1024;

enum Check {
    /// Through the group's sets.
    Set,
    Rx(Regex),
    Other,
}

struct Compiled {
    condition: Condition,
    check: Check,
}

struct Group {
    transforms: Vec<Transform>,
    /// Every variable the group's conditions name, so other values skip it.
    targets: Vec<Target>,
    regexes: RegexSet,
    regex_owner: Vec<(usize, usize)>,
    phrases: Option<AhoCorasick>,
    phrase_owner: Vec<(usize, usize)>,
    direct: Vec<(usize, usize)>,
}

pub struct Ruleset {
    rules: Vec<Rule>,
    conditions: Vec<Vec<Compiled>>,
    /// Where each rule's conditions start in the flat `held` of [`Ruleset::evaluate`].
    offsets: Vec<usize>,
    groups: Vec<Group>,
    pub skipped: Vec<String>,
    pub source: String,
}

impl std::fmt::Debug for Ruleset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ruleset")
            .field("rules", &self.rules.len())
            .field("skipped", &self.skipped.len())
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

fn regex(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE)
        .build()
        .map_err(|err| {
            err.to_string()
                .lines()
                .last()
                .unwrap_or_default()
                .to_owned()
        })
}

impl Ruleset {
    #[must_use]
    pub fn compile(text: &str, source: impl Into<String>) -> Self {
        let parsed = parse::parse(text);
        let mut skipped = parsed.skipped;
        let mut rules = Vec::new();
        let mut conditions = Vec::new();
        'rules: for rule in parsed.rules {
            let mut compiled = Vec::new();
            for condition in &rule.conditions {
                let check = match (&condition.operator, condition.negated) {
                    (Operator::Rx(pattern), negated) => match regex(pattern) {
                        Ok(regex) if negated => Check::Rx(regex),
                        Ok(_) => Check::Set,
                        Err(why) => {
                            skipped.push(format!("{}: {why}", rule.id));
                            continue 'rules;
                        }
                    },
                    (Operator::Pm(_), false) => Check::Set,
                    _ => Check::Other,
                };
                compiled.push(Compiled {
                    condition: condition.clone(),
                    check,
                });
            }
            rules.push(rule);
            conditions.push(compiled);
        }

        let mut chains: Vec<Vec<Transform>> = conditions
            .iter()
            .flatten()
            .map(|compiled| compiled.condition.transforms.clone())
            .collect();
        chains.sort();
        chains.dedup();
        let groups = chains
            .into_iter()
            .map(|transforms| {
                let (mut patterns, mut regex_owner) = (Vec::new(), Vec::new());
                let (mut phrases, mut phrase_owner) = (Vec::new(), Vec::new());
                let mut direct = Vec::new();
                for (rule, list) in conditions.iter().enumerate() {
                    for (index, compiled) in list.iter().enumerate() {
                        if compiled.condition.transforms != transforms {
                            continue;
                        }
                        match (&compiled.check, &compiled.condition.operator) {
                            (Check::Set, Operator::Rx(pattern)) => {
                                patterns.push(pattern.clone());
                                regex_owner.push((rule, index));
                            }
                            (Check::Set, Operator::Pm(list)) => {
                                for phrase in list {
                                    phrases.push(phrase.clone());
                                    phrase_owner.push((rule, index));
                                }
                            }
                            _ => direct.push((rule, index)),
                        }
                    }
                }
                let mut targets: Vec<Target> = Vec::new();
                for &(rule, index) in regex_owner.iter().chain(&phrase_owner).chain(&direct) {
                    for target in &conditions[rule][index].condition.targets {
                        if !targets.contains(target) {
                            targets.push(target.clone());
                        }
                    }
                }
                let regexes = RegexSetBuilder::new(&patterns)
                    .size_limit(REGEX_SIZE * patterns.len().max(1))
                    .build()
                    .unwrap_or_else(|_| RegexSet::empty());
                let phrases = (!phrases.is_empty())
                    .then(|| {
                        AhoCorasick::builder()
                            .ascii_case_insensitive(true)
                            .build(&phrases)
                            .ok()
                    })
                    .flatten();
                Group {
                    transforms,
                    targets,
                    regexes,
                    regex_owner,
                    phrases,
                    phrase_owner,
                    direct,
                }
            })
            .collect();
        let offsets = std::iter::once(0)
            .chain(conditions.iter().scan(0, |end, list| {
                *end += list.len();
                Some(*end)
            }))
            .collect();
        Self {
            rules,
            conditions,
            offsets,
            groups,
            skipped,
            source: source.into(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Scores `values` with the rules `config` keeps for `path`.
    #[must_use]
    pub fn evaluate(&self, values: &[Value<'_>], config: &CrsConfig, path: &str) -> Outcome {
        let excluded: Vec<(u32, u32)> = config
            .exclusions
            .iter()
            .filter(|exclusion| {
                exclusion
                    .path
                    .as_deref()
                    .is_none_or(|prefix| path.starts_with(prefix))
            })
            .filter_map(crate::config::CrsExclusion::range)
            .collect();
        let active: Vec<bool> = self
            .rules
            .iter()
            .map(|rule| {
                rule.paranoia <= config.paranoia
                    && rule.score > 0
                    && !excluded
                        .iter()
                        .any(|&(low, high)| (low..=high).contains(&rule.id))
            })
            .collect();
        let mut held = vec![false; self.offsets.last().copied().unwrap_or_default()];
        let slot = |rule: usize, index: usize| self.offsets[rule] + index;
        let mut transformed: Vec<Option<Cow<'_, [u8]>>> = Vec::with_capacity(values.len());
        for group in &self.groups {
            let wanted = |&(rule, _): &(usize, usize)| active[rule];
            if !group.regex_owner.iter().any(wanted)
                && !group.phrase_owner.iter().any(wanted)
                && !group.direct.iter().any(wanted)
            {
                continue;
            }
            transformed.clear();
            transformed.extend(values.iter().map(|value| {
                if !group.targets.iter().any(|target| named(target, value)) {
                    None
                } else {
                    Some(transform::apply_all(&group.transforms, &value.bytes))
                }
            }));
            for (value, bytes) in values.iter().zip(&transformed) {
                let Some(bytes) = bytes else {
                    continue;
                };
                let mut mark = |(rule, index): (usize, usize)| {
                    if active[rule] && applies(&self.conditions[rule][index].condition, value) {
                        held[slot(rule, index)] = true;
                    }
                };
                if !group.regex_owner.is_empty() && group.regexes.is_match(bytes) {
                    for found in group.regexes.matches(bytes).iter() {
                        mark(group.regex_owner[found]);
                    }
                }
                if let Some(phrases) = &group.phrases {
                    for found in phrases.find_overlapping_iter(bytes.as_ref()) {
                        mark(group.phrase_owner[found.pattern().as_usize()]);
                    }
                }
                for &(rule, index) in &group.direct {
                    if !active[rule] || held[slot(rule, index)] {
                        continue;
                    }
                    let compiled = &self.conditions[rule][index];
                    if applies(&compiled.condition, value)
                        && matches(compiled, bytes) != compiled.condition.negated
                    {
                        held[slot(rule, index)] = true;
                    }
                }
            }
        }
        let mut outcome = Outcome::default();
        for (rule, span) in self.rules.iter().zip(self.offsets.windows(2)) {
            let conditions = &held[span[0]..span[1]];
            if !conditions.is_empty() && conditions.iter().all(|held| *held) {
                outcome.score += rule.score;
                outcome.rules.push(rule.id);
                if outcome.message.is_empty() {
                    outcome.message.clone_from(&rule.message);
                }
            }
        }
        outcome
    }
}

fn named(target: &Target, value: &Value<'_>) -> bool {
    target.variable == value.variable
        && target.key.as_deref().is_none_or(|key| {
            value.key.as_deref().is_some_and(|name| {
                if value.variable == Variable::RequestHeaders {
                    name.eq_ignore_ascii_case(key)
                } else {
                    name == key
                }
            })
        })
}

fn applies(condition: &Condition, value: &Value<'_>) -> bool {
    condition.targets.iter().any(|target| named(target, value))
        && !condition
            .excluded
            .iter()
            .any(|target| target.key.is_some() && named(target, value))
}

fn matches(compiled: &Compiled, value: &[u8]) -> bool {
    match (&compiled.check, &compiled.condition.operator) {
        (Check::Rx(regex), _) => regex.is_match(value),
        (_, Operator::Rx(pattern)) => regex(pattern).is_ok_and(|regex| regex.is_match(value)),
        (_, Operator::Pm(phrases)) => {
            let lower = value.to_ascii_lowercase();
            phrases
                .iter()
                .any(|phrase| super::lfi::find(&lower, phrase.as_bytes()).is_some())
        }
        (_, Operator::StrEq(text)) => value == text.as_bytes(),
        (_, Operator::BeginsWith(text)) => value.starts_with(text.as_bytes()),
        (_, Operator::EndsWith(text)) => value.ends_with(text.as_bytes()),
        (_, Operator::Contains(text)) => super::lfi::find(value, text.as_bytes()).is_some(),
        (_, Operator::Within(text)) => {
            !value.is_empty() && super::lfi::find(text.as_bytes(), value).is_some()
        }
        (_, Operator::DetectSqli) => {
            super::inject::scan(value, super::inject::InjectionKind::Sqli).is_some()
        }
        (_, Operator::DetectXss) => {
            super::inject::scan(value, super::inject::InjectionKind::Xss).is_some()
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub score: u32,
    pub rules: Vec<u32>,
    pub message: String,
}

/// One value of a request, as a rule variable names it.
#[derive(Debug, Clone)]
pub struct Value<'a> {
    pub variable: Variable,
    pub key: Option<Cow<'a, str>>,
    pub bytes: Cow<'a, [u8]>,
}

fn decoded(raw: &[u8]) -> Cow<'_, [u8]> {
    transform::apply_all(&[Transform::UrlDecode], raw)
}

fn capped(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.len().min(MAX_VALUE_BYTES)]
}

fn push_form<'a>(values: &mut Vec<Value<'a>>, form: &'a [u8]) {
    for pair in form.split(|b| *b == b'&').filter(|pair| !pair.is_empty()) {
        if values.len() >= MAX_VALUES {
            return;
        }
        let (name, value) = match pair.iter().position(|b| *b == b'=') {
            Some(at) => (&pair[..at], &pair[at + 1..]),
            None => (pair, &b""[..]),
        };
        let name = match decoded(capped(name)) {
            Cow::Borrowed(bytes) => String::from_utf8_lossy(bytes),
            Cow::Owned(bytes) => Cow::Owned(String::from_utf8_lossy(&bytes).into_owned()),
        };
        let name_bytes = match &name {
            Cow::Borrowed(text) => Cow::Borrowed(text.as_bytes()),
            Cow::Owned(text) => Cow::Owned(text.clone().into_bytes()),
        };
        values.push(Value {
            variable: Variable::ArgsNames,
            key: Some(name.clone()),
            bytes: name_bytes,
        });
        values.push(Value {
            variable: Variable::Args,
            key: Some(name),
            bytes: decoded(capped(value)),
        });
    }
}

fn push_json(values: &mut Vec<Value<'_>>, value: &serde_json::Value, name: &str, depth: usize) {
    if values.len() >= MAX_VALUES || depth > MAX_JSON_DEPTH {
        return;
    }
    let leaf = |values: &mut Vec<Value<'_>>, bytes: Vec<u8>| {
        values.push(Value {
            variable: Variable::ArgsNames,
            key: Some(Cow::Owned(name.to_owned())),
            bytes: Cow::Owned(name.as_bytes().to_vec()),
        });
        values.push(Value {
            variable: Variable::Args,
            key: Some(Cow::Owned(name.to_owned())),
            bytes: Cow::Owned(bytes),
        });
    };
    match value {
        serde_json::Value::Object(map) => {
            for (key, inner) in map {
                push_json(values, inner, &format!("{name}.{key}"), depth + 1);
            }
        }
        serde_json::Value::Array(items) => {
            for inner in items {
                push_json(values, inner, name, depth + 1);
            }
        }
        serde_json::Value::String(text) => leaf(values, capped(text.as_bytes()).to_vec()),
        other => leaf(values, other.to_string().into_bytes()),
    }
}

/// The values of the request line and headers.
#[must_use]
pub fn head_values<B>(req: &Request<B>) -> Vec<Value<'_>> {
    let mut values = Vec::new();
    let uri = req
        .uri()
        .path_and_query()
        .map_or_else(|| req.uri().path(), http::uri::PathAndQuery::as_str);
    values.push(Value {
        variable: Variable::RequestUri,
        key: None,
        bytes: Cow::Borrowed(capped(uri.as_bytes())),
    });
    values.push(Value {
        variable: Variable::RequestFilename,
        key: None,
        bytes: decoded(capped(req.uri().path().as_bytes())),
    });
    if let Some(query) = req.uri().query() {
        push_form(&mut values, query.as_bytes());
    }
    for (name, value) in req.headers() {
        values.push(Value {
            variable: Variable::RequestHeaders,
            key: Some(Cow::Borrowed(name.as_str())),
            bytes: Cow::Borrowed(capped(value.as_bytes())),
        });
    }
    values
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    Form,
    Json,
}

fn body_kind<B>(req: &Request<B>) -> Option<BodyKind> {
    let content_type = req
        .headers()
        .get(http::header::CONTENT_TYPE)?
        .to_str()
        .ok()?;
    let essence = content_type.split(';').next()?.trim();
    if essence.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        Some(BodyKind::Form)
    } else if essence.eq_ignore_ascii_case("application/json") || essence.ends_with("+json") {
        Some(BodyKind::Json)
    } else {
        None
    }
}

fn push_body<'a>(values: &mut Vec<Value<'a>>, kind: Option<BodyKind>, body: &'a [u8]) {
    match kind {
        Some(BodyKind::Form) => push_form(values, body),
        Some(BodyKind::Json) => {
            if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
                push_json(values, &json, "json", 0);
            }
        }
        None => {}
    }
    values.push(Value {
        variable: Variable::RequestBody,
        key: None,
        bytes: Cow::Borrowed(body),
    });
}

static RULES: LazyLock<ArcSwap<Ruleset>> =
    LazyLock::new(|| ArcSwap::from_pointee(Ruleset::compile(BUNDLED, BUNDLED_VERSION)));

/// The rules in use: the bundled ones, or the last good feed.
#[must_use]
pub fn rules() -> Arc<Ruleset> {
    RULES.load_full()
}

pub fn install(ruleset: Ruleset) {
    RULES.store(Arc::new(ruleset));
}

fn decision(outcome: &Outcome) -> WafDecision {
    let first = outcome.rules.first().copied().unwrap_or_default();
    WafDecision::new(
        format!("crs:{first}"),
        WafVerdict::Drop {
            status: StatusCode::FORBIDDEN,
        },
    )
}

/// Logs and exports a request over the threshold. `true` when it is to be refused.
fn judge(domain: &str, config: &CrsConfig, outcome: &Outcome, path: &str) -> bool {
    if outcome.score < config.inbound_threshold {
        return false;
    }
    let enforced = config.mode == CrsMode::Enforce;
    let mut fields = serde_json::Map::new();
    fields.insert("rule".into(), "crs".into());
    fields.insert("score".into(), outcome.score.into());
    fields.insert("rules".into(), outcome.rules.clone().into());
    fields.insert(
        "path".into(),
        path.chars().take(512).collect::<String>().into(),
    );
    fields.insert("enforced".into(), enforced.into());
    crate::export::emit(
        crate::config::ExportEventKind::Request,
        crate::config::ExportSeverity::Warning,
        Some(domain),
        format!("CRS anomaly score {}: {}", outcome.score, outcome.message),
        fields,
    );
    if !enforced {
        tracing::info!(
            domain,
            path,
            score = outcome.score,
            rules = ?outcome.rules,
            "CRS would refuse a request (log mode)"
        );
    }
    enforced
}

/// Requests whose body this layer reads later, in [`inspect_body`].
fn has_body<B: http_body::Body>(req: &Request<B>, config: &CrsConfig) -> bool {
    config.body_bytes > 0 && body_kind(req).is_some() && !req.body().is_end_stream()
}

/// The request line and headers. A form or JSON body is scored with them in [`inspect_body`].
pub struct CrsFilter;

impl WafRule for CrsFilter {
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        let domain = request.ctx.domain()?;
        let config = &domain.waf.crs;
        if config.mode == CrsMode::Off || has_body(request.req, config) {
            return None;
        }
        let rules = rules();
        let values = head_values(request.req);
        let path = request.req.uri().path();
        let outcome = rules.evaluate(&values, config, path);
        judge(&domain.domain, config, &outcome, path).then(|| decision(&outcome))
    }
}

fn score_with_body<B>(
    rules: &Ruleset,
    config: &CrsConfig,
    head: &Request<B>,
    kind: Option<BodyKind>,
    body: &[u8],
) -> Outcome {
    let mut values = head_values(head);
    push_body(&mut values, kind, body);
    rules.evaluate(&values, config, head.uri().path())
}

/// Scores a request with its form or JSON body, then hands it on with the body whole.
pub(crate) async fn inspect_body(
    req: Request<ReqBody>,
    ctx: &RequestContext,
    earlier: Option<&WafDecision>,
) -> Result<Request<ReqBody>, Box<(Request<ReqBody>, WafDecision)>> {
    let Some(domain) = ctx.domain() else {
        return Ok(req);
    };
    let config = &domain.waf.crs;
    if config.mode == CrsMode::Off
        || domain.waf.paused
        || earlier.is_some_and(|decision| decision.verdict == WafVerdict::Bypass)
        || !has_body(&req, config)
    {
        return Ok(req);
    }
    let timeout = Duration::from_millis(domain.limits.read_timeout_ms);
    let kind = body_kind(&req);
    let (parts, body) = req.into_parts();
    let (prefix, body) = super::body::buffer_prefix(body, config.body_bytes, timeout).await;
    let req = Request::from_parts(parts, body);
    // A large body is scored off the async workers, which every other request needs.
    let outcome = if config.body_bytes > 64 * 1024 {
        let mut head = Request::new(());
        *head.uri_mut() = req.uri().clone();
        *head.headers_mut() = req.headers().clone();
        let (rules, owned) = (rules(), config.clone());
        tokio::task::spawn_blocking(move || score_with_body(&rules, &owned, &head, kind, &prefix))
            .await
            .unwrap_or_default()
    } else {
        score_with_body(&rules(), config, &req, kind, &prefix)
    };
    if judge(&domain.domain, config, &outcome, req.uri().path()) {
        return Err(Box::new((req, decision(&outcome))));
    }
    Ok(req)
}

/// Where a fetched rule set is kept between starts.
#[must_use]
pub fn stored_path(state_dir: &Path) -> PathBuf {
    state_dir.join("crs-rules.conf")
}

/// Puts the stored feed in place of the bundled rules, if there is one that compiles.
pub fn load_stored(state_dir: &Path) {
    let path = stored_path(state_dir);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    let ruleset = Ruleset::compile(&text, format!("feed (stored {})", path.display()));
    if ruleset.is_empty() {
        tracing::warn!(path = %path.display(), "The stored CRS rules hold no usable rule; the bundled ones stay");
        return;
    }
    tracing::info!(
        rules = ruleset.len(),
        skipped = ruleset.skipped.len(),
        "Loaded stored CRS rules"
    );
    install(ruleset);
}

/// Fetches `crs_feed.url` every `refresh_hours`; a set with no usable rule is never installed.
pub fn spawn_feed(
    engine: crate::config::ConfigEngine,
    state_dir: PathBuf,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        load_stored(&state_dir);
        loop {
            let feed = engine.snapshot().crs_feed.clone();
            let wait = Duration::from_secs(feed.refresh_hours.max(1) * 3600);
            if let Some(url) = &feed.url {
                match fetch(url, feed.allow_insecure).await {
                    Ok(text) => {
                        let ruleset = Ruleset::compile(&text, format!("feed {url}"));
                        if ruleset.is_empty() {
                            tracing::warn!(
                                url,
                                "The CRS feed holds no usable rule; the current rules stay"
                            );
                        } else {
                            tracing::info!(
                                url,
                                rules = ruleset.len(),
                                skipped = ruleset.skipped.len(),
                                "Updated CRS rules"
                            );
                            let path = stored_path(&state_dir);
                            let written = tokio::task::spawn_blocking(move || {
                                crate::cluster::files::write_private(&path, text.as_bytes())
                            })
                            .await;
                            if !matches!(written, Ok(Ok(()))) {
                                tracing::warn!(
                                    "Could not store the CRS rules; they last until a restart"
                                );
                            }
                            install(ruleset);
                        }
                    }
                    Err(err) => tracing::warn!(url, %err, "Could not fetch the CRS rules"),
                }
            }
            tokio::time::sleep(wait.min(Duration::from_secs(3600))).await;
            if engine.snapshot().crs_feed.url.is_none() {
                continue;
            }
            tokio::time::sleep(wait.saturating_sub(Duration::from_secs(3600))).await;
        }
    })
}

async fn fetch(url: &str, allow_insecure: bool) -> Result<String, String> {
    let feed = crate::feeds::FeedUrl::parse(url)?;
    let fetcher = crate::feeds::Fetcher::new()?;
    let mut body = Vec::new();
    fetcher
        .fetch(
            &feed,
            allow_insecure,
            &crate::feeds::Validators::default(),
            MAX_FEED_BYTES,
            &mut |chunk| body.extend_from_slice(chunk),
        )
        .await?;
    String::from_utf8(body).map_err(|_| "the rules are not UTF-8".to_string())
}

#[cfg(test)]
mod tests;
