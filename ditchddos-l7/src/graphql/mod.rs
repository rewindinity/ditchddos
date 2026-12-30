//! GraphQL limits: one small query can cost a backend as much as thousands of ordinary requests, so
//! what a query asks for is counted before the backend sees it.

mod query;

pub use query::{MAX_NESTING, Measure, QueryError, measure};

use crate::apiguard::schema::UniqueNames;
use crate::config::{ApiMode, GraphqlConfig};
use crate::server::handler::{ReqBody, RespBody, full_response_body};
use crate::server::metadata::RequestContext;
use crate::waf::{WafDecision, WafVerdict};
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::time::Duration;

pub const RULE_PREFIX: &str = "graphql:";
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// Larger bodies are read off the async threads.
const INLINE_PARSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: StatusCode,
    pub rule: &'static str,
    pub reason: String,
}

impl Refusal {
    fn new(rule: &'static str, reason: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            rule,
            reason: reason.into(),
        }
    }

    fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }
}

/// The value of a query parameter or form field, each of the times it is given.
fn form_values<'a>(raw: &'a str, wanted: &'a str) -> impl Iterator<Item = Cow<'a, str>> {
    let decode = |part: &str| {
        let spaced = part.replace('+', " ");
        percent_encoding::percent_decode_str(&spaced)
            .decode_utf8_lossy()
            .into_owned()
    };
    raw.split('&').filter_map(move |pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (name == wanted || decode(name) == wanted).then(|| Cow::Owned(decode(value)))
    })
}

/// Checks a request given as `query=…&variables=…`.
fn check_form(config: &GraphqlConfig, raw: &str) -> Result<(), Refusal> {
    let mut queries = form_values(raw, "query");
    let Some(query) = queries.next() else {
        return Ok(());
    };
    if queries.next().is_some() {
        return Err(Refusal::new("syntax", "the query is given twice"));
    }
    let mut all = form_values(raw, "variables").filter(|value| !value.trim().is_empty());
    let variables = match all.next() {
        None => Map::new(),
        Some(given) => match serde_json::from_str(&given) {
            Ok(UniqueNames(Value::Object(variables))) => variables,
            Ok(UniqueNames(Value::Null)) => Map::new(),
            _ => {
                return Err(Refusal::new(
                    "syntax",
                    "the variables are not a JSON object",
                ));
            }
        },
    };
    if all.next().is_some() {
        return Err(Refusal::new("syntax", "the variables are given twice"));
    }
    check_query(config, &query, &variables)
}

fn check_query(
    config: &GraphqlConfig,
    query: &str,
    variables: &Map<String, Value>,
) -> Result<(), Refusal> {
    if query.len() > config.max_query_bytes as usize {
        return Err(Refusal::new(
            "size",
            format!("the query is longer than {} bytes", config.max_query_bytes),
        ));
    }
    let found = measure(query, variables).map_err(|err| match err {
        QueryError::Syntax(why) => Refusal::new("syntax", format!("not a GraphQL query: {why}")),
        QueryError::TooDeep => Refusal::new("depth", format!("deeper than {}", config.max_depth)),
    })?;
    if found.introspection && !config.allow_introspection {
        return Err(Refusal::new("introspection", "the schema is not public")
            .with_status(StatusCode::FORBIDDEN));
    }
    if found.depth > config.max_depth {
        return Err(Refusal::new(
            "depth",
            format!("depth {}, at most {}", found.depth, config.max_depth),
        ));
    }
    if found.aliases > u64::from(config.max_aliases) {
        return Err(Refusal::new(
            "aliases",
            format!("{} aliases, at most {}", found.aliases, config.max_aliases),
        ));
    }
    if found.cost > config.max_cost {
        return Err(Refusal::new(
            "cost",
            format!("a cost of {}, at most {}", found.cost, config.max_cost),
        ));
    }
    Ok(())
}

fn check_json(config: &GraphqlConfig, body: &[u8]) -> Result<(), Refusal> {
    let UniqueNames(value) = serde_json::from_slice(body)
        .map_err(|err| Refusal::new("syntax", format!("not JSON: {err}")))?;
    let operations = match value {
        Value::Array(operations) => operations,
        one => vec![one],
    };
    if operations.len() > config.max_batch as usize {
        return Err(Refusal::new(
            "batch",
            format!(
                "{} operations at once, at most {}",
                operations.len(),
                config.max_batch
            ),
        ));
    }
    let none = Map::new();
    for operation in &operations {
        let Value::Object(operation) = operation else {
            return Err(Refusal::new("syntax", "an operation is not a JSON object"));
        };
        let variables = match operation.get("variables") {
            Some(Value::Object(variables)) => variables,
            _ => &none,
        };
        match operation.get("query") {
            // Named by its hash, so one the backend already holds.
            None | Some(Value::Null) => {}
            Some(Value::String(query)) => check_query(config, query, variables)?,
            Some(_) => return Err(Refusal::new("syntax", "the query is not text")),
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum BodyKind {
    Json,
    Raw,
    Form,
}

impl BodyKind {
    fn of(req: &Request<ReqBody>) -> Option<Self> {
        let mut types = req.headers().get_all(CONTENT_TYPE).iter();
        let raw = types.next()?.to_str().ok()?;
        if types.next().is_some() {
            return None;
        }
        let mime = raw
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        match mime.as_str() {
            "application/graphql" => Some(Self::Raw),
            "application/x-www-form-urlencoded" => Some(Self::Form),
            "application/json" => Some(Self::Json),
            other if other.ends_with("+json") => Some(Self::Json),
            _ => None,
        }
    }
}

fn check_body(config: &GraphqlConfig, kind: BodyKind, bytes: &[u8]) -> Result<(), Refusal> {
    if matches!(kind, BodyKind::Json) {
        return check_json(config, bytes);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Refusal::new("syntax", "the body is not UTF-8 text"))?;
    if matches!(kind, BodyKind::Raw) {
        check_query(config, text, &Map::new())
    } else {
        check_form(config, text)
    }
}

/// Runs what a request says through the limits, as the fuzzer and the tests do.
pub fn check(config: &GraphqlConfig, query: Option<&str>, body: &[u8]) -> Result<(), Refusal> {
    if let Some(query) = query {
        check_form(config, query)?;
    }
    if body.is_empty() {
        return Ok(());
    }
    check_body(config, BodyKind::Json, body)
}

/// Clients of GraphQL read errors from the body, whatever the status.
fn refusal_response(refusal: &Refusal) -> Response<RespBody> {
    let body = serde_json::json!({ "errors": [{
        "message": refusal.reason,
        "extensions": { "code": format!("{RULE_PREFIX}{}", refusal.rule) },
    }] });
    let mut response = Response::new(full_response_body(body.to_string()));
    *response.status_mut() = refusal.status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

fn decision(refusal: &Refusal) -> WafDecision {
    WafDecision::new(
        format!("{RULE_PREFIX}{}", refusal.rule),
        WafVerdict::Drop {
            status: refusal.status,
        },
    )
}

type Refused = Box<(Response<RespBody>, WafDecision)>;

/// Refuses the request, or notes in `log` mode that it would have been.
fn settle(ctx: &RequestContext, refusal: &Refusal, enforced: bool, path: &str) -> Option<Refused> {
    let rule = format!("{RULE_PREFIX}{}", refusal.rule);
    if !enforced {
        ctx.observed(&rule);
        if !ctx.is_dry_run() {
            let domain = ctx.domain().map_or("", |domain| domain.domain.as_str());
            let path: String = path.chars().take(256).collect();
            tracing::info!(
                domain, path, rule, reason = %refusal.reason,
                "The GraphQL limits would refuse a request (log mode)"
            );
        }
        return None;
    }
    Some(Box::new((refusal_response(refusal), decision(refusal))))
}

/// Checks a GraphQL request and hands it on with the same bytes. Requests to other paths pass
/// unread, as do those of a paused WAF and those `earlier` let past the whole WAF.
///
/// # Errors
/// In `enforce` mode, a request over the limits or one that cannot be read.
pub async fn inspect(
    req: Request<ReqBody>,
    ctx: &RequestContext,
    earlier: Option<&WafDecision>,
) -> Result<Request<ReqBody>, Refused> {
    let Some(domain) = ctx.domain() else {
        return Ok(req);
    };
    let config = &domain.waf.graphql;
    if config.mode == ApiMode::Off
        || domain.waf.paused
        || crate::emergency::bypassed()
        || earlier.is_some_and(|decision| decision.verdict == WafVerdict::Bypass)
        || !config.covers(req.uri().path(), &crate::waf::normalized_path(req.uri()))
    {
        return Ok(req);
    }
    let enforced = config.mode == ApiMode::Enforce;
    let path = req.uri().path().to_owned();
    // Servers read it from the address of a POST as well.
    if let Some(query) = req.uri().query()
        && let Err(refusal) = check_form(config, query)
        && let Some(refused) = settle(ctx, &refusal, enforced, &path)
    {
        return Err(refused);
    }
    if http_body::Body::is_end_stream(req.body())
        || matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS)
    {
        return Ok(req);
    }
    let kind = match BodyKind::of(&req) {
        Some(kind) if !crate::waf::is_encoded(req.headers()) => kind,
        _ => {
            let refusal = Refusal::new(
                "content-type",
                "send the query as uncompressed JSON (application/json)",
            )
            .with_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            return match settle(ctx, &refusal, enforced, &path) {
                Some(refused) => Err(refused),
                None => Ok(req),
            };
        }
    };

    let limit = usize::try_from(config.max_body_bytes).unwrap_or(usize::MAX);
    if !enforced && http_body::Body::size_hint(req.body()).lower() > config.max_body_bytes {
        let refusal = Refusal::new("size", "the body is too large")
            .with_status(StatusCode::PAYLOAD_TOO_LARGE);
        settle(ctx, &refusal, false, &path);
        return Ok(req);
    }
    let (parts, body) = req.into_parts();
    let collected = tokio::time::timeout(BODY_TIMEOUT, Limited::new(body, limit).collect()).await;
    let Ok(Ok(collected)) = collected else {
        // The body is gone, so even log mode cannot pass the request on whole.
        let refusal = Refusal::new("size", "the body is too large or too slow")
            .with_status(StatusCode::PAYLOAD_TOO_LARGE);
        return Err(Box::new((refusal_response(&refusal), decision(&refusal))));
    };
    let bytes: Bytes = collected.to_bytes();
    let checked = if bytes.len() > INLINE_PARSE_BYTES {
        let (config, bytes) = (config.clone(), bytes.clone());
        tokio::task::spawn_blocking(move || check_body(&config, kind, &bytes))
            .await
            .unwrap_or_else(|_| Err(Refusal::new("syntax", "the query could not be read")))
    } else {
        check_body(config, kind, &bytes)
    };
    if let Err(refusal) = checked
        && let Some(refused) = settle(ctx, &refusal, enforced, &path)
    {
        return Err(refused);
    }
    Ok(Request::from_parts(
        parts,
        Full::new(bytes).map_err(|never| match never {}).boxed(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule(query: Option<&str>, body: &Value) -> Option<&'static str> {
        let config = GraphqlConfig {
            max_depth: 3,
            max_cost: 100,
            max_aliases: 2,
            max_batch: 2,
            max_query_bytes: 200,
            ..GraphqlConfig::default()
        };
        let body = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        check(&config, query, body.as_bytes())
            .err()
            .map(|refusal| refusal.rule)
    }

    #[test]
    fn each_limit_has_its_rule() {
        let ask = |query: &str| rule(None, &json!({ "query": query }));
        assert_eq!(ask("{ a { b { c } } }"), None);
        assert_eq!(ask("{ a { b { c { d } } } }"), Some("depth"));
        assert_eq!(ask("{ a(first: 60) { b } }"), Some("cost"));
        assert_eq!(ask("{ a: x b: x c: x }"), Some("aliases"));
        assert_eq!(
            ask("{ __schema { types { name } } }"),
            Some("introspection")
        );
        assert_eq!(ask("{ a"), Some("syntax"));
        assert_eq!(ask(&format!("{{ {} }}", "a ".repeat(200))), Some("size"));
        let one = json!({ "query": "{ a }" });
        assert_eq!(rule(None, &json!([one, one])), None);
        assert_eq!(rule(None, &json!([one, one, one])), Some("batch"));
        assert_eq!(rule(None, &json!([[one]])), Some("syntax"));
    }

    #[test]
    fn a_stored_query_passes_and_a_second_query_does_not_hide() {
        let hash = json!({ "extensions": { "persistedQuery": { "sha256Hash": "ab" } } });
        assert_eq!(rule(None, &hash), None);
        let config = GraphqlConfig::default();
        let twice = br#"{"query": "{ a }", "query": "{ __schema { types { name } } }"}"#;
        assert_eq!(
            check(&config, None, twice).err().map(|found| found.rule),
            Some("syntax")
        );
    }

    #[test]
    fn a_query_in_the_address_is_read_too() {
        let none = Value::Null;
        assert_eq!(rule(Some("query=%7Ba%7D&x=1"), &none), None);
        assert_eq!(
            rule(Some("quer%79=%7B__schema%7Btypes%7Bname%7D%7D%7D"), &none),
            Some("introspection")
        );
        assert_eq!(rule(Some("query={a}&query={b}"), &none), Some("syntax"));
        assert_eq!(
            rule(
                Some("query=query($n:Int){a(first:$n){b}}&variables={\"n\":90}"),
                &none
            ),
            Some("cost")
        );
    }
}
