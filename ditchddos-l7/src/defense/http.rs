//! The requests of `defense.upstream.http`: a provider's API, or one that moves DNS elsewhere.

use super::mitigation::{Call, Mitigation};
use crate::config::{HttpCallConfig, HttpMethod, UpstreamConfig};
use crate::notify::hooks::{Delivery, exchange};
use crate::proxy::pool::UpstreamPool;
use http::{HeaderName, HeaderValue, Method};
use serde_json::Value;

const MAX_CAPTURED_CHARS: usize = 256;
const MAX_ERROR_CHARS: usize = 300;

/// Fills the known names in one pass, so that a value is never read as a template itself. `encode`
/// is for a URL.
fn fill(template: &str, mitigation: &Mitigation, node: &str, encode: bool) -> String {
    let value = |name: &str| -> Option<String> {
        Some(match name {
            "address" => mitigation.target.network_address().to_string(),
            "network" => mitigation.target.to_string(),
            "prefix_len" => mitigation.target.netmask().to_string(),
            "id" => mitigation.id.clone(),
            "node" => node.to_owned(),
            "ttl_secs" => mitigation.ttl_secs.to_string(),
            "mbps" => mitigation.mbps.to_string(),
            "reason" => if mitigation.automatic {
                "ddos"
            } else {
                "operator"
            }
            .to_owned(),
            "captured" => mitigation.captured.clone().unwrap_or_default(),
            _ => return None,
        })
    };
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 1..];
        let known = tail
            .find('}')
            .and_then(|end| Some((end, value(&tail[..end])?)));
        if let Some((end, value)) = known {
            if encode {
                out.extend(percent_encoding::utf8_percent_encode(
                    &value,
                    percent_encoding::NON_ALPHANUMERIC,
                ));
            } else {
                // Inside a JSON string, which is where a body holds text.
                let quoted = Value::String(value).to_string();
                out.push_str(&quoted[1..quoted.len() - 1]);
            }
            rest = &tail[end + 1..];
        } else {
            out.push('{');
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

fn delivery(call: &HttpCallConfig, mitigation: &Mitigation, node: &str) -> Delivery {
    Delivery {
        method: match call.method {
            HttpMethod::Get => Method::GET,
            HttpMethod::Post => Method::POST,
            HttpMethod::Put => Method::PUT,
            HttpMethod::Patch => Method::PATCH,
            HttpMethod::Delete => Method::DELETE,
        },
        url: fill(&call.url, mitigation, node, true),
        headers: call
            .headers
            .iter()
            .filter_map(|(name, value)| {
                let mut value = HeaderValue::try_from(value).ok()?;
                value.set_sensitive(true);
                Some((HeaderName::try_from(name).ok()?, value))
            })
            .collect(),
        body: fill(&call.body, mitigation, node, false).into(),
        what: "provider's API",
    }
}

fn captured(reply: &[u8], path: &str) -> Option<String> {
    let reply: Value = serde_json::from_slice(reply).ok()?;
    let found = path.split('.').try_fold(&reply, |value, key| match value {
        Value::Array(items) => items.get(key.parse::<usize>().ok()?),
        value => value.get(key),
    })?;
    let text = match found {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => return None,
    };
    (!text.is_empty() && text.chars().count() <= MAX_CAPTURED_CHARS).then_some(text)
}

/// Sends one request. A reply that means the provider has nothing left to stop counts as stopped.
pub async fn send(
    pool: &UpstreamPool,
    config: &UpstreamConfig,
    node: &str,
    call: &Call,
) -> Result<Option<String>, String> {
    let name = call.mitigation.via.as_deref().unwrap_or_default();
    let http = config
        .http
        .iter()
        .find(|http| http.name == name)
        .ok_or_else(|| format!("defense.upstream.http has no `{name}` any more"))?;
    let request = if call.start { &http.start } else { &http.stop };
    let (parts, body) = exchange(pool, &delivery(request, &call.mitigation, node)).await?;
    let gone = !call.start && matches!(parts.status.as_u16(), 404 | 410);
    if !parts.status.is_success() && !gone {
        let text: String = String::from_utf8_lossy(&body)
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_ERROR_CHARS)
            .collect();
        return Err(format!("HTTP {}: {text}", parts.status.as_u16()));
    }
    match (&http.capture, call.start) {
        (Some(path), true) => captured(&body, path)
            .map(Some)
            .ok_or_else(|| format!("the reply has no `{path}`")),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mitigation() -> Mitigation {
        serde_json::from_value(serde_json::json!({
            "id": "1-1", "method": "http", "via": "scrub", "target": "2001:db8::7/128",
            "state": "active", "automatic": true, "mbps": 900, "created_at": 1, "ttl_secs": 600,
            "expires_at": 601, "captured": "a\"b/{id}",
        }))
        .expect("mitigation")
    }

    #[test]
    fn templates_are_filled_once_and_escaped_for_where_they_stand() {
        let fill = |template, encode| fill(template, &mitigation(), "edge-1", encode);
        assert_eq!(
            fill("https://api.example/{address}/{captured}", true),
            "https://api.example/2001%3Adb8%3A%3A7/a%22b%2F%7Bid%7D"
        );
        assert_eq!(
            fill(
                r#"{"ip": "{network}", "x": {"id": "{captured}"}, "s": {ttl_secs}}"#,
                false
            ),
            r#"{"ip": "2001:db8::7/128", "x": {"id": "a\"b/{id}"}, "s": 600}"#
        );
        assert_eq!(fill("{ {unknown} {", false), "{ {unknown} {");
    }

    #[test]
    fn the_providers_id_is_found_by_its_path() {
        let reply = br#"{"result": [{"id": 42, "name": "x"}], "ok": true}"#;
        assert_eq!(captured(reply, "result.0.id").as_deref(), Some("42"));
        assert_eq!(captured(reply, "result.0.name").as_deref(), Some("x"));
        assert_eq!(captured(reply, "ok"), None);
        assert_eq!(captured(b"<html>", "id"), None);
    }
}
