//! Slack, Matrix and a generic JSON webhook. Each channel has its own queue, as ntfy does.

use super::discord::{COLOR_ALERT, COLOR_RESOLVED, COLOR_WARNING, Message};
use super::outbox::{Attempt, Outbox};
use crate::config::{
    GenericWebhookConfig, MatrixConfig, NotificationEvent, SlackConfig, WebhookMethod,
};
use crate::proxy::pool::{ParsedBackendTarget, UpstreamPool};
use crate::server::handler::full_response_body;
use bytes::Bytes;
use http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, HeaderValue, RETRY_AFTER,
    USER_AGENT,
};
use http::{Method, Request};
use http_body_util::{BodyExt, Limited};
use ring::hmac;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REPLY_BYTES: usize = 16 * 1024;
const SPACING: Duration = Duration::from_secs(1);
const CLIENT_NAME: &str = concat!("DitchDDoS/", env!("CARGO_PKG_VERSION"));
const MAX_TEXT_CHARS: usize = 3_000;
const MAX_SLACK_FIELDS: usize = 10;
/// Slack refuses the whole message over one longer field.
const MAX_SLACK_FIELD_CHARS: usize = 2_000;
/// The documented shape of the generic webhook's body.
pub const WEBHOOK_PAYLOAD_VERSION: u32 = 1;

/// What one delivery sends: the method, the full URL and the body, with extra headers.
#[derive(Clone)]
pub(crate) struct Delivery {
    pub(crate) method: Method,
    pub(crate) url: String,
    pub(crate) headers: Vec<(HeaderName, HeaderValue)>,
    pub(crate) body: Bytes,
    pub(crate) what: &'static str,
}

/// Retry-After as seconds, or Matrix's `retry_after_ms`.
fn retry_after(headers: &http::HeaderMap, body: &[u8]) -> Duration {
    headers
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
        .or_else(|| {
            serde_json::from_slice::<Value>(body)
                .ok()?
                .get("retry_after_ms")?
                .as_u64()
                .map(Duration::from_millis)
        })
        .unwrap_or(Duration::ZERO)
}

/// One request with its whole reply, whatever the status.
pub(crate) async fn exchange(
    pool: &UpstreamPool,
    delivery: &Delivery,
) -> Result<(http::response::Parts, Bytes), String> {
    let (Ok(target), Ok(uri)) = (
        ParsedBackendTarget::parse(&delivery.url),
        delivery.url.parse::<http::Uri>(),
    ) else {
        return Err(format!("invalid {} URL", delivery.what));
    };
    let (Some(authority), Some(path)) = (
        uri.authority()
            .map(|authority| authority.as_str().to_owned()),
        uri.path_and_query().map(|path| path.as_str().to_owned()),
    ) else {
        return Err(format!("invalid {} URL", delivery.what));
    };

    let exchange = async {
        loop {
            let (mut conn, reused) = pool
                .checkout_or_connect(&target.origin, Some(REQUEST_TIMEOUT))
                .await
                .map_err(|err| err.to_string())?;
            let mut request = Request::builder()
                .method(delivery.method.clone())
                .uri(path.as_str())
                .header(HOST, authority.as_str())
                .header(USER_AGENT, CLIENT_NAME)
                .header(CONTENT_TYPE, "application/json")
                .header(CONTENT_LENGTH, delivery.body.len());
            for (name, value) in &delivery.headers {
                request = request.header(name, value);
            }
            let request = request
                .body(full_response_body(delivery.body.clone()))
                .map_err(|err| err.to_string())?;
            let Some(sender) = conn.sender_mut() else {
                return Err("no connection".to_string());
            };
            let reply = match sender.send_request(request).await {
                Ok(reply) => reply,
                Err(_) if reused => continue,
                Err(err) => return Err(err.to_string()),
            };
            let (parts, body) = reply.into_parts();
            let bytes = Limited::new(body, MAX_REPLY_BYTES)
                .collect()
                .await
                .map_err(|err| err.to_string())?
                .to_bytes();
            conn.return_to_pool();
            return Ok((parts, bytes));
        }
    };
    timeout(REQUEST_TIMEOUT, exchange)
        .await
        .unwrap_or_else(|_| Err(format!("the {} timed out", delivery.what)))
}

pub(crate) async fn deliver(pool: &UpstreamPool, delivery: &Delivery) -> Attempt {
    if ParsedBackendTarget::parse(&delivery.url).is_err() {
        return Attempt::Failed(format!("invalid {} URL", delivery.what));
    }
    let (parts, bytes) = match exchange(pool, delivery).await {
        Ok(reply) => reply,
        Err(err) => return Attempt::Retry(Duration::ZERO, err),
    };
    let status = parts.status;
    let reason = format!("HTTP {}", status.as_u16());
    if status.is_success() {
        Attempt::Sent
    } else if status == http::StatusCode::TOO_MANY_REQUESTS {
        Attempt::Retry(retry_after(&parts.headers, &bytes), reason)
    } else if status.is_server_error() {
        Attempt::Retry(Duration::ZERO, reason)
    } else {
        Attempt::Failed(reason)
    }
}

fn outbox(kind: &'static str) -> Outbox<Delivery> {
    let pool = UpstreamPool::default().with_outbound_policy();
    Outbox::new(
        kind,
        SPACING,
        Arc::new(move |delivery: Delivery| {
            let pool = pool.clone();
            Box::pin(async move { deliver(&pool, &delivery).await })
        }),
    )
}

fn clipped(text: &str) -> String {
    text.chars().take(MAX_TEXT_CHARS).collect()
}

/// At most `most` characters, without half an entity at the end.
fn clipped_escaped(escaped: &str, most: usize) -> &str {
    let Some((end, _)) = escaped.char_indices().nth(most) else {
        return escaped;
    };
    let kept = &escaped[..end];
    match kept.rfind('&') {
        Some(entity) if !kept[entity..].contains(';') => &kept[..entity],
        _ => kept,
    }
}

/// Slack's mrkdwn treats these three as markup.
fn slack_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn html_escape(text: &str) -> String {
    slack_escape(text).replace('"', "&quot;")
}

const fn severity(color: u32) -> &'static str {
    match color {
        COLOR_ALERT => "alert",
        COLOR_WARNING => "warning",
        COLOR_RESOLVED => "resolved",
        _ => "info",
    }
}

/// Block Kit with the sections a Discord embed has: a header, the text, the fields and the pings.
fn slack_payload(config: &SlackConfig, message: &Message) -> Value {
    let title = super::plain(&message.title);
    let text = super::plain(&message.description);
    let mut blocks = vec![json!({
        "type": "header",
        "text": { "type": "plain_text", "text": title.chars().take(150).collect::<String>() },
    })];
    if !text.is_empty() {
        blocks.push(json!({
            "type": "section",
            "text": { "type": "mrkdwn", "text": clipped_escaped(&slack_escape(&text), MAX_TEXT_CHARS) },
        }));
    }
    let fields: Vec<Value> = message
        .fields
        .iter()
        .take(MAX_SLACK_FIELDS)
        .map(|(name, value, _)| {
            json!({
                "type": "mrkdwn",
                "text": clipped_escaped(
                    &format!(
                        "*{}*\n{}",
                        slack_escape(&super::plain(name)),
                        slack_escape(&super::plain(value))
                    ),
                    MAX_SLACK_FIELD_CHARS,
                ),
            })
        })
        .collect();
    if !fields.is_empty() {
        blocks.push(json!({ "type": "section", "fields": fields }));
    }
    if message.mention && !config.mentions.is_empty() {
        blocks.push(json!({
            "type": "context",
            "elements": [ { "type": "mrkdwn", "text": config.mentions.join(" ") } ],
        }));
    }
    json!({ "text": title, "blocks": blocks })
}

/// The transaction id makes a retried send idempotent at the homeserver: it is fixed when the
/// message is queued, so every attempt of one message carries the same.
fn matrix_payload(config: &MatrixConfig, message: &Message) -> Value {
    let (title, body) = message.plain_text();
    let mut plain = if body.is_empty() {
        title.clone()
    } else {
        format!("{title}\n\n{body}")
    };
    let mut html = format!("<h4>{}</h4>", html_escape(&title));
    if !body.is_empty() {
        let _ = write!(html, "<p>{}</p>", html_escape(&body).replace('\n', "<br>"));
    }
    let mentions: Vec<&String> = if message.mention {
        config.mentions.iter().collect()
    } else {
        Vec::new()
    };
    if !mentions.is_empty() {
        let names: Vec<String> = mentions.iter().map(|id| (*id).clone()).collect();
        let _ = write!(plain, "\n\n{}", names.join(" "));
        let links: Vec<String> = mentions
            .iter()
            .map(|id| {
                format!(
                    "<a href=\"https://matrix.to/#/{}\">{}</a>",
                    html_escape(id),
                    html_escape(id)
                )
            })
            .collect();
        let _ = write!(html, "<p>{}</p>", links.join(" "));
    }
    json!({
        "msgtype": "m.text",
        "body": clipped(&plain),
        "format": "org.matrix.custom.html",
        "formatted_body": html,
        "m.mentions": { "user_ids": mentions },
    })
}

fn transaction_id(name: &str, body: &[u8], queued_nanos: u128) -> String {
    let mut text = format!("{name}\n{queued_nanos}\n");
    text.push_str(&String::from_utf8_lossy(body));
    format!(
        "ditch-{}",
        &crate::cluster::sha256_hex(text.as_bytes())[..32]
    )
}

/// What the generic webhook posts. `version` changes only with an incompatible shape.
#[must_use]
pub fn webhook_payload(
    node: &str,
    event: Option<NotificationEvent>,
    domain: Option<&str>,
    message: &Message,
    sent_at: u64,
) -> Value {
    let (title, text) = message.plain_text();
    json!({
        "version": WEBHOOK_PAYLOAD_VERSION,
        "event": event,
        "domain": domain,
        "node": node,
        "severity": severity(message.color),
        "title": title,
        "text": text,
        "fields": message
            .fields
            .iter()
            .map(|(name, value, _)| json!({ "name": super::plain(name), "value": super::plain(value) }))
            .collect::<Vec<_>>(),
        "sent_at": sent_at,
    })
}

/// `sha256=` and the hex HMAC of `timestamp.body`, which a receiver recomputes, and rejects when
/// the timestamp is old, against replay.
#[must_use]
pub fn webhook_signature(secret: &str, timestamp: u64, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let mut signed = timestamp.to_string().into_bytes();
    signed.push(b'.');
    signed.extend_from_slice(body);
    let tag = hmac::sign(&key, &signed);
    let mut hex = String::from("sha256=");
    for byte in tag.as_ref() {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[derive(Clone)]
pub struct Hooks {
    slack: Outbox<Delivery>,
    matrix: Outbox<Delivery>,
    webhook: Outbox<Delivery>,
    /// The panel node's id, which the generic webhook names as the sender.
    node: Arc<std::sync::RwLock<String>>,
}

impl Default for Hooks {
    fn default() -> Self {
        Self {
            slack: outbox("slack"),
            matrix: outbox("matrix"),
            webhook: outbox("webhook"),
            node: Arc::default(),
        }
    }
}

impl std::fmt::Debug for Hooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hooks").finish_non_exhaustive()
    }
}

fn header(name: &str, value: &str) -> Option<(HeaderName, HeaderValue)> {
    Some((
        HeaderName::from_bytes(name.as_bytes()).ok()?,
        HeaderValue::from_str(value).ok()?,
    ))
}

impl Hooks {
    pub fn set_node(&self, node: &str) {
        let mut stored = self
            .node
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *stored != node {
            node.clone_into(&mut stored);
        }
    }

    #[must_use]
    pub fn node(&self) -> String {
        self.node
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn retain(&self, config: &crate::config::NotificationsConfig) {
        self.slack
            .retain(|name| config.slack.iter().any(|channel| channel.name == name));
        self.matrix
            .retain(|name| config.matrix.iter().any(|channel| channel.name == name));
        self.webhook.retain(|name| {
            config
                .generic_webhooks
                .iter()
                .any(|channel| channel.name == name)
        });
    }

    fn slack_delivery(config: &SlackConfig, message: &Message) -> Delivery {
        Delivery {
            method: Method::POST,
            url: config.webhook_url.clone(),
            headers: Vec::new(),
            body: slack_payload(config, message).to_string().into(),
            what: "Slack webhook",
        }
    }

    fn matrix_delivery(config: &MatrixConfig, message: &Message) -> Delivery {
        let body: Bytes = matrix_payload(config, message).to_string().into();
        let queued = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let room = percent_encoding::utf8_percent_encode(
            &config.room_id,
            percent_encoding::NON_ALPHANUMERIC,
        );
        let url = format!(
            "{}/_matrix/client/v3/rooms/{room}/send/m.room.message/{}",
            config.homeserver_url.trim_end_matches('/'),
            transaction_id(&config.name, &body, queued)
        );
        Delivery {
            method: Method::PUT,
            url,
            headers: header(
                AUTHORIZATION.as_str(),
                &format!("Bearer {}", config.access_token),
            )
            .into_iter()
            .collect(),
            body,
            what: "Matrix homeserver",
        }
    }

    fn webhook_delivery(config: &GenericWebhookConfig, payload: &Value, now: u64) -> Delivery {
        let body: Bytes = payload.to_string().into();
        let mut headers: Vec<(HeaderName, HeaderValue)> = config
            .headers
            .iter()
            .filter_map(|(name, value)| header(name, value))
            .collect();
        if let Some(secret) = &config.secret {
            headers.extend(header("x-ditch-timestamp", &now.to_string()));
            headers.extend(header(
                "x-ditch-signature",
                &webhook_signature(secret, now, &body),
            ));
        }
        Delivery {
            method: match config.method {
                WebhookMethod::Post => Method::POST,
                WebhookMethod::Put => Method::PUT,
            },
            url: config.url.clone(),
            headers,
            body,
            what: "webhook",
        }
    }

    pub fn send_slack(&self, config: &SlackConfig, message: &Message) -> bool {
        self.slack
            .send(&config.name, Self::slack_delivery(config, message))
    }

    pub fn send_matrix(&self, config: &MatrixConfig, message: &Message) -> bool {
        self.matrix
            .send(&config.name, Self::matrix_delivery(config, message))
    }

    pub fn send_webhook(&self, config: &GenericWebhookConfig, payload: &Value) -> bool {
        self.webhook.send(
            &config.name,
            Self::webhook_delivery(config, payload, super::unix_now()),
        )
    }

    pub async fn test_slack(&self, config: &SlackConfig, message: &Message) -> Result<(), String> {
        self.slack
            .send_and_wait(&config.name, Self::slack_delivery(config, message))
            .await
    }

    pub async fn test_matrix(
        &self,
        config: &MatrixConfig,
        message: &Message,
    ) -> Result<(), String> {
        self.matrix
            .send_and_wait(&config.name, Self::matrix_delivery(config, message))
            .await
    }

    pub async fn test_webhook(
        &self,
        config: &GenericWebhookConfig,
        payload: &Value,
    ) -> Result<(), String> {
        self.webhook
            .send_and_wait(
                &config.name,
                Self::webhook_delivery(config, payload, super::unix_now()),
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert() -> Message {
        Message {
            title: "Attack on **shop.example**".to_string(),
            description: "Started <t:1762858800:R>. <script>".to_string(),
            color: COLOR_ALERT,
            mention: true,
            ..Message::default()
        }
        .field("Requests/s", "1 200", true)
    }

    #[test]
    fn slack_gets_blocks_and_only_its_own_mentions() {
        let config: SlackConfig = serde_json::from_value(json!({
            "name": "ops", "webhook_url": "https://hooks.slack.com/services/T1/B2/X3",
            "mentions": ["<!subteam^S123>"],
        }))
        .expect("config");
        let body = slack_payload(&config, &alert());
        assert_eq!(body["text"], "Attack on shop.example");
        assert_eq!(body["blocks"][0]["type"], "header");
        assert!(
            body["blocks"][1]["text"]["text"]
                .as_str()
                .unwrap()
                .contains("&lt;script&gt;")
        );
        assert_eq!(
            body["blocks"][2]["fields"][0]["text"],
            "*Requests/s*\n1 200"
        );
        assert_eq!(body["blocks"][3]["elements"][0]["text"], "<!subteam^S123>");
        let quiet = Message {
            mention: false,
            ..alert()
        };
        assert_eq!(
            slack_payload(&config, &quiet)["blocks"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
    }

    #[test]
    fn matrix_formats_escapes_and_mentions() {
        let config: MatrixConfig = serde_json::from_value(json!({
            "name": "room", "homeserver_url": "https://matrix.example", "access_token": "t",
            "room_id": "!abc:example", "mentions": ["@ops:example"],
        }))
        .expect("config");
        let body = matrix_payload(&config, &alert());
        assert_eq!(body["msgtype"], "m.text");
        assert!(
            body["formatted_body"]
                .as_str()
                .unwrap()
                .contains("&lt;script&gt;")
        );
        assert_eq!(body["m.mentions"]["user_ids"], json!(["@ops:example"]));
        let delivery = Hooks::matrix_delivery(&config, &alert());
        assert!(delivery.url.starts_with(
            "https://matrix.example/_matrix/client/v3/rooms/%21abc%3Aexample/send/m.room.message/ditch-"
        ));
        assert_eq!(
            transaction_id("room", b"x", 1),
            transaction_id("room", b"x", 1),
            "a retry of one message keeps its id"
        );
        assert_ne!(
            transaction_id("room", b"x", 1),
            transaction_id("room", b"x", 2)
        );
    }

    #[test]
    fn the_signature_covers_the_timestamp_and_the_body() {
        let one = webhook_signature("secret", 1_700_000_000, b"{}");
        assert!(one.starts_with("sha256=") && one.len() == 7 + 64);
        assert_ne!(one, webhook_signature("secret", 1_700_000_001, b"{}"));
        assert_ne!(one, webhook_signature("other", 1_700_000_000, b"{}"));
        let payload = webhook_payload(
            "edge-1",
            Some(NotificationEvent::AttackL7),
            Some("shop.example"),
            &alert(),
            5,
        );
        assert_eq!(payload["version"], WEBHOOK_PAYLOAD_VERSION);
        assert_eq!(payload["event"], "attack_l7");
        assert_eq!(payload["severity"], "alert");
        assert_eq!(payload["fields"][0]["name"], "Requests/s");
    }
}
