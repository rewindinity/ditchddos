use crate::config::{DiscordWebhookConfig, Mention, is_discord_webhook_url};
use crate::proxy::pool::{ParsedBackendTarget, UpstreamOrigin, UpstreamPool};
use crate::server::handler::full_response_body;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST, RETRY_AFTER, USER_AGENT};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Limited};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep_until, timeout};
use tracing::{debug, warn};

const QUEUE_PER_WEBHOOK: usize = 64;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REPLY_BYTES: usize = 64 * 1024;
const MAX_ATTEMPTS: u32 = 5;
const FIRST_RETRY: Duration = Duration::from_secs(2);
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);
/// Discord allows about five requests per two seconds per webhook; this stays far below that.
pub(crate) const DEFAULT_SPACING: Duration = Duration::from_secs(3);
const CLIENT_NAME: &str = concat!("DitchDDoS/", env!("CARGO_PKG_VERSION"));

pub(crate) const MAX_FIELD_CHARS: usize = 1024;
const MAX_TITLE_CHARS: usize = 256;
const MAX_DESCRIPTION_CHARS: usize = 2048;
const MAX_FIELDS: usize = 25;

pub(crate) const COLOR_ALERT: u32 = 0x00E0_3E3E;
pub(crate) const COLOR_WARNING: u32 = 0x00CC_7F16;
pub(crate) const COLOR_RESOLVED: u32 = 0x0027_A05A;
pub(crate) const COLOR_INFO: u32 = 0x0027_A0C4;

/// Backslash-escapes Discord markdown, drops control characters, and truncates, so that a path or
/// User-Agent an attacker chose renders as plain text.
#[must_use]
pub fn escape_markdown(value: &str, max_chars: usize) -> String {
    let mut escaped = String::with_capacity(value.len().min(max_chars) + 8);
    let cut = value.chars().count() > max_chars;
    for (chars, ch) in value.chars().enumerate() {
        if cut && chars >= max_chars.saturating_sub(1) {
            escaped.push('…');
            return escaped;
        }
        if ch.is_control() || matches!(ch, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}') {
            escaped.push(' ');
        } else {
            if matches!(
                ch,
                '\\' | '*'
                    | '_'
                    | '~'
                    | '`'
                    | '|'
                    | '>'
                    | '<'
                    | '#'
                    | '-'
                    | '['
                    | ']'
                    | '('
                    | ')'
                    | '@'
                    | ':'
                    | '!'
                    | '.'
            ) {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
    }
    escaped
}

fn truncate(value: &str, max_chars: usize) -> String {
    match value.char_indices().nth(max_chars.saturating_sub(1)) {
        Some((end, _)) if value.chars().count() > max_chars => format!("{}…", &value[..end]),
        _ => value.to_owned(),
    }
}

/// One embed. Every text in it is trusted or already escaped.
#[derive(Debug, Clone, Default)]
pub struct Message {
    pub title: String,
    pub description: String,
    pub color: u32,
    pub fields: Vec<(String, String, bool)>,
    /// Pings the webhook's role, if it has one.
    pub mention: bool,
}

impl Message {
    pub(crate) fn field(mut self, name: &str, value: impl Into<String>, inline: bool) -> Self {
        let value = value.into();
        if !value.is_empty() && self.fields.len() < MAX_FIELDS {
            self.fields.push((name.to_owned(), value, inline));
        }
        self
    }

    /// Pings only the configured roles and users, each named in `allowed_mentions`, so a crafted
    /// string can never reach `@everyone`, `@here` or anyone else.
    #[must_use]
    pub fn payload(&self, mentions: &[Mention]) -> Value {
        let mentions = if self.mention { mentions } else { &[] };
        let fields: Vec<Value> = self
            .fields
            .iter()
            .map(|(name, value, inline)| {
                json!({
                    "name": truncate(name, MAX_TITLE_CHARS),
                    "value": truncate(value, MAX_FIELD_CHARS),
                    "inline": inline,
                })
            })
            .collect();
        let mut payload = json!({
            "embeds": [{
                "title": truncate(&self.title, MAX_TITLE_CHARS),
                "description": truncate(&self.description, MAX_DESCRIPTION_CHARS),
                "color": self.color,
                "fields": fields,
                "footer": { "text": "DitchDDoS" },
            }],
            "allowed_mentions": { "parse": [] },
        });
        if !mentions.is_empty() {
            let content: Vec<String> = mentions.iter().map(ToString::to_string).collect();
            payload["content"] = json!(content.join(" "));
            let (roles, users): (Vec<&Mention>, Vec<&Mention>) = mentions
                .iter()
                .partition(|mention| matches!(mention, Mention::Role(_)));
            for (key, ids) in [("roles", roles), ("users", users)] {
                if !ids.is_empty() {
                    let ids: Vec<&str> = ids.into_iter().map(Mention::id).collect();
                    payload["allowed_mentions"][key] = json!(ids);
                }
            }
        }
        payload
    }
}

/// The ID of a message posted with `?wait=true`, filled in once Discord answered, so that later
/// edits in the same queue can address it.
pub type MessageSlot = Arc<Mutex<Option<String>>>;

enum Operation {
    Post {
        slot: Option<MessageSlot>,
        done: Option<oneshot::Sender<Result<(), String>>>,
    },
    Patch {
        slot: MessageSlot,
    },
}

struct Job {
    payload: Bytes,
    operation: Operation,
}

#[derive(Deserialize)]
struct Posted {
    id: String,
}

#[derive(Deserialize)]
struct Limited429 {
    retry_after: Option<f64>,
}

enum Outcome {
    Sent(Option<String>),
    Retry(Duration),
    Failed(String),
}

#[derive(Clone)]
struct Target {
    name: String,
    url: String,
}

type Queues = HashMap<(String, String), mpsc::Sender<Job>>;

/// Sends to each webhook from its own queue, one request at a time and at most one every
/// `spacing`, so that a slow or rate-limited webhook holds up no other.
#[derive(Clone)]
pub struct Discord {
    pool: UpstreamPool,
    /// Tests send to a local server in place of Discord's origin.
    origin: Option<UpstreamOrigin>,
    spacing: Duration,
    queues: Arc<Mutex<Queues>>,
}

impl Default for Discord {
    fn default() -> Self {
        Self::new(None, DEFAULT_SPACING)
    }
}

impl std::fmt::Debug for Discord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Discord")
            .field("spacing", &self.spacing)
            .finish_non_exhaustive()
    }
}

impl Discord {
    /// `origin` replaces `https://discord.com` for every webhook; only tests set it.
    #[must_use]
    pub fn new(origin: Option<&str>, spacing: Duration) -> Self {
        Self {
            pool: UpstreamPool::default(),
            origin: origin
                .and_then(|origin| ParsedBackendTarget::parse(origin).ok())
                .map(|target| target.origin),
            spacing,
            queues: Arc::default(),
        }
    }

    pub fn retain(&self, webhooks: &[DiscordWebhookConfig]) {
        if let Ok(mut queues) = self.queues.lock() {
            queues.retain(|(name, url), _| {
                webhooks
                    .iter()
                    .any(|hook| &hook.name == name && &hook.webhook_url == url)
            });
        }
    }

    pub fn post(&self, webhook: &DiscordWebhookConfig, message: &Message) -> Option<MessageSlot> {
        let slot = MessageSlot::default();
        let queued = self.enqueue(
            webhook,
            message,
            Operation::Post {
                slot: Some(Arc::clone(&slot)),
                done: None,
            },
        );
        queued.then_some(slot)
    }

    pub fn edit(&self, webhook: &DiscordWebhookConfig, slot: &MessageSlot, message: &Message) {
        self.enqueue(
            webhook,
            message,
            Operation::Patch {
                slot: Arc::clone(slot),
            },
        );
    }

    /// Waits for the delivery, retries included.
    pub async fn send_and_wait(
        &self,
        webhook: &DiscordWebhookConfig,
        message: &Message,
    ) -> Result<(), String> {
        let (done, delivered) = oneshot::channel();
        if !self.enqueue(
            webhook,
            message,
            Operation::Post {
                slot: None,
                done: Some(done),
            },
        ) {
            return Err("the queue for this webhook is full".to_string());
        }
        delivered
            .await
            .unwrap_or_else(|_| Err("the message was dropped".to_string()))
    }

    fn enqueue(
        &self,
        webhook: &DiscordWebhookConfig,
        message: &Message,
        operation: Operation,
    ) -> bool {
        if !is_discord_webhook_url(&webhook.webhook_url) {
            warn!(webhook = %webhook.name, "Refusing to send to a URL that is no Discord webhook");
            return false;
        }
        let payload = message.payload(&webhook.mentions);
        let Ok(payload) = serde_json::to_vec(&payload) else {
            return false;
        };
        let job = Job {
            payload: payload.into(),
            operation,
        };
        let Ok(mut queues) = self.queues.lock() else {
            return false;
        };
        let key = (webhook.name.clone(), webhook.webhook_url.clone());
        let sender = queues
            .entry(key)
            .or_insert_with(|| {
                let (sender, jobs) = mpsc::channel(QUEUE_PER_WEBHOOK);
                let target = Target {
                    name: webhook.name.clone(),
                    url: webhook.webhook_url.clone(),
                };
                tokio::spawn(self.clone().drain(target, jobs));
                sender
            })
            .clone();
        drop(queues);
        match sender.try_send(job) {
            Ok(()) => true,
            Err(_) => {
                warn!(webhook = %webhook.name, "The Discord queue is full; dropping a message");
                false
            }
        }
    }

    async fn drain(self, target: Target, mut jobs: mpsc::Receiver<Job>) {
        let mut next_send = Instant::now();
        while let Some(job) = jobs.recv().await {
            let result = self.deliver(&target, &job, &mut next_send).await;
            match job.operation {
                Operation::Post { slot, done } => {
                    if let (Ok(Some(id)), Some(slot)) = (&result, slot)
                        && let Ok(mut slot) = slot.lock()
                    {
                        *slot = Some(id.clone());
                    }
                    if let Some(done) = done {
                        let _ = done.send(result.map(drop));
                    }
                }
                Operation::Patch { .. } => {}
            }
        }
    }

    async fn deliver(
        &self,
        target: &Target,
        job: &Job,
        next_send: &mut Instant,
    ) -> Result<Option<String>, String> {
        let path = match &job.operation {
            Operation::Post { .. } => format!("{}?wait=true", webhook_path(&target.url)),
            Operation::Patch { slot } => {
                // The post it edits failed, so there is nothing to edit.
                let Some(id) = slot.lock().ok().and_then(|slot| slot.clone()) else {
                    return Ok(None);
                };
                format!("{}/messages/{id}", webhook_path(&target.url))
            }
        };
        let method = match job.operation {
            Operation::Post { .. } => Method::POST,
            Operation::Patch { .. } => Method::PATCH,
        };

        let mut backoff = FIRST_RETRY;
        let mut last_error = String::new();
        for _ in 0..MAX_ATTEMPTS {
            sleep_until(*next_send).await;
            *next_send = Instant::now() + self.spacing;
            match self.attempt(target, &method, &path, &job.payload).await {
                Outcome::Sent(id) => return Ok(id),
                Outcome::Failed(reason) => {
                    warn!(webhook = %target.name, %reason, "Discord refused a message");
                    return Err(reason);
                }
                Outcome::Retry(after) => {
                    debug!(webhook = %target.name, ?after, "Retrying a Discord message");
                    last_error = "Discord did not take the message".to_string();
                    let wait = after.max(backoff).min(MAX_RETRY_AFTER);
                    *next_send = (*next_send).max(Instant::now() + wait);
                    backoff = backoff.saturating_mul(2);
                }
            }
        }
        warn!(webhook = %target.name, "Gave up on a Discord message after retries");
        Err(last_error)
    }

    fn origin_for(&self, url: &str) -> Option<UpstreamOrigin> {
        match &self.origin {
            Some(origin) => Some(origin.clone()),
            None => ParsedBackendTarget::parse(url)
                .ok()
                .map(|target| target.origin),
        }
    }

    async fn attempt(&self, target: &Target, method: &Method, path: &str, body: &Bytes) -> Outcome {
        let Some(origin) = self.origin_for(&target.url) else {
            return Outcome::Failed("invalid webhook URL".to_string());
        };
        let host = webhook_host(&target.url);
        let exchange = async {
            loop {
                let (mut conn, reused) = self
                    .pool
                    .checkout_or_connect(&origin, Some(REQUEST_TIMEOUT))
                    .await
                    .map_err(|err| err.to_string())?;
                let request = Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header(HOST, host)
                    .header(USER_AGENT, CLIENT_NAME)
                    .header(CONTENT_TYPE, "application/json")
                    .header(CONTENT_LENGTH, body.len())
                    .body(full_response_body(body.clone()))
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
        let (parts, bytes) = match timeout(REQUEST_TIMEOUT, exchange).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) | Err(_) => return Outcome::Retry(Duration::ZERO),
        };

        match parts.status {
            status if status.is_success() => Outcome::Sent(
                serde_json::from_slice::<Posted>(&bytes)
                    .ok()
                    .map(|posted| posted.id),
            ),
            StatusCode::TOO_MANY_REQUESTS => {
                let from_body = serde_json::from_slice::<Limited429>(&bytes)
                    .ok()
                    .and_then(|limited| limited.retry_after);
                let from_header = parts
                    .headers
                    .get(RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.trim().parse::<f64>().ok());
                let secs = from_body.or(from_header).unwrap_or(1.0);
                let after = Duration::try_from_secs_f64(secs.max(0.0)).unwrap_or(MAX_RETRY_AFTER);
                Outcome::Retry(after)
            }
            status if status.is_server_error() => Outcome::Retry(Duration::ZERO),
            status => Outcome::Failed(format!("HTTP {}", status.as_u16())),
        }
    }
}

fn webhook_host(url: &str) -> &str {
    url.strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("discord.com")
}

fn webhook_path(url: &str) -> &str {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    rest.find('/').map_or("/", |slash| &rest[slash..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attacker_strings_render_as_plain_text() {
        let escaped = escape_markdown("@everyone **bold** [x](https://e.vil) `code`\n# H", 200);

        assert_eq!(
            escaped,
            r"\@everyone \*\*bold\*\* \[x\]\(https\://e\.vil\) \`code\` \# H"
        );
    }

    #[test]
    fn long_strings_are_cut_with_an_ellipsis() {
        let escaped = escape_markdown(&"a".repeat(500), 10);

        assert_eq!(escaped.chars().count(), 10);
        assert!(escaped.ends_with('…'));
        assert_eq!(escape_markdown("abcde", 5), "abcde");
    }

    #[test]
    fn bidirectional_overrides_cannot_reorder_the_text() {
        assert_eq!(escape_markdown("a\u{202E}b", 10), "a b");
    }

    #[test]
    fn payloads_ping_exactly_the_configured_roles_and_users() {
        let message = Message {
            title: "Attack".to_string(),
            mention: true,
            ..Message::default()
        };

        let silent = message.payload(&[]);
        assert_eq!(silent["allowed_mentions"], json!({ "parse": [] }));
        assert!(silent.get("content").is_none());

        let role = [Mention::Role("123".into())];
        let pinged = message.payload(&role);
        assert_eq!(
            pinged["allowed_mentions"],
            json!({ "parse": [], "roles": ["123"] })
        );
        assert_eq!(pinged["content"], "<@&123>");

        let both = [
            Mention::User("7".into()),
            Mention::Role("123".into()),
            Mention::User("8".into()),
        ];
        let pinged = message.payload(&both);
        assert_eq!(pinged["content"], "<@7> <@&123> <@8>");
        assert_eq!(
            pinged["allowed_mentions"],
            json!({ "parse": [], "roles": ["123"], "users": ["7", "8"] })
        );

        let update = Message {
            mention: false,
            ..message
        };
        assert!(update.payload(&both).get("content").is_none());
    }

    #[test]
    fn requests_go_to_the_webhook_path_on_discord() {
        let url = "https://discord.com/api/webhooks/1/token";

        assert_eq!(webhook_host(url), "discord.com");
        assert_eq!(webhook_path(url), "/api/webhooks/1/token");
    }
}
