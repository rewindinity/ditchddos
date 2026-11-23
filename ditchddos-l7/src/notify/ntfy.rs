use super::discord::{COLOR_ALERT, COLOR_RESOLVED, COLOR_WARNING, Message};
use super::outbox::{Attempt, Outbox};
use crate::config::{NtfyConfig, NtfyPriority};
use crate::proxy::pool::{ParsedBackendTarget, UpstreamPool};
use crate::server::handler::full_response_body;
use base64::Engine as _;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, RETRY_AFTER, USER_AGENT};
use http::{Method, Request};
use http_body_util::{BodyExt, Limited};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REPLY_BYTES: usize = 16 * 1024;
/// ntfy.sh grants a burst of 60 messages and one more every five seconds to an anonymous sender.
pub(crate) const DEFAULT_SPACING: Duration = Duration::from_secs(1);
const MAX_MESSAGE_CHARS: usize = 4000;
const CLIENT_NAME: &str = concat!("DitchDDoS/", env!("CARGO_PKG_VERSION"));

#[derive(Clone)]
struct Job {
    config: NtfyConfig,
    body: Bytes,
}

/// Publishes through ntfy's JSON API, which takes any text in the title, unlike its headers.
#[derive(Clone)]
pub struct Ntfy {
    outbox: Outbox<Job>,
}

impl Default for Ntfy {
    fn default() -> Self {
        Self::new(DEFAULT_SPACING)
    }
}

impl std::fmt::Debug for Ntfy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ntfy").finish_non_exhaustive()
    }
}

impl Ntfy {
    #[must_use]
    pub fn new(spacing: Duration) -> Self {
        let pool = UpstreamPool::default().with_outbound_policy();
        Self {
            outbox: Outbox::new(
                "ntfy",
                spacing,
                Arc::new(move |job: Job| {
                    let pool = pool.clone();
                    Box::pin(async move { publish(&pool, &job).await })
                }),
            ),
        }
    }

    pub fn retain(&self, configured: &[NtfyConfig]) {
        self.outbox
            .retain(|name| configured.iter().any(|ntfy| ntfy.name == name));
    }

    pub fn send(&self, config: &NtfyConfig, message: &Message) -> bool {
        self.outbox.send(&config.name, job(config, message))
    }

    pub async fn send_and_wait(
        &self,
        config: &NtfyConfig,
        message: &Message,
    ) -> Result<(), String> {
        self.outbox
            .send_and_wait(&config.name, job(config, message))
            .await
    }
}

fn job(config: &NtfyConfig, message: &Message) -> Job {
    Job {
        config: config.clone(),
        body: payload(config, message).to_string().into(),
    }
}

fn payload(config: &NtfyConfig, message: &Message) -> Value {
    let (title, body) = message.plain_text();
    let priority = if message.mention {
        config.priority
    } else {
        config.priority.min(NtfyPriority::Default)
    };
    let severity = match message.color {
        COLOR_ALERT => "rotating_light",
        COLOR_WARNING => "warning",
        COLOR_RESOLVED => "white_check_mark",
        _ => "information_source",
    };
    let mut tags = vec![severity.to_string()];
    tags.extend(config.tags.iter().map(|tag| tag.trim().to_owned()));
    let body = if body.is_empty() { title.clone() } else { body };
    json!({
        "topic": config.topic,
        "title": title,
        "message": body.chars().take(MAX_MESSAGE_CHARS).collect::<String>(),
        "priority": priority.level(),
        "tags": tags,
    })
}

fn authorization(config: &NtfyConfig) -> Option<String> {
    if let Some(token) = &config.access_token {
        return Some(format!("Bearer {token}"));
    }
    let (user, password) = (config.username.as_ref()?, config.password.as_ref()?);
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    Some(format!("Basic {encoded}"))
}

async fn publish(pool: &UpstreamPool, job: &Job) -> Attempt {
    let url = job.config.server_url.trim_end_matches('/');
    let (Ok(target), Ok(uri)) = (ParsedBackendTarget::parse(url), url.parse::<http::Uri>()) else {
        return Attempt::Failed("invalid ntfy server URL".to_string());
    };
    let Some(authority) = uri
        .authority()
        .map(|authority| authority.as_str().to_owned())
    else {
        return Attempt::Failed("invalid ntfy server URL".to_string());
    };
    let path = format!("{}/", target.base_path);
    let auth = authorization(&job.config);

    let exchange = async {
        loop {
            let (mut conn, reused) = pool
                .checkout_or_connect(&target.origin, Some(REQUEST_TIMEOUT))
                .await
                .map_err(|err| err.to_string())?;
            let mut request = Request::builder()
                .method(Method::POST)
                .uri(path.as_str())
                .header(HOST, authority.as_str())
                .header(USER_AGENT, CLIENT_NAME)
                .header(CONTENT_TYPE, "application/json")
                .header(CONTENT_LENGTH, job.body.len());
            if let Some(auth) = &auth {
                request = request.header(AUTHORIZATION, auth.as_str());
            }
            let request = request
                .body(full_response_body(job.body.clone()))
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
        Ok(Err(err)) => return Attempt::Retry(Duration::ZERO, err),
        Err(_) => return Attempt::Retry(Duration::ZERO, "the ntfy server timed out".to_string()),
    };

    let status = parts.status;
    let reason = || {
        let said = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|reply| reply.get("error")?.as_str().map(str::to_owned));
        match said {
            Some(said) => format!(
                "HTTP {}: {}",
                status.as_u16(),
                said.chars()
                    .filter(|ch| !ch.is_control())
                    .take(200)
                    .collect::<String>()
            ),
            None => format!("HTTP {}", status.as_u16()),
        }
    };
    if status.is_success() {
        Attempt::Sent
    } else if status == http::StatusCode::TOO_MANY_REQUESTS {
        let after = parts
            .headers
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
            .map_or(Duration::ZERO, Duration::from_secs);
        Attempt::Retry(after, reason())
    } else if status.is_server_error() {
        Attempt::Retry(Duration::ZERO, reason())
    } else {
        Attempt::Failed(reason())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::escape_markdown;

    fn config() -> NtfyConfig {
        serde_json::from_value(json!({
            "name": "phone", "topic": "ditch", "priority": "urgent", "tags": ["shield"],
        }))
        .expect("config")
    }

    #[test]
    fn alerts_keep_their_priority_and_the_rest_are_quieter() {
        let alert = Message {
            title: format!("Attack on {}", escape_markdown("shop.example", 100)),
            description: "Started <t:1762858800:R>.".to_string(),
            color: COLOR_ALERT,
            mention: true,
            ..Message::default()
        };
        let body = payload(&config(), &alert);

        assert_eq!(body["title"], "Attack on shop.example");
        assert_eq!(body["message"], "Started 2025-11-11 11:00 UTC.");
        assert_eq!(body["priority"], 5);
        assert_eq!(body["tags"], json!(["rotating_light", "shield"]));
        assert_eq!(body["topic"], "ditch");

        let resolved = Message {
            color: COLOR_RESOLVED,
            mention: false,
            ..alert
        };
        assert_eq!(payload(&config(), &resolved)["priority"], 3);
    }

    #[test]
    fn a_token_wins_over_a_password() {
        let mut config = config();
        assert_eq!(authorization(&config), None);
        config.username = Some("ditch".into());
        config.password = Some("pw".into());
        assert_eq!(
            authorization(&config).as_deref(),
            Some("Basic ZGl0Y2g6cHc=")
        );
        config.access_token = Some("tk_abc".into());
        assert_eq!(authorization(&config).as_deref(), Some("Bearer tk_abc"));
    }
}
