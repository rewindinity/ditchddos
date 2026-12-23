use super::Panel;
use super::api::{MAX_JSON_BYTES, json_body};
use super::tokens::TokenGrant;
use crate::config::{
    AttackDetectionConfig, BlockedShareConfig, DiscordWebhookConfig, EmailConfig,
    GenericWebhookConfig, MatrixConfig, Mention, NotificationEvent, NtfyConfig, NtfyPriority,
    SlackConfig, SmtpTls, WebhookMethod,
};
use crate::notify::{ChannelKind, ClusterIncident, TestDelivery};
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, read_body, reply};
use http::{Method, Request};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;

/// The URL is write-only: it is the webhook's only credential.
#[derive(Debug, Serialize)]
pub(super) struct WebhookView {
    name: String,
    events: Vec<NotificationEvent>,
    domains: Vec<String>,
    mentions: Vec<Mention>,
    url_set: bool,
    language: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct NtfyView {
    name: String,
    server_url: String,
    topic: String,
    auth: NtfyAuth,
    username: Option<String>,
    token_set: bool,
    password_set: bool,
    priority: NtfyPriority,
    tags: Vec<String>,
    events: Vec<NotificationEvent>,
    domains: Vec<String>,
    language: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct EmailView {
    name: String,
    smtp_host: String,
    smtp_port: u16,
    tls: SmtpTls,
    username: Option<String>,
    password_set: bool,
    from: String,
    to: Vec<String>,
    events: Vec<NotificationEvent>,
    domains: Vec<String>,
    language: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct SlackView {
    name: String,
    url_set: bool,
    mentions: Vec<String>,
    events: Vec<NotificationEvent>,
    domains: Vec<String>,
    language: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct MatrixView {
    name: String,
    homeserver_url: String,
    room_id: String,
    token_set: bool,
    mentions: Vec<String>,
    events: Vec<NotificationEvent>,
    domains: Vec<String>,
    language: Option<String>,
}

/// The URL and header values may hold credentials, so only their presence is shown.
#[derive(Debug, Serialize)]
pub(super) struct GenericWebhookView {
    name: String,
    url_set: bool,
    method: WebhookMethod,
    header_names: Vec<String>,
    secret_set: bool,
    events: Vec<NotificationEvent>,
    domains: Vec<String>,
    language: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct NotificationsView {
    webhooks: Vec<WebhookView>,
    ntfy: Vec<NtfyView>,
    email: Vec<EmailView>,
    slack: Vec<SlackView>,
    matrix: Vec<MatrixView>,
    generic_webhooks: Vec<GenericWebhookView>,
    attack_detection: AttackDetectionConfig,
    blocked_share: BlockedShareConfig,
    language: String,
    incidents: Vec<ClusterIncident>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WebhookUpdate {
    name: String,
    /// Left out or empty keeps the URL stored under the same name, or `previous_name`.
    #[serde(default)]
    webhook_url: Option<String>,
    #[serde(default)]
    previous_name: Option<String>,
    events: Vec<NotificationEvent>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    mentions: Vec<String>,
    /// From before `mentions`.
    #[serde(default)]
    mention_role_id: Option<String>,
    #[serde(default)]
    language: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub(super) enum NtfyAuth {
    #[default]
    None,
    Token,
    Basic,
}

/// Left-out secrets keep what is stored under the same name, or `previous_name`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NtfyUpdate {
    name: String,
    #[serde(default)]
    previous_name: Option<String>,
    server_url: String,
    topic: String,
    #[serde(default)]
    auth: NtfyAuth,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    priority: NtfyPriority,
    #[serde(default)]
    tags: Vec<String>,
    events: Vec<NotificationEvent>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    language: Option<String>,
}

/// An empty `username` signs in with nothing; a left-out `password` keeps the stored one.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EmailUpdate {
    name: String,
    #[serde(default)]
    previous_name: Option<String>,
    smtp_host: String,
    smtp_port: u16,
    tls: SmtpTls,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    from: String,
    to: Vec<String>,
    events: Vec<NotificationEvent>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    language: Option<String>,
}

/// A left-out or empty `webhook_url` keeps the stored one.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SlackUpdate {
    name: String,
    #[serde(default)]
    previous_name: Option<String>,
    #[serde(default)]
    webhook_url: Option<String>,
    #[serde(default)]
    mentions: Vec<String>,
    events: Vec<NotificationEvent>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    language: Option<String>,
}

/// A left-out or empty `access_token` keeps the stored one for the same homeserver.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MatrixUpdate {
    name: String,
    #[serde(default)]
    previous_name: Option<String>,
    homeserver_url: String,
    #[serde(default)]
    access_token: Option<String>,
    room_id: String,
    #[serde(default)]
    mentions: Vec<String>,
    events: Vec<NotificationEvent>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    language: Option<String>,
}

/// A left-out `url`, `secret` or `headers` keeps the stored value; `clear_secret` removes it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GenericWebhookUpdate {
    name: String,
    #[serde(default)]
    previous_name: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    method: WebhookMethod,
    #[serde(default)]
    headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    clear_secret: bool,
    events: Vec<NotificationEvent>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    language: Option<String>,
}

/// A channel list left out stays as it is.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NotificationsUpdate {
    webhooks: Vec<WebhookUpdate>,
    #[serde(default)]
    ntfy: Option<Vec<NtfyUpdate>>,
    #[serde(default)]
    email: Option<Vec<EmailUpdate>>,
    #[serde(default)]
    slack: Option<Vec<SlackUpdate>>,
    #[serde(default)]
    matrix: Option<Vec<MatrixUpdate>>,
    #[serde(default)]
    generic_webhooks: Option<Vec<GenericWebhookUpdate>>,
    #[serde(default)]
    attack_detection: Option<AttackDetectionConfig>,
    #[serde(default)]
    blocked_share: Option<BlockedShareConfig>,
    #[serde(default)]
    language: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TestRequest {
    #[serde(default)]
    channel: Option<ChannelKind>,
    #[serde(default)]
    name: Option<String>,
}

fn given(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn stored<'a, T>(
    list: &'a [T],
    name: &str,
    previous: Option<&str>,
    key: fn(&T) -> &str,
) -> Option<&'a T> {
    let wanted = previous.unwrap_or(name);
    list.iter().find(|old| key(old) == wanted)
}

fn mentions(update: &WebhookUpdate) -> Result<Vec<Mention>, Refusal> {
    let mut parsed = Vec::new();
    for raw in update.mentions.iter().filter(|raw| !raw.trim().is_empty()) {
        let mention = raw.parse().map_err(Refusal::unprocessable)?;
        if !parsed.contains(&mention) {
            parsed.push(mention);
        }
    }
    if let Some(role) = given(update.mention_role_id.clone()) {
        let mention = format!("<@&{role}>")
            .parse()
            .map_err(Refusal::unprocessable)?;
        if !parsed.contains(&mention) {
            parsed.push(mention);
        }
    }
    Ok(parsed)
}

fn ntfy_config(update: NtfyUpdate, stored_list: &[NtfyConfig]) -> Result<NtfyConfig, Refusal> {
    let name = update.name.trim().to_owned();
    let server_url = update.server_url.trim().trim_end_matches('/').to_owned();
    // A stored secret only goes back to the server it was entered for.
    let old = stored(stored_list, &name, update.previous_name.as_deref(), |old| {
        &old.name
    })
    .filter(|old| old.server_url == server_url);
    let (access_token, username, password) = match update.auth {
        NtfyAuth::None => (None, None, None),
        NtfyAuth::Token => {
            let token = given(update.access_token)
                .or_else(|| old.and_then(|old| old.access_token.clone()))
                .ok_or_else(|| Refusal::unprocessable(format!("`{name}` needs an access token")))?;
            (Some(token), None, None)
        }
        NtfyAuth::Basic => {
            let user = given(update.username)
                .ok_or_else(|| Refusal::unprocessable(format!("`{name}` needs a username")))?;
            let password = update
                .password
                .filter(|password| !password.is_empty())
                .or_else(|| {
                    old.filter(|old| old.username.as_deref() == Some(user.as_str()))
                        .and_then(|old| old.password.clone())
                })
                .ok_or_else(|| Refusal::unprocessable(format!("`{name}` needs a password")))?;
            (None, Some(user), Some(password))
        }
    };
    Ok(NtfyConfig {
        name,
        server_url,
        topic: update.topic.trim().to_owned(),
        access_token,
        username,
        password,
        priority: update.priority,
        tags: update
            .tags
            .into_iter()
            .map(|tag| tag.trim().to_owned())
            .filter(|tag| !tag.is_empty())
            .collect(),
        events: update.events,
        domains: update.domains,
        language: given(update.language),
    })
}

fn email_config(update: EmailUpdate, stored_list: &[EmailConfig]) -> Result<EmailConfig, Refusal> {
    let name = update.name.trim().to_owned();
    let smtp_host = update.smtp_host.trim().to_owned();
    let username = given(update.username);
    let old = stored(stored_list, &name, update.previous_name.as_deref(), |old| {
        &old.name
    })
    .filter(|old| {
        old.smtp_host.eq_ignore_ascii_case(&smtp_host)
            && old.smtp_port == update.smtp_port
            && old.tls == update.tls
            && old.username == username
    });
    let password = match &username {
        None => None,
        Some(_) => Some(
            update
                .password
                .filter(|password| !password.is_empty())
                .or_else(|| old.and_then(|old| old.password.clone()))
                .ok_or_else(|| {
                    Refusal::unprocessable(format!("`{name}` needs an SMTP password"))
                })?,
        ),
    };
    Ok(EmailConfig {
        name,
        smtp_host,
        smtp_port: update.smtp_port,
        tls: update.tls,
        username,
        password,
        from: update.from.trim().to_owned(),
        to: update
            .to
            .into_iter()
            .map(|to| to.trim().to_owned())
            .filter(|to| !to.is_empty())
            .collect(),
        events: update.events,
        domains: update.domains,
        language: given(update.language),
    })
}

fn slack_config(update: SlackUpdate, stored_list: &[SlackConfig]) -> Result<SlackConfig, Refusal> {
    let name = update.name.trim().to_owned();
    let webhook_url = given(update.webhook_url)
        .or_else(|| {
            stored(stored_list, &name, update.previous_name.as_deref(), |old| {
                &old.name
            })
            .map(|old| old.webhook_url.clone())
        })
        .ok_or_else(|| Refusal::unprocessable(format!("`{name}` needs a webhook URL")))?;
    Ok(SlackConfig {
        name,
        webhook_url,
        mentions: update
            .mentions
            .into_iter()
            .map(|mention| mention.trim().to_owned())
            .filter(|mention| !mention.is_empty())
            .collect(),
        events: update.events,
        domains: update.domains,
        language: given(update.language),
    })
}

fn matrix_config(
    update: MatrixUpdate,
    stored_list: &[MatrixConfig],
) -> Result<MatrixConfig, Refusal> {
    let name = update.name.trim().to_owned();
    let homeserver_url = update
        .homeserver_url
        .trim()
        .trim_end_matches('/')
        .to_owned();
    // A stored token only goes back to the homeserver it was entered for.
    let access_token = given(update.access_token)
        .or_else(|| {
            stored(stored_list, &name, update.previous_name.as_deref(), |old| {
                &old.name
            })
            .filter(|old| old.homeserver_url == homeserver_url)
            .map(|old| old.access_token.clone())
        })
        .ok_or_else(|| Refusal::unprocessable(format!("`{name}` needs an access token")))?;
    Ok(MatrixConfig {
        name,
        homeserver_url,
        access_token,
        room_id: update.room_id.trim().to_owned(),
        mentions: update
            .mentions
            .into_iter()
            .map(|mention| mention.trim().to_owned())
            .filter(|mention| !mention.is_empty())
            .collect(),
        events: update.events,
        domains: update.domains,
        language: given(update.language),
    })
}

fn generic_webhook_config(
    update: GenericWebhookUpdate,
    stored_list: &[GenericWebhookConfig],
) -> Result<GenericWebhookConfig, Refusal> {
    let name = update.name.trim().to_owned();
    let old = stored(stored_list, &name, update.previous_name.as_deref(), |old| {
        &old.name
    });
    let url = given(update.url)
        .or_else(|| old.map(|old| old.url.clone()))
        .ok_or_else(|| Refusal::unprocessable(format!("`{name}` needs a URL")))?;
    // Stored credentials only go back to the address they were entered for.
    let same_target = old.filter(|old| old.url == url);
    let secret = if update.clear_secret {
        None
    } else {
        given(update.secret).or_else(|| same_target.and_then(|old| old.secret.clone()))
    };
    let headers = match update.headers {
        Some(headers) => {
            let mut kept = BTreeMap::new();
            for (header, value) in headers {
                let header = header.trim().to_owned();
                if header.is_empty() {
                    continue;
                }
                let value = if value.is_empty() {
                    same_target
                        .and_then(|old| old.headers.get(&header).cloned())
                        .unwrap_or_default()
                } else {
                    value
                };
                kept.insert(header, value);
            }
            kept
        }
        None => same_target
            .map(|old| old.headers.clone())
            .unwrap_or_default(),
    };
    Ok(GenericWebhookConfig {
        name,
        url,
        method: update.method,
        headers,
        secret,
        events: update.events,
        domains: update.domains,
        language: given(update.language),
    })
}

impl Panel {
    pub(super) fn notifications(&self) -> NotificationsView {
        let config = self.context.engine.load();
        let notifications = &config.notifications;
        NotificationsView {
            webhooks: notifications
                .discord
                .iter()
                .map(|hook| WebhookView {
                    name: hook.name.clone(),
                    events: hook.events.clone(),
                    domains: hook.domains.clone(),
                    mentions: hook.mentions.clone(),
                    url_set: !hook.webhook_url.is_empty(),
                    language: hook.language.clone(),
                })
                .collect(),
            ntfy: notifications
                .ntfy
                .iter()
                .map(|ntfy| NtfyView {
                    name: ntfy.name.clone(),
                    server_url: ntfy.server_url.clone(),
                    topic: ntfy.topic.clone(),
                    auth: match (&ntfy.access_token, &ntfy.username) {
                        (Some(_), _) => NtfyAuth::Token,
                        (None, Some(_)) => NtfyAuth::Basic,
                        (None, None) => NtfyAuth::None,
                    },
                    username: ntfy.username.clone(),
                    token_set: ntfy.access_token.is_some(),
                    password_set: ntfy.password.is_some(),
                    priority: ntfy.priority,
                    tags: ntfy.tags.clone(),
                    events: ntfy.events.clone(),
                    domains: ntfy.domains.clone(),
                    language: ntfy.language.clone(),
                })
                .collect(),
            email: notifications
                .email
                .iter()
                .map(|email| EmailView {
                    name: email.name.clone(),
                    smtp_host: email.smtp_host.clone(),
                    smtp_port: email.smtp_port,
                    tls: email.tls,
                    username: email.username.clone(),
                    password_set: email.password.is_some(),
                    from: email.from.clone(),
                    to: email.to.clone(),
                    events: email.events.clone(),
                    domains: email.domains.clone(),
                    language: email.language.clone(),
                })
                .collect(),
            slack: notifications
                .slack
                .iter()
                .map(|slack| SlackView {
                    name: slack.name.clone(),
                    url_set: !slack.webhook_url.is_empty(),
                    mentions: slack.mentions.clone(),
                    events: slack.events.clone(),
                    domains: slack.domains.clone(),
                    language: slack.language.clone(),
                })
                .collect(),
            matrix: notifications
                .matrix
                .iter()
                .map(|matrix| MatrixView {
                    name: matrix.name.clone(),
                    homeserver_url: matrix.homeserver_url.clone(),
                    room_id: matrix.room_id.clone(),
                    token_set: !matrix.access_token.is_empty(),
                    mentions: matrix.mentions.clone(),
                    events: matrix.events.clone(),
                    domains: matrix.domains.clone(),
                    language: matrix.language.clone(),
                })
                .collect(),
            generic_webhooks: notifications
                .generic_webhooks
                .iter()
                .map(|hook| GenericWebhookView {
                    name: hook.name.clone(),
                    url_set: !hook.url.is_empty(),
                    method: hook.method,
                    header_names: hook.headers.keys().cloned().collect(),
                    secret_set: hook.secret.is_some(),
                    events: hook.events.clone(),
                    domains: hook.domains.clone(),
                    language: hook.language.clone(),
                })
                .collect(),
            attack_detection: notifications.attack_detection.clone(),
            blocked_share: notifications.blocked_share,
            language: notifications.language.clone(),
            incidents: self.notifier.incidents(),
        }
    }

    pub(super) async fn update_notifications(
        &self,
        update: NotificationsUpdate,
    ) -> Result<NotificationsView, Refusal> {
        self.edit_config(move |config| {
            let notifications = &mut config.notifications;
            let mut webhooks = Vec::with_capacity(update.webhooks.len());
            for hook in update.webhooks {
                let name = hook.name.trim().to_owned();
                let mentions = mentions(&hook)?;
                let url = match given(hook.webhook_url) {
                    Some(url) => url,
                    None => stored(
                        &notifications.discord,
                        &name,
                        hook.previous_name.as_deref(),
                        |old| &old.name,
                    )
                    .map(|old| old.webhook_url.clone())
                    .ok_or_else(|| {
                        Refusal::unprocessable(format!("`{name}` needs a webhook URL"))
                    })?,
                };
                webhooks.push(DiscordWebhookConfig {
                    name,
                    webhook_url: url,
                    events: hook.events,
                    domains: hook.domains,
                    mentions,
                    language: given(hook.language),
                });
            }
            if let Some(updates) = update.ntfy {
                let mut ntfy = Vec::with_capacity(updates.len());
                for channel in updates {
                    ntfy.push(ntfy_config(channel, &notifications.ntfy)?);
                }
                notifications.ntfy = ntfy;
            }
            if let Some(updates) = update.email {
                let mut email = Vec::with_capacity(updates.len());
                for channel in updates {
                    email.push(email_config(channel, &notifications.email)?);
                }
                notifications.email = email;
            }
            if let Some(updates) = update.slack {
                let mut list = Vec::with_capacity(updates.len());
                for channel in updates {
                    list.push(slack_config(channel, &notifications.slack)?);
                }
                notifications.slack = list;
            }
            if let Some(updates) = update.matrix {
                let mut list = Vec::with_capacity(updates.len());
                for channel in updates {
                    list.push(matrix_config(channel, &notifications.matrix)?);
                }
                notifications.matrix = list;
            }
            if let Some(updates) = update.generic_webhooks {
                let mut list = Vec::with_capacity(updates.len());
                for channel in updates {
                    list.push(generic_webhook_config(
                        channel,
                        &notifications.generic_webhooks,
                    )?);
                }
                notifications.generic_webhooks = list;
            }
            notifications.discord = webhooks;
            if let Some(detection) = update.attack_detection {
                notifications.attack_detection = detection;
            }
            if let Some(blocked_share) = update.blocked_share {
                notifications.blocked_share = blocked_share;
            }
            if let Some(language) = given(update.language) {
                notifications.language = language;
            }
            Ok(())
        })
        .await?;
        Ok(self.notifications())
    }

    pub(super) async fn test_notifications(
        &self,
        request: TestRequest,
    ) -> Result<Vec<TestDelivery>, Refusal> {
        let config = self.context.engine.snapshot();
        let notifications = &config.notifications;
        let names: Vec<(ChannelKind, &str)> = notifications
            .discord
            .iter()
            .map(|hook| (ChannelKind::Discord, hook.name.as_str()))
            .chain(
                notifications
                    .ntfy
                    .iter()
                    .map(|ntfy| (ChannelKind::Ntfy, ntfy.name.as_str())),
            )
            .chain(
                notifications
                    .email
                    .iter()
                    .map(|email| (ChannelKind::Email, email.name.as_str())),
            )
            .chain(
                notifications
                    .slack
                    .iter()
                    .map(|slack| (ChannelKind::Slack, slack.name.as_str())),
            )
            .chain(
                notifications
                    .matrix
                    .iter()
                    .map(|matrix| (ChannelKind::Matrix, matrix.name.as_str())),
            )
            .chain(
                notifications
                    .generic_webhooks
                    .iter()
                    .map(|hook| (ChannelKind::Webhook, hook.name.as_str())),
            )
            .filter(|(kind, _)| request.channel.is_none_or(|wanted| wanted == *kind))
            .collect();
        if names.is_empty() {
            return Err(Refusal::unprocessable(
                "no notification channel is configured",
            ));
        }
        if let Some(name) = &request.name
            && !names.iter().any(|(_, configured)| configured == name)
        {
            return Err(Refusal::not_found(format!("no channel named {name}")));
        }
        Ok(self
            .notifier
            .send_test(request.channel, request.name.as_deref())
            .await)
    }
}

impl Panel {
    pub(super) async fn notifications_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["notifications"]) => reply(Ok(self.notifications())),
            (&Method::PUT, ["notifications"]) => match json_body(req).await {
                Ok(update) => reply(self.update_notifications(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["notifications", "test"]) => {
                let request = match read_body(req.into_body(), MAX_JSON_BYTES).await {
                    Ok(bytes) if bytes.is_empty() => {
                        Ok(super::notifications::TestRequest::default())
                    }
                    Ok(bytes) => serde_json::from_slice(&bytes).map_err(Refusal::bad_request),
                    Err(refused) => Err(refused),
                };
                match request {
                    Ok(request) => reply(self.test_notifications(request).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ntfy(value: serde_json::Value, stored_list: &[NtfyConfig]) -> Result<NtfyConfig, Refusal> {
        ntfy_config(serde_json::from_value(value).unwrap(), stored_list)
    }

    fn ok<T>(result: Result<T, Refusal>) -> T {
        result.unwrap_or_else(|_| panic!("refused"))
    }

    fn email(
        value: serde_json::Value,
        stored_list: &[EmailConfig],
    ) -> Result<EmailConfig, Refusal> {
        email_config(serde_json::from_value(value).unwrap(), stored_list)
    }

    #[test]
    fn ntfy_secret_stays_with_its_server() {
        let phone = ok(ntfy(
            json!({"name": "phone", "server_url": "https://ntfy.example", "topic": "t",
                   "auth": "token", "access_token": "tk", "events": ["attack_l7"]}),
            &[],
        ));
        let stored_list = [phone];
        let kept = ok(ntfy(
            json!({"name": "phone", "server_url": "https://ntfy.example/", "topic": "t",
                   "auth": "token", "events": ["attack_l7"]}),
            &stored_list,
        ));
        assert_eq!(kept.access_token.as_deref(), Some("tk"));
        for server_url in ["http://ntfy.example", "https://attacker.example"] {
            assert!(
                ntfy(
                    json!({"name": "copy", "previous_name": "phone", "server_url": server_url,
                           "topic": "t", "auth": "token", "events": ["attack_l7"]}),
                    &stored_list,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn smtp_password_stays_with_its_relay() {
        let base = json!({"name": "oncall", "smtp_host": "smtp.example.com", "smtp_port": 587,
                          "tls": "starttls", "username": "alerts", "password": "pw",
                          "from": "a@example.com", "to": ["b@example.com"], "events": ["attack_l7"]});
        let stored_list = [ok(email(base.clone(), &[]))];
        let mut same = base.clone();
        same.as_object_mut().unwrap().remove("password");
        same["smtp_host"] = json!("SMTP.example.com");
        assert_eq!(
            ok(email(same.clone(), &stored_list)).password.as_deref(),
            Some("pw")
        );
        for (field, value) in [
            ("smtp_host", json!("smtp.attacker.example")),
            ("smtp_port", json!(2525)),
            ("tls", json!("tls")),
            ("username", json!("other")),
        ] {
            let mut changed = same.clone();
            changed[field] = value;
            changed["name"] = json!("copy");
            changed["previous_name"] = json!("oncall");
            assert!(email(changed, &stored_list).is_err(), "{field}");
        }
    }
}
