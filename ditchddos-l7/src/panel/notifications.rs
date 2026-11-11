use super::Panel;
use crate::config::{
    AttackDetectionConfig, DiscordWebhookConfig, EmailConfig, Mention, NotificationEvent,
    NtfyConfig, NtfyPriority, SmtpTls,
};
use crate::notify::{ChannelKind, ClusterIncident, TestDelivery};
use crate::server::admin::Refusal;
use serde::{Deserialize, Serialize};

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
pub(super) struct NotificationsView {
    webhooks: Vec<WebhookView>,
    ntfy: Vec<NtfyView>,
    email: Vec<EmailView>,
    attack_detection: AttackDetectionConfig,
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
    attack_detection: Option<AttackDetectionConfig>,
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
    let old = stored(stored_list, &name, update.previous_name.as_deref(), |old| {
        &old.name
    });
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
                .or_else(|| old.and_then(|old| old.password.clone()))
                .ok_or_else(|| Refusal::unprocessable(format!("`{name}` needs a password")))?;
            (None, Some(user), Some(password))
        }
    };
    Ok(NtfyConfig {
        name,
        server_url: update.server_url.trim().trim_end_matches('/').to_owned(),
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
    let old = stored(stored_list, &name, update.previous_name.as_deref(), |old| {
        &old.name
    });
    let username = given(update.username);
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
        smtp_host: update.smtp_host.trim().to_owned(),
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
            attack_detection: notifications.attack_detection.clone(),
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
            notifications.discord = webhooks;
            if let Some(detection) = update.attack_detection {
                notifications.attack_detection = detection;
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
