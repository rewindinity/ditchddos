use super::Panel;
use crate::config::{AttackDetectionConfig, DiscordWebhookConfig, NotificationEvent};
use crate::notify::{ClusterIncident, TestDelivery};
use crate::server::admin::Refusal;
use serde::{Deserialize, Serialize};

/// The URL is write-only: it is the webhook's only credential.
#[derive(Debug, Serialize)]
pub(super) struct WebhookView {
    name: String,
    events: Vec<NotificationEvent>,
    domains: Vec<String>,
    mention_role_id: Option<String>,
    url_set: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct NotificationsView {
    webhooks: Vec<WebhookView>,
    attack_detection: AttackDetectionConfig,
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
    mention_role_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NotificationsUpdate {
    webhooks: Vec<WebhookUpdate>,
    #[serde(default)]
    attack_detection: Option<AttackDetectionConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TestRequest {
    #[serde(default)]
    name: Option<String>,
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
                    mention_role_id: hook.mention_role_id.clone(),
                    url_set: !hook.webhook_url.is_empty(),
                })
                .collect(),
            attack_detection: notifications.attack_detection.clone(),
            incidents: self.notifier.incidents(),
        }
    }

    pub(super) async fn update_notifications(
        &self,
        update: NotificationsUpdate,
    ) -> Result<NotificationsView, Refusal> {
        self.edit_config(move |config| {
            let stored = &config.notifications.discord;
            let mut webhooks = Vec::with_capacity(update.webhooks.len());
            for hook in update.webhooks {
                let name = hook.name.trim().to_owned();
                let url = match hook.webhook_url.filter(|url| !url.trim().is_empty()) {
                    Some(url) => url.trim().to_owned(),
                    None => {
                        let previous = hook.previous_name.as_deref().unwrap_or(&name);
                        stored
                            .iter()
                            .find(|old| old.name == previous)
                            .map(|old| old.webhook_url.clone())
                            .ok_or_else(|| {
                                Refusal::unprocessable(format!("`{name}` needs a webhook URL"))
                            })?
                    }
                };
                webhooks.push(DiscordWebhookConfig {
                    name,
                    webhook_url: url,
                    events: hook.events,
                    domains: hook.domains,
                    mention_role_id: hook.mention_role_id.filter(|role| !role.is_empty()),
                });
            }
            config.notifications.discord = webhooks;
            if let Some(detection) = update.attack_detection {
                config.notifications.attack_detection = detection;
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
        let hooks = &config.notifications.discord;
        if hooks.is_empty() {
            return Err(Refusal::unprocessable("no Discord webhook is configured"));
        }
        if let Some(name) = &request.name
            && !hooks.iter().any(|hook| &hook.name == name)
        {
            return Err(Refusal::not_found(format!("no webhook named {name}")));
        }
        Ok(self.notifier.send_test(request.name.as_deref()).await)
    }
}
