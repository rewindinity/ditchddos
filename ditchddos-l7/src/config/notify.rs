use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

const MAX_WEBHOOKS: usize = 16;
const MAX_WEBHOOK_NAME_CHARS: usize = 64;
const MAX_WEBHOOK_URL_BYTES: usize = 512;
const MAX_DETECTION_SECS: u32 = 86_400;
const MAX_RATIO_MILLI: u32 = 1_000_000;

/// `discord` stays on the panel node, like the panel password, so a cluster push never carries a
/// webhook URL. `attack_detection` is shared, because every WAF node detects for itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationsConfig {
    pub discord: Vec<DiscordWebhookConfig>,
    pub attack_detection: AttackDetectionConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationEvent {
    AttackL7,
    AttackL3,
    CertRenewalFailed,
    CertExpiring,
    NodeDown,
    XdpNotEnforced,
    TelemetryDown,
    /// Three failed runs in a row, or no success for three intervals.
    FeedUpdateFailed,
    /// The shrink guard kept the previous list.
    FeedHeld,
    UnderAttackOn,
    UnderAttackOff,
}

impl NotificationEvent {
    pub const ALL: [Self; 11] = [
        Self::AttackL7,
        Self::AttackL3,
        Self::CertRenewalFailed,
        Self::CertExpiring,
        Self::NodeDown,
        Self::XdpNotEnforced,
        Self::TelemetryDown,
        Self::FeedUpdateFailed,
        Self::FeedHeld,
        Self::UnderAttackOn,
        Self::UnderAttackOff,
    ];

    /// Events of a domain honour a webhook's `domains` filter; the rest concern a whole node.
    #[must_use]
    pub const fn is_per_domain(self) -> bool {
        matches!(
            self,
            Self::AttackL7
                | Self::CertRenewalFailed
                | Self::CertExpiring
                | Self::UnderAttackOn
                | Self::UnderAttackOff
        )
    }
}

fn all_events() -> Vec<NotificationEvent> {
    NotificationEvent::ALL.to_vec()
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscordWebhookConfig {
    pub name: String,
    pub webhook_url: String,
    #[serde(default = "all_events")]
    pub events: Vec<NotificationEvent>,
    /// Empty means every domain.
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub mention_role_id: Option<String>,
}

/// The URL is the webhook's only credential, and configurations end up in error messages.
impl fmt::Debug for DiscordWebhookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscordWebhookConfig")
            .field("name", &self.name)
            .field("webhook_url", &"<redacted>")
            .field("events", &self.events)
            .field("domains", &self.domains)
            .field("mention_role_id", &self.mention_role_id)
            .finish()
    }
}

impl DiscordWebhookConfig {
    #[must_use]
    pub fn wants(&self, event: NotificationEvent, domain: Option<&str>) -> bool {
        if !self.events.contains(&event) {
            return false;
        }
        match domain {
            Some(domain) if event.is_per_domain() && !self.domains.is_empty() => self
                .domains
                .iter()
                .any(|wanted| super::normalize_domain(wanted) == super::normalize_domain(domain)),
            _ => true,
        }
    }
}

/// Only `https://discord.com/api/webhooks/{id}/{token}` (or `discordapp.com`, optionally with an
/// API version), so that a configuration cannot make the panel post incident data elsewhere.
#[must_use]
pub fn is_discord_webhook_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let Some((host, path)) = rest.split_once('/') else {
        return false;
    };
    if !matches!(host, "discord.com" | "discordapp.com") {
        return false;
    }
    let mut segments = path.split('/');
    if (segments.next(), segments.next()) != (Some("api"), Some("webhooks")) {
        let mut versioned = path.split('/');
        let api = versioned.next();
        let version = versioned.next();
        let webhooks = versioned.next();
        if api != Some("api")
            || !version.is_some_and(|version| {
                version.len() > 1
                    && version.starts_with('v')
                    && version[1..].bytes().all(|b| b.is_ascii_digit())
            })
            || webhooks != Some("webhooks")
        {
            return false;
        }
        segments = versioned;
    }
    let id = segments.next().unwrap_or_default();
    let token = segments.next().unwrap_or_default();
    segments.next().is_none()
        && (1..=20).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_digit())
        && (1..=128).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DetectionMode {
    /// A moving average of normal traffic times `baseline_multiplier`, never below `min_rps`.
    #[default]
    Baseline,
    /// `min_rps` and `xdp_min_pps` alone.
    Fixed,
}

/// Kept in thousandths: a float parsed on another node may differ in its last bit, and the
/// configuration fingerprint would then never match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Ratio {
    milli: u32,
}

impl Ratio {
    #[must_use]
    pub const fn from_milli(milli: u32) -> Self {
        Self { milli }
    }

    #[must_use]
    pub const fn milli(self) -> u32 {
        self.milli
    }

    #[must_use]
    pub fn get(self) -> f64 {
        f64::from(self.milli) / 1000.0
    }
}

impl Serialize for Ratio {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(self.get())
    }
}

impl<'de> Deserialize<'de> for Ratio {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = f64::deserialize(deserializer)?;
        let milli = (value * 1000.0).round();
        if !milli.is_finite() || milli < 0.0 || milli > f64::from(MAX_RATIO_MILLI) {
            return Err(serde::de::Error::custom(format!(
                "{value} is not a number between 0 and {}",
                MAX_RATIO_MILLI / 1000
            )));
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(Self::from_milli(milli as u32))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AttackDetectionConfig {
    pub mode: DetectionMode,
    pub min_rps: u64,
    pub baseline_multiplier: Ratio,
    /// Share of requests the WAF dropped or challenged that makes at least `min_rps` an attack
    /// even below the baseline threshold.
    pub blocked_ratio: Ratio,
    pub xdp_min_pps: u64,
    pub start_after_secs: u32,
    pub end_after_secs: u32,
    pub update_every_secs: u32,
    /// Keyed by the configured domain name.
    pub overrides: BTreeMap<String, DetectionOverride>,
}

impl Default for AttackDetectionConfig {
    fn default() -> Self {
        Self {
            mode: DetectionMode::Baseline,
            min_rps: 200,
            baseline_multiplier: Ratio::from_milli(4000),
            blocked_ratio: Ratio::from_milli(500),
            xdp_min_pps: 50_000,
            start_after_secs: 10,
            end_after_secs: 300,
            update_every_secs: 60,
            overrides: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DetectionOverride {
    pub mode: Option<DetectionMode>,
    pub min_rps: Option<u64>,
    pub baseline_multiplier: Option<Ratio>,
    pub blocked_ratio: Option<Ratio>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainThresholds {
    pub mode: DetectionMode,
    pub min_rps: u64,
    pub baseline_multiplier: Ratio,
    pub blocked_ratio: Ratio,
}

impl AttackDetectionConfig {
    #[must_use]
    pub fn thresholds_for(&self, domain: &str) -> DomainThresholds {
        let custom = self
            .overrides
            .iter()
            .find(|(name, _)| super::normalize_domain(name) == super::normalize_domain(domain))
            .map(|(_, custom)| *custom)
            .unwrap_or_default();
        DomainThresholds {
            mode: custom.mode.unwrap_or(self.mode),
            min_rps: custom.min_rps.unwrap_or(self.min_rps),
            baseline_multiplier: custom
                .baseline_multiplier
                .unwrap_or(self.baseline_multiplier),
            blocked_ratio: custom.blocked_ratio.unwrap_or(self.blocked_ratio),
        }
    }
}

pub fn validate_notifications(config: &NotificationsConfig) -> Result<(), String> {
    if config.discord.len() > MAX_WEBHOOKS {
        return Err(format!(
            "notifications.discord holds at most {MAX_WEBHOOKS} webhooks"
        ));
    }
    for (index, webhook) in config.discord.iter().enumerate() {
        let name = webhook.name.trim();
        if name.is_empty() || name.chars().count() > MAX_WEBHOOK_NAME_CHARS {
            return Err(format!(
                "notifications.discord[{index}].name must be 1 to {MAX_WEBHOOK_NAME_CHARS} characters"
            ));
        }
        if name.chars().any(char::is_control) {
            return Err(format!(
                "notifications.discord[{index}].name must not hold control characters"
            ));
        }
        if config.discord[..index]
            .iter()
            .any(|other| other.name.trim() == name)
        {
            return Err(format!("notifications.discord: `{name}` is named twice"));
        }
        // The URL itself stays out of the message.
        if webhook.webhook_url.len() > MAX_WEBHOOK_URL_BYTES
            || !is_discord_webhook_url(&webhook.webhook_url)
        {
            return Err(format!(
                "notifications.discord `{name}`: webhook_url must be https://discord.com/api/webhooks/<id>/<token>"
            ));
        }
        if webhook.events.is_empty() {
            return Err(format!(
                "notifications.discord `{name}`: events must name at least one event"
            ));
        }
        if let Some(role) = &webhook.mention_role_id
            && !((1..=20).contains(&role.len()) && role.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(format!(
                "notifications.discord `{name}`: mention_role_id must be a numeric Discord ID"
            ));
        }
    }

    let detection = &config.attack_detection;
    let overrides = detection.overrides.iter().map(|(domain, custom)| {
        (
            format!("notifications.attack_detection.overrides `{domain}`"),
            custom.min_rps,
            custom.baseline_multiplier,
            custom.blocked_ratio,
        )
    });
    for (name, min_rps, multiplier, ratio) in std::iter::once((
        "notifications.attack_detection".to_string(),
        Some(detection.min_rps),
        Some(detection.baseline_multiplier),
        Some(detection.blocked_ratio),
    ))
    .chain(overrides)
    {
        if min_rps == Some(0) {
            return Err(format!("{name}: min_rps must be at least 1"));
        }
        if multiplier.is_some_and(|multiplier| multiplier < Ratio::from_milli(1000)) {
            return Err(format!("{name}: baseline_multiplier must be at least 1"));
        }
        if ratio.is_some_and(|ratio| ratio == Ratio::default() || ratio > Ratio::from_milli(1000)) {
            return Err(format!(
                "{name}: blocked_ratio must be above 0 and at most 1"
            ));
        }
    }
    if detection.xdp_min_pps == 0 {
        return Err("notifications.attack_detection: xdp_min_pps must be at least 1".to_string());
    }
    for (field, secs) in [
        ("start_after_secs", detection.start_after_secs),
        ("end_after_secs", detection.end_after_secs),
        ("update_every_secs", detection.update_every_secs),
    ] {
        if !(1..=MAX_DETECTION_SECS).contains(&secs) {
            return Err(format!(
                "notifications.attack_detection: {field} must be between 1 and {MAX_DETECTION_SECS}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const URL: &str = "https://discord.com/api/webhooks/123456789012345678/abc-DEF_123";

    fn webhook(url: &str) -> DiscordWebhookConfig {
        DiscordWebhookConfig {
            name: "ops".to_string(),
            webhook_url: url.to_string(),
            events: all_events(),
            domains: Vec::new(),
            mention_role_id: None,
        }
    }

    #[test]
    fn only_discord_webhook_urls_are_accepted() {
        for good in [
            URL,
            "https://discordapp.com/api/webhooks/1/t",
            "https://discord.com/api/v10/webhooks/1/t",
        ] {
            assert!(is_discord_webhook_url(good), "{good}");
        }
        for bad in [
            "http://discord.com/api/webhooks/1/t",
            "https://discord.com.evil.example/api/webhooks/1/t",
            "https://evil.example/api/webhooks/1/t",
            "https://discord.com:8443/api/webhooks/1/t",
            "https://user@discord.com/api/webhooks/1/t",
            "https://discord.com/api/webhooks/1/t?wait=true",
            "https://discord.com/api/webhooks/1/t/slack",
            "https://discord.com/api/webhooks/x/t",
            "https://discord.com/api/webhooks/1/",
            "https://discord.com/api/users/1/t",
            "https://discord.com/api/v/webhooks/1/t",
        ] {
            assert!(!is_discord_webhook_url(bad), "{bad}");
        }
    }

    #[test]
    fn the_url_never_shows_in_debug_output_or_validation_errors() {
        let mut config = NotificationsConfig::default();
        config.discord.push(webhook(URL));
        assert!(!format!("{config:?}").contains("abc-DEF_123"));

        config.discord[0].webhook_url = "https://evil.example/secret-token".to_string();
        let err = validate_notifications(&config).expect_err("refused");
        assert!(!err.contains("secret-token"), "{err}");
    }

    #[test]
    fn the_plan_example_parses_with_defaults_filled_in() {
        let config: NotificationsConfig = serde_json::from_value(json!({
            "discord": [{
                "name": "ops",
                "webhook_url": URL,
                "events": ["attack_l7", "node_down"],
                "domains": [],
                "mention_role_id": null
            }],
            "attack_detection": { "mode": "fixed", "baseline_multiplier": 2.5 }
        }))
        .expect("parse");

        assert_eq!(config.attack_detection.mode, DetectionMode::Fixed);
        assert_eq!(
            config.attack_detection.baseline_multiplier,
            Ratio::from_milli(2500)
        );
        assert_eq!(config.attack_detection.min_rps, 200);
        validate_notifications(&config).expect("valid");

        let round_trip: NotificationsConfig =
            serde_json::from_value(serde_json::to_value(&config).expect("serialize"))
                .expect("parse back");
        assert_eq!(round_trip, config);
    }

    #[test]
    fn ratios_keep_thousandths_so_every_node_reads_the_same_value() {
        let parsed: Ratio = serde_json::from_str("0.30000000000000004").expect("parse");
        assert_eq!(parsed, Ratio::from_milli(300));
        assert!(serde_json::from_str::<Ratio>("-1").is_err());
        assert!(serde_json::from_str::<Ratio>("1e300").is_err());
    }

    #[test]
    fn a_domain_filter_applies_to_domain_events_only() {
        let mut hook = webhook(URL);
        hook.domains = vec!["Shop.Example".to_string()];

        assert!(hook.wants(NotificationEvent::AttackL7, Some("shop.example")));
        assert!(!hook.wants(NotificationEvent::AttackL7, Some("blog.example")));
        assert!(hook.wants(NotificationEvent::NodeDown, None));
        assert!(hook.wants(NotificationEvent::AttackL3, None));

        hook.events = vec![NotificationEvent::NodeDown];
        assert!(!hook.wants(NotificationEvent::AttackL3, None));
    }

    #[test]
    fn overrides_replace_only_what_they_set() {
        let mut detection = AttackDetectionConfig::default();
        detection.overrides.insert(
            "api.example".to_string(),
            DetectionOverride {
                min_rps: Some(5000),
                ..DetectionOverride::default()
            },
        );

        let api = detection.thresholds_for("API.example");
        assert_eq!(api.min_rps, 5000);
        assert_eq!(api.baseline_multiplier, Ratio::from_milli(4000));
        assert_eq!(detection.thresholds_for("other.example").min_rps, 200);
    }

    #[test]
    fn invalid_settings_are_refused() {
        let cases: [fn(&mut NotificationsConfig); 7] = [
            |config| config.discord[0].name = " ".to_string(),
            |config| config.discord.push(config.discord[0].clone()),
            |config| config.discord[0].events.clear(),
            |config| config.discord[0].mention_role_id = Some("@everyone".to_string()),
            |config| config.attack_detection.min_rps = 0,
            |config| config.attack_detection.blocked_ratio = Ratio::from_milli(1500),
            |config| config.attack_detection.start_after_secs = 0,
        ];
        for (index, break_it) in cases.iter().enumerate() {
            let mut config = NotificationsConfig::default();
            config.discord.push(webhook(URL));
            break_it(&mut config);
            assert!(validate_notifications(&config).is_err(), "case {index}");
        }
    }
}
