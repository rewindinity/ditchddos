use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

const MAX_WEBHOOKS: usize = 16;
const MAX_WEBHOOK_NAME_CHARS: usize = 64;
const MAX_WEBHOOK_URL_BYTES: usize = 512;
const MAX_DETECTION_SECS: u32 = 86_400;
const MAX_RATIO_MILLI: u32 = 1_000_000;
const MAX_MENTIONS: usize = 20;
const MAX_NTFY_TAGS: usize = 10;
const MAX_NTFY_TAG_CHARS: usize = 64;
const MAX_SECRET_BYTES: usize = 512;
const MAX_RECIPIENTS: usize = 20;
const MAX_HOST_BYTES: usize = 253;

/// The channels stay on the panel node, like the panel password, so a cluster push never carries
/// a webhook URL, token or SMTP password. `attack_detection` is shared, because every WAF node
/// detects for itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationsConfig {
    pub discord: Vec<DiscordWebhookConfig>,
    pub ntfy: Vec<NtfyConfig>,
    pub email: Vec<EmailConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub slack: Vec<SlackConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matrix: Vec<MatrixConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub generic_webhooks: Vec<GenericWebhookConfig>,
    pub attack_detection: AttackDetectionConfig,
    #[serde(skip_serializing_if = "BlockedShareConfig::is_default")]
    pub blocked_share: BlockedShareConfig,
    /// Of every message, unless a channel names its own.
    pub language: String,
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self {
            discord: Vec::new(),
            ntfy: Vec::new(),
            email: Vec::new(),
            slack: Vec::new(),
            matrix: Vec::new(),
            generic_webhooks: Vec::new(),
            attack_detection: AttackDetectionConfig::default(),
            blocked_share: BlockedShareConfig::default(),
            language: crate::i18n::SOURCE.to_owned(),
        }
    }
}

impl NotificationsConfig {
    #[must_use]
    pub fn locale_of(&self, channel: Option<&str>) -> &'static crate::i18n::Locale {
        crate::i18n::locale(channel.unwrap_or(&self.language))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationEvent {
    AttackL7,
    AttackL3,
    CertRenewalFailed,
    CertExpiring,
    NodeDown,
    /// A push waits for review on a node, a node runs another release, or a node's cluster
    /// certificate ends soon and cannot be renewed.
    ClusterSync,
    XdpNotEnforced,
    TelemetryDown,
    /// Three failed runs in a row, or no success for three intervals.
    FeedUpdateFailed,
    /// The shrink guard kept the previous list.
    FeedHeld,
    UnderAttackOn,
    UnderAttackOff,
    /// Sent only while `notifications.blocked_share.mode` is `notify`.
    BlockedShare,
    LinkSaturated,
    /// A request to the provider was suggested, started, ended or failed.
    UpstreamMitigation,
    /// An attack still gets through on the last steps of `defense.escalation`.
    Escalation,
    /// A shared address of `ha.vrrp` moved, or is on no node or on several.
    HaChanged,
}

impl NotificationEvent {
    pub const ALL: [Self; 17] = [
        Self::AttackL7,
        Self::AttackL3,
        Self::CertRenewalFailed,
        Self::CertExpiring,
        Self::NodeDown,
        Self::ClusterSync,
        Self::XdpNotEnforced,
        Self::TelemetryDown,
        Self::FeedUpdateFailed,
        Self::FeedHeld,
        Self::UnderAttackOn,
        Self::UnderAttackOff,
        Self::BlockedShare,
        Self::LinkSaturated,
        Self::UpstreamMitigation,
        Self::Escalation,
        Self::HaChanged,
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

/// An empty `domains` means every domain; node events ignore it.
fn wants(
    events: &[NotificationEvent],
    domains: &[String],
    event: NotificationEvent,
    domain: Option<&str>,
) -> bool {
    if !events.contains(&event) {
        return false;
    }
    match domain {
        Some(domain) if event.is_per_domain() && !domains.is_empty() => domains
            .iter()
            .any(|wanted| super::normalize_domain(wanted) == super::normalize_domain(domain)),
        _ => true,
    }
}

/// Written as Discord writes them, `<@&ROLE_ID>` or `<@USER_ID>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Mention {
    Role(String),
    User(String),
}

fn is_snowflake(id: &str) -> bool {
    (1..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
}

impl Mention {
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Role(id) | Self::User(id) => id,
        }
    }
}

impl std::str::FromStr for Mention {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        let inner = raw
            .strip_prefix("<@")
            .and_then(|rest| rest.strip_suffix('>'));
        let mention = match inner {
            Some(inner) => match inner.strip_prefix('&') {
                Some(role) => Self::Role(role.to_owned()),
                None => Self::User(inner.strip_prefix('!').unwrap_or(inner).to_owned()),
            },
            None => {
                return Err(format!(
                    "`{raw}` is no mention: write a role as <@&ROLE_ID> and a user as <@USER_ID>"
                ));
            }
        };
        if is_snowflake(mention.id()) {
            Ok(mention)
        } else {
            Err(format!("`{raw}` does not hold a numeric Discord ID"))
        }
    }
}

impl fmt::Display for Mention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Role(id) => write!(f, "<@&{id}>"),
            Self::User(id) => write!(f, "<@{id}>"),
        }
    }
}

impl Serialize for Mention {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mention {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Also reads the single `mention_role_id` of older configurations, a bare role ID.
fn mentions_or_legacy_role<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Mention>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Field {
        List(Vec<Mention>),
        One(Option<String>),
    }
    match Field::deserialize(deserializer)? {
        Field::List(mentions) => Ok(mentions),
        Field::One(None) => Ok(Vec::new()),
        Field::One(Some(raw)) if raw.trim().is_empty() => Ok(Vec::new()),
        Field::One(Some(raw)) if is_snowflake(raw.trim()) => {
            Ok(vec![Mention::Role(raw.trim().to_owned())])
        }
        Field::One(Some(raw)) => raw
            .parse()
            .map(|mention| vec![mention])
            .map_err(serde::de::Error::custom),
    }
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
    /// Pinged when an attack starts or an alert fires.
    #[serde(
        default,
        alias = "mention_role_id",
        deserialize_with = "mentions_or_legacy_role"
    )]
    pub mentions: Vec<Mention>,
    /// `None` follows `notifications.language`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

// The URL is the webhook's only credential, and configurations end up in error messages.
redacted_debug!(DiscordWebhookConfig {
    name,
    webhook_url: "<redacted>",
    events,
    domains,
    mentions,
    language,
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NtfyPriority {
    Min,
    Low,
    Default,
    #[default]
    High,
    Urgent,
}

impl NtfyPriority {
    #[must_use]
    pub const fn level(self) -> u8 {
        self as u8 + 1
    }
}

fn default_ntfy_server() -> String {
    "https://ntfy.sh".to_string()
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtfyConfig {
    pub name: String,
    #[serde(default = "default_ntfy_server")]
    pub server_url: String,
    pub topic: String,
    /// Sent as `Bearer`; takes precedence over `username` and `password`.
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// For attacks starting and alerts; other messages go out at most at `default`.
    #[serde(default)]
    pub priority: NtfyPriority,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "all_events")]
    pub events: Vec<NotificationEvent>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

redacted_debug!(NtfyConfig {
    name,
    server_url,
    topic,
    access_token: access_token.as_ref().map(|_| "<redacted>"),
    username,
    password: password.as_ref().map(|_| "<redacted>"),
    priority,
    tags,
    events,
    domains,
    language,
});

/// A Slack incoming webhook. The URL is its only credential.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlackConfig {
    pub name: String,
    pub webhook_url: String,
    /// `<@U…>`, `<!subteam^S…>` or `<!here>`, pinged with attacks and alerts.
    #[serde(default)]
    pub mentions: Vec<String>,
    #[serde(default = "all_events")]
    pub events: Vec<NotificationEvent>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

redacted_debug!(SlackConfig {
    name,
    webhook_url: "<redacted>",
    mentions,
    events,
    domains,
    language,
});

/// A Matrix room, posted to as the account that owns `access_token`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixConfig {
    pub name: String,
    pub homeserver_url: String,
    pub access_token: String,
    /// `!opaque:server`.
    pub room_id: String,
    /// User ids such as `@admin:example.org`, mentioned with attacks and alerts.
    #[serde(default)]
    pub mentions: Vec<String>,
    #[serde(default = "all_events")]
    pub events: Vec<NotificationEvent>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

redacted_debug!(MatrixConfig {
    name,
    homeserver_url,
    access_token: "<redacted>",
    room_id,
    mentions,
    events,
    domains,
    language,
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
pub enum WebhookMethod {
    #[default]
    Post,
    Put,
}

/// Any HTTP endpoint, sent a documented JSON document. With `secret`, every request carries
/// `X-Ditch-Timestamp` and `X-Ditch-Signature: sha256=HMAC(secret, timestamp + "." + body)`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenericWebhookConfig {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub method: WebhookMethod,
    /// Sent as given, such as an `Authorization` header the receiver expects.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default = "all_events")]
    pub events: Vec<NotificationEvent>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

redacted_debug!(GenericWebhookConfig {
    name,
    url: "<redacted>",
    method,
    headers: headers.keys().collect::<Vec<_>>(),
    secret: secret.as_ref().map(|_| "<redacted>"),
    events,
    domains,
    language,
});

const MAX_HEADERS: usize = 10;

/// Slack's own hooks only, so that a configuration cannot make the panel post incident data
/// elsewhere through this channel; the generic webhook is the way to any other address.
#[must_use]
pub fn is_slack_webhook_url(url: &str) -> bool {
    url.strip_prefix("https://hooks.slack.com/services/")
        .is_some_and(|rest| {
            let parts: Vec<&str> = rest.split('/').collect();
            parts.len() == 3
                && parts
                    .iter()
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
        })
}

fn is_slack_mention(raw: &str) -> bool {
    let Some(inner) = raw
        .strip_prefix('<')
        .and_then(|rest| rest.strip_suffix('>'))
    else {
        return false;
    };
    let id_ok = |id: &str| {
        !id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_alphanumeric())
    };
    matches!(inner, "!here" | "!channel")
        || inner.strip_prefix('@').is_some_and(id_ok)
        || inner.strip_prefix("!subteam^").is_some_and(id_ok)
}

fn is_matrix_id(raw: &str, sigil: char) -> bool {
    raw.strip_prefix(sigil)
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(local, server)| {
            !local.is_empty()
                && !server.is_empty()
                && raw.len() <= 255
                && !raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
        })
}

fn validate_hooks(config: &NotificationsConfig) -> Result<(), String> {
    for slack in &config.slack {
        let name = slack.name.trim();
        if slack.webhook_url.len() > MAX_WEBHOOK_URL_BYTES
            || !is_slack_webhook_url(&slack.webhook_url)
        {
            return Err(format!(
                "notifications.slack `{name}`: webhook_url must be https://hooks.slack.com/services/…"
            ));
        }
        if slack.mentions.len() > MAX_MENTIONS
            || !slack.mentions.iter().all(|m| is_slack_mention(m))
        {
            return Err(format!(
                "notifications.slack `{name}`: mentions are at most {MAX_MENTIONS} of <@U…>, <!subteam^S…> or <!here>"
            ));
        }
    }
    for matrix in &config.matrix {
        let name = matrix.name.trim();
        if matrix.homeserver_url.len() > MAX_WEBHOOK_URL_BYTES
            || !is_ntfy_server_url(&matrix.homeserver_url)
        {
            return Err(format!(
                "notifications.matrix `{name}`: homeserver_url must be an http:// or https:// address without credentials"
            ));
        }
        check_secret("matrix", name, "access_token", Some(&matrix.access_token))?;
        if !is_matrix_id(&matrix.room_id, '!') {
            return Err(format!(
                "notifications.matrix `{name}`: room_id must look like !room:server"
            ));
        }
        if matrix.mentions.len() > MAX_MENTIONS
            || !matrix.mentions.iter().all(|m| is_matrix_id(m, '@'))
        {
            return Err(format!(
                "notifications.matrix `{name}`: mentions are at most {MAX_MENTIONS} user ids such as @admin:example.org"
            ));
        }
    }
    for hook in &config.generic_webhooks {
        let name = hook.name.trim();
        let valid_url = hook.url.len() <= MAX_WEBHOOK_URL_BYTES
            && (hook.url.starts_with("https://") || hook.url.starts_with("http://"))
            && hook
                .url
                .parse::<http::Uri>()
                .is_ok_and(|uri| uri.host().is_some_and(|host| !host.is_empty()))
            && !hook.url.split('/').nth(2).unwrap_or_default().contains('@')
            && !hook.url.contains('#');
        if !valid_url {
            return Err(format!(
                "notifications.generic_webhooks `{name}`: url must be an http:// or https:// address without credentials or a fragment"
            ));
        }
        check_secret("generic_webhooks", name, "secret", hook.secret.as_deref())?;
        if hook.headers.len() > MAX_HEADERS {
            return Err(format!(
                "notifications.generic_webhooks `{name}`: at most {MAX_HEADERS} headers"
            ));
        }
        for (header, value) in &hook.headers {
            let reserved = [
                "host",
                "content-length",
                "content-type",
                "x-ditch-signature",
                "x-ditch-timestamp",
                "transfer-encoding",
                "connection",
            ];
            if http::HeaderName::from_bytes(header.as_bytes()).is_err()
                || reserved.contains(&header.to_ascii_lowercase().as_str())
                || http::HeaderValue::from_str(value).is_err()
                || value.len() > MAX_SECRET_BYTES
            {
                return Err(format!(
                    "notifications.generic_webhooks `{name}`: header `{header}` is reserved or not a valid header"
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    /// TLS from the first byte, usually on port 465.
    Tls,
    /// Plaintext upgraded with STARTTLS, which the server must offer, usually on port 587.
    #[default]
    Starttls,
    /// Only to a relay on this host, since credentials and alerts would cross the network in clear.
    None,
}

const fn default_smtp_port() -> u16 {
    587
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailConfig {
    pub name: String,
    pub smtp_host: String,
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    #[serde(default)]
    pub tls: SmtpTls,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// An address, optionally with a display name: `DitchDDoS <alerts@example.com>`.
    pub from: String,
    pub to: Vec<String>,
    #[serde(default = "all_events")]
    pub events: Vec<NotificationEvent>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

redacted_debug!(EmailConfig {
    name,
    smtp_host,
    smtp_port,
    tls,
    username,
    password: password.as_ref().map(|_| "<redacted>"),
    from,
    to,
    events,
    domains,
    language,
});

impl EmailConfig {
    /// The display name, if any, and the address of `from`.
    #[must_use]
    pub fn sender(&self) -> (Option<&str>, &str) {
        split_mailbox(&self.from)
    }
}

/// `Name <address>` or a bare address.
#[must_use]
pub fn split_mailbox(raw: &str) -> (Option<&str>, &str) {
    let raw = raw.trim();
    match raw.strip_suffix('>').and_then(|rest| rest.rsplit_once('<')) {
        Some((name, address)) => {
            let name = name.trim().trim_matches('"').trim();
            ((!name.is_empty()).then_some(name), address.trim())
        }
        None => (None, raw),
    }
}

/// ASCII only, without anything that could end a header or an SMTP command.
#[must_use]
pub fn is_email_address(address: &str) -> bool {
    let Some((local, domain)) = address.rsplit_once('@') else {
        return false;
    };
    let local_ok = (1..=64).contains(&local.len())
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&b));
    local_ok && address.len() <= 254 && is_hostname(domain) && domain.contains('.')
}

fn is_hostname(host: &str) -> bool {
    (1..=MAX_HOST_BYTES).contains(&host.len())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub(super) fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// `http(s)://host[:port][/path]`, without credentials, a query or a fragment.
#[must_use]
pub fn is_ntfy_server_url(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || url.contains(['?', '#']) {
        return false;
    }
    url.parse::<http::Uri>()
        .is_ok_and(|uri| uri.host().is_some_and(|host| !host.is_empty()))
}

fn is_ntfy_topic(topic: &str) -> bool {
    (1..=64).contains(&topic.len())
        && topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn has_control(value: &str) -> bool {
    value.chars().any(char::is_control)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlockedShareMode {
    Off,
    /// On the panel's overview.
    #[default]
    Panel,
    /// There and to every channel with the `blocked_share` event.
    Notify,
}

pub const BLOCKED_SHARE_HOURS: [u32; 3] = [1, 6, 24];

/// The notice that a large share of all requests was blocked. It stays on the panel node, whose
/// statistics database it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlockedShareConfig {
    pub mode: BlockedShareMode,
    /// The notice shows above this share of requests.
    pub percent: u8,
    /// One of [`BLOCKED_SHARE_HOURS`].
    pub hours: u32,
}

impl Default for BlockedShareConfig {
    fn default() -> Self {
        Self {
            mode: BlockedShareMode::default(),
            percent: 50,
            hours: 24,
        }
    }
}

impl BlockedShareConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(1..=99).contains(&self.percent) {
            return Err("notifications.blocked_share.percent must be 1 to 99".to_string());
        }
        if !BLOCKED_SHARE_HOURS.contains(&self.hours) {
            return Err("notifications.blocked_share.hours must be 1, 6 or 24".to_string());
        }
        Ok(())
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

trait Channel {
    fn name(&self) -> &str;
    fn events(&self) -> &[NotificationEvent];
    fn language(&self) -> Option<&str>;
}

macro_rules! channels {
    ($($kind:ty),*) => {$(
        impl Channel for $kind {
            fn name(&self) -> &str {
                &self.name
            }

            fn events(&self) -> &[NotificationEvent] {
                &self.events
            }

            fn language(&self) -> Option<&str> {
                self.language.as_deref()
            }
        }

        impl $kind {
            #[must_use]
            pub fn wants(&self, event: NotificationEvent, domain: Option<&str>) -> bool {
                wants(&self.events, &self.domains, event, domain)
            }
        }
    )*};
}

channels!(
    DiscordWebhookConfig,
    NtfyConfig,
    EmailConfig,
    SlackConfig,
    MatrixConfig,
    GenericWebhookConfig
);

fn check_languages<C: Channel>(kind: &str, channels: &[C]) -> Result<(), String> {
    for channel in channels {
        if let Some(language) = channel.language() {
            crate::i18n::check_code(
                language,
                &format!("notifications.{kind} `{}`: language", channel.name().trim()),
            )?;
        }
    }
    Ok(())
}

/// What every channel has: a unique name and at least one event.
fn check_channels<C: Channel>(kind: &str, channels: &[C]) -> Result<(), String> {
    if channels.len() > MAX_WEBHOOKS {
        return Err(format!(
            "notifications.{kind} holds at most {MAX_WEBHOOKS} channels"
        ));
    }
    let mut seen: Vec<&str> = Vec::new();
    for (index, channel) in channels.iter().enumerate() {
        let name = channel.name().trim();
        if name.is_empty() || name.chars().count() > MAX_WEBHOOK_NAME_CHARS {
            return Err(format!(
                "notifications.{kind}[{index}].name must be 1 to {MAX_WEBHOOK_NAME_CHARS} characters"
            ));
        }
        if has_control(name) {
            return Err(format!(
                "notifications.{kind}[{index}].name must not hold control characters"
            ));
        }
        if seen.contains(&name) {
            return Err(format!("notifications.{kind}: `{name}` is named twice"));
        }
        seen.push(name);
        if channel.events().is_empty() {
            return Err(format!(
                "notifications.{kind} `{name}`: events must name at least one event"
            ));
        }
    }
    Ok(())
}

fn check_secret(kind: &str, name: &str, field: &str, value: Option<&str>) -> Result<(), String> {
    match value {
        Some(value) if value.is_empty() || value.len() > MAX_SECRET_BYTES || has_control(value) => {
            Err(format!(
                "notifications.{kind} `{name}`: {field} must be 1 to {MAX_SECRET_BYTES} bytes without control characters"
            ))
        }
        _ => Ok(()),
    }
}

fn validate_ntfy(ntfy: &NtfyConfig) -> Result<(), String> {
    let name = ntfy.name.trim();
    if ntfy.server_url.len() > MAX_WEBHOOK_URL_BYTES || !is_ntfy_server_url(&ntfy.server_url) {
        return Err(format!(
            "notifications.ntfy `{name}`: server_url must be an http:// or https:// address without credentials, such as https://ntfy.sh"
        ));
    }
    if !is_ntfy_topic(&ntfy.topic) {
        return Err(format!(
            "notifications.ntfy `{name}`: topic must be 1 to 64 letters, digits, `-` or `_`"
        ));
    }
    check_secret("ntfy", name, "access_token", ntfy.access_token.as_deref())?;
    check_secret("ntfy", name, "username", ntfy.username.as_deref())?;
    check_secret("ntfy", name, "password", ntfy.password.as_deref())?;
    if ntfy
        .username
        .as_deref()
        .is_some_and(|user| user.contains(':'))
    {
        return Err(format!(
            "notifications.ntfy `{name}`: username must not contain `:`"
        ));
    }
    if ntfy.username.is_some() != ntfy.password.is_some() {
        return Err(format!(
            "notifications.ntfy `{name}`: username and password go together"
        ));
    }
    if ntfy.tags.len() > MAX_NTFY_TAGS
        || ntfy.tags.iter().any(|tag| {
            tag.trim().is_empty()
                || tag.chars().count() > MAX_NTFY_TAG_CHARS
                || tag.contains(',')
                || has_control(tag)
        })
    {
        return Err(format!(
            "notifications.ntfy `{name}`: at most {MAX_NTFY_TAGS} tags of 1 to {MAX_NTFY_TAG_CHARS} characters, without commas"
        ));
    }
    Ok(())
}

fn validate_email(email: &EmailConfig) -> Result<(), String> {
    let name = email.name.trim();
    let host = email
        .smtp_host
        .trim_start_matches('[')
        .trim_end_matches(']');
    if !(is_hostname(host) || host.parse::<std::net::IpAddr>().is_ok()) {
        return Err(format!(
            "notifications.email `{name}`: smtp_host must be a host name or an IP address"
        ));
    }
    if email.smtp_port == 0 {
        return Err(format!(
            "notifications.email `{name}`: smtp_port must be 1 to 65535"
        ));
    }
    check_secret("email", name, "username", email.username.as_deref())?;
    check_secret("email", name, "password", email.password.as_deref())?;
    if email.username.is_some() != email.password.is_some() {
        return Err(format!(
            "notifications.email `{name}`: username and password go together"
        ));
    }
    if email.tls == SmtpTls::None && email.username.is_some() && !is_loopback_host(host) {
        return Err(format!(
            "notifications.email `{name}`: credentials need TLS or STARTTLS unless the relay is on this host"
        ));
    }
    let (display, address) = email.sender();
    if !is_email_address(address)
        || display.is_some_and(|display| has_control(display) || display.contains(['<', '>']))
    {
        return Err(format!(
            "notifications.email `{name}`: from must be an address, optionally as `Name <address>`"
        ));
    }
    if email.to.is_empty() || email.to.len() > MAX_RECIPIENTS {
        return Err(format!(
            "notifications.email `{name}`: to must list 1 to {MAX_RECIPIENTS} addresses"
        ));
    }
    if let Some(bad) = email.to.iter().find(|to| !is_email_address(to)) {
        return Err(format!(
            "notifications.email `{name}`: `{}` is not an email address",
            bad.chars()
                .filter(|ch| !ch.is_control())
                .take(80)
                .collect::<String>()
        ));
    }
    Ok(())
}

pub fn validate_notifications(config: &NotificationsConfig) -> Result<(), String> {
    crate::i18n::check_code(&config.language, "notifications.language")?;
    config.blocked_share.validate()?;
    check_languages("discord", &config.discord)?;
    check_languages("ntfy", &config.ntfy)?;
    check_languages("email", &config.email)?;
    check_languages("slack", &config.slack)?;
    check_languages("matrix", &config.matrix)?;
    check_languages("generic_webhooks", &config.generic_webhooks)?;
    check_channels("discord", &config.discord)?;
    check_channels("ntfy", &config.ntfy)?;
    check_channels("email", &config.email)?;
    check_channels("slack", &config.slack)?;
    check_channels("matrix", &config.matrix)?;
    check_channels("generic_webhooks", &config.generic_webhooks)?;
    validate_hooks(config)?;
    for webhook in &config.discord {
        let name = webhook.name.trim();
        // The URL itself stays out of the message.
        if webhook.webhook_url.len() > MAX_WEBHOOK_URL_BYTES
            || !is_discord_webhook_url(&webhook.webhook_url)
        {
            return Err(format!(
                "notifications.discord `{name}`: webhook_url must be https://discord.com/api/webhooks/<id>/<token>"
            ));
        }
        if webhook.mentions.len() > MAX_MENTIONS {
            return Err(format!(
                "notifications.discord `{name}`: at most {MAX_MENTIONS} mentions"
            ));
        }
        if webhook
            .mentions
            .iter()
            .any(|mention| !is_snowflake(mention.id()))
        {
            return Err(format!(
                "notifications.discord `{name}`: mentions must hold numeric Discord IDs"
            ));
        }
    }
    for ntfy in &config.ntfy {
        validate_ntfy(ntfy)?;
    }
    for email in &config.email {
        validate_email(email)?;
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
            mentions: Vec::new(),
            language: None,
        }
    }

    fn ntfy() -> NtfyConfig {
        serde_json::from_value(json!({ "name": "phone", "topic": "ditch-alerts" })).expect("ntfy")
    }

    fn email() -> EmailConfig {
        serde_json::from_value(json!({
            "name": "ops-mail",
            "smtp_host": "smtp.example.com",
            "username": "alerts",
            "password": "smtp-secret",
            "from": "DitchDDoS <alerts@example.com>",
            "to": ["oncall@example.com"],
        }))
        .expect("email")
    }

    #[test]
    fn mentions_read_discord_syntax_and_the_old_role_field() {
        let parsed: DiscordWebhookConfig = serde_json::from_value(json!({
            "name": "ops", "webhook_url": URL,
            "mentions": ["<@&111>", "<@222>", "<@!333>"],
        }))
        .expect("parse");
        assert_eq!(
            parsed.mentions,
            [
                Mention::Role("111".into()),
                Mention::User("222".into()),
                Mention::User("333".into())
            ]
        );
        assert_eq!(
            serde_json::to_value(&parsed.mentions).expect("json"),
            json!(["<@&111>", "<@222>", "<@333>"])
        );

        let legacy: DiscordWebhookConfig = serde_json::from_value(json!({
            "name": "ops", "webhook_url": URL, "mention_role_id": "444",
        }))
        .expect("legacy");
        assert_eq!(legacy.mentions, [Mention::Role("444".into())]);
        let unset: DiscordWebhookConfig = serde_json::from_value(json!({
            "name": "ops", "webhook_url": URL, "mention_role_id": null,
        }))
        .expect("unset");
        assert!(unset.mentions.is_empty());

        for bad in ["@everyone", "<@here>", "<@&12a>", "123", "<@&>"] {
            assert!(
                serde_json::from_value::<DiscordWebhookConfig>(json!({
                    "name": "ops", "webhook_url": URL, "mentions": [bad],
                }))
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn ntfy_and_email_take_defaults_and_hide_their_secrets() {
        let phone = ntfy();
        assert_eq!(phone.server_url, "https://ntfy.sh");
        assert_eq!(phone.priority, NtfyPriority::High);
        assert_eq!(NtfyPriority::Urgent.level(), 5);
        let mail = email();
        assert_eq!((mail.smtp_port, mail.tls), (587, SmtpTls::Starttls));
        assert_eq!(mail.sender(), (Some("DitchDDoS"), "alerts@example.com"));

        let mut config = NotificationsConfig::default();
        config.ntfy.push(NtfyConfig {
            access_token: Some("tk_secret".into()),
            ..phone
        });
        config.email.push(mail);
        validate_notifications(&config).expect("valid");
        let debug = format!("{config:?}");
        assert!(
            !debug.contains("tk_secret") && !debug.contains("smtp-secret"),
            "{debug}"
        );
    }

    #[test]
    fn a_config_without_the_blocked_share_notice_keeps_its_shape() {
        let config: NotificationsConfig = serde_json::from_str("{}").expect("old shape");
        assert_eq!(config.blocked_share, BlockedShareConfig::default());
        let written = serde_json::to_value(&config).expect("json");
        assert!(written.get("blocked_share").is_none(), "{written}");

        for bad in [r#"{"percent":0}"#, r#"{"percent":100}"#, r#"{"hours":2}"#] {
            let config = NotificationsConfig {
                blocked_share: serde_json::from_str(bad).expect(bad),
                ..NotificationsConfig::default()
            };
            assert!(validate_notifications(&config).is_err(), "{bad}");
        }
    }

    #[test]
    fn addresses_that_could_break_a_header_are_refused() {
        assert!(is_email_address("a.b+tag@mail.example.com"));
        for bad in [
            "a@b",
            "a b@example.com",
            "a@example.com\r\nBcc: x@evil.example",
            "<a@example.com>",
            "a@@example.com",
            ".a@example.com",
            "ä@example.com",
        ] {
            assert!(!is_email_address(bad), "{bad}");
        }
        assert_eq!(
            split_mailbox("alerts@example.com"),
            (None, "alerts@example.com")
        );
        assert_eq!(
            split_mailbox("\"Ops team\" <ops@example.com>"),
            (Some("Ops team"), "ops@example.com")
        );
    }

    #[test]
    fn ntfy_servers_are_plain_origins() {
        for good in [
            "https://ntfy.sh",
            "http://10.0.0.5:8080",
            "https://push.example/ntfy",
            "http://[::1]:2586",
        ] {
            assert!(is_ntfy_server_url(good), "{good}");
        }
        for bad in [
            "ftp://ntfy.sh",
            "https://user:pw@ntfy.sh",
            "https://ntfy.sh/?x=1",
            "https://",
            "ntfy.sh",
        ] {
            assert!(!is_ntfy_server_url(bad), "{bad}");
        }
    }

    #[test]
    fn invalid_channels_are_refused() {
        let cases: [fn(&mut NotificationsConfig); 11] = [
            |config| config.ntfy[0].topic = "a/b".into(),
            |config| config.ntfy[0].server_url = "https://ntfy.sh?topic=x".into(),
            |config| config.ntfy[0].username = Some("only-user".into()),
            |config| config.ntfy[0].tags = vec!["a,b".into()],
            |config| config.ntfy.push(config.ntfy[0].clone()),
            |config| config.email[0].to.clear(),
            |config| config.email[0].from = "Ops <not an address>".into(),
            |config| config.email[0].password = None,
            |config| config.email[0].tls = SmtpTls::None,
            |config| config.email[0].smtp_host = "smtp example".into(),
            |config| config.discord[0].mentions = vec![Mention::Role("x".into())],
        ];
        for (index, break_it) in cases.iter().enumerate() {
            let mut config = NotificationsConfig::default();
            config.discord.push(webhook(URL));
            config.ntfy.push(ntfy());
            config.email.push(email());
            validate_notifications(&config).expect("valid before");
            break_it(&mut config);
            assert!(validate_notifications(&config).is_err(), "case {index}");
        }

        let mut relay = NotificationsConfig::default();
        relay.email.push(EmailConfig {
            smtp_host: "127.0.0.1".into(),
            tls: SmtpTls::None,
            ..email()
        });
        validate_notifications(&relay).expect("credentials may go to a local relay in clear");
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

    fn every_channel() -> NotificationsConfig {
        serde_json::from_value(json!({
            "discord": [{ "name": "ops", "webhook_url": URL, "events": ["attack_l7"],
                          "domains": ["shop.example"], "mentions": ["<@&123456789012345678>"] }],
            "ntfy": [{ "name": "phone", "topic": "ditch-alerts", "access_token": "tk-secret",
                       "username": "u", "password": "ntfy-secret", "tags": ["warning"],
                       "events": ["attack_l7"], "domains": ["shop.example"], "language": "pl" }],
            "email": [{ "name": "ops-mail", "smtp_host": "smtp.example.com", "username": "alerts",
                        "password": "smtp-secret", "from": "DitchDDoS <alerts@example.com>",
                        "to": ["oncall@example.com"], "events": ["attack_l7"],
                        "domains": ["shop.example"] }],
            "slack": [{ "name": "chat", "webhook_url": "https://hooks.slack.com/services/T0/B0/SlackSecret1",
                        "mentions": ["<!here>"], "events": ["attack_l7"], "domains": ["shop.example"] }],
            "matrix": [{ "name": "room", "homeserver_url": "https://matrix.example.org",
                         "access_token": "matrix-secret", "room_id": "!abc:example.org",
                         "mentions": ["@admin:example.org"], "events": ["attack_l7"],
                         "domains": ["shop.example"] }],
            "generic_webhooks": [{ "name": "hook", "url": "https://hook.example/generic-secret",
                                   "method": "PUT", "headers": { "Authorization": "header-secret" },
                                   "secret": "hmac-secret", "events": ["attack_l7"],
                                   "domains": ["shop.example"] }],
        }))
        .expect("channels")
    }

    #[test]
    fn every_channel_prints_the_same_debug_output_without_secrets() {
        let config = every_channel();
        let printed = [
            format!("{:?}", config.discord[0]),
            format!("{:?}", config.ntfy[0]),
            format!("{:?}", config.email[0]),
            format!("{:?}", config.slack[0]),
            format!("{:?}", config.matrix[0]),
            format!("{:?}", config.generic_webhooks[0]),
        ];
        for line in &printed {
            for secret in ["-secret", "SlackSecret", "abc-DEF_123"] {
                assert!(!line.contains(secret), "{line}");
            }
        }
        assert_eq!(
            printed,
            [
                r#"DiscordWebhookConfig { name: "ops", webhook_url: "<redacted>", events: [AttackL7], domains: ["shop.example"], mentions: [Role("123456789012345678")], language: None }"#,
                r#"NtfyConfig { name: "phone", server_url: "https://ntfy.sh", topic: "ditch-alerts", access_token: Some("<redacted>"), username: Some("u"), password: Some("<redacted>"), priority: High, tags: ["warning"], events: [AttackL7], domains: ["shop.example"], language: Some("pl") }"#,
                r#"EmailConfig { name: "ops-mail", smtp_host: "smtp.example.com", smtp_port: 587, tls: Starttls, username: Some("alerts"), password: Some("<redacted>"), from: "DitchDDoS <alerts@example.com>", to: ["oncall@example.com"], events: [AttackL7], domains: ["shop.example"], language: None }"#,
                r#"SlackConfig { name: "chat", webhook_url: "<redacted>", mentions: ["<!here>"], events: [AttackL7], domains: ["shop.example"], language: None }"#,
                r#"MatrixConfig { name: "room", homeserver_url: "https://matrix.example.org", access_token: "<redacted>", room_id: "!abc:example.org", mentions: ["@admin:example.org"], events: [AttackL7], domains: ["shop.example"], language: None }"#,
                r#"GenericWebhookConfig { name: "hook", url: "<redacted>", method: Put, headers: ["Authorization"], secret: Some("<redacted>"), events: [AttackL7], domains: ["shop.example"], language: None }"#,
            ]
        );
    }

    #[test]
    fn every_channel_filters_by_event_and_domain() {
        let config = every_channel();
        let check = |wants: &dyn Fn(NotificationEvent, Option<&str>) -> bool| {
            assert!(wants(NotificationEvent::AttackL7, Some("SHOP.example.")));
            assert!(wants(NotificationEvent::AttackL7, None));
            assert!(!wants(NotificationEvent::AttackL7, Some("other.example")));
            assert!(!wants(NotificationEvent::NodeDown, None));
        };
        check(&|event, domain| config.discord[0].wants(event, domain));
        check(&|event, domain| config.ntfy[0].wants(event, domain));
        check(&|event, domain| config.email[0].wants(event, domain));
        check(&|event, domain| config.slack[0].wants(event, domain));
        check(&|event, domain| config.matrix[0].wants(event, domain));
        check(&|event, domain| config.generic_webhooks[0].wants(event, domain));
    }

    #[test]
    fn languages_of_every_channel_are_checked_before_any_channel_list() {
        let mut config = every_channel();
        assert_eq!(validate_notifications(&config), Ok(()));

        let kinds = [
            "discord",
            "ntfy",
            "email",
            "slack",
            "matrix",
            "generic_webhooks",
        ];
        for (index, kind) in kinds.iter().enumerate() {
            let mut broken = config.clone();
            let language = Some("xx".to_string());
            match index {
                0 => broken.discord[0].language = language,
                1 => broken.ntfy[0].language = language,
                2 => broken.email[0].language = language,
                3 => broken.slack[0].language = language,
                4 => broken.matrix[0].language = language,
                _ => broken.generic_webhooks[0].language = language,
            }
            broken.discord.push(broken.discord[0].clone());
            broken.discord[1].language = None;
            let refused = validate_notifications(&broken).expect_err("language");
            assert!(
                refused.starts_with(&format!("notifications.{kind} `"))
                    && refused.contains("`: language: `xx`"),
                "{refused}"
            );
        }

        config.discord[0].events.clear();
        config.ntfy[0].name = String::new();
        assert_eq!(
            validate_notifications(&config),
            Err("notifications.discord `ops`: events must name at least one event".to_string())
        );
        config.discord[0].events = all_events();
        assert_eq!(
            validate_notifications(&config),
            Err("notifications.ntfy[0].name must be 1 to 64 characters".to_string())
        );
        config.ntfy[0].name = "phone".to_string();
        for (index, kind) in kinds.iter().enumerate() {
            let mut broken = config.clone();
            match index {
                0 => broken.discord.push(broken.discord[0].clone()),
                1 => broken.ntfy.push(broken.ntfy[0].clone()),
                2 => broken.email.push(broken.email[0].clone()),
                3 => broken.slack.push(broken.slack[0].clone()),
                4 => broken.matrix.push(broken.matrix[0].clone()),
                _ => broken
                    .generic_webhooks
                    .push(broken.generic_webhooks[0].clone()),
            }
            let refused = validate_notifications(&broken).expect_err("twice");
            assert!(
                refused.starts_with(&format!("notifications.{kind}: `"))
                    && refused.ends_with("is named twice"),
                "{refused}"
            );
        }
    }

    #[test]
    fn languages_must_be_ones_with_a_file() {
        let mut config = NotificationsConfig::default();
        assert_eq!(config.language, "en");
        config.language = "pl".to_string();
        let mut hook = webhook(URL);
        hook.language = Some("pl".to_string());
        config.discord.push(hook);
        assert!(validate_notifications(&config).is_ok());

        config.discord[0].language = Some("xx".to_string());
        let refused = validate_notifications(&config).expect_err("unknown language");
        assert!(
            refused.contains("notifications.discord `ops`: language"),
            "{refused}"
        );
        config.discord[0].language = None;
        config.language = "auto".to_string();
        assert!(validate_notifications(&config).is_err());
    }

    #[test]
    fn invalid_settings_are_refused() {
        let cases: [fn(&mut NotificationsConfig); 7] = [
            |config| config.discord[0].name = " ".to_string(),
            |config| config.discord.push(config.discord[0].clone()),
            |config| config.discord[0].events.clear(),
            |config| config.discord[0].mentions = vec![Mention::User("@everyone".to_string())],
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
