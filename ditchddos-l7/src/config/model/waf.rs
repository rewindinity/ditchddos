use super::*;

/// Verdict returned by a WAF rule (`full-drop` also bans the IP at the L3/L4 XDP layer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WafAction {
    #[default]
    Pass,
    Drop,
    FullDrop,
    Challenge,
}

impl WafAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Drop => "drop",
            Self::FullDrop => "full-drop",
            Self::Challenge => "challenge",
        }
    }
}

/// Written as `"full-drop"`, `{ "action": "full-drop", "ban_secs": 86400 }` or
/// `{ "action": "challenge", "challenge": "turnstile" }`. Without `ban_secs`, a `full-drop` bans for
/// the domain's `full_drop_ban_secs`; without `challenge`, a `challenge` serves the domain's
/// `active_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(try_from = "RuleActionRepr", into = "RuleActionRepr")]
pub struct RuleAction {
    pub action: WafAction,
    pub ban_secs: Option<u64>,
    pub challenge: Option<ChallengeType>,
}

impl From<WafAction> for RuleAction {
    fn from(action: WafAction) -> Self {
        Self {
            action,
            ban_secs: None,
            challenge: None,
        }
    }
}

impl RuleAction {
    #[must_use]
    pub const fn challenge(challenge: ChallengeType) -> Self {
        Self {
            action: WafAction::Challenge,
            ban_secs: None,
            challenge: Some(challenge),
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum RuleActionRepr {
    Plain(WafAction),
    Detailed {
        action: WafAction,
        #[serde(skip_serializing_if = "Option::is_none")]
        ban_secs: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        challenge: Option<ChallengeType>,
    },
}

impl TryFrom<RuleActionRepr> for RuleAction {
    type Error = String;

    fn try_from(repr: RuleActionRepr) -> Result<Self, String> {
        match repr {
            RuleActionRepr::Plain(action) => Ok(action.into()),
            RuleActionRepr::Detailed {
                action,
                challenge: Some(_),
                ..
            } if action != WafAction::Challenge => Err(format!(
                "`challenge` names a challenge type, which only the `challenge` action serves, \
                 not `{}`",
                action.as_str()
            )),
            RuleActionRepr::Detailed {
                action,
                ban_secs,
                challenge,
            } => Ok(Self {
                action,
                ban_secs,
                challenge,
            }),
        }
    }
}

impl From<RuleAction> for RuleActionRepr {
    fn from(rule: RuleAction) -> Self {
        if rule.ban_secs.is_none() && rule.challenge.is_none() {
            return Self::Plain(rule.action);
        }
        Self::Detailed {
            action: rule.action,
            ban_secs: rule.ban_secs,
            challenge: rule.challenge,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainWafConfig {
    #[serde(skip_serializing_if = "crate::config::WafMode::is_basic")]
    pub mode: crate::config::WafMode,
    /// Run in order, in `advanced` mode only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub expression_rules: Vec<crate::config::ExpressionRule>,
    pub ip_whitelist: Vec<String>,
    pub ip_blacklist: Vec<String>,
    /// Applies to every malicious set that `malicious_rules` does not name, so `pass` here limits a
    /// domain to the sets it lists.
    pub malicious_ipset_action: RuleAction,
    pub malicious_rules: HashMap<String, RuleAction>,
    pub full_drop_ban_secs: u64,
    pub geoip_rules: HashMap<String, RuleAction>,
    pub geoip_default_action: RuleAction,
    /// Keyed by `AS<n>` or `group:<name>`. Checked after the malicious sets and before GeoIP.
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub asn_rules: HashMap<String, RuleAction>,
    pub anti_bot: AntiBotConfig,
    pub path_filter: PathFilterConfig,
    pub rate_limit: RateLimitConfig,
    #[serde(skip_serializing_if = "ScanProtectionOverride::is_empty")]
    pub scan_protection: ScanProtectionOverride,
    #[serde(skip_serializing_if = "crate::config::AdaptiveOverride::is_empty")]
    pub adaptive: crate::config::AdaptiveOverride,
    #[serde(skip_serializing_if = "crate::config::PentestGuardOverride::is_empty")]
    pub pentest_guard: crate::config::PentestGuardOverride,
    #[serde(skip_serializing_if = "crate::config::UnderAttackOverride::is_empty")]
    pub under_attack: crate::config::UnderAttackOverride,
    /// Set only in the configuration the request path sees while the mode is on for the domain.
    /// Never read from or written to a file.
    #[serde(skip)]
    pub active_under_attack: Option<ActiveUnderAttack>,
    /// Forwards everything without WAF rules, challenges or Under Attack. Bans still apply.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub paused: bool,
    /// What happens to the signatures found for an attack on this domain.
    #[serde(skip_serializing_if = "AutoSignatureConfig::is_default")]
    pub auto_signatures: AutoSignatureConfig,
    /// API paths, their contract, authentication and limits per caller.
    #[serde(skip_serializing_if = "crate::config::ApiConfig::is_default")]
    pub api: crate::config::ApiConfig,
    /// What one GraphQL request may ask for.
    #[serde(skip_serializing_if = "crate::config::GraphqlConfig::is_default")]
    pub graphql: crate::config::GraphqlConfig,
    /// The OWASP CRS subset with anomaly scoring.
    #[serde(skip_serializing_if = "crate::config::CrsConfig::is_default")]
    pub crs: crate::config::CrsConfig,
    /// Made-up answers that keep scanners and AI crawlers busy instead of refusing them.
    #[serde(skip_serializing_if = "DecoyConfig::is_default")]
    pub decoys: DecoyConfig,
    /// Failed sign-ins, counted by account and by client from what the backend answers.
    #[serde(skip_serializing_if = "crate::config::LoginConfig::is_default")]
    pub login: crate::config::LoginConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DecoyConfig {
    /// Probes for `.env`, `.git`, keys and dumps get made-up files full of fake credentials.
    pub bait_files: bool,
    /// AI crawlers the anti-bot rules stop get endless generated pages that link to each other.
    pub ai_labyrinth: bool,
    /// Spreads each decoy over this many seconds, a few bytes at a time. `0` sends it at once.
    /// Capped at [`MAX_TARPIT_SECS`].
    #[serde(skip_serializing_if = "is_zero")]
    pub tarpit_secs: u32,
}

pub const MAX_TARPIT_SECS: u32 = 300;

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(value: &u32) -> bool {
    *value == 0
}

impl DecoyConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureMode {
    Off,
    /// Shown in the panel with their expected hit rate, applied only once enabled there.
    #[default]
    Suggest,
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAction {
    #[default]
    Challenge,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AutoSignatureConfig {
    pub mode: SignatureMode,
    pub action: SignatureAction,
}

impl AutoSignatureConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// When the mode turned on for a domain, what turned it on, and what it demands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveUnderAttack {
    pub since: u64,
    pub manual: bool,
    pub challenge: ChallengeType,
}

impl DomainWafConfig {
    pub fn rule_actions(&self) -> impl Iterator<Item = &RuleAction> {
        let bots = &self.anti_bot;
        let rate = &self.rate_limit;
        [
            &self.malicious_ipset_action,
            &self.geoip_default_action,
            &bots.crawlers_action,
            &bots.scanners_action,
            &bots.seo_action,
            &bots.ai_scrapers_action,
            &bots.cli_tools_action,
            &bots.ja4_mismatch_action,
            &self.path_filter.builtin_action,
            &self.path_filter.lfi.action,
            &rate.soft_limit_action,
        ]
        .into_iter()
        .chain(self.malicious_rules.values())
        .chain(self.geoip_rules.values())
        .chain(self.asn_rules.values())
        .chain(
            self.path_filter
                .custom_rules
                .iter()
                .map(|rule| &rule.action),
        )
        .chain(rate.path_rules.iter().map(|rule| &rule.soft_limit_action))
        .chain(bots.custom_user_agents.iter().map(|rule| &rule.action))
        .chain([
            &bots.unverified_crawler_action,
            &self.path_filter.sqli.action,
            &self.path_filter.xss.action,
        ])
    }
}

impl Default for DomainWafConfig {
    fn default() -> Self {
        Self {
            mode: crate::config::WafMode::Basic,
            expression_rules: Vec::new(),
            ip_whitelist: Vec::new(),
            ip_blacklist: Vec::new(),
            malicious_ipset_action: WafAction::FullDrop.into(),
            malicious_rules: HashMap::new(),
            full_drop_ban_secs: 3600,
            geoip_rules: HashMap::new(),
            geoip_default_action: WafAction::Pass.into(),
            asn_rules: HashMap::new(),
            anti_bot: AntiBotConfig::default(),
            path_filter: PathFilterConfig::default(),
            rate_limit: RateLimitConfig::default(),
            scan_protection: ScanProtectionOverride::default(),
            adaptive: crate::config::AdaptiveOverride::default(),
            pentest_guard: crate::config::PentestGuardOverride::default(),
            under_attack: crate::config::UnderAttackOverride::default(),
            active_under_attack: None,
            paused: false,
            auto_signatures: AutoSignatureConfig::default(),
            api: crate::config::ApiConfig::default(),
            graphql: crate::config::GraphqlConfig::default(),
            crs: crate::config::CrsConfig::default(),
            decoys: DecoyConfig::default(),
            login: crate::config::LoginConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AntiBotConfig {
    pub crawlers_action: RuleAction,
    pub scanners_action: RuleAction,
    pub seo_action: RuleAction,
    pub ai_scrapers_action: RuleAction,
    pub cli_tools_action: RuleAction,
    pub ja4_mismatch_action: RuleAction,
    /// Added to the built-in list and to [`DitchConfig::ja4_tool_fingerprints`]. Takes a full JA4 or
    /// just `{b}_{c}`; either way the ALPN and SNI flags of section `a` are not compared.
    pub ja4_tool_fingerprints: Vec<String>,
    /// Checked in order before the built-in categories; the first match decides.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub custom_user_agents: Vec<CustomUserAgentRule>,
    /// For a User-Agent that names a search crawler from an address outside every `bots` IP set.
    /// Only applies once at least one such set is loaded, so that no crawler is refused for want
    /// of a list.
    pub unverified_crawler_action: RuleAction,
    /// Actions for User-Agent categories without a field of their own: `uptime_monitor`,
    /// `other_bot` and every custom category. A category without an entry passes.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub agent_rules: std::collections::BTreeMap<String, RuleAction>,
}

/// The built-in User-Agent categories that [`AntiBotConfig`] gives a field of their own.
pub const AGENT_CATEGORIES_WITH_FIELDS: [&str; 5] =
    ["search_crawler", "seo", "ai_crawler", "malicious", "tool"];

impl AntiBotConfig {
    pub fn validate(&self, scope: &str) -> Result<(), String> {
        for category in self.agent_rules.keys() {
            crate::agents::check_category(category).map_err(|reason| {
                format!("{scope}: anti_bot.agent_rules `{category}`: {reason}")
            })?;
            if AGENT_CATEGORIES_WITH_FIELDS.contains(&category.as_str()) {
                return Err(format!(
                    "{scope}: anti_bot.agent_rules `{category}`: this category has its own action field"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomUserAgentRule {
    pub id: String,
    pub pattern: String,
    #[serde(default)]
    pub match_type: UserAgentMatch,
    pub action: RuleAction,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserAgentMatch {
    /// Case-insensitive substring.
    #[default]
    Contains,
    Exact,
    /// Case-insensitive.
    Regex,
}

impl Default for AntiBotConfig {
    fn default() -> Self {
        Self {
            crawlers_action: WafAction::Pass.into(),
            scanners_action: WafAction::FullDrop.into(),
            seo_action: WafAction::Drop.into(),
            ai_scrapers_action: WafAction::Drop.into(),
            cli_tools_action: WafAction::Challenge.into(),
            ja4_mismatch_action: WafAction::Drop.into(),
            ja4_tool_fingerprints: Vec::new(),
            custom_user_agents: Vec::new(),
            unverified_crawler_action: WafAction::Pass.into(),
            agent_rules: std::collections::BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathMatchType {
    Exact,
    Prefix,
    Regex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomPathRule {
    pub id: String,
    pub match_type: PathMatchType,
    pub pattern: String,
    #[serde(default)]
    pub allowed_sources: Vec<String>,
    pub action: RuleAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PathFilterConfig {
    pub builtin_security_filters: bool,
    pub builtin_action: RuleAction,
    pub custom_rules: Vec<CustomPathRule>,
    pub lfi: LfiConfig,
    pub sqli: InjectionConfig,
    pub xss: InjectionConfig,
}

/// The SQL injection and cross-site scripting filters. Off by default: unlike traversal, their
/// patterns can appear in honest input, such as a forum post about SQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InjectionConfig {
    pub enabled: bool,
    pub action: RuleAction,
    pub inspect_path: bool,
    pub inspect_query: bool,
    pub inspect_cookies: bool,
    /// Buffers at most this much of a form body before it is forwarded. `0` leaves bodies alone.
    pub inspect_form_body_bytes: u64,
}

impl Default for InjectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: WafAction::Drop.into(),
            inspect_path: true,
            inspect_query: true,
            inspect_cookies: false,
            inspect_form_body_bytes: 0,
        }
    }
}

impl Default for PathFilterConfig {
    fn default() -> Self {
        Self {
            builtin_security_filters: true,
            builtin_action: WafAction::FullDrop.into(),
            custom_rules: Vec::new(),
            lfi: LfiConfig::default(),
            sqli: InjectionConfig::default(),
            xss: InjectionConfig::default(),
        }
    }
}

/// The largest form body prefix the LFI filter may hold back from the backend.
pub const MAX_LFI_BODY_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LfiConfig {
    pub enabled: bool,
    pub action: RuleAction,
    pub inspect_query: bool,
    /// Buffers at most this much of a form body before it is forwarded. `0` leaves bodies alone.
    pub inspect_form_body_bytes: u64,
    pub inspect_cookies: bool,
    /// Normalized like corpus lines, so `C:\app\secrets.ini` and `/srv/app/.env.prod` both work.
    pub extra_targets: Vec<String>,
}

impl Default for LfiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            action: WafAction::FullDrop.into(),
            inspect_query: true,
            inspect_form_body_bytes: 0,
            inspect_cookies: false,
            extra_targets: Vec::new(),
        }
    }
}

settings_with_override! {
    /// Bans a client that collects too many `404 Not Found` answers, which is what a path scanner
    /// does.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScanProtectionConfig;
    /// A domain's departures from the global `scan_protection`, field by field.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScanProtectionOverride;
    pub fn resolve;
    enabled: bool = true,
    threshold: u64 = 50,
    window_secs: u64 = 60,
    ban_secs: u64 = 3600,
}

impl ScanProtectionConfig {
    pub fn validate(&self, scope: &str) -> Result<(), String> {
        if self.enabled && (self.threshold == 0 || self.window_secs == 0 || self.ban_secs == 0) {
            return Err(format!(
                "{scope}: threshold, window_secs and ban_secs must each be at least 1"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub window_secs: u64,
    pub soft_limit_requests: u64,
    pub soft_limit_action: RuleAction,
    pub hard_limit_requests: u64,
    pub hard_limit_ban_secs: u64,
    pub path_rules: Vec<PathRateLimitRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathRateLimitRule {
    pub id: String,
    pub match_type: PathMatchType,
    pub pattern: String,
    /// What requests are counted by.
    #[serde(default, skip_serializing_if = "RateLimitKey::is_client_ip")]
    pub key: RateLimitKey,
    pub window_secs: u64,
    pub soft_limit_requests: u64,
    pub soft_limit_action: RuleAction,
    pub hard_limit_requests: u64,
    /// Used with `client_ip` only: over the hard limit of another key requests are refused and
    /// nobody is banned, since one address may stand for many clients of that key.
    pub hard_limit_ban_secs: u64,
}

/// Written as `client_ip`, `network`, `asn`, `ja4`, `http2_fingerprint`, `cookie:NAME` or
/// `header:NAME`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum RateLimitKey {
    #[default]
    ClientIp,
    /// The /24 of an IPv4 client or the /48 of an IPv6 one.
    Network,
    /// The AS number, from the ASN sets that are loaded.
    Asn,
    Ja4,
    Http2Fingerprint,
    Cookie(String),
    Header(http::HeaderName),
}

impl RateLimitKey {
    #[must_use]
    pub const fn is_client_ip(&self) -> bool {
        matches!(self, Self::ClientIp)
    }
}

impl TryFrom<String> for RateLimitKey {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, String> {
        Ok(match raw.as_str() {
            "client_ip" => Self::ClientIp,
            "network" => Self::Network,
            "asn" => Self::Asn,
            "ja4" => Self::Ja4,
            "http2_fingerprint" => Self::Http2Fingerprint,
            other => match other.split_once(':') {
                Some(("cookie", name))
                    if !name.is_empty()
                        && !name.contains(['=', ';', ',', ' '])
                        && !name.contains(char::is_control) =>
                {
                    Self::Cookie(name.to_owned())
                }
                Some(("header", name)) => Self::Header(
                    http::HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes())
                        .map_err(|_| format!("`{name}` is not a header name"))?,
                ),
                _ => {
                    return Err(format!(
                        "`{other}` is not a rate limit key: use client_ip, network, asn, ja4, \
                         http2_fingerprint, cookie:NAME or header:NAME"
                    ));
                }
            },
        })
    }
}

impl From<RateLimitKey> for String {
    fn from(key: RateLimitKey) -> Self {
        match key {
            RateLimitKey::ClientIp => "client_ip".to_owned(),
            RateLimitKey::Network => "network".to_owned(),
            RateLimitKey::Asn => "asn".to_owned(),
            RateLimitKey::Ja4 => "ja4".to_owned(),
            RateLimitKey::Http2Fingerprint => "http2_fingerprint".to_owned(),
            RateLimitKey::Cookie(name) => format!("cookie:{name}"),
            RateLimitKey::Header(name) => format!("header:{name}"),
        }
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_secs: 10,
            soft_limit_requests: 100,
            soft_limit_action: WafAction::Challenge.into(),
            hard_limit_requests: 300,
            hard_limit_ban_secs: 3600,
            path_rules: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_protection_override_replaces_only_the_fields_it_sets() {
        fn copy<T: Copy>(value: T) -> (T, T) {
            (value, value)
        }
        let global = ScanProtectionConfig {
            threshold: 7,
            ..ScanProtectionConfig::default()
        };
        let domain: ScanProtectionOverride =
            serde_json::from_str(r#"{ "enabled": false, "ban_secs": 5 }"#).expect("json");

        let (resolved, _) = copy(domain.resolve(&global));
        let _ = copy(domain);

        assert_eq!(
            resolved,
            ScanProtectionConfig {
                enabled: false,
                threshold: 7,
                window_secs: 60,
                ban_secs: 5,
            }
        );
        assert!(!domain.is_empty());
        assert!(ScanProtectionOverride::default().is_empty());
        assert_eq!(
            serde_json::to_string(&domain).expect("json"),
            r#"{"enabled":false,"ban_secs":5}"#
        );
        assert_eq!(
            serde_json::to_string(&ScanProtectionConfig::default()).expect("json"),
            r#"{"enabled":true,"threshold":50,"window_secs":60,"ban_secs":3600}"#
        );
        assert!(serde_json::from_str::<ScanProtectionOverride>(r#"{ "treshold": 1 }"#).is_err());
        assert!(serde_json::from_str::<ScanProtectionConfig>(r#"{ "treshold": 1 }"#).is_err());
    }

    fn parse_rule(json: &str) -> Result<RuleAction, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn rule_actions_parse_from_either_form() {
        assert_eq!(
            parse_rule(r#""full-drop""#).expect("plain"),
            RuleAction::from(WafAction::FullDrop)
        );
        assert_eq!(
            parse_rule(r#"{ "action": "full-drop", "ban_secs": 86400 }"#).expect("detailed"),
            RuleAction {
                action: WafAction::FullDrop,
                ban_secs: Some(86_400),
                challenge: None,
            }
        );
        assert_eq!(
            parse_rule(r#"{ "action": "drop" }"#).expect("no duration"),
            RuleAction::from(WafAction::Drop)
        );
    }

    #[test]
    fn rule_actions_reject_typos_instead_of_dropping_a_ban_duration() {
        for json in [
            r#""ful-drop""#,
            r#"{ "action": "full-drop", "ban_sec": 60 }"#,
            r#"{ "ban_secs": 60 }"#,
            r#"{ "action": "full-drop", "ban_secs": -1 }"#,
        ] {
            assert!(parse_rule(json).is_err(), "{json}");
        }
    }

    #[test]
    fn a_challenge_action_may_name_its_type_and_no_other_action_may() {
        assert_eq!(
            parse_rule(r#"{ "action": "challenge", "challenge": "turnstile" }"#).expect("named"),
            RuleAction::challenge(ChallengeType::Turnstile)
        );
        let err = parse_rule(r#"{ "action": "drop", "challenge": "math" }"#).expect_err("drop");
        assert!(
            err.to_string().contains("only the `challenge` action"),
            "{err}"
        );
        assert!(parse_rule(r#"{ "action": "challenge", "challenge": "sudoku" }"#).is_err());

        let named = RuleAction::challenge(ChallengeType::Balloons);
        let saved = serde_json::to_string(&named).expect("serialize");
        assert_eq!(saved, r#"{"action":"challenge","challenge":"balloons"}"#);
        assert_eq!(parse_rule(&saved).expect("round trip"), named);
    }

    #[test]
    fn rule_actions_keep_the_short_form_when_saved_without_a_duration() {
        let plain = RuleAction::from(WafAction::Challenge);
        let detailed = RuleAction {
            action: WafAction::FullDrop,
            ban_secs: Some(60),
            challenge: None,
        };

        assert_eq!(
            serde_json::to_string(&plain).expect("plain"),
            r#""challenge""#
        );
        let saved = serde_json::to_string(&detailed).expect("detailed");
        assert_eq!(parse_rule(&saved).expect("round trip"), detailed);
    }

    #[test]
    fn existing_waf_configs_still_parse_and_keep_their_meaning() {
        let waf: DomainWafConfig = serde_json::from_str(
            r#"{
                "malicious_ipset_action": "drop",
                "geoip_rules": { "PL": "pass", "DK": "full-drop" },
                "geoip_default_action": "challenge",
                "anti_bot": { "scanners_action": "drop" },
                "path_filter": {
                    "builtin_action": "drop",
                    "custom_rules": [{
                        "id": "a", "match_type": "prefix", "pattern": "/a/*", "action": "drop"
                    }]
                }
            }"#,
        )
        .expect("config written before rule durations existed");

        assert_eq!(waf.malicious_ipset_action, WafAction::Drop.into());
        assert!(waf.malicious_rules.is_empty());
        assert_eq!(waf.geoip_rules["DK"], WafAction::FullDrop.into());
        assert_eq!(
            waf.path_filter.custom_rules[0].action,
            WafAction::Drop.into()
        );
    }

    #[test]
    fn waf_action_names_match_their_config_spelling() {
        for action in [
            WafAction::Pass,
            WafAction::Drop,
            WafAction::FullDrop,
            WafAction::Challenge,
        ] {
            assert_eq!(
                serde_json::to_string(&action).expect("json"),
                format!("\"{}\"", action.as_str())
            );
        }
    }
}
