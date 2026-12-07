use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeType {
    #[default]
    JsPow,
    TotalBasic,
    Math,
    Color,
    Balloons,
    Turnstile,
    /// Browser signals scored by the server with a light proof of work: most people pass without
    /// any action, a doubtful result gets `managed_fallback`.
    Managed,
}

impl ChallengeType {
    pub const ALL: [Self; 7] = [
        Self::JsPow,
        Self::TotalBasic,
        Self::Math,
        Self::Color,
        Self::Balloons,
        Self::Turnstile,
        Self::Managed,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JsPow => "js_pow",
            Self::TotalBasic => "total_basic",
            Self::Math => "math",
            Self::Color => "color",
            Self::Balloons => "balloons",
            Self::Turnstile => "turnstile",
            Self::Managed => "managed",
        }
    }

    /// Stable across releases, because cookies and salts carry it.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::JsPow => 0,
            Self::TotalBasic => 1,
            Self::Math => 2,
            Self::Color => 3,
            Self::Balloons => 4,
            Self::Turnstile => 5,
            Self::Managed => 6,
        }
    }

    #[must_use]
    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.id() == id)
    }
}

/// Challenge levels from the easiest up, each naming every type it holds. Types on one level clear
/// each other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Vec<ChallengeType>>", into = "Vec<Vec<ChallengeType>>")]
pub struct ChallengeTiers(Vec<Vec<ChallengeType>>);

impl ChallengeTiers {
    #[must_use]
    pub fn rank(&self, kind: ChallengeType) -> usize {
        self.0
            .iter()
            .position(|level| level.contains(&kind))
            .unwrap_or_default()
    }
}

impl Default for ChallengeTiers {
    fn default() -> Self {
        use ChallengeType::{Balloons, Color, JsPow, Managed, Math, TotalBasic, Turnstile};
        Self(vec![
            vec![JsPow],
            vec![Managed, TotalBasic],
            vec![Math, Color],
            vec![Balloons, Turnstile],
        ])
    }
}

/// A type left out would have no rank, so a cookie for it could neither be compared nor trusted.
impl TryFrom<Vec<Vec<ChallengeType>>> for ChallengeTiers {
    type Error = String;

    fn try_from(mut levels: Vec<Vec<ChallengeType>>) -> Result<Self, String> {
        // Tiers written before the managed challenge existed rank it beside the proof of work's
        // next level, as the default does.
        if !levels
            .iter()
            .flatten()
            .any(|kind| *kind == ChallengeType::Managed)
        {
            let at = usize::from(levels.len() > 1);
            if let Some(level) = levels.get_mut(at) {
                level.insert(0, ChallengeType::Managed);
            }
        }
        if levels.iter().any(Vec::is_empty) {
            return Err("a challenge tier must name at least one type".to_string());
        }
        for kind in ChallengeType::ALL {
            let listed = levels
                .iter()
                .flatten()
                .filter(|listed| **listed == kind)
                .count();
            if listed != 1 {
                return Err(format!(
                    "challenge tiers must name `{}` exactly once, not {listed} times",
                    kind.as_str()
                ));
            }
        }
        Ok(Self(levels))
    }
}

impl From<ChallengeTiers> for Vec<Vec<ChallengeType>> {
    fn from(tiers: ChallengeTiers) -> Self {
        tiers.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChallengeConfig {
    /// Served by every `challenge` action that names no type.
    pub active_type: ChallengeType,
    /// Requires a JS proof-of-work before a Captcha page is served. Ignored for `js_pow`.
    pub pow_first_tier: bool,
    pub tiers: ChallengeTiers,
    /// Refuses a clearance on the transport it was not earned on, as before HTTP/3 upgrades were
    /// allowed to keep one.
    pub clearance_strict_transport: bool,
    pub clearance_cookie_ttl_secs: u64,
    pub pow_difficulty_zeros: u8,
    pub min_solve_time_ms: u64,
    pub turnstile_site_key: Option<String>,
    pub turnstile_secret_key: Option<String>,
    /// Of this domain's challenge and error pages; `None` follows the global `page_language`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_language: Option<String>,
    /// The interactive challenge a doubtful managed check falls back to.
    pub managed_fallback: ChallengeType,
}

impl ChallengeConfig {
    #[must_use]
    pub fn satisfies(&self, solved: ChallengeType, demanded: ChallengeType) -> bool {
        self.tiers.rank(solved) >= self.tiers.rank(demanded)
    }

    /// Returns the site key and the secret key, each of which is useless without the other.
    #[must_use]
    pub fn usable_turnstile_keys<'a>(&'a self) -> Option<(&'a str, &'a str)> {
        let usable = |key: &'a Option<String>| key.as_deref().filter(|key| !key.trim().is_empty());
        Some((
            usable(&self.turnstile_site_key)?,
            usable(&self.turnstile_secret_key)?,
        ))
    }
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            active_type: ChallengeType::JsPow,
            pow_first_tier: false,
            tiers: ChallengeTiers::default(),
            clearance_strict_transport: false,
            clearance_cookie_ttl_secs: 1800,
            pow_difficulty_zeros: 4,
            min_solve_time_ms: 400,
            turnstile_site_key: None,
            turnstile_secret_key: None,
            page_language: None,
            managed_fallback: ChallengeType::Balloons,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiers_rank_types_and_must_name_each_exactly_once() {
        let challenge = ChallengeConfig::default();
        assert!(challenge.satisfies(ChallengeType::Color, ChallengeType::Math));
        assert!(challenge.satisfies(ChallengeType::Turnstile, ChallengeType::JsPow));
        assert!(!challenge.satisfies(ChallengeType::Math, ChallengeType::Balloons));
        assert!(!challenge.satisfies(ChallengeType::JsPow, ChallengeType::TotalBasic));

        let reordered: ChallengeConfig = serde_json::from_str(
            r#"{ "tiers": [["total_basic", "js_pow"], ["turnstile"], ["math", "color", "balloons"]] }"#,
        )
        .expect("reordered");
        assert!(reordered.satisfies(ChallengeType::Balloons, ChallengeType::Turnstile));
        assert!(reordered.satisfies(ChallengeType::JsPow, ChallengeType::TotalBasic));
        assert!(!reordered.satisfies(ChallengeType::Turnstile, ChallengeType::Math));
        assert!(
            reordered.satisfies(ChallengeType::Managed, ChallengeType::Turnstile),
            "tiers from before the managed challenge rank it on their second level"
        );

        for broken in [
            r#"{ "tiers": [["js_pow"], ["total_basic"], ["math", "color"], ["balloons"]] }"#,
            r#"{ "tiers": [["js_pow", "js_pow"], ["total_basic", "math", "color", "balloons", "turnstile"]] }"#,
            r#"{ "tiers": [[], ["js_pow", "total_basic", "math", "color", "balloons", "turnstile"]] }"#,
        ] {
            assert!(
                serde_json::from_str::<ChallengeConfig>(broken).is_err(),
                "{broken}"
            );
        }
    }

    #[test]
    fn challenge_type_ids_are_stable_and_round_trip() {
        let ids: Vec<u8> = ChallengeType::ALL.iter().map(|kind| kind.id()).collect();
        assert_eq!(ids, [0, 1, 2, 3, 4, 5, 6]);
        for kind in ChallengeType::ALL {
            assert_eq!(ChallengeType::from_id(kind.id()), Some(kind));
            assert_eq!(
                serde_json::to_string(&kind).expect("json"),
                format!("\"{}\"", kind.as_str())
            );
        }
        assert_eq!(ChallengeType::from_id(7), None);
    }

    #[test]
    fn a_domain_offers_its_active_type_and_every_type_a_rule_names() {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
            "challenge": { "active_type": "math" },
            "waf": {
                "geoip_rules": { "DE": { "action": "challenge", "challenge": "turnstile" } },
                "rate_limit": { "soft_limit_action": { "action": "challenge", "challenge": "balloons" } },
            },
        }))
        .expect("domain");

        for offered in [
            ChallengeType::Math,
            ChallengeType::Turnstile,
            ChallengeType::Balloons,
        ] {
            assert!(domain.offers_challenge(offered), "{offered:?}");
        }
        assert!(!domain.offers_challenge(ChallengeType::JsPow));
        domain.waf.geoip_rules.clear();
        assert!(!domain.offers_challenge(ChallengeType::Turnstile));
    }

    #[test]
    fn the_offered_set_agrees_with_asking_for_each_type() {
        let domain = |challenge: serde_json::Value, waf: serde_json::Value| -> DomainConfig {
            serde_json::from_value(serde_json::json!({
                "domain": "example.com",
                "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
                "challenge": challenge,
                "waf": waf,
            }))
            .expect("domain")
        };
        let mut domains = vec![
            domain(serde_json::json!({}), serde_json::json!({})),
            domain(
                serde_json::json!({ "active_type": "math" }),
                serde_json::json!({
                    "geoip_rules": { "DE": { "action": "challenge", "challenge": "turnstile" } },
                    "asn_rules": { "AS64500": { "action": "challenge", "challenge": "color" } },
                }),
            ),
            domain(
                serde_json::json!({ "active_type": "managed", "managed_fallback": "balloons" }),
                serde_json::json!({}),
            ),
            domain(
                serde_json::json!({ "active_type": "turnstile", "managed_fallback": "math" }),
                serde_json::json!({
                    "rate_limit": { "soft_limit_action": { "action": "challenge", "challenge": "managed" } },
                }),
            ),
        ];
        let mut attacked = domains[1].clone();
        attacked.waf.active_under_attack = Some(ActiveUnderAttack {
            since: 1,
            manual: true,
            challenge: ChallengeType::JsPow,
        });
        domains.push(attacked);

        for domain in &domains {
            let offered = domain.offered_challenges();
            for kind in ChallengeType::ALL {
                assert_eq!(
                    offered.contains(kind),
                    domain.offers_challenge(kind),
                    "{kind:?}"
                );
            }
        }
    }
}
