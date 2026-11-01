use super::{WafDecision, WafRequest, WafRule, WafVerdict};
use crate::config::DomainWafConfig;
use http::header::USER_AGENT;
use regex::bytes::{Regex, RegexSet, RegexSetBuilder};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BotCategory {
    Crawler,
    Scanner,
    Seo,
    AiScraper,
    CliTool,
}

const BOT_PATTERNS: &[(BotCategory, &[&str])] = &[
    (
        BotCategory::Crawler,
        &[
            "googlebot",
            "bingbot",
            "duckduckbot",
            "baiduspider",
            "yandexbot",
            "applebot",
            "slurp",
            "facebookexternalhit",
            "twitterbot",
            "linkedinbot",
            r"crawler\b",
            r"spider\b",
        ],
    ),
    (
        BotCategory::Scanner,
        &[
            "sqlmap",
            "nuclei",
            "nikto",
            "nmap",
            "masscan",
            "zgrab",
            "wpscan",
            "gobuster",
            "dirbuster",
            "feroxbuster",
            "ffuf",
            "acunetix",
            "nessus",
            "openvas",
            "whatweb",
        ],
    ),
    (
        BotCategory::Seo,
        &[
            "ahrefsbot",
            "semrushbot",
            "mj12bot",
            "dotbot",
            "blexbot",
            "dataforseobot",
        ],
    ),
    (
        BotCategory::AiScraper,
        &[
            "gptbot",
            "chatgpt-user",
            "oai-searchbot",
            "claudebot",
            "claude-web",
            "anthropic-ai",
            "perplexitybot",
            "perplexity-user",
            "bytespider",
            "ccbot",
            "amazonbot",
            "meta-externalagent",
            "cohere-ai",
        ],
    ),
    (
        BotCategory::CliTool,
        &[
            r"\bcurl/",
            r"\bwget/",
            "python-requests",
            "python-urllib",
            "python-httpx",
            "aiohttp",
            "go-http-client",
            "libwww-perl",
            "okhttp",
            r"\baxios/",
            "node-fetch",
            "apache-httpclient",
            r"\bjava/",
            "httpie",
            "scrapy",
        ],
    ),
];

/// Exact fingerprints from the FoxIO JA4+ mapping table. Entries the table also attributes to real
/// software, such as WinINET, are left out because they would block legitimate clients.
const KNOWN_TOOL_FINGERPRINTS: &[&str] = &[
    "t13d181000_85036bcba153_d41ae481755e",
    "t13i181000_85036bcba153_d41ae481755e",
    "t13d4312h1_c7886603b240_b26ce05bbdd6",
    "t13d190900_9dc949149365_97f8aa674fd9",
    "t13i190800_9dc949149365_97f8aa674fd9",
    "t13d191000_9dc949149365_e7c285222651",
    "t13d1412h2_e33ad33b3d25_6b314db333b6",
    "t13d141000_cbb2034c60b8_e7c285222651",
    "t12d160700_8cdfa2d4673b_18dd7303c4a5",
    "t13d201100_2b729b4bf6f3_9e7b989ebec8",
    "t12i190700_d83cc789557e_16bbda4055b2",
    "t12i210700_76e208dd3e22_16bbda4055b2",
    "t12d190800_d83cc789557e_16bbda4055b2",
    "t12d210800_76e208dd3e22_16bbda4055b2",
];

pub(super) struct AntiBotPolicy {
    crawlers: WafVerdict,
    scanners: WafVerdict,
    seo: WafVerdict,
    ai_scrapers: WafVerdict,
    cli_tools: WafVerdict,
    ja4_mismatch: WafVerdict,
    tool_fingerprints: HashSet<String>,
}

impl AntiBotPolicy {
    pub(super) fn compile(waf: &DomainWafConfig) -> Self {
        let verdict = |action| WafVerdict::from_action(action, waf.full_drop_ban_secs);
        let bots = &waf.anti_bot;
        Self {
            crawlers: verdict(bots.crawlers_action),
            scanners: verdict(bots.scanners_action),
            seo: verdict(bots.seo_action),
            ai_scrapers: verdict(bots.ai_scrapers_action),
            cli_tools: verdict(bots.cli_tools_action),
            ja4_mismatch: verdict(bots.ja4_mismatch_action),
            tool_fingerprints: bots
                .ja4_tool_fingerprints
                .iter()
                .map(|fingerprint| fingerprint.trim().to_ascii_lowercase())
                .collect(),
        }
    }

    const fn category(&self, category: BotCategory) -> (WafVerdict, &'static str) {
        match category {
            BotCategory::Crawler => (self.crawlers, "bot:crawler"),
            BotCategory::Scanner => (self.scanners, "bot:scanner"),
            BotCategory::Seo => (self.seo, "bot:seo"),
            BotCategory::AiScraper => (self.ai_scrapers, "bot:ai-scraper"),
            BotCategory::CliTool => (self.cli_tools, "bot:cli-tool"),
        }
    }

    fn is_tool_fingerprint(&self, fingerprint: &str) -> bool {
        KNOWN_TOOL_FINGERPRINTS.contains(&fingerprint)
            || self.tool_fingerprints.contains(fingerprint)
    }
}

pub struct AntiBotFilter {
    agents: RegexSet,
    categories: Vec<BotCategory>,
    browser_claim: Regex,
}

impl AntiBotFilter {
    #[must_use]
    pub fn new() -> Self {
        let (categories, patterns): (Vec<_>, Vec<_>) = BOT_PATTERNS
            .iter()
            .flat_map(|(category, patterns)| patterns.iter().map(|pattern| (*category, *pattern)))
            .unzip();

        Self {
            agents: RegexSetBuilder::new(patterns)
                .case_insensitive(true)
                .build()
                .expect("built-in bot patterns are valid"),
            categories,
            browser_claim: Regex::new(r"^Mozilla/5\.0 .*\b(?:Chrome|Firefox|Safari)/")
                .expect("built-in browser pattern is valid"),
        }
    }
}

impl Default for AntiBotFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl WafRule for AntiBotFilter {
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        let policy = &request.policy?.anti_bot;
        let agent = request.req.headers().get(USER_AGENT)?.as_bytes();

        let strictest = self
            .agents
            .matches(agent)
            .iter()
            .map(|index| policy.category(self.categories[index]))
            .max_by_key(|(verdict, _)| verdict.severity());
        if let Some((verdict, rule_id)) = strictest
            && verdict.stops_pipeline()
        {
            return Some(WafDecision::new(rule_id, verdict));
        }

        // A client without a fingerprint (plain HTTP) has nothing to contradict its User-Agent.
        let fingerprint = request.ctx.connection().ja4()?;
        (policy.ja4_mismatch.stops_pipeline()
            && policy.is_tool_fingerprint(fingerprint.as_str())
            && self.browser_claim.is_match(agent))
        .then(|| WafDecision::new("ja4-mismatch", policy.ja4_mismatch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DitchConfig, DomainConfig, WafAction};
    use crate::server::handler::empty_response_body;
    use crate::server::metadata::{ConnectionMetadata, RequestContext};
    use crate::tls::{Ja4Fingerprint, TlsProtocolVersion};
    use crate::waf::{DomainPolicy, RequestPath};
    use http::{Request, StatusCode};
    use std::sync::{Arc, LazyLock};

    static FILTER: LazyLock<AntiBotFilter> = LazyLock::new(AntiBotFilter::new);

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
    const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0";
    const SAFARI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15";

    fn distinct_verdicts_config() -> DitchConfig {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
        }))
        .expect("domain config");
        let bots = &mut domain.waf.anti_bot;
        bots.crawlers_action = WafAction::Pass;
        bots.scanners_action = WafAction::FullDrop;
        bots.seo_action = WafAction::Drop;
        bots.ai_scrapers_action = WafAction::Drop;
        bots.cli_tools_action = WafAction::Challenge;
        DitchConfig {
            domains: vec![domain],
            ..DitchConfig::default()
        }
    }

    fn ja4(fingerprint: &str) -> Option<Ja4Fingerprint> {
        serde_json::from_value(serde_json::json!(fingerprint)).ok()
    }

    fn classify(
        config: DitchConfig,
        agent: Option<&str>,
        fingerprint: Option<&str>,
    ) -> Option<WafDecision> {
        let (policy, errors) = DomainPolicy::compile(&config.domains[0]);
        assert!(errors.is_empty());

        let mut builder = Request::builder().uri("/");
        if let Some(agent) = agent {
            builder = builder.header(USER_AGENT, agent);
        }
        let req = builder.body(empty_response_body()).expect("request");

        let peer = "192.0.2.1:1000".parse().expect("peer");
        let local = "127.0.0.1:443".parse().expect("local");
        let connection = match fingerprint {
            Some(fingerprint) => ConnectionMetadata::tls(
                peer,
                local,
                TlsProtocolVersion::Tls13,
                None,
                None,
                ja4(fingerprint),
            ),
            None => ConnectionMetadata::plaintext(peer, local),
        };
        let ctx = RequestContext::new(
            Arc::new(connection),
            Arc::new(config),
            "example.com".to_string(),
            Some(0),
        );

        FILTER.evaluate(&WafRequest {
            req: &req,
            ctx: &ctx,
            client_ip: peer.ip(),
            ip_sets: None,
            policy: Some(&policy),
            path: RequestPath::parse(req.uri()),
        })
    }

    fn by_agent(agent: &str) -> Option<WafDecision> {
        classify(distinct_verdicts_config(), Some(agent), None)
    }

    #[test]
    fn every_published_agent_lands_in_its_category() {
        let cases: &[(&str, &[&str])] = &[
            (
                "bot:scanner",
                &[
                    "sqlmap/1.8.2#stable (https://sqlmap.org)",
                    "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
                    "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:Port Check)",
                    "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
                ],
            ),
            (
                "bot:seo",
                &[
                    "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
                    "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
                    "Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)",
                ],
            ),
            (
                "bot:ai-scraper",
                &[
                    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.1; +https://openai.com/gptbot)",
                    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
                    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
                    "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
                ],
            ),
            (
                "bot:cli-tool",
                &[
                    "curl/8.5.0",
                    "Wget/1.21.4",
                    "python-requests/2.32.3",
                    "Go-http-client/2.0",
                ],
            ),
        ];

        for (rule_id, agents) in cases {
            for agent in *agents {
                let decision = by_agent(agent).unwrap_or_else(|| panic!("no match: {agent}"));
                assert_eq!(decision.rule_id, *rule_id, "{agent}");
            }
        }
    }

    #[test]
    fn crawlers_are_classified_but_pass_by_default_here() {
        let googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        assert_eq!(by_agent(googlebot), None);

        let mut config = distinct_verdicts_config();
        config.domains[0].waf.anti_bot.crawlers_action = WafAction::Drop;
        let decision = classify(config, Some(googlebot), None).expect("classified");
        assert_eq!(decision.rule_id, "bot:crawler");
    }

    #[test]
    fn browsers_and_unrelated_agents_are_not_classified() {
        for agent in [
            CHROME,
            FIREFOX,
            SAFARI,
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
            "MyCompanyApp/3.2",
            "Mozilla/5.0 (compatible; Javaland/1.0)",
            "Mozilla/5.0 (curlew-reader)",
            "",
        ] {
            assert_eq!(by_agent(agent), None, "{agent}");
        }
    }

    #[test]
    fn matching_is_case_insensitive() {
        assert_eq!(
            by_agent("SQLMAP/1.8").expect("match").rule_id,
            "bot:scanner"
        );
        assert_eq!(by_agent("CURL/8.5").expect("match").rule_id, "bot:cli-tool");
    }

    #[test]
    fn strictest_category_wins_when_an_agent_matches_several() {
        let decision = by_agent("sqlmap via python-requests/2.32 curl/8.5").expect("match");

        assert_eq!(decision.rule_id, "bot:scanner");
        assert!(matches!(decision.verdict, WafVerdict::FullDrop { .. }));
    }

    #[test]
    fn pass_category_does_not_hide_a_stricter_one() {
        let decision = by_agent("Googlebot/2.1 sqlmap/1.8").expect("match");

        assert_eq!(decision.rule_id, "bot:scanner");
    }

    #[test]
    fn non_utf8_agent_is_still_classified() {
        let (policy, _) = DomainPolicy::compile(&distinct_verdicts_config().domains[0]);
        let agent = b"curl/8.5 \xff\xfe";

        let matched: Vec<_> = FILTER.agents.matches(agent).iter().collect();

        assert_eq!(matched.len(), 1);
        let (_, rule_id) = policy.anti_bot.category(FILTER.categories[matched[0]]);
        assert_eq!(rule_id, "bot:cli-tool");
    }

    #[test]
    fn missing_user_agent_is_not_a_bot_signal() {
        assert_eq!(classify(distinct_verdicts_config(), None, None), None);
    }

    #[test]
    fn browser_agent_with_a_tool_fingerprint_is_a_mismatch() {
        for agent in [CHROME, FIREFOX, SAFARI] {
            let decision = classify(
                distinct_verdicts_config(),
                Some(agent),
                Some("t13d4312h1_c7886603b240_b26ce05bbdd6"),
            )
            .expect("mismatch");

            assert_eq!(decision.rule_id, "ja4-mismatch");
            assert_eq!(
                decision.verdict,
                WafVerdict::Drop {
                    status: StatusCode::FORBIDDEN
                }
            );
        }
    }

    #[test]
    fn mismatch_action_can_be_full_drop() {
        let mut config = distinct_verdicts_config();
        config.domains[0].waf.anti_bot.ja4_mismatch_action = WafAction::FullDrop;

        let decision = classify(
            config,
            Some(CHROME),
            Some("t13d1412h2_e33ad33b3d25_6b314db333b6"),
        )
        .expect("mismatch");

        assert!(matches!(decision.verdict, WafVerdict::FullDrop { .. }));
    }

    #[test]
    fn real_browser_fingerprints_are_not_mismatches() {
        for fingerprint in [
            "t13d1516h2_8daaf6152771_02713d6af862",
            "t13d1517h2_8daaf6152771_b0da82dd1658",
            "q13d0312h3_55b375c5d22e_06cda9e17597",
            "t13d1715h2_5b57614c22b0_7121afd63204",
            "t13d2014h2_a09f3c656075_14788d8d241b",
        ] {
            let result = classify(distinct_verdicts_config(), Some(CHROME), Some(fingerprint));
            assert_eq!(result, None, "{fingerprint}");
        }
    }

    #[test]
    fn fingerprints_shared_with_real_software_are_not_listed() {
        assert!(!KNOWN_TOOL_FINGERPRINTS.contains(&"t12d190800_d83cc789557e_7af1ed941c26"));
    }

    #[test]
    fn honest_tool_agent_with_a_tool_fingerprint_is_not_a_mismatch() {
        let result = classify(
            distinct_verdicts_config(),
            Some("MyCompanyApp/3.2"),
            Some("t13d4312h1_c7886603b240_b26ce05bbdd6"),
        );

        assert_eq!(result, None);
    }

    #[test]
    fn plain_http_browser_claim_has_nothing_to_contradict_it() {
        assert_eq!(
            classify(distinct_verdicts_config(), Some(CHROME), None),
            None
        );
    }

    #[test]
    fn configured_fingerprints_extend_the_list_and_ignore_case_and_spaces() {
        let custom = "t13d9999h2_aaaaaaaaaaaa_bbbbbbbbbbbb";
        let mut config = distinct_verdicts_config();
        config.domains[0].waf.anti_bot.ja4_tool_fingerprints =
            vec![format!("  {}  ", custom.to_ascii_uppercase())];

        let decision = classify(config, Some(CHROME), Some(custom)).expect("mismatch");

        assert_eq!(decision.rule_id, "ja4-mismatch");
    }

    #[test]
    fn mismatch_action_pass_disables_the_check() {
        let mut config = distinct_verdicts_config();
        config.domains[0].waf.anti_bot.ja4_mismatch_action = WafAction::Pass;

        let result = classify(
            config,
            Some(CHROME),
            Some("t13d4312h1_c7886603b240_b26ce05bbdd6"),
        );

        assert_eq!(result, None);
    }
}
