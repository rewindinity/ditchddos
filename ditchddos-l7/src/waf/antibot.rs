use super::WafConfigError;
use super::{WafDecision, WafRequest, WafRule, WafVerdict};
use crate::config::{DomainConfig, UserAgentMatch};
use crate::tls::Ja4Fingerprint;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use http::header::USER_AGENT;
use regex::bytes::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use std::collections::HashSet;
use std::sync::LazyLock;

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

/// JA4 sections `{b}_{c}`, from the FoxIO JA4+ mapping table and from measuring default clients.
/// Section `a` is not compared, because a tool changes it with one flag: `curl --http1.1` differs
/// from `curl` only there. Section `b` alone is not enough either, as Go and WinINET share one.
/// Entries the table also attributes to real software, such as WinINET, are left out because they
/// would block legitimate clients.
const KNOWN_TOOL_STACKS: &[&str] = &[
    "85036bcba153_d41ae481755e",
    "c7886603b240_b26ce05bbdd6",
    "ab0a1bf427ad_ecd0401ec68b",
    "ab0a1bf427ad_8537cf56674e",
    "9dc949149365_97f8aa674fd9",
    "9dc949149365_e7c285222651",
    "e33ad33b3d25_6b314db333b6",
    "cbb2034c60b8_e7c285222651",
    "8cdfa2d4673b_18dd7303c4a5",
    "f57a46bbacb6_f50d94e863eb",
    "1d37bd780c83_8537cf56674e",
    "a2460661a67a_eed5f1524d5c",
    "723694b0fccc_74a6a6dea387",
    "b262b3658495_8e6e362c5eac",
    "2b729b4bf6f3_9e7b989ebec8",
    "d83cc789557e_16bbda4055b2",
    "76e208dd3e22_16bbda4055b2",
];

/// Reduces a full JA4 or a bare `{b}_{c}` to `{b}_{c}`.
fn tls_stack(fingerprint: &str) -> &str {
    fingerprint
        .rmatch_indices('_')
        .nth(1)
        .map_or(fingerprint, |(index, _)| &fingerprint[index + 1..])
}

enum AgentMatcher {
    /// Matched by [`CustomAgents::contains`].
    Contains,
    Exact(Vec<u8>),
    Regex(Regex),
}

struct CustomAgentRule {
    rule_id: String,
    matcher: AgentMatcher,
    verdict: WafVerdict,
}

#[derive(Default)]
struct CustomAgents {
    rules: Vec<CustomAgentRule>,
    /// Every `Contains` needle in one case-insensitive automaton, with the rule of each pattern.
    contains: Option<(AhoCorasick, Vec<usize>)>,
}

impl CustomAgents {
    fn new(rules: Vec<CustomAgentRule>, needles: Vec<(usize, &str)>) -> Self {
        let contains = (!needles.is_empty())
            .then(|| {
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(needles.iter().map(|(_, needle)| needle))
                    .ok()
            })
            .flatten()
            .map(|automaton| (automaton, needles.iter().map(|&(rule, _)| rule).collect()));
        Self { rules, contains }
    }

    /// The first rule in configured order that matches.
    fn first_match(&self, agent: &[u8]) -> Option<&CustomAgentRule> {
        let contained = self.contains.as_ref().and_then(|(automaton, rule_of)| {
            automaton
                .find_overlapping_iter(agent)
                .map(|found| rule_of[found.pattern().as_usize()])
                .min()
        });
        let other = self.rules[..contained.unwrap_or(self.rules.len())]
            .iter()
            .find(|rule| match &rule.matcher {
                AgentMatcher::Contains => false,
                AgentMatcher::Exact(exact) => agent == exact.as_slice(),
                AgentMatcher::Regex(regex) => regex.is_match(agent),
            });
        other.or_else(|| contained.map(|index| &self.rules[index]))
    }
}

pub(super) struct AntiBotPolicy {
    custom: CustomAgents,
    unverified_crawler: WafVerdict,
    crawlers: WafVerdict,
    scanners: WafVerdict,
    seo: WafVerdict,
    ai_scrapers: WafVerdict,
    cli_tools: WafVerdict,
    ja4_mismatch: WafVerdict,
    tool_stacks: HashSet<String>,
}

impl AntiBotPolicy {
    pub(super) fn compile(
        domain: &DomainConfig,
        shared_fingerprints: &[String],
        errors: &mut Vec<WafConfigError>,
    ) -> Self {
        let waf = &domain.waf;
        let verdict = |rule| WafVerdict::from_rule(rule, waf.full_drop_ban_secs);
        let bots = &waf.anti_bot;
        let mut custom = Vec::with_capacity(bots.custom_user_agents.len());
        let mut needles = Vec::new();
        for rule in &bots.custom_user_agents {
            let matcher = match rule.match_type {
                UserAgentMatch::Contains => {
                    needles.push((custom.len(), rule.pattern.as_str()));
                    AgentMatcher::Contains
                }
                UserAgentMatch::Exact => AgentMatcher::Exact(rule.pattern.clone().into_bytes()),
                UserAgentMatch::Regex => match RegexBuilder::new(&rule.pattern)
                    .case_insensitive(true)
                    .size_limit(1 << 20)
                    .build()
                {
                    Ok(regex) => AgentMatcher::Regex(regex),
                    Err(source) => {
                        errors.push(WafConfigError::InvalidRegex {
                            domain: domain.domain.clone(),
                            rule_id: format!("ua:{}", rule.id),
                            source,
                        });
                        continue;
                    }
                },
            };
            custom.push(CustomAgentRule {
                rule_id: format!("ua:{}", rule.id),
                matcher,
                verdict: verdict(rule.action),
            });
        }
        Self {
            custom: CustomAgents::new(custom, needles),
            unverified_crawler: verdict(bots.unverified_crawler_action),
            crawlers: verdict(bots.crawlers_action),
            scanners: verdict(bots.scanners_action),
            seo: verdict(bots.seo_action),
            ai_scrapers: verdict(bots.ai_scrapers_action),
            cli_tools: verdict(bots.cli_tools_action),
            ja4_mismatch: verdict(bots.ja4_mismatch_action),
            tool_stacks: KNOWN_TOOL_STACKS
                .iter()
                .copied()
                .chain(shared_fingerprints.iter().map(String::as_str))
                .chain(bots.ja4_tool_fingerprints.iter().map(String::as_str))
                .map(|fingerprint| tls_stack(fingerprint.trim()).to_ascii_lowercase())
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

    pub(super) fn is_tool_fingerprint(&self, fingerprint: &Ja4Fingerprint) -> bool {
        fingerprint
            .listed_stacks()
            .any(|stack| self.tool_stacks.contains(stack))
    }
}

struct Classifier {
    agents: RegexSet,
    categories: Vec<BotCategory>,
    browser_claim: Regex,
}

static CLASSIFIER: LazyLock<Classifier> = LazyLock::new(|| {
    let (categories, patterns): (Vec<_>, Vec<_>) = BOT_PATTERNS
        .iter()
        .flat_map(|(category, patterns)| patterns.iter().map(|pattern| (*category, *pattern)))
        .unzip();
    Classifier {
        agents: RegexSetBuilder::new(patterns)
            .case_insensitive(true)
            .build()
            .expect("built-in bot patterns are valid"),
        categories,
        browser_claim: Regex::new(r"^Mozilla/5\.0 .*\b(?:Chrome|Firefox|Safari)/")
            .expect("built-in browser pattern is valid"),
    }
});

/// The names under `config::SOURCES` that a User-Agent claims, from the same patterns the bot
/// filter uses.
pub(super) fn claimed_sources(agent: &[u8]) -> Vec<&'static str> {
    let classifier = &*CLASSIFIER;
    let mut found: Vec<&'static str> = classifier
        .agents
        .matches(agent)
        .into_iter()
        .map(|index| match classifier.categories[index] {
            BotCategory::Crawler => "search_crawler",
            BotCategory::Scanner => "scanner",
            BotCategory::Seo => "seo_bot",
            BotCategory::AiScraper => "ai_scraper",
            BotCategory::CliTool => "cli_tool",
        })
        .collect();
    found.sort_unstable();
    found.dedup();
    if !found.is_empty() {
        found.push("known_bot");
    }
    found
}

#[derive(Default)]
pub struct AntiBotFilter;

impl AntiBotFilter {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl WafRule for AntiBotFilter {
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        if request.policy?.expression.replaces_basic() {
            return None;
        }
        let policy = &request.policy?.anti_bot;
        let agent = request
            .req
            .headers()
            .get(USER_AGENT)
            .map_or(&[][..], |agent| agent.as_bytes().trim_ascii());
        // Browsers always name themselves, so a request that does not comes from a tool.
        if agent.is_empty() {
            let verdict = request.settle(policy.cli_tools);
            return verdict
                .stops_pipeline()
                .then(|| WafDecision::new("bot:no-agent", verdict));
        }

        if let Some(rule) = policy.custom.first_match(agent) {
            return Some(WafDecision::new(rule.rule_id.clone(), rule.verdict));
        }

        let classifier = &*CLASSIFIER;
        let matched = classifier.agents.matches(agent);
        let claims_crawler = matched
            .iter()
            .any(|index| classifier.categories[index] == BotCategory::Crawler);
        if claims_crawler
            && policy.unverified_crawler.stops_pipeline()
            && let Some(sets) = request.ip_sets
            && sets.bots_known()
            && !sets.is_verified_bot()
            && request.settle(policy.unverified_crawler).stops_pipeline()
        {
            return Some(WafDecision::new(
                "bot:unverified-crawler",
                policy.unverified_crawler,
            ));
        }

        let strictest = matched
            .iter()
            .map(|index| policy.category(classifier.categories[index]))
            .map(|(verdict, rule_id)| (request.settle(verdict), rule_id))
            .max_by_key(|(verdict, _)| verdict.severity());
        if let Some((verdict, rule_id)) = strictest
            && verdict.stops_pipeline()
        {
            return Some(WafDecision::new(rule_id, verdict));
        }

        // A client without a fingerprint (plain HTTP) has nothing to contradict its User-Agent.
        let fingerprint = request.ctx.connection().ja4()?;
        if !policy.is_tool_fingerprint(fingerprint) {
            return None;
        }
        if classifier.browser_claim.is_match(agent) {
            return policy
                .ja4_mismatch
                .stops_pipeline()
                .then(|| WafDecision::new("ja4-mismatch", policy.ja4_mismatch));
        }
        // The handshake names the tool whatever the agent says. A crawler verified by address has
        // already been judged as one.
        if request.ip_sets.is_some_and(|sets| sets.is_verified_bot()) {
            return None;
        }
        let verdict = request.settle(policy.cli_tools);
        verdict
            .stops_pipeline()
            .then(|| WafDecision::new("bot:tool-stack", verdict))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DitchConfig, DomainConfig, WafAction};
    use crate::server::handler::empty_response_body;
    use crate::server::metadata::{ConnectionMetadata, RequestContext};
    use crate::tls::ja4::{TLS_VERSION_1_2_WIRE, TLS_VERSION_1_3_WIRE};
    use crate::tls::{Ja4Transport, ParsedClientHello, TlsProtocolVersion};
    use crate::waf::policy::PolicyCache;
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
        bots.crawlers_action = WafAction::Pass.into();
        bots.scanners_action = WafAction::FullDrop.into();
        bots.seo_action = WafAction::Drop.into();
        bots.ai_scrapers_action = WafAction::Drop.into();
        bots.cli_tools_action = WafAction::Challenge.into();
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
        classify_handshake(config, agent, fingerprint.and_then(ja4))
    }

    fn classify_handshake(
        config: DitchConfig,
        agent: Option<&str>,
        fingerprint: Option<Ja4Fingerprint>,
    ) -> Option<WafDecision> {
        let config = Arc::new(config);
        let cache = PolicyCache::default();
        let compiled = cache.for_config(&config);
        let policy = compiled.domain(0).expect("configured domain");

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
                Some(fingerprint),
            ),
            None => ConnectionMetadata::plaintext(peer, local),
        };
        let ctx = RequestContext::new(
            Arc::new(connection),
            Arc::clone(&config),
            "example.com".to_string(),
            Some(0),
        );

        FILTER.evaluate(&WafRequest {
            req: &req,
            ctx: &ctx,
            client_ip: peer.ip(),
            ip_sets: None,
            policy: Some(policy),
            path: RequestPath::parse(req.uri()),
            clearance: crate::challenge::ClearanceCheck::default(),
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
        config.domains[0].waf.anti_bot.crawlers_action = WafAction::Drop.into();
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
        ] {
            assert_eq!(by_agent(agent), None, "{agent}");
        }
    }

    #[test]
    fn the_first_custom_rule_in_configured_order_decides() {
        let mut config = distinct_verdicts_config();
        config.domains[0].waf.anti_bot.custom_user_agents = serde_json::from_value(
            serde_json::json!([
                { "id": "exact", "pattern": "Probe/1.0", "match_type": "exact", "action": "drop" },
                { "id": "first", "pattern": "PROBE", "action": "pass" },
                { "id": "regex", "pattern": "^internal-\\d+$", "match_type": "regex", "action": "drop" },
                { "id": "later", "pattern": "internal", "action": "challenge" },
                { "id": "inner", "pattern": "robe/2", "action": "drop" }
            ]),
        )
        .expect("rules");
        let rule = |agent: &str| {
            classify(config.clone(), Some(agent), None).map(|decision| decision.rule_id.to_string())
        };

        assert_eq!(rule("Probe/1.0").as_deref(), Some("ua:exact"));
        assert_eq!(rule("my probe/2.0").as_deref(), Some("ua:first"));
        assert_eq!(rule("internal-42").as_deref(), Some("ua:regex"));
        assert_eq!(rule("INTERNAL tool").as_deref(), Some("ua:later"));
        assert_eq!(rule("Mozilla/5.0 plain"), None);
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
        let config = distinct_verdicts_config();
        let (policy, _) = DomainPolicy::compile(&config.domains[0], &config);
        let agent = b"curl/8.5 \xff\xfe";

        let matched: Vec<_> = CLASSIFIER.agents.matches(agent).iter().collect();

        assert_eq!(matched.len(), 1);
        let (_, rule_id) = policy.anti_bot.category(CLASSIFIER.categories[matched[0]]);
        assert_eq!(rule_id, "bot:cli-tool");
    }

    #[test]
    fn a_missing_or_empty_user_agent_is_judged_as_a_cli_tool() {
        for agent in [None, Some(""), Some("  ")] {
            let decision = classify(distinct_verdicts_config(), agent, None).expect("decision");
            assert_eq!(decision.rule_id, "bot:no-agent", "{agent:?}");
            assert!(matches!(decision.verdict, WafVerdict::Challenge(_)));
        }

        let mut config = distinct_verdicts_config();
        config.domains[0].waf.anti_bot.cli_tools_action = WafAction::Pass.into();
        assert_eq!(classify(config, None, None), None);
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
        config.domains[0].waf.anti_bot.ja4_mismatch_action = WafAction::FullDrop.into();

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
            "t13d1517h2_8daaf6152771_b1ff8ab2d16f",
            "q13d0312h3_55b375c5d22e_06cda9e17597",
            "t13d1715h2_5b57614c22b0_7121afd63204",
            "t13d2014h2_a09f3c656075_14788d8d241b",
            // Measured from Chromium and Firefox 159; browser hashes change between versions.
            "t13d1517h2_8daaf6152771_dcad5a053991",
            "t13d1516h2_8daaf6152771_d8a2da3f94cd",
            "t13d1516h2_8daaf6152771_0c27189014cf",
            "t13d1517h2_8daaf6152771_3cbfd9057e0d",
        ] {
            let result = classify(distinct_verdicts_config(), Some(CHROME), Some(fingerprint));
            assert_eq!(result, None, "{fingerprint}");
        }
    }

    #[test]
    fn default_clients_of_common_tools_claiming_to_be_a_browser_are_mismatches() {
        for fingerprint in [
            "t13d3013h2_1d37bd780c83_8537cf56674e",
            "t12d2708h2_a2460661a67a_eed5f1524d5c",
            "t13d291300_723694b0fccc_74a6a6dea387",
            "t13d171200_ab0a1bf427ad_ecd0401ec68b",
            "t13d1713h1_ab0a1bf427ad_8537cf56674e",
            "t13d1312h2_f57a46bbacb6_f50d94e863eb",
            "t13d521100_b262b3658495_8e6e362c5eac",
        ] {
            let decision = classify(distinct_verdicts_config(), Some(CHROME), Some(fingerprint))
                .unwrap_or_else(|| panic!("not caught: {fingerprint}"));

            assert_eq!(decision.rule_id, "ja4-mismatch", "{fingerprint}");
        }
    }

    #[test]
    fn changing_alpn_sni_or_transport_does_not_hide_a_listed_tool() {
        for fingerprint in [
            "t13d3013h1_1d37bd780c83_8537cf56674e",
            "t13d301300_1d37bd780c83_8537cf56674e",
            "t13i3012h2_1d37bd780c83_8537cf56674e",
            "q13d3013h3_1d37bd780c83_8537cf56674e",
            "t13d5212h1_b262b3658495_8e6e362c5eac",
        ] {
            assert!(
                classify(distinct_verdicts_config(), Some(CHROME), Some(fingerprint)).is_some(),
                "{fingerprint}"
            );
        }
    }

    #[test]
    fn sharing_only_one_hash_with_a_listed_tool_is_not_a_match() {
        for fingerprint in [
            "t13d3013h2_1d37bd780c83_aaaaaaaaaaaa",
            "t13d3013h2_aaaaaaaaaaaa_8537cf56674e",
            "t12d190800_d83cc789557e_7af1ed941c26",
        ] {
            let result = classify(distinct_verdicts_config(), Some(CHROME), Some(fingerprint));
            assert_eq!(result, None, "{fingerprint}");
        }
    }

    #[test]
    fn stacks_reduce_from_either_accepted_form() {
        assert_eq!(
            tls_stack("t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb"),
            "aaaaaaaaaaaa_bbbbbbbbbbbb"
        );
        assert_eq!(
            tls_stack("aaaaaaaaaaaa_bbbbbbbbbbbb"),
            "aaaaaaaaaaaa_bbbbbbbbbbbb"
        );
        assert_eq!(tls_stack("no-separator"), "no-separator");
    }

    #[test]
    fn built_in_stacks_stay_in_the_compared_form() {
        for stack in KNOWN_TOOL_STACKS {
            assert_eq!(tls_stack(stack), *stack);
            assert_eq!(stack.len(), 25, "{stack}");
            assert_eq!(*stack, stack.to_ascii_lowercase());
        }
    }

    #[test]
    fn a_tool_resuming_its_session_is_still_a_mismatch() {
        let hello = |extensions: &[u16]| ParsedClientHello {
            legacy_version: TLS_VERSION_1_2_WIRE,
            supported_versions: vec![TLS_VERSION_1_3_WIRE, TLS_VERSION_1_2_WIRE],
            effective_version: TLS_VERSION_1_3_WIRE,
            sni: Some("example.com".to_string()),
            cipher_suites: vec![0x1301, 0x1302, 0x1303, 0xc02f],
            extensions: extensions.to_vec(),
            alpn_protocols: vec![b"http/1.1".to_vec()],
            signature_algorithms: vec![0x0403, 0x0804],
        };
        let fresh = hello(&[
            0x0000, 0x000a, 0x000d, 0x0010, 0x0023, 0x002b, 0x002d, 0x0033,
        ]);
        let resumed = hello(&[
            0x0000, 0x000a, 0x000d, 0x0010, 0x0023, 0x002b, 0x002d, 0x0033, 0x0029,
        ]);
        let tool = fresh.compute_ja4(Ja4Transport::Tcp);
        let resumed = resumed.compute_ja4(Ja4Transport::Tcp);
        assert_ne!(tool.section_c(), resumed.section_c());

        let mut config = distinct_verdicts_config();
        config.domains[0].waf.anti_bot.ja4_tool_fingerprints = vec![tool.to_string()];

        for handshake in [tool, resumed] {
            let decision =
                classify_handshake(config.clone(), Some(CHROME), Some(handshake.clone()))
                    .unwrap_or_else(|| panic!("not caught: {handshake}"));
            assert_eq!(decision.rule_id, "ja4-mismatch", "{handshake}");
        }
    }

    #[test]
    fn a_tool_fingerprint_is_judged_as_a_cli_tool_whatever_the_agent_says() {
        let tool = Some("t13d4312h1_c7886603b240_b26ce05bbdd6");
        let decision =
            classify(distinct_verdicts_config(), Some("MyCompanyApp/3.2"), tool).expect("decision");
        assert_eq!(decision.rule_id, "bot:tool-stack");
        assert!(matches!(decision.verdict, WafVerdict::Challenge(_)));

        let mut config = distinct_verdicts_config();
        config.domains[0].waf.anti_bot.cli_tools_action = WafAction::Pass.into();
        assert_eq!(
            classify(config.clone(), Some("MyCompanyApp/3.2"), tool),
            None
        );
        // A browser claim stays with its own action.
        let mismatch = classify(config, Some(CHROME), tool).expect("mismatch");
        assert_eq!(mismatch.rule_id, "ja4-mismatch");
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
    fn a_full_or_bare_entry_covers_every_alpn_variant() {
        for entry in [
            "t13d9999h2_aaaaaaaaaaaa_bbbbbbbbbbbb",
            "aaaaaaaaaaaa_bbbbbbbbbbbb",
        ] {
            let mut config = distinct_verdicts_config();
            config.domains[0].waf.anti_bot.ja4_tool_fingerprints = vec![entry.to_string()];

            let decision = classify(
                config,
                Some(CHROME),
                Some("t13d999900_aaaaaaaaaaaa_bbbbbbbbbbbb"),
            )
            .expect("mismatch");

            assert_eq!(decision.rule_id, "ja4-mismatch", "{entry}");
        }
    }

    #[test]
    fn node_wide_fingerprints_apply_to_every_domain() {
        let custom = "t13d9999h2_aaaaaaaaaaaa_bbbbbbbbbbbb";
        let mut config = distinct_verdicts_config();
        config.ja4_tool_fingerprints = vec![custom.to_string()];

        let decision = classify(config, Some(CHROME), Some(custom)).expect("mismatch");

        assert_eq!(decision.rule_id, "ja4-mismatch");
    }

    #[test]
    fn mismatch_action_pass_disables_the_check() {
        let mut config = distinct_verdicts_config();
        config.domains[0].waf.anti_bot.ja4_mismatch_action = WafAction::Pass.into();

        let result = classify(
            config,
            Some(CHROME),
            Some("t13d4312h1_c7886603b240_b26ce05bbdd6"),
        );

        assert_eq!(result, None);
    }
}
