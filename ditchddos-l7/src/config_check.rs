use crate::cli::OperatingMode;
use crate::cluster::check_cluster_config;
use crate::config::{
    DitchConfig, DomainConfig, MAX_RENEW_BEFORE_DAYS, PanelTlsConfig, PathMatchType, TlsCertConfig,
    normalize_domain, validate_limits, validate_quic, validate_synproxy,
};
use crate::edge::Edge;
use crate::layout::DirectoryLayout;
use crate::metrics::{MetricsError, check_metrics_config, has_usable_token};
use crate::panel::{check_panel_config, validate_panel_secrets};
use crate::postgres_tls::PostgresUrl;
use crate::tls::{CertRegistry, is_valid_dns_domain_or_wildcard};
use crate::waf::{PathMatcher, WafEngine};
use std::net::{IpAddr, SocketAddr};

/// What every node checks before taking a configuration from anywhere: the panel, a cluster push,
/// a `ditch_configs` row, or `config.json` itself. It reads no files, because a pushed
/// configuration may name certificates that only other nodes hold.
pub fn validate_config(config: &DitchConfig) -> Result<(), String> {
    crate::config::check_durations(config)?;
    WafEngine::validate(config).map_err(|err| err.to_string())?;
    Edge::validate(config).map_err(|err| err.to_string())?;
    check_renewal_windows(config)?;
    check_xdp_limits(config)?;
    crate::config::validate_sync(&config.cluster)?;
    crate::config::validate_notifications(&config.notifications)?;
    crate::config::validate_streams(config)?;
    crate::config::validate_export(&config.event_export)?;
    crate::config::validate_crs_feed(&config.crs_feed)?;
    config.ipv6.validate()?;
    config.reports.validate()?;
    crate::config::validate_threats(&config.threats)?;
    config.scan_protection.validate("scan_protection")?;
    config.adaptive.validate("adaptive")?;
    config.defense.validate()?;
    config.ha.validate(config.defense.upstream.bgp.as_ref())?;
    config.pentest_guard.validate("pentest_guard")?;
    config.repeat_bans.validate("repeat_bans")?;
    crate::feeds::validate_feeds(&config.feeds)?;
    crate::feeds::validate_agent_sources(&config.agents, &config.feeds)?;
    crate::config::validate_under_attack(&config.under_attack, "under_attack")?;
    crate::config::validate_node_cache(&config.cache)?;
    crate::i18n::check_page_language(&config.page_language, "page_language")?;
    if let Some(language) = &config.panel.appearance.language {
        crate::i18n::check_code(language, "panel.appearance.language")?;
    }
    for domain in &config.domains {
        if let Some(language) = &domain.challenge.page_language {
            crate::i18n::check_page_language(
                language,
                &format!("{}: challenge.page_language", domain.domain),
            )?;
        }
        if matches!(
            domain.challenge.managed_fallback,
            crate::config::ChallengeType::JsPow | crate::config::ChallengeType::Managed
        ) {
            return Err(format!(
                "{}: challenge.managed_fallback must be an interactive challenge",
                domain.domain
            ));
        }
        crate::config::validate_api(&domain.waf.api, &domain.domain)?;
        domain.waf.graphql.validate(&domain.domain)?;
        domain.grpc.validate(&domain.domain)?;
        crate::config::validate_rule_tests(&domain.rule_tests, &domain.domain)?;
        crate::config::validate_crs(&domain.waf.crs, &domain.domain)?;
        crate::config::validate_access(&domain.access, &domain.protocols, &domain.domain)?;
        crate::config::validate_login(&domain.waf.login, &domain.domain)?;
        crate::config::validate_expressions(&domain.waf.expression_rules, &domain.domain)?;
        domain.waf.anti_bot.validate(&domain.domain)?;
        domain
            .waf
            .scan_protection
            .resolve(&config.scan_protection)
            .validate(&format!("{}: scan_protection", domain.domain))?;
        domain
            .waf
            .adaptive
            .resolve(&config.adaptive)
            .validate(&format!("{}: adaptive", domain.domain))?;
        domain
            .waf
            .pentest_guard
            .resolve(&config.pentest_guard)
            .validate(&format!("{}: pentest_guard", domain.domain))?;
        crate::config::validate_cache(&domain.optimization, &domain.domain)?;
        crate::edge::validate_redirects(&domain.redirects, &domain.domain)?;
        crate::waiting_room::validate_waiting_room(&domain.waiting_room, &domain.domain)?;
        domain.limits.validate(&domain.domain)?;
        if let crate::config::ErrorPageConfig::CustomHtml { templates } = &domain.error_pages {
            for (status, path) in templates {
                if !path
                    .to_str()
                    .is_some_and(crate::error_pages::template_name_is_safe)
                {
                    return Err(format!(
                        "{}: error_pages.templates.{status} must name a page under templates/errors, such as `403.html`",
                        domain.domain
                    ));
                }
            }
        }
        if let crate::config::DomainMode::Proxy(proxy) = &domain.mode {
            crate::proxy::check_passed_headers(&proxy.pass_client_headers)
                .map_err(|err| format!("{}: mode.pass_client_headers: {err}", domain.domain))?;
        }
    }
    check_panel(config)?;

    let listeners = &config.listeners;
    for (name, address) in [
        ("listeners.http_bind", &listeners.http_bind),
        ("listeners.https_bind", &listeners.https_bind),
        ("listeners.panel_bind", &listeners.panel_bind),
        ("cluster.api_bind", &config.cluster.api_bind),
    ] {
        // A node that fetches from its source listens on no cluster port.
        if name == "cluster.api_bind" && address.is_empty() && config.cluster.source.is_some() {
            continue;
        }
        address
            .parse::<SocketAddr>()
            .map_err(|err| format!("{name} `{address}`: {err}"))?;
    }
    if config.metrics.enabled {
        let address = &config.metrics.bind;
        address
            .parse::<SocketAddr>()
            .map_err(|err| format!("metrics.bind `{address}`: {err}"))?;
    }
    if !has_usable_token(config) {
        return Err(MetricsError::WeakToken.to_string());
    }

    for (name, url) in [
        ("database_config_url", config.database_config_url.as_deref()),
        (
            "telemetry.postgres_url",
            config.telemetry.postgres_url.as_deref(),
        ),
    ] {
        if let Some(url) = url.filter(|url| !url.trim().is_empty()) {
            PostgresUrl::parse(url).map_err(|err| format!("{name}: {err}"))?;
        }
    }
    Ok(())
}

fn check_xdp_limits(config: &DitchConfig) -> Result<(), String> {
    if let Some(limits) = &config.xdp.limits {
        validate_limits(limits, "xdp.limits")?;
    }
    if config.xdp.node_limits.is_some()
        && let Some(limits) = config.xdp.effective_limits()
    {
        validate_limits(&limits, "xdp.node_limits")?;
    }
    if let Some(tighter) = &config.xdp.under_attack.limits {
        let base = config.xdp.effective_limits().unwrap_or_default();
        validate_limits(&tighter.apply(&base), "xdp.under_attack.limits")?;
    }
    validate_synproxy(&config.xdp.synproxy)?;
    validate_quic(&config.xdp.quic)?;
    if let Some(protocols) = &config.xdp.protocols {
        crate::config::validate_protocols(protocols)?;
    }
    crate::config::validate_observe(&config.xdp.observe)?;
    if let Some(targets) = &config.xdp.targets {
        crate::config::validate_targets(targets, config.xdp.effective_limits().as_ref())?;
    }
    if let Some(state) = &config.xdp.tcp_state {
        crate::config::validate_tcp_state(state)?;
    }
    if let Some(services) = &config.xdp.services {
        let claimed = config
            .xdp
            .protocols
            .as_ref()
            .map(crate::config::ProtocolsConfig::filtered_ports)
            .unwrap_or_default();
        crate::config::validate_services(services, &claimed)?;
    }
    if let Some(signatures) = &config.xdp.signatures
        && signatures.linger_secs > 86_400
    {
        return Err("xdp.signatures.linger_secs is at most 86400".to_string());
    }
    if let Some(firewall) = &config.xdp.firewall {
        crate::config::validate_firewall(
            firewall,
            &crate::xdp::always_open(config, OperatingMode::All),
        )?;
    }
    check_trusted_networks(&config.xdp.trusted_networks)
}

/// A trusted entry skips every drop list and ban, so one as broad as `0.0.0.0/0` would switch them
/// off for everyone.
pub(crate) fn check_trusted_networks(entries: &[String]) -> Result<(), String> {
    const MAX_TRUSTED_NETWORKS: usize = 1024;
    if entries.len() > MAX_TRUSTED_NETWORKS {
        return Err(format!(
            "`xdp.trusted_networks` holds more than {MAX_TRUSTED_NETWORKS} entries"
        ));
    }
    for entry in entries {
        let network = crate::ipset::parse_cidr_entry(entry.trim()).ok_or_else(|| {
            format!("`xdp.trusted_networks` entry `{entry}` is not an address or a CIDR")
        })?;
        if crate::bans::is_too_broad(&network) {
            return Err(format!(
                "`xdp.trusted_networks` entry `{entry}` is too broad: use at least /{} for IPv4 or /{} for IPv6",
                crate::bans::MIN_PREFIX_V4,
                crate::bans::MIN_PREFIX_V6
            ));
        }
    }
    Ok(())
}

const MAX_USERNAME_CHARS: usize = 64;

fn check_panel_extras(panel: &crate::config::PanelConfig) -> Result<(), String> {
    use crate::config::{MAX_API_TOKENS, MAX_BACKUP_KEEP};
    let backups = &panel.backups;
    if backups.every_hours > 24 * 365 {
        return Err("panel.backups.every_hours must be at most a year".to_string());
    }
    if !(1..=MAX_BACKUP_KEEP).contains(&backups.keep) {
        return Err(format!("panel.backups.keep must be 1 to {MAX_BACKUP_KEEP}"));
    }
    let tokens = &panel.api_tokens;
    if tokens.len() > MAX_API_TOKENS {
        return Err(format!(
            "panel.api_tokens holds at most {MAX_API_TOKENS} tokens"
        ));
    }
    let mut ids = std::collections::HashSet::new();
    for token in tokens {
        let hex = |text: &str, len: usize| {
            text.len() == len && text.bytes().all(|byte| byte.is_ascii_hexdigit())
        };
        if !hex(&token.id, 12) || !hex(&token.digest, 64) {
            return Err(format!(
                "panel.api_tokens `{}` needs a 12-digit hex id and a SHA-256 digest",
                token.name
            ));
        }
        if !ids.insert(token.id.as_str()) {
            return Err(format!("panel.api_tokens id `{}` appears twice", token.id));
        }
        crate::config::ApiTokenConfig::check_limits(&token.domains, &token.networks)
            .map_err(|reason| format!("panel.api_tokens `{}`: {reason}", token.name))?;
    }
    check_panel_users(panel)
}

fn check_panel_users(panel: &crate::config::PanelConfig) -> Result<(), String> {
    use crate::config::{MAX_PANEL_USERS, PanelUserConfig};
    if panel.users.len() > MAX_PANEL_USERS {
        return Err(format!("panel.users holds at most {MAX_PANEL_USERS} users"));
    }
    let mut ids = std::collections::HashSet::new();
    let mut names = std::collections::HashSet::new();
    names.insert(panel.admin_username.to_lowercase());
    for user in &panel.users {
        let valid_id = user.id.len() == 12 && user.id.bytes().all(|byte| byte.is_ascii_hexdigit());
        if !valid_id {
            return Err(format!(
                "panel.users `{}` needs a 12-digit hex id",
                user.username
            ));
        }
        if !ids.insert(user.id.as_str()) {
            return Err(format!("panel.users id `{}` appears twice", user.id));
        }
        PanelUserConfig::check_username(&user.username)
            .map_err(|reason| format!("panel.users: {reason}"))?;
        // Names differing only in case would be told apart by nobody reading the activity log.
        if !names.insert(user.username.to_lowercase()) {
            return Err(format!(
                "panel.users `{}` is taken by the admin or another user",
                user.username
            ));
        }
        if user.password_hash.is_empty() {
            return Err(format!("panel.users `{}` has no password", user.username));
        }
        crate::config::ApiTokenConfig::check_limits(&user.domains, &user.networks)
            .map_err(|reason| format!("panel.users `{}`: {reason}", user.username))?;
    }
    Ok(())
}

fn check_panel(config: &DitchConfig) -> Result<(), String> {
    let panel = &config.panel;
    let username = &panel.admin_username;
    if username.is_empty()
        || username.chars().count() > MAX_USERNAME_CHARS
        || username
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(format!(
            "panel.admin_username must be 1 to {MAX_USERNAME_CHARS} characters without spaces"
        ));
    }
    validate_panel_secrets(panel)?;
    check_panel_extras(panel)?;

    let host = panel
        .host
        .as_deref()
        .map(str::trim)
        .filter(|host| !host.is_empty());
    let host_ip = host.and_then(|host| host.parse::<IpAddr>().ok());
    if let Some(host) = host
        && host_ip.is_none()
        && (!is_valid_dns_domain_or_wildcard(host) || host.starts_with("*."))
    {
        return Err(format!(
            "panel.host `{host}` is neither a domain name nor an IP address"
        ));
    }
    if let Some(PanelTlsConfig::Acme { domain }) = &panel.tls {
        let domain = normalize_domain(domain);
        if domain.parse::<IpAddr>().is_ok()
            || domain.starts_with("*.")
            || !is_valid_dns_domain_or_wildcard(&domain)
        {
            return Err(format!(
                "panel.tls.domain `{domain}` must be a domain name; an IP-addressed panel takes                  `self_signed` or `custom`"
            ));
        }
        if host_ip.is_some() {
            return Err(
                "panel.host is an IP address, which takes `self_signed` or `custom` panel TLS"
                    .to_string(),
            );
        }
        if let Some(host) = host
            && normalize_domain(host) != domain
        {
            return Err(format!(
                "panel.host `{host}` differs from panel.tls.domain `{domain}`"
            ));
        }
        if config
            .domains
            .iter()
            .any(|protected| normalize_domain(&protected.domain) == domain)
        {
            return Err(format!(
                "panel.tls.domain `{domain}` is also a protected domain; give the panel a name of                  its own"
            ));
        }
    }
    Ok(())
}

fn check_renewal_windows(config: &DitchConfig) -> Result<(), String> {
    let domains = config.domains.iter().filter_map(|domain| match domain.tls {
        TlsCertConfig::Acme {
            renew_before_days: Some(days),
            ..
        } => Some((
            format!("domain `{}`: tls.renew_before_days", domain.domain),
            days,
        )),
        _ => None,
    });
    std::iter::once((
        "acme.renew_before_days".to_string(),
        config.acme.renew_before_days,
    ))
    .chain(domains)
    .find(|(_, days)| !(1..=MAX_RENEW_BEFORE_DAYS).contains(days))
    .map_or(Ok(()), |(name, days)| {
        Err(format!(
            "{name} must be between 1 and {MAX_RENEW_BEFORE_DAYS}, not {days}"
        ))
    })
}

/// [`validate_config`] plus what this node would load or refuse at startup in `mode`: TLS files,
/// `sslrootcert` files, `state/bans.json`, and plaintext listeners on public addresses.
pub fn check_config(
    config: &DitchConfig,
    layout: &DirectoryLayout,
    mode: OperatingMode,
) -> Result<(), String> {
    validate_config(config)?;

    if mode.runs_waf() {
        CertRegistry::from_config_and_layout(config, layout).map_err(|err| err.to_string())?;
    }
    if mode.runs_panel() {
        check_panel_config(config, layout.base_dir(), mode).map_err(|err| err.to_string())?;
    }
    check_cluster_config(config, layout.base_dir(), mode).map_err(|err| err.to_string())?;
    check_metrics_config(config, layout.base_dir()).map_err(|err| err.to_string())?;
    crate::bans::ManualBans::load(layout.bans_file()).map_err(|err| err.to_string())?;

    for (name, url) in [
        ("database_config_url", config.database_config_url.as_deref()),
        (
            "telemetry.postgres_url",
            config.telemetry.postgres_url.as_deref(),
        ),
    ] {
        if let Some(url) = url.filter(|url| !url.trim().is_empty()) {
            PostgresUrl::parse(url)
                .and_then(|url| url.connector().map(|_| ()))
                .map_err(|err| format!("{name}: {err}"))?;
        }
    }
    Ok(())
}

/// An attached `ditchddos-l3` older than the SYN proxy and QUIC validation: L7 still runs, without
/// either, so this is a warning rather than an error.
#[must_use]
pub fn missing_xdp_maps(pin_dir: &std::path::Path) -> Option<String> {
    if !pin_dir.join("xdp_banlist_v4").exists() {
        return None;
    }
    let missing: Vec<&str> = crate::xdp::PROXY_MAPS
        .iter()
        .copied()
        .chain([crate::xdp::GUARD_MAP])
        .filter(|name| !pin_dir.join(name).exists())
        .collect();
    (!missing.is_empty()).then(|| {
        format!(
            "the ditchddos-l3 attached at `{}` has no {}: the features they hold (SYN proxy, QUIC validation, per-source packet limit and automatic bans) stay off until it is reinstalled and attached again",
            pin_dir.display(),
            missing.join(", ")
        )
    })
}

const MAX_PATH_RULES: usize = 256;
const MAX_PATH_RULE_BYTES: usize = 32 << 20;

type PathPattern<'a> = (&'a PathMatchType, &'a str);

/// The path patterns that header rules depend on.
fn conditions(rules: &[crate::config::HeaderRule]) -> Vec<PathPattern<'_>> {
    rules
        .iter()
        .filter_map(|rule| rule.when.as_ref())
        .filter_map(|when| Some((when.match_type.as_ref()?, when.pattern.as_deref()?)))
        .collect()
}

/// The lists of path patterns of a domain that have no other bound.
fn path_rules(domain: &DomainConfig) -> [(&'static str, Vec<PathPattern<'_>>); 5] {
    [
        (
            "waf.path_filter.custom_rules",
            (domain.waf.path_filter.custom_rules.iter())
                .map(|rule| (&rule.match_type, rule.pattern.as_str()))
                .collect(),
        ),
        (
            "waf.rate_limit.path_rules",
            (domain.waf.rate_limit.path_rules.iter())
                .map(|rule| (&rule.match_type, rule.pattern.as_str()))
                .collect(),
        ),
        (
            "cors.paths",
            (domain.cors.paths.iter())
                .map(|rule| (&rule.match_type, rule.pattern.as_str()))
                .collect(),
        ),
        ("headers.request", conditions(&domain.headers.request)),
        ("headers.response", conditions(&domain.headers.response)),
    ]
}

/// Refuses path rules that an edit adds past what one domain may hold: their patterns stay
/// compiled in the memory that every domain shares, and someone limited to one domain may write
/// them. Not part of [`validate_config`], so that a configuration saved before still loads.
///
/// # Errors
/// Too many rules in a list, or patterns that take too much memory.
pub fn check_added_path_rules(before: &DitchConfig, next: &DitchConfig) -> Result<(), String> {
    for domain in &next.domains {
        let rules = path_rules(domain);
        let held = (before.domains.iter())
            .find(|old| old.domain == domain.domain)
            .map(path_rules)
            .unwrap_or_default();
        if held == rules {
            continue;
        }
        let name = &domain.domain;
        for ((list, new), (_, old)) in rules.iter().zip(&held) {
            if new.len() > MAX_PATH_RULES && new.len() > old.len() {
                return Err(format!(
                    "{name}: {list} holds more than {MAX_PATH_RULES} rules"
                ));
            }
        }
        let held: std::collections::HashSet<_> =
            held.into_iter().flat_map(|(_, old)| old).collect();
        let mut added = false;
        let mut bytes = 0;
        for pattern in rules.into_iter().flat_map(|(_, new)| new) {
            let old = held.contains(&pattern);
            added |= !old;
            bytes += match PathMatcher::cost(pattern.0, pattern.1) {
                Some(cost) => cost,
                None if old => 1 << 20,
                // A pattern that is no regex at all is refused with its reason by the WAF.
                None => match regex::Regex::new(pattern.1) {
                    Err(regex::Error::Syntax(_)) => 0,
                    _ => return Err(format!("{name}: the pattern `{}` is too large", pattern.1)),
                },
            };
            if added && bytes > MAX_PATH_RULE_BYTES {
                return Err(format!(
                    "{name}: the path rules take too much memory; use fewer or simpler regexes"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CertPairConfig;
    use tempfile::TempDir;

    fn layout() -> (TempDir, DirectoryLayout) {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("dirs");
        (tmp, layout)
    }

    fn domain() -> DomainConfig {
        serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:8080" }
        }))
        .expect("domain")
    }

    fn with_domain(change: impl FnOnce(&mut DomainConfig)) -> DitchConfig {
        let mut domain = domain();
        change(&mut domain);
        DitchConfig {
            domains: vec![domain],
            ..DitchConfig::default()
        }
    }

    #[test]
    fn a_default_config_passes_every_check() {
        let (_tmp, layout) = layout();
        let config = with_domain(|_| {});

        assert_eq!(validate_config(&config), Ok(()));
        for mode in [
            OperatingMode::All,
            OperatingMode::WafOnly,
            OperatingMode::PanelOnly,
        ] {
            assert_eq!(check_config(&config, &layout, mode), Ok(()), "{mode:?}");
        }
    }

    #[test]
    fn trusted_networks_must_parse_and_stay_narrow_enough() {
        let mut config = DitchConfig::default();
        config.xdp.trusted_networks = vec!["198.51.100.7".into(), "2001:db8::/32".into()];
        assert_eq!(validate_config(&config), Ok(()));
        for bad in ["0.0.0.0/0", "2000::/3", "not-an-address"] {
            config.xdp.trusted_networks = vec![bad.into()];
            let err = validate_config(&config).expect_err(bad);
            assert!(err.contains("xdp.trusted_networks"), "{bad}: {err}");
        }
    }

    #[test]
    fn panel_settings_are_checked() {
        fn acme(domain: &str) -> Option<PanelTlsConfig> {
            Some(PanelTlsConfig::Acme {
                domain: domain.to_string(),
            })
        }
        type Case = (fn(&mut DitchConfig), &'static str);
        let cases: [Case; 7] = [
            (
                |config| config.panel.admin_username = "two words".into(),
                "admin_username",
            ),
            (
                |config| config.panel.totp_secret = Some("short".into()),
                "totp_secret",
            ),
            (
                |config| config.panel.host = Some("not a host!".into()),
                "panel.host",
            ),
            (
                |config| config.panel.tls = acme("192.0.2.1"),
                "IP-addressed",
            ),
            (
                |config| {
                    config.panel.host = Some("192.0.2.1".into());
                    config.panel.tls = acme("panel.example.com");
                },
                "IP address",
            ),
            (
                |config| {
                    config.panel.host = Some("other.example.com".into());
                    config.panel.tls = acme("panel.example.com");
                },
                "differs",
            ),
            (
                |config| config.panel.tls = acme("example.com"),
                "protected domain",
            ),
        ];
        for (change, needle) in cases {
            let mut config = with_domain(|_| {});
            change(&mut config);
            let err = validate_config(&config).expect_err(needle);
            assert!(err.contains(needle), "{needle}: {err}");
        }

        let mut config = with_domain(|_| {});
        config.panel.host = Some("Panel.Example.com".into());
        config.panel.tls = acme("panel.example.com");
        assert_eq!(validate_config(&config), Ok(()));
    }

    #[test]
    fn the_first_error_names_what_is_wrong() {
        let cases: Vec<(DitchConfig, &str)> = vec![
            (
                with_domain(|domain| {
                    domain.waf.path_filter.custom_rules = vec![crate::config::CustomPathRule {
                        id: "broken".to_string(),
                        match_type: PathMatchType::Regex,
                        pattern: "(".to_string(),
                        allowed_sources: Vec::new(),
                        action: crate::config::WafAction::Drop.into(),
                    }];
                }),
                "broken",
            ),
            (
                with_domain(|domain| domain.mode = crate::config::DomainMode::proxy("ftp://x")),
                "upstream",
            ),
            (
                {
                    let mut config = with_domain(|_| {});
                    config.listeners.https_bind = "0.0.0.0".to_string();
                    config
                },
                "listeners.https_bind",
            ),
            (
                DitchConfig {
                    database_config_url: Some("postgres://u@db/d?sslmode=sometimes".to_string()),
                    ..DitchConfig::default()
                },
                "database_config_url",
            ),
            (
                with_domain(|domain| {
                    domain.waf.geoip_default_action = crate::config::RuleAction::challenge(
                        crate::config::ChallengeType::Turnstile,
                    );
                }),
                "Turnstile",
            ),
            (
                {
                    let mut config = with_domain(|_| {});
                    config.metrics.bind = "9100".to_string();
                    config
                },
                "metrics.bind",
            ),
            (
                {
                    let mut config = with_domain(|_| {});
                    config.acme.renew_before_days = 0;
                    config
                },
                "acme.renew_before_days",
            ),
            (
                with_domain(|domain| {
                    domain.tls = TlsCertConfig::Acme {
                        auto_renew: None,
                        renew_before_days: Some(400),
                    };
                }),
                "tls.renew_before_days must be between 1 and 365, not 400",
            ),
            (
                {
                    let mut config = with_domain(|_| {});
                    config.metrics.bearer_token = Some("guess".to_string());
                    config
                },
                "metrics.bearer_token",
            ),
            (
                with_domain(|domain| {
                    if let crate::config::DomainMode::Proxy(proxy) = &mut domain.mode {
                        proxy.pass_client_headers = vec!["X-Forwarded-For".to_string()];
                    }
                }),
                "mode.pass_client_headers: `X-Forwarded-For` is not one of",
            ),
            (
                {
                    let mut config = with_domain(|_| {});
                    config.ipv6.network_factor = u64::MAX;
                    config
                },
                "ipv6.network_factor",
            ),
        ];

        for (config, needle) in cases {
            let err = validate_config(&config).expect_err(needle);
            assert!(err.contains(needle), "{err}");
        }
    }

    #[test]
    fn files_and_role_rules_are_checked_only_locally() {
        let (_tmp, layout) = layout();
        let missing_cert = with_domain(|domain| {
            domain.tls = TlsCertConfig::Custom {
                cert_path: "nope.pem".into(),
                key_path: "nope.key".into(),
                sync_to_workers: false,
            };
        });
        let mut public_panel = with_domain(|_| {});
        public_panel.listeners.panel_bind = "0.0.0.0:8998".to_string();
        let mut missing_panel_cert = public_panel.clone();
        missing_panel_cert.panel.tls = Some(PanelTlsConfig::Custom(CertPairConfig {
            cert_path: "panel.pem".into(),
            key_path: "panel.key".into(),
        }));
        let mut clashing_panel = with_domain(|_| {});
        clashing_panel.listeners.panel_bind = "127.0.0.1:443".to_string();
        let mut public_worker = with_domain(|_| {});
        public_worker.cluster.api_bind = "0.0.0.0:9443".to_string();
        let mut public_metrics = with_domain(|_| {});
        public_metrics.metrics.bind = "0.0.0.0:9100".to_string();
        let mut missing_root = with_domain(|_| {});
        missing_root.telemetry.postgres_url =
            Some("host=db.example.com sslrootcert=/no/such/ca.pem".to_string());

        for (config, mode, needle) in [
            (&missing_cert, OperatingMode::WafOnly, "nope.pem"),
            (&clashing_panel, OperatingMode::All, "listeners.https_bind"),
            (&missing_panel_cert, OperatingMode::All, "panel"),
            (&public_worker, OperatingMode::WafOnly, "cluster.tls"),
            (&public_metrics, OperatingMode::WafOnly, "metrics.tls"),
            (&public_metrics, OperatingMode::PanelOnly, "metrics.tls"),
            (&missing_root, OperatingMode::All, "sslrootcert"),
        ] {
            assert_eq!(
                validate_config(config),
                Ok(()),
                "{needle}: pushes do not read files"
            );
            let err = check_config(config, &layout, mode).expect_err(needle);
            assert!(err.contains(needle), "{err}");
        }

        std::fs::write(layout.bans_file(), "{ not json").expect("corrupt bans");
        let err = check_config(&with_domain(|_| {}), &layout, OperatingMode::WafOnly)
            .expect_err("a broken ban list");
        assert!(err.contains("bans.json"), "{err}");
        std::fs::remove_file(layout.bans_file()).expect("remove");

        assert_eq!(
            check_config(&public_panel, &layout, OperatingMode::PanelOnly),
            Ok(()),
            "a public panel without TLS gets a self-signed certificate"
        );
        assert_eq!(
            check_config(&clashing_panel, &layout, OperatingMode::PanelOnly),
            Ok(()),
            "no L7 listener runs beside a panel-only node"
        );
        assert_eq!(
            check_config(&public_worker, &layout, OperatingMode::All),
            Ok(())
        );
        assert_eq!(
            check_config(&missing_cert, &layout, OperatingMode::PanelOnly),
            Ok(())
        );
    }

    #[test]
    fn path_rules_are_bounded_when_they_are_added_and_not_when_they_are_loaded() {
        let config = |patterns: Vec<String>| -> DitchConfig {
            serde_json::from_value(serde_json::json!({ "domains": [{
                "domain": "a.example",
                "mode": crate::config::DomainMode::proxy("http://127.0.0.1:9"),
                "waf": { "path_filter": { "custom_rules": patterns.iter().map(|pattern| serde_json::json!({
                    "id": "r", "match_type": "regex", "pattern": pattern, "action": "drop",
                })).collect::<Vec<_>>() } }
            }] }))
            .expect("config")
        };
        let empty = config(Vec::new());
        let plain = config((0..MAX_PATH_RULES).map(|n| format!("^/a{n}$")).collect());
        assert_eq!(check_added_path_rules(&empty, &plain), Ok(()));

        let many = config((0..=MAX_PATH_RULES).map(|n| format!("^/a{n}$")).collect());
        assert!(check_added_path_rules(&empty, &many).is_err());
        assert!(check_added_path_rules(&many, &plain).is_ok());
        let mut other = many.clone();
        other.domains[0].waf.path_filter.custom_rules.pop();
        assert!(check_added_path_rules(&other, &other.clone()).is_ok());

        let huge = config(vec![r"(\w{200}){20}".to_string()]);
        assert!(check_added_path_rules(&empty, &huge).is_err());
        let costly = config((0..200).map(|n| format!(r"^/{n}/\w{{40}}$")).collect());
        assert!(check_added_path_rules(&empty, &costly).is_err());
        assert!(check_added_path_rules(&costly, &empty).is_ok());
    }
}
