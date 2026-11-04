use crate::cli::OperatingMode;
use crate::cluster::check_cluster_config;
use crate::config::{DitchConfig, MAX_RENEW_BEFORE_DAYS, TlsCertConfig};
use crate::edge::Edge;
use crate::layout::DirectoryLayout;
use crate::metrics::{MetricsError, check_metrics_config, has_usable_token};
use crate::panel::check_panel_config;
use crate::postgres_tls::PostgresUrl;
use crate::tls::CertRegistry;
use crate::waf::WafEngine;
use std::net::SocketAddr;

/// What every node checks before taking a configuration from anywhere: the panel, a cluster push,
/// a `ditch_configs` row, or `config.json` itself. It reads no files, because a pushed
/// configuration may name certificates that only other nodes hold.
pub fn validate_config(config: &DitchConfig) -> Result<(), String> {
    WafEngine::validate(config).map_err(|err| err.to_string())?;
    Edge::validate(config).map_err(|err| err.to_string())?;
    check_renewal_windows(config)?;
    crate::config::validate_notifications(&config.notifications)?;

    let listeners = &config.listeners;
    for (name, address) in [
        ("listeners.http_bind", &listeners.http_bind),
        ("listeners.https_bind", &listeners.https_bind),
        ("listeners.panel_bind", &listeners.panel_bind),
        ("cluster.api_bind", &config.cluster.api_bind),
    ] {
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
        check_panel_config(config, layout.base_dir()).map_err(|err| err.to_string())?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DomainConfig, PanelTlsConfig, PathMatchType};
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
            };
        });
        let mut public_panel = with_domain(|_| {});
        public_panel.listeners.panel_bind = "0.0.0.0:8998".to_string();
        let mut missing_panel_cert = public_panel.clone();
        missing_panel_cert.panel.tls = Some(PanelTlsConfig {
            cert_path: "panel.pem".into(),
            key_path: "panel.key".into(),
        });
        let mut public_worker = with_domain(|_| {});
        public_worker.cluster.api_bind = "0.0.0.0:9443".to_string();
        let mut public_metrics = with_domain(|_| {});
        public_metrics.metrics.bind = "0.0.0.0:9100".to_string();
        let mut missing_root = with_domain(|_| {});
        missing_root.telemetry.postgres_url =
            Some("host=db.example.com sslrootcert=/no/such/ca.pem".to_string());

        for (config, mode, needle) in [
            (&missing_cert, OperatingMode::WafOnly, "nope.pem"),
            (&public_panel, OperatingMode::PanelOnly, "panel.tls"),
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
            check_config(&public_panel, &layout, OperatingMode::WafOnly),
            Ok(())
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
}
