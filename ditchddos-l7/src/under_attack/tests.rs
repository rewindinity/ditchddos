use super::*;
use crate::config::{DomainMode, Factor, UnderAttackOverride};

const NOW: u64 = 1_800_000_000;

fn config(auto: bool) -> DitchConfig {
    let mut config = DitchConfig::default();
    config.under_attack.auto = auto;
    config.under_attack.min_active_secs = 900;
    config.under_attack.auto_off_after_secs = 600;
    for name in ["a.example", "b.example"] {
        let mut domain = crate::config::DomainConfig {
            domain: name.to_string(),
            mode: DomainMode::proxy("http://127.0.0.1:9"),
            protocols: Default::default(),
            tls: Default::default(),
            limits: Default::default(),
            optimization: Default::default(),
            uptime_monitor: Default::default(),
            waf: Default::default(),
            error_pages: Default::default(),
            challenge: Default::default(),
            cors: Default::default(),
            headers: Default::default(),
        };
        domain.waf.rate_limit.soft_limit_requests = 100;
        domain.waf.rate_limit.hard_limit_requests = 300;
        config.domains.push(domain);
    }
    config
}

fn incident(domain: Option<&str>) -> OpenIncident {
    OpenIncident {
        domain: domain.map(str::to_owned),
        id: format!("{NOW}-1"),
    }
}

fn active_on(state: &UnderAttack, config: &DitchConfig, now: u64) -> Vec<String> {
    let mut domains: Vec<String> = state
        .status(config, now)
        .into_iter()
        .filter(|status| status.active.is_some())
        .map(|status| status.domain)
        .collect();
    domains.sort();
    domains
}

#[test]
fn a_manual_switch_turns_one_domain_or_all_on_until_it_runs_out() {
    let state = UnderAttack::in_memory();
    let config = config(false);

    state
        .set_manual(
            Scope::Shared,
            "A.example",
            Switch::On,
            Some(3600),
            None,
            NOW,
        )
        .expect("on");
    assert_eq!(active_on(&state, &config, NOW), ["a.example"]);
    assert!(active_on(&state, &config, NOW + 3600).is_empty());

    state
        .set_manual(
            Scope::Shared,
            ALL_DOMAINS,
            Switch::On,
            None,
            Some("admin".into()),
            NOW,
        )
        .expect("global");
    assert_eq!(
        active_on(&state, &config, NOW + 5000),
        ["a.example", "b.example"]
    );

    state
        .set_manual(Scope::Shared, "b.example", Switch::Off, None, None, NOW)
        .expect("off");
    assert_eq!(
        active_on(&state, &config, NOW),
        ["a.example"],
        "a domain's own entry wins"
    );

    state
        .set_manual(Scope::Shared, ALL_DOMAINS, Switch::Auto, None, None, NOW)
        .expect("auto");
    assert_eq!(active_on(&state, &config, NOW), ["a.example"]);
}

#[test]
fn auto_follows_incidents_with_a_minimum_and_a_hold_after_the_end() {
    let state = UnderAttack::in_memory();
    let config = config(true);
    let observe = |incidents: &[OpenIncident], now| {
        state
            .observe(Scope::Local, &config, incidents, now, |_| true)
            .expect("observe");
    };

    observe(&[incident(Some("a.example"))], NOW);
    assert_eq!(active_on(&state, &config, NOW), ["a.example"]);
    let (active, _) = state.resolve("a.example", NOW);
    assert_eq!(
        active.expect("on").incident.as_deref(),
        Some("1800000000-1")
    );

    observe(&[], NOW + 60);
    assert_eq!(
        state.entries(Scope::Local)[0].until,
        Some(NOW + 900),
        "the minimum outlasts the hold"
    );
    observe(&[], NOW + 899);
    assert_eq!(active_on(&state, &config, NOW + 899), ["a.example"]);
    observe(&[], NOW + 900);
    assert!(active_on(&state, &config, NOW + 900).is_empty());
    assert!(
        state.entries(Scope::Local).is_empty(),
        "expired entries are dropped"
    );

    observe(&[incident(Some("a.example"))], NOW + 1000);
    observe(&[], NOW + 2000);
    assert_eq!(state.entries(Scope::Local)[0].until, Some(NOW + 2600));
    observe(&[incident(Some("a.example"))], NOW + 2100);
    assert_eq!(
        state.entries(Scope::Local)[0].until,
        None,
        "a new incident reopens it"
    );
}

#[test]
fn an_l3_incident_switches_only_domains_that_ask_for_it() {
    let state = UnderAttack::in_memory();
    let mut config = config(true);
    config.domains[1].waf.under_attack = UnderAttackOverride {
        auto_on_l3: Some(true),
        ..UnderAttackOverride::default()
    };

    state
        .observe(Scope::Local, &config, &[incident(None)], NOW, |_| true)
        .expect("observe");

    assert_eq!(active_on(&state, &config, NOW), ["b.example"]);
}

#[test]
fn a_manual_off_holds_auto_back_for_its_duration() {
    let state = UnderAttack::in_memory();
    let config = config(true);
    state
        .set_manual(
            Scope::Shared,
            "a.example",
            Switch::Off,
            Some(600),
            None,
            NOW,
        )
        .expect("off");

    let observe = |now| {
        state
            .observe(
                Scope::Local,
                &config,
                &[incident(Some("a.example"))],
                now,
                |_| true,
            )
            .expect("observe");
    };
    observe(NOW + 10);
    assert!(active_on(&state, &config, NOW + 10).is_empty());
    let suppressed = state.status(&config, NOW + 10)[0].auto_suppressed;
    assert_eq!(
        suppressed,
        Some(AutoHold {
            until: Some(NOW + 600)
        })
    );

    observe(NOW + 601);
    assert_eq!(active_on(&state, &config, NOW + 601), ["a.example"]);
}

#[test]
fn auto_stays_off_for_domains_without_it_and_for_callers_that_skip_them() {
    let state = UnderAttack::in_memory();
    state
        .observe(
            Scope::Local,
            &config(false),
            &[incident(Some("a.example"))],
            NOW,
            |_| true,
        )
        .expect("observe");
    assert!(state.entries(Scope::Local).is_empty());

    state
        .observe(
            Scope::Shared,
            &config(true),
            &[incident(Some("a.example"))],
            NOW,
            |settings| settings.cluster_wide,
        )
        .expect("observe");
    assert!(state.entries(Scope::Shared).is_empty());
}

#[test]
fn the_derived_configuration_tightens_only_active_domains_and_is_reused() {
    let state = UnderAttack::in_memory();
    let mut base = config(false);
    base.under_attack.rate_limit_factor = Factor(0.5);
    base.under_attack.clearance_ttl_secs = 600;
    let base = Arc::new(base);

    assert!(Arc::ptr_eq(&state.derive(&base), &base), "nothing active");

    state
        .set_manual(Scope::Shared, "a.example", Switch::On, None, None, NOW)
        .expect("on");
    let transitions = state.refresh(&base, NOW);
    assert_eq!(transitions.len(), 1);
    assert!(transitions[0].on);
    assert!(state.node_active());

    let derived = state.derive(&base);
    let (a, b) = (&derived.domains[0], &derived.domains[1]);
    assert_eq!(a.waf.rate_limit.soft_limit_requests, 50);
    assert_eq!(a.waf.rate_limit.hard_limit_requests, 150);
    assert_eq!(
        a.challenge.pow_difficulty_zeros,
        base.domains[0].challenge.pow_difficulty_zeros + 1
    );
    assert_eq!(a.challenge.clearance_cookie_ttl_secs, 600);
    assert!(
        a.waf
            .active_under_attack
            .as_ref()
            .is_some_and(|active| active.manual)
    );
    assert_eq!(b, &base.domains[1]);
    assert!(
        Arc::ptr_eq(&state.derive(&base), &derived),
        "built once per change"
    );

    state
        .set_manual(Scope::Shared, "a.example", Switch::Auto, None, None, NOW)
        .expect("auto");
    let transitions = state.refresh(&base, NOW);
    assert!(!transitions[0].on);
    assert!(Arc::ptr_eq(&state.derive(&base), &base));
}

#[test]
fn both_files_survive_a_restart_and_a_broken_one_is_refused() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let shared = dir.path().join("under_attack.json");
    let local = dir.path().join("under_attack-local.json");
    let state = UnderAttack::load(shared.clone(), local.clone()).expect("load");
    state
        .set_manual(Scope::Shared, "a.example", Switch::On, None, None, NOW)
        .expect("on");
    state
        .observe(
            Scope::Local,
            &config(true),
            &[incident(Some("b.example"))],
            NOW,
            |_| true,
        )
        .expect("observe");

    let reloaded = UnderAttack::load(shared.clone(), local).expect("reload");
    assert_eq!(
        active_on(&reloaded, &config(true), NOW),
        ["a.example", "b.example"]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&shared)
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    std::fs::write(&shared, "{ not json").expect("corrupt");
    assert!(UnderAttack::load(shared, dir.path().join("x.json")).is_err());
    assert!(
        parse_entries(br#"{"entries":[{"domain":"*","mode":"on","source":"auto","since":1}]}"#)
            .is_err()
    );
}
