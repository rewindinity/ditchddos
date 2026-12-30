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
            access: Default::default(),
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
            redirects: Vec::new(),
            waiting_room: Default::default(),
            grpc: Default::default(),
            rule_tests: Vec::new(),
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

fn oracle_resolve(
    shared: &[Entry],
    local: &[Entry],
    domain: &str,
    now: u64,
) -> (Option<Activation>, Option<AutoHold>) {
    let name = domain.to_ascii_lowercase();
    let live = || {
        local
            .iter()
            .chain(shared.iter())
            .filter(|entry| entry.is_live(now))
    };
    let manual = live()
        .find(|entry| entry.source == Source::Manual && entry.domain == name)
        .or_else(|| {
            live().find(|entry| entry.source == Source::Manual && entry.domain == ALL_DOMAINS)
        });
    let activation = |entry: &Entry| Activation {
        source: entry.source,
        since: entry.since,
        until: entry.until,
        incident: entry.incident.clone(),
        all_domains: entry.domain == ALL_DOMAINS,
    };
    match manual {
        Some(entry) if entry.mode == Mode::On => (Some(activation(entry)), None),
        Some(entry) => (None, Some(AutoHold { until: entry.until })),
        None => (
            live()
                .filter(|entry| entry.source == Source::Auto && entry.domain == name)
                .min_by_key(|entry| entry.since)
                .map(activation),
            None,
        ),
    }
}

#[test]
fn resolve_status_and_refresh_agree_with_a_per_domain_search_of_both_files() {
    let mut config = config(true);
    config.domains[1].domain = "B.Example".to_string();
    config.domains.push(DomainConfig {
        domain: "c.example".to_string(),
        ..config.domains[0].clone()
    });
    let names = [
        "a.example",
        "b.example",
        "B.Example",
        "*",
        "c.example",
        "z.example",
    ];
    let mut pool = Vec::new();
    for (index, domain) in names.iter().enumerate() {
        for source in [Source::Manual, Source::Auto] {
            if *domain == ALL_DOMAINS && source == Source::Auto {
                continue;
            }
            for mode in [Mode::On, Mode::Off] {
                for until in [None, Some(NOW), Some(NOW + 10)] {
                    pool.push(Entry {
                        domain: (*domain).to_string(),
                        mode,
                        source,
                        since: NOW - 100 + (index as u64 % 3) * 10,
                        until,
                        incident: Some(format!("{domain}-{}", pool.len())),
                        by: None,
                    });
                }
            }
        }
    }

    let state = UnderAttack::in_memory();
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut expected_active = HashMap::new();
    for round in 0..400 {
        let mut shared = Vec::new();
        let mut local = Vec::new();
        for _ in 0..(next() % 8) {
            let entry = pool[(next() % pool.len() as u64) as usize].clone();
            if next() % 2 == 0 {
                shared.push(entry);
            } else {
                local.push(entry);
            }
        }
        *state.inner.shared.entries.lock().expect("lock") = shared.clone();
        *state.inner.local.entries.lock().expect("lock") = local.clone();
        let now = NOW + (round % 3) * 5;

        for name in names.iter().chain(["A.EXAMPLE", "C.Example"].iter()) {
            assert_eq!(
                state.resolve(name, now),
                oracle_resolve(&shared, &local, name, now),
                "{name} in round {round}: shared {shared:?}, local {local:?}"
            );
        }

        let status = state.status(&config, now);
        assert_eq!(status.len(), config.domains.len());
        for (status, domain) in status.iter().zip(&config.domains) {
            let (active, auto_suppressed) = oracle_resolve(&shared, &local, &domain.domain, now);
            assert_eq!(
                status,
                &DomainStatus {
                    domain: domain.domain.clone(),
                    active,
                    auto_suppressed,
                    auto: settings_for(&config, domain).auto,
                },
                "round {round}"
            );
        }

        let previous = std::mem::take(&mut expected_active);
        for domain in &config.domains {
            if let (Some(activation), _) = oracle_resolve(&shared, &local, &domain.domain, now) {
                expected_active.insert(domain.domain.clone(), activation);
            }
        }
        let mut expected_transitions: Vec<_> = expected_active
            .iter()
            .filter(|(domain, _)| !previous.contains_key(*domain))
            .map(|(domain, activation)| (domain.clone(), true, activation.source.as_str()))
            .chain(
                previous
                    .iter()
                    .filter(|(domain, _)| !expected_active.contains_key(*domain))
                    .map(|(domain, activation)| {
                        (domain.clone(), false, activation.source.as_str())
                    }),
            )
            .collect();
        let mut transitions: Vec<_> = state
            .refresh(&config, now)
            .into_iter()
            .map(|transition| (transition.domain, transition.on, transition.source.as_str()))
            .collect();
        expected_transitions.sort();
        transitions.sort();
        assert_eq!(transitions, expected_transitions, "round {round}");
        assert_eq!(*state.active(), expected_active, "round {round}");
    }
}

fn oracle_observe(
    shared: &[Entry],
    local: &[Entry],
    mut entries: Vec<Entry>,
    config: &DitchConfig,
    incidents: &[OpenIncident],
    now: u64,
    wants: impl Fn(&UnderAttackConfig) -> bool,
) -> Vec<Entry> {
    let l3 = incidents.iter().find(|incident| incident.domain.is_none());
    let suppressed: Vec<Entry> = shared
        .iter()
        .chain(local)
        .filter(|entry| entry.source == Source::Manual && entry.is_live(now))
        .cloned()
        .collect();
    for domain in &config.domains {
        let settings = settings_for(config, domain);
        if !settings.auto || !wants(&settings) {
            continue;
        }
        let name = domain.domain.to_ascii_lowercase();
        let trigger = incidents
            .iter()
            .find(|incident| incident.domain.as_deref() == Some(domain.domain.as_str()))
            .or(l3.filter(|_| settings.auto_on_l3));
        let existing = entries
            .iter_mut()
            .find(|entry| entry.domain == name && entry.source == Source::Auto);
        match (trigger, existing) {
            (Some(incident), Some(entry)) => {
                entry.until = None;
                entry.incident = Some(incident.id.clone());
            }
            (Some(incident), None) => {
                let held_back = suppressed
                    .iter()
                    .any(|entry| entry.domain == name || entry.domain == ALL_DOMAINS);
                if !held_back {
                    entries.push(Entry {
                        domain: name,
                        mode: Mode::On,
                        source: Source::Auto,
                        since: now,
                        until: None,
                        incident: Some(incident.id.clone()),
                        by: None,
                    });
                }
            }
            (None, Some(entry)) if entry.until.is_none() => {
                entry.until = Some(
                    entry
                        .since
                        .saturating_add(settings.min_active_secs)
                        .max(now.saturating_add(settings.auto_off_after_secs)),
                );
            }
            (None, _) => {}
        }
    }
    let configured: Vec<String> = config
        .domains
        .iter()
        .map(|domain| domain.domain.to_ascii_lowercase())
        .collect();
    entries.retain(|entry| entry.source != Source::Auto || configured.contains(&entry.domain));
    entries.retain(|entry| entry.is_live(now));
    entries
}

#[test]
fn observe_agrees_with_a_per_domain_search_of_incidents_and_manual_entries() {
    let names = [
        "a.example",
        "A.Example",
        "b.example",
        "c.example",
        "z.example",
    ];
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let template = config(true).domains[0].clone();
    for round in 0..600 {
        let mut config = config(true);
        config.under_attack.auto = next() % 4 != 0;
        config.domains.clear();
        for _ in 0..(1 + next() % 4) {
            let mut domain = template.clone();
            domain.domain = names[(next() % names.len() as u64) as usize].to_string();
            domain.waf.under_attack = UnderAttackOverride {
                auto: [None, Some(true), Some(false)][(next() % 3) as usize],
                auto_on_l3: [None, Some(true)][(next() % 2) as usize],
                cluster_wide: [None, Some(true)][(next() % 2) as usize],
                min_active_secs: [None, Some(30)][(next() % 2) as usize],
                ..UnderAttackOverride::default()
            };
            config.domains.push(domain);
        }
        let incidents: Vec<OpenIncident> = (0..next() % 4)
            .map(|index| OpenIncident {
                domain: [
                    None,
                    Some("a.example"),
                    Some("A.Example"),
                    Some("b.example"),
                ][(next() % 4) as usize]
                    .map(str::to_owned),
                id: format!("incident-{index}"),
            })
            .collect();
        let (shared_count, local_count) = (next() % 3, next() % 4);
        let mut entry = |source| {
            let domain = ["a.example", "b.example", "c.example", "*"][(next() % 4) as usize];
            Entry {
                domain: domain.to_string(),
                mode: if next() % 2 == 0 { Mode::On } else { Mode::Off },
                source: if domain == ALL_DOMAINS {
                    Source::Manual
                } else {
                    source
                },
                since: NOW - 50 + next() % 40,
                until: [None, Some(NOW), Some(NOW + 100)][(next() % 3) as usize],
                incident: None,
                by: None,
            }
        };
        let shared: Vec<Entry> = (0..shared_count).map(|_| entry(Source::Manual)).collect();
        let local: Vec<Entry> = (0..local_count)
            .map(|index| entry([Source::Manual, Source::Auto][index as usize % 2]))
            .collect();
        let cluster = next() % 2 == 0;
        let scope = if cluster { Scope::Shared } else { Scope::Local };
        let wants = |settings: &UnderAttackConfig| !cluster || settings.cluster_wide;

        let state = UnderAttack::in_memory();
        *state.inner.shared.entries.lock().expect("lock") = shared.clone();
        *state.inner.local.entries.lock().expect("lock") = local.clone();
        let now = NOW + next() % 3;
        let before = if cluster { &shared } else { &local };
        let expected = oracle_observe(
            &shared,
            &local,
            before.clone(),
            &config,
            &incidents,
            now,
            wants,
        );
        state
            .observe(scope, &config, &incidents, now, wants)
            .expect("observe");
        assert_eq!(
            state.entries(scope),
            expected,
            "round {round}: incidents {incidents:?}, shared {shared:?}, local {local:?}"
        );
    }
}

#[test]
fn an_edit_writes_the_pretty_file_only_on_a_change_and_a_refused_one_keeps_everything() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let path = dir.path().join("under_attack.json");
    let store = Store::load(path.clone()).expect("load");
    let entry = |domain: &str, until| Entry {
        domain: domain.to_string(),
        mode: Mode::On,
        source: Source::Manual,
        since: NOW,
        until,
        incident: None,
        by: Some("admin".to_string()),
    };
    let pretty = |entries: Vec<Entry>| {
        let mut bytes = serde_json::to_vec_pretty(&StateFile { entries }).expect("json");
        bytes.push(b'\n');
        bytes
    };

    store
        .edit(NOW, |entries| {
            entries.push(entry("a.example", None));
            entries.push(entry("b.example", Some(NOW + 10)));
            Ok(())
        })
        .expect("edit");
    let written = vec![entry("a.example", None), entry("b.example", Some(NOW + 10))];
    assert_eq!(std::fs::read(&path).expect("read"), pretty(written.clone()));

    let compact = serde_json::to_vec(&StateFile {
        entries: written.clone(),
    })
    .expect("json");
    std::fs::write(&path, &compact).expect("write");
    assert_eq!(store.edit(NOW + 5, |_| Ok(7)).expect("no change"), 7);
    assert_eq!(
        std::fs::read(&path).expect("read"),
        compact,
        "nothing changed, nothing written"
    );

    let refused = store.edit(NOW, |entries| {
        entries.push(Entry {
            source: Source::Auto,
            ..entry(ALL_DOMAINS, None)
        });
        Ok(())
    });
    assert!(matches!(refused, Err(UnderAttackError::Refused(_))));
    let too_long = store.edit(NOW, |entries| {
        entries[0].incident = Some("x".repeat(MAX_NOTE_CHARS + 1));
        Ok(())
    });
    assert!(matches!(too_long, Err(UnderAttackError::Refused(_))));
    assert_eq!(store.snapshot(), written);
    assert_eq!(std::fs::read(&path).expect("read"), compact);

    store.edit(NOW + 10, |_| Ok(())).expect("expire");
    assert_eq!(store.snapshot(), [entry("a.example", None)]);
    assert_eq!(
        std::fs::read(&path).expect("read"),
        pretty(vec![entry("a.example", None)])
    );
}

#[test]
fn escalation_goes_from_lower_limits_through_challenges_to_quicker_bans() {
    let state = UnderAttack::in_memory();
    let config = Arc::new(config(true));
    let limits = |state: &UnderAttack| {
        let derived = state.derive(&config);
        let rate = &derived.domains[0].waf.rate_limit;
        (rate.soft_limit_requests, rate.hard_limit_requests)
    };
    let step = |step: Step| Posture {
        enforcing: true,
        node: step,
        domains: HashMap::from([("a.example".to_string(), step)]),
    };
    assert_eq!(limits(&state), (100, 300));
    assert!(
        state.allows_auto(Some("a.example")),
        "as before there were steps"
    );
    assert!(!state.bans_sooner());

    let factor = config.under_attack.rate_limit_factor;
    state.set_posture(step(Step::Limit));
    assert_eq!(limits(&state), (factor.scale(100), factor.scale(300)));
    assert!(!state.allows_auto(Some("a.example")));
    assert!(!state.allows_auto(Some("b.example")));
    assert!(state.tightens_limits() && !state.proves_connections());
    let other = state.derive(&config);
    assert_eq!(other.domains[1].waf.rate_limit.soft_limit_requests, 100);

    state.set_posture(step(Step::Challenge));
    assert!(state.allows_auto(Some("a.example")) && state.proves_connections());
    state.set_posture(step(Step::Ban));
    let (soft, hard) = limits(&state);
    assert_eq!(
        soft,
        factor.scale(100),
        "a visitor within the limits sees no change"
    );
    assert_eq!(hard, factor.scale(factor.scale(300)).max(soft));
    assert!(state.bans_sooner());

    state.set_posture(Posture::default());
    assert_eq!(limits(&state), (100, 300));
}
