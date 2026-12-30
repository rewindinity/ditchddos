use super::*;
use crate::config::NotificationsConfig;
use crate::layout::DirectoryLayout;
use crate::notify::topk::Hitter;
use crate::tls::RenewalStatus;
use tempfile::TempDir;

fn notifier(tmp: &TempDir) -> Notifier {
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    Notifier::new(
        engine.clone(),
        ClusterManager::new(engine, layout),
        None,
        Channels::default(),
    )
}

fn incident(id: &str, domain: &str, rps: u64, ended_at: Option<u64>) -> Incident {
    Incident {
        id: id.to_string(),
        kind: IncidentKind::L7,
        domain: Some(domain.to_string()),
        layer: "rate limiting".to_string(),
        started_at: 1000,
        ended_at,
        updated_at: 1000,
        threshold: 200,
        trigger: Trigger::Requests,
        stopped_pct: 0,
        strained: false,
        networks: Vec::new(),
        current: Rates {
            rps,
            blocked_rps: rps / 2,
            ..Rates::default()
        },
        peak: Rates {
            rps,
            ..Rates::default()
        },
        totals: Totals {
            requests: rps * 10,
            blocked: rps * 5,
            ..Totals::default()
        },
        top: TopLists {
            ips: vec![Hitter {
                key: format!("203.0.113.{}", rps % 200),
                count: rps,
            }],
            rules: vec![Hitter {
                key: "rate-limit:hard".to_string(),
                count: rps,
            }],
            ..TopLists::default()
        },
        timeline: (995..1000)
            .map(|at| crate::notify::Second {
                at,
                blocked: rps,
                ..crate::notify::Second::default()
            })
            .collect(),
        clients: vec![crate::notify::ClientTally {
            ip: "203.0.113.9".to_string(),
            requests: rps,
            blocked: rps,
            state: Some(crate::notify::Mitigation::Blocked),
            ..crate::notify::ClientTally::default()
        }],
    }
}

#[tokio::test]
async fn a_report_adds_up_every_node_and_is_written_when_the_attack_ends() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ReportStore::load(tmp.path().join("reports"));
    let notifier = notifier(&tmp).with_reports(store.clone());
    let config = config();
    notifier.observe(
        &config,
        &[
            report("edge-1", vec![incident("1", "a.example", 300, None)]),
            report("edge-2", vec![incident("7", "a.example", 500, None)]),
        ],
        &[],
        1010,
    );
    let id = store.list().first().map(|summary| summary.id.clone());
    let open_id = notifier.inner.book.lock().expect("book").open[0]
        .report_id
        .clone();
    let live = notifier.live_report(&open_id).expect("live report");
    assert_eq!(live.timeline.len(), 5);
    assert_eq!(live.timeline[0].blocked, 800);
    assert_eq!(live.clients.len(), 1);
    assert_eq!(live.clients[0].requests, 800);

    notifier.observe(
        &config,
        &[
            report("edge-1", vec![incident("1", "a.example", 300, Some(1100))]),
            report("edge-2", vec![incident("7", "a.example", 500, Some(1120))]),
        ],
        &[],
        1125,
    );
    for _ in 0..100 {
        if store
            .list()
            .iter()
            .any(|summary| summary.ended_at.is_some())
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let summary = store.list().into_iter().next().expect("written");
    assert!(id.is_none() || id.as_deref() == Some(summary.id.as_str()));
    let saved = store.get(&summary.id).expect("saved");
    assert_eq!(saved.incident.ended_at, Some(1120));
    assert_eq!(
        saved
            .timeline
            .iter()
            .map(|second| second.blocked)
            .sum::<u64>(),
        4000
    );
}

fn report(node: &str, incidents: Vec<Incident>) -> (String, Result<NodeReport, String>) {
    (
        node.to_string(),
        Ok(NodeReport {
            defense: None,
            ha: None,
            node_id: node.to_string(),
            incidents,
            xdp_active: false,
            xdp_enforced: None,
            xdp_uncovered: Vec::new(),
            telemetry_failing: false,
            certificates: Vec::new(),
            custom_certificates: Vec::new(),
            feeds: Vec::new(),
            under_attack: Vec::new(),
            domain_counters: Vec::new(),
        }),
    )
}

fn config() -> DitchConfig {
    DitchConfig {
        notifications: NotificationsConfig::default(),
        ..DitchConfig::default()
    }
}

#[tokio::test]
async fn an_attack_seen_by_two_nodes_is_one_incident() {
    let tmp = TempDir::new().expect("tempdir");
    let notifier = notifier(&tmp);
    let config = config();

    notifier.observe(
        &config,
        &[
            report("edge-1", vec![incident("1", "a.example", 300, None)]),
            report("edge-2", vec![incident("7", "a.example", 500, None)]),
        ],
        &[],
        1010,
    );

    let incidents = notifier.incidents();
    assert_eq!(incidents.len(), 1);
    let merged = &incidents[0];
    assert_eq!(merged.nodes, ["edge-1", "edge-2"]);
    assert_eq!(merged.current.rps, 800);
    assert_eq!(merged.peak.rps, 800);
    assert_eq!(merged.totals.requests, 8000);
    assert_eq!(merged.layer, "rate limiting");
    assert_eq!(merged.top.rules[0].count, 800);

    notifier.observe(
        &config,
        &[
            report("edge-1", vec![incident("1", "a.example", 300, Some(1100))]),
            report("edge-2", vec![incident("7", "a.example", 500, None)]),
        ],
        &[],
        1105,
    );
    assert_eq!(notifier.incidents()[0].ended_at, None);

    notifier.observe(
        &config,
        &[
            report("edge-1", vec![incident("1", "a.example", 300, Some(1100))]),
            report("edge-2", vec![incident("7", "a.example", 500, Some(1120))]),
        ],
        &[],
        1125,
    );
    let ended = notifier.incidents();
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].ended_at, Some(1120));
    assert_eq!(ended[0].current, Rates::default());
}

#[tokio::test]
async fn a_node_that_stops_reporting_cannot_hold_an_incident_open() {
    let tmp = TempDir::new().expect("tempdir");
    let notifier = notifier(&tmp);
    let mut config = config();
    config.notifications.attack_detection.end_after_secs = 30;

    notifier.observe(
        &config,
        &[report(
            "edge-1",
            vec![incident("1", "a.example", 300, None)],
        )],
        &[],
        1000,
    );
    let unreachable = [("edge-1".to_string(), Err("timed out".to_string()))];
    notifier.observe(&config, &unreachable, &[], 1050);
    assert_eq!(notifier.incidents()[0].ended_at, None);
    notifier.observe(&config, &unreachable, &[], 1061);

    assert_eq!(notifier.incidents()[0].ended_at, Some(1000));
}

#[tokio::test]
async fn incidents_that_ended_before_the_panel_saw_them_are_not_announced() {
    let tmp = TempDir::new().expect("tempdir");
    let notifier = notifier(&tmp);

    notifier.observe(
        &config(),
        &[report(
            "edge-1",
            vec![incident("1", "a.example", 300, Some(990))],
        )],
        &[],
        1000,
    );

    assert!(notifier.incidents().is_empty());
}

#[tokio::test]
async fn node_alerts_fire_once_per_outage_and_once_on_recovery() {
    let tmp = TempDir::new().expect("tempdir");
    let notifier = notifier(&tmp);
    let config = config();
    let mut book = Book::default();
    let down = [("https://edge".to_string(), Err("refused".to_string()))];

    let fired: Vec<usize> = (0..5)
        .map(|poll| book.node_alerts(&config, &down, &[], 1000 + poll).len())
        .collect();
    assert_eq!(fired, [0, 0, 1, 0, 0]);

    let up = [report("https://edge", Vec::new())];
    assert_eq!(book.node_alerts(&config, &up, &[], 1010).len(), 1);
    assert!(book.node_alerts(&config, &up, &[], 1015).is_empty());
    drop(notifier);
}

#[tokio::test]
async fn a_switch_announced_before_a_restart_is_not_announced_again() {
    use crate::notify::UnderAttackReport;
    let tmp = TempDir::new().expect("tempdir");
    let path = tmp.path().join("under-attack-announced.json");
    let seen = AttackSeen {
        nodes: BTreeSet::from(["a".to_string()]),
        source: Source::Auto,
        incident: Some("1-1".to_string()),
    };
    std::fs::write(
        &path,
        serde_json::to_vec(&BTreeMap::from([("shop.example".to_string(), seen)])).expect("json"),
    )
    .expect("write");

    let notifier = notifier(&tmp).with_announced_file(path);
    let mut reported = report("a", Vec::new());
    if let Ok(report) = &mut reported.1 {
        report.under_attack = vec![UnderAttackReport {
            domain: "shop.example".to_string(),
            source: Source::Auto,
            since: 1,
            incident: Some("1-1".to_string()),
        }];
    }
    let mut book = notifier.inner.book.lock().expect("book");
    assert!(book.under_attack_alerts(&[reported], 10).is_empty());
    let off = book.under_attack_alerts(&[report("a", Vec::new())], 20);
    assert_eq!(off.len(), 1);
    assert_eq!(off[0].event, NotificationEvent::UnderAttackOff);
}

#[test]
fn an_incident_first_seen_without_requests_is_not_announced_yet() {
    let config = config();
    let mut book = Book::default();
    let quiet = report("edge-1", vec![incident("1", "a.example", 0, None)]);
    let channels = Channels::default();
    book.track_incidents(&config, std::slice::from_ref(&quiet), 1000, &channels);
    assert!(book.open.is_empty());
    let busy = report("edge-1", vec![incident("1", "a.example", 300, None)]);
    book.track_incidents(&config, &[busy], 1005, &channels);
    assert_eq!(book.open.len(), 1);
}

#[test]
fn under_attack_is_announced_once_for_the_cluster() {
    use crate::notify::UnderAttackReport;
    let mut book = Book::default();
    let attacked = |node: &str, domains: &[&str]| {
        let mut reported = report(node, Vec::new());
        if let Ok(report) = &mut reported.1 {
            report.under_attack = domains
                .iter()
                .map(|domain| UnderAttackReport {
                    domain: (*domain).to_string(),
                    source: Source::Auto,
                    since: 1,
                    incident: Some("1-1".to_string()),
                })
                .collect();
        }
        reported
    };
    let events = |outgoing: Vec<Outgoing>| -> Vec<(NotificationEvent, Option<String>)> {
        outgoing
            .into_iter()
            .map(|out| (out.event, out.domain))
            .collect()
    };
    let on = (
        NotificationEvent::UnderAttackOn,
        Some("shop.example".to_string()),
    );
    let off = (
        NotificationEvent::UnderAttackOff,
        Some("shop.example".to_string()),
    );

    let both = [
        attacked("a", &["shop.example"]),
        attacked("b", &["shop.example"]),
    ];
    assert_eq!(events(book.under_attack_alerts(&both, 10)), [on]);
    assert!(book.under_attack_alerts(&both, 15).is_empty());

    let one = [attacked("a", &[]), attacked("b", &["shop.example"])];
    assert!(book.under_attack_alerts(&one, 20).is_empty());
    let silent = [
        attacked("a", &[]),
        ("b".to_string(), Err("down".to_string())),
    ];
    assert!(
        book.under_attack_alerts(&silent, 25).is_empty(),
        "an unreachable node keeps its last word"
    );
    let none = [attacked("a", &[]), attacked("b", &[])];
    assert_eq!(events(book.under_attack_alerts(&none, 30)), [off]);

    let history: Vec<(bool, u64)> = book
        .under_attack_history
        .iter()
        .map(|event| (event.on, event.at))
        .collect();
    assert_eq!(history, [(true, 10), (false, 30)]);
}

#[test]
fn xdp_and_telemetry_alerts_need_two_failing_polls() {
    let mut book = Book::default();
    let config = config();
    let mut failing = report("edge-1", Vec::new());
    if let Ok(report) = &mut failing.1 {
        report.xdp_active = true;
        report.xdp_enforced = Some(false);
        report.telemetry_failing = true;
    }

    assert!(
        book.node_alerts(&config, &[failing.clone()], &[], 1)
            .is_empty()
    );
    let fired = book.node_alerts(&config, &[failing.clone()], &[], 2);
    let events: Vec<_> = fired.iter().map(|out| out.event).collect();
    assert_eq!(
        events,
        [
            NotificationEvent::XdpNotEnforced,
            NotificationEvent::TelemetryDown
        ]
    );
    assert!(book.node_alerts(&config, &[failing], &[], 3).is_empty());
}

#[test]
fn xdp_on_some_interfaces_is_working_whatever_release_reports_it() {
    let mut book = Book::default();
    let config = config();
    let mut partial = report("edge-1", Vec::new());
    if let Ok(report) = &mut partial.1 {
        report.xdp_active = true;
        report.xdp_enforced = Some(false);
        report.xdp_uncovered = vec!["wg0".to_string()];
    }

    for now in 1..=4 {
        assert!(
            book.node_alerts(&config, &[partial.clone()], &[], now)
                .is_empty()
        );
    }
}

#[test]
fn a_high_blocked_share_is_told_once_until_it_falls() {
    let mut book = Book::default();
    let share = |blocked| {
        crate::notify::BlockedShare::new(crate::config::BlockedShareConfig::default(), blocked, 200)
    };

    assert!(book.blocked_share_alert(&share(100)).is_none());
    let fired = book.blocked_share_alert(&share(130)).expect("alert");
    let message = (fired.message)(crate::i18n::source());
    assert_eq!(message.title, "65% of requests are being blocked");
    assert!(
        message
            .description
            .starts_with("130 of 200 requests in the last 24 hours."),
        "{}",
        message.description
    );
    assert!(book.blocked_share_alert(&share(180)).is_none());
    assert!(book.blocked_share_alert(&share(98)).is_none(), "hovering");
    let over = book.blocked_share_alert(&share(60)).expect("resolved");
    assert_eq!(
        (over.message)(crate::i18n::source()).color,
        crate::notify::discord::COLOR_RESOLVED
    );
    assert!(book.blocked_share_alert(&share(60)).is_none());
}

#[test]
fn a_long_out_of_sync_worker_is_reported() {
    let mut book = Book::default();
    let config = config();
    let reports = [report("https://edge", Vec::new())];
    let status = NodeStatus {
        url: "https://edge".to_string(),
        reachable: true,
        refused: vec!["config: refused".to_string()],
        version: Some(env!("CARGO_PKG_VERSION").to_string()),
        node_id: Some("edge".to_string()),
        in_sync: false,
        xdp_active: Some(false),
        last_attempt_unix_secs: 1000,
        last_success_unix_secs: Some(1000),
        error: Some("config: refused".to_string()),
        warnings: Vec::new(),
        scopes: Vec::new(),
        tls_expires_unix: None,
        fetches_feeds: false,
        synced_domains: None,
    };

    assert!(
        book.node_alerts(&config, &reports, std::slice::from_ref(&status), 1100)
            .is_empty()
    );
    let fired = book.node_alerts(&config, &reports, std::slice::from_ref(&status), 1300);
    assert_eq!(fired.len(), 1);
    assert!(
        (fired[0].message)(crate::i18n::source())
            .title
            .contains("out of sync")
    );

    let synced = NodeStatus {
        in_sync: true,
        ..status
    };
    assert_eq!(
        book.node_alerts(&config, &reports, &[synced], 1305).len(),
        1
    );
}

#[test]
fn feed_alerts_fire_on_edges_only() {
    use crate::feeds::{FeedHealth, HeldResult};
    let mut book = Book::default();
    let with = |failing: bool, held: Option<u64>| {
        let mut entry = report("panel", Vec::new());
        if let Ok(report) = &mut entry.1 {
            report.feeds = vec![FeedHealth {
                name: "hetrixtools".into(),
                failing,
                consecutive_failures: if failing { 3 } else { 0 },
                last_error: failing.then(|| "the server answered 503".into()),
                last_success: None,
                held: held.map(|at| HeldResult {
                    at,
                    entries: 20,
                    previous_entries: 103,
                    ..HeldResult::default()
                }),
            }];
        }
        entry
    };
    let events = |out: Vec<Outgoing>| -> Vec<(NotificationEvent, String)> {
        out.into_iter()
            .map(|out| (out.event, (out.message)(crate::i18n::source()).title))
            .collect()
    };

    assert!(book.feed_alerts(&[with(false, None)]).is_empty());
    let failed = events(book.feed_alerts(&[with(true, None)]));
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].0, NotificationEvent::FeedUpdateFailed);
    assert!(failed[0].1.contains("not updating"));
    assert!(book.feed_alerts(&[with(true, None)]).is_empty());
    let unreachable = ("panel".to_string(), Err("down".to_string()));
    assert!(book.feed_alerts(&[unreachable]).is_empty());
    let back = events(book.feed_alerts(&[with(false, None)]));
    assert!(back[0].1.contains("again"));

    let held = events(book.feed_alerts(&[with(false, Some(100))]));
    assert_eq!(
        held,
        [(
            NotificationEvent::FeedHeld,
            "Feed update held: hetrixtools".to_string()
        )]
    );
    assert!(book.feed_alerts(&[with(false, Some(100))]).is_empty());
    assert_eq!(book.feed_alerts(&[with(false, Some(200))]).len(), 1);
}

#[test]
fn certificate_alerts_group_nodes_and_do_not_repeat() {
    let mut book = Book::default();
    let status = |expires_at, error: Option<&str>| RenewalStatus {
        domain: "a.example".to_string(),
        auto_renew: true,
        renew_before_days: 7,
        expires_at: Some(expires_at),
        last_attempt: Some(900),
        last_error: error.map(str::to_owned),
        next_attempt: None,
        consecutive_failures: 1,
        suggested_window: None,
    };
    let with = |node: &str, cert| {
        let mut entry = report(node, Vec::new());
        if let Ok(report) = &mut entry.1 {
            report.certificates = vec![cert];
        }
        entry
    };
    let reports = [
        with("edge-1", status(1000 + 86_400, Some("rateLimited"))),
        with("edge-2", status(1000 + 86_400, Some("rateLimited"))),
    ];

    let fired = book.certificate_alerts(&reports, 1000);
    let events: Vec<_> = fired.iter().map(|out| out.event).collect();
    assert_eq!(
        events,
        [
            NotificationEvent::CertRenewalFailed,
            NotificationEvent::CertExpiring
        ]
    );
    assert_eq!(
        (fired[0].message)(crate::i18n::source()).fields[0].1,
        "edge\\-1, edge\\-2"
    );
    assert!(book.certificate_alerts(&reports, 1060).is_empty());

    let healthy = [with("edge-1", status(1000 + 60 * 86_400, None))];
    assert!(book.certificate_alerts(&healthy, 1100).is_empty());

    let mut custom = report("edge-1", Vec::new());
    if let Ok(report) = &mut custom.1 {
        report.custom_certificates = vec![super::super::CertificateExpiry {
            domain: "own.example".to_string(),
            expires_at: 900,
        }];
    }
    let fired = book.certificate_alerts(&[custom], 1100);
    assert_eq!(fired.len(), 1);
    assert!(
        (fired[0].message)(crate::i18n::source())
            .title
            .starts_with("Certificate expired for own")
    );
}

#[test]
fn alerts_are_written_in_each_language() {
    let view = ClusterIncident::empty_for_tests(1000, Some(1600));
    let polish = crate::i18n::locale("pl");

    let summary = view.summary_message(polish);
    assert_eq!(summary.title, "Podsumowanie: Atak na a\\.example");
    assert!(
        summary
            .description
            .contains("wykryty przez: **rate limiting**")
    );
    assert_eq!(summary.fields[0].0, "Węzły");

    let english = view.summary_message(crate::i18n::source());
    assert_eq!(english.title, "Summary: Attack on a\\.example");
    assert!(english.description.contains("caught by **rate limiting**"));
}

#[test]
fn a_start_notice_names_the_measure_that_crossed_its_threshold() {
    let english = crate::i18n::source();
    let field = |message: &Message, name: &str| {
        message
            .fields
            .iter()
            .find(|(field, _, _)| field == name)
            .map(|(_, value, _)| value.clone())
    };

    let mut passing = ClusterIncident::empty_for_tests(1000, None);
    passing.kind = IncidentKind::L3;
    passing.domain = None;
    passing.trigger = Trigger::Passed;
    passing.threshold = 12_000;
    passing.current = Rates {
        passed_pps: 90_000,
        ..Rates::default()
    };
    let message = passing.start_message(english);
    assert_eq!(message.title, "L3 flood passing XDP");
    assert_eq!(
        field(&message, "packets passed/s").as_deref(),
        Some("90\u{202F}000")
    );
    assert_eq!(
        field(&message, "Threshold").as_deref(),
        Some("12\u{202F}000")
    );

    let mut stopped = ClusterIncident::empty_for_tests(1000, None);
    stopped.trigger = Trigger::Stopped;
    stopped.stopped_pct = 50;
    stopped.current = Rates {
        rps: 41,
        challenged_rps: 40,
        ..Rates::default()
    };
    let message = stopped.start_message(english);
    assert_eq!(
        field(&message, "Stopped share").as_deref(),
        Some("97\u{202F}%")
    );
    assert_eq!(field(&message, "Threshold").as_deref(), Some("50\u{202F}%"));
}

#[test]
fn summaries_list_the_heavy_hitters_escaped() {
    let mut view = ClusterIncident {
        id: 1,
        kind: IncidentKind::L7,
        domain: Some("a.example".to_string()),
        nodes: vec!["edge-1".to_string()],
        layer: "path rules".to_string(),
        started_at: 1000,
        ended_at: Some(1754),
        threshold: 200,
        trigger: Trigger::Requests,
        stopped_pct: 0,
        strained: false,
        networks: Vec::new(),
        current: Rates::default(),
        peak: Rates {
            rps: 12_345,
            ..Rates::default()
        },
        totals: Totals::default(),
        top: TopLists::default(),
    };
    view.top.paths = vec![Hitter {
        key: "/@everyone/**x**".to_string(),
        count: 1_234_567,
    }];

    let summary = view.summary_message(crate::i18n::source());
    let paths = summary
        .fields
        .iter()
        .find(|(name, _, _)| name == "Top paths")
        .expect("paths");
    assert_eq!(
        paths.1,
        "/\\@everyone/\\*\\*x\\*\\* — 1\u{202F}234\u{202F}567\n"
    );
    assert!(summary.description.contains("12 min 34 s"));
    assert!(
        summary
            .fields
            .iter()
            .any(|(name, value, _)| name == "Peak requests/s" && value == "12\u{202F}345")
    );
}
