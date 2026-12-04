//! Request events: which sinks take them and what they carry. The exporter is process-wide, so
//! this file holds one test.

use ditchddos_l7::config::{ConfigEngine, DitchConfig};
use ditchddos_l7::export::{ExportService, RequestRecord, counters, wants_requests};
use ditchddos_l7::layout::DirectoryLayout;
use http::Request;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tempfile::TempDir;

struct Case {
    method: &'static str,
    host: Option<String>,
    uri: String,
    domain: Option<&'static str>,
    status: u16,
    action: &'static str,
    rule: Option<&'static str>,
}

fn cases() -> Vec<Case> {
    let long_host = format!("{}.example", "h".repeat(300));
    let long_path = format!("/{}?token=secret", "p".repeat(1_100));
    let mut cases = vec![
        Case {
            method: "GET",
            host: Some("shop.example".into()),
            uri: "/index.html?q=1".into(),
            domain: Some("shop.example"),
            status: 200,
            action: "pass",
            rule: None,
        },
        Case {
            method: "POST",
            host: Some("Shop.Example".into()),
            uri: "/login".into(),
            domain: Some("shop.example"),
            status: 403,
            action: "drop",
            rule: Some("waf.inject"),
        },
        Case {
            method: "HEAD",
            host: None,
            uri: "http://other.example/a%20b".into(),
            domain: Some("other.example"),
            status: 200,
            action: "bypass",
            rule: Some("trust"),
        },
        Case {
            method: "PURGE",
            host: Some(long_host),
            uri: long_path,
            domain: None,
            status: 503,
            action: "challenge",
            rule: None,
        },
        Case {
            method: "GET",
            host: None,
            uri: "/".into(),
            domain: None,
            status: 429,
            action: "rate_limit",
            rule: Some("limit.burst"),
        },
    ];
    for index in 0..10 {
        cases.push(Case {
            method: "GET",
            host: Some("shop.example".into()),
            uri: format!("/n/{index}"),
            domain: Some("shop.example"),
            status: if index % 2 == 0 { 200 } else { 403 },
            action: if index % 2 == 0 { "pass" } else { "drop" },
            rule: (index % 2 == 1).then_some("waf.path"),
        });
    }
    cases
}

/// What a sink with these settings must receive for `case`, the `sample`-th request event.
fn expected(case: &Case, client: IpAddr, sample: u64) -> Vec<(&'static str, Value)> {
    let stopped = !matches!(case.action, "pass" | "bypass");
    let path: String = case
        .uri
        .parse::<http::Uri>()
        .expect("uri")
        .path()
        .chars()
        .take(1_024)
        .collect();
    let host: String = case
        .host
        .clone()
        .or_else(|| {
            case.uri
                .parse::<http::Uri>()
                .ok()
                .and_then(|uri| uri.host().map(str::to_owned))
        })
        .unwrap_or_default()
        .chars()
        .take(255)
        .collect();
    let mut fields = json!({
        "client": client.to_string(),
        "method": case.method,
        "host": host,
        "path": path,
        "status": case.status,
        "action": case.action,
        "duration_ms": 7,
    });
    if let Some(rule) = case.rule {
        fields["rule"] = json!(rule);
    }
    let mut event = json!({
        "kind": "request",
        "severity": if stopped { "notice" } else { "info" },
        "node": "edge-test",
        "message": format!("{} {path} {} {}", case.method, case.status, case.action),
        "fields": fields,
    });
    if let Some(domain) = case.domain {
        event["domain"] = json!(domain);
    }

    let mut takers = Vec::new();
    if stopped {
        takers.push("stopped");
    }
    if sample.is_multiple_of(3) {
        takers.push("all3");
    }
    if case.domain.is_none_or(|domain| domain == "shop.example") {
        takers.push("shop");
    }
    if stopped {
        takers.push("notice");
    }
    takers
        .into_iter()
        .map(|sink| (sink, event.clone()))
        .collect()
}

fn read_events(tmp: &TempDir, sink: &str) -> Vec<Value> {
    std::fs::read_to_string(tmp.path().join(format!("logs/{sink}.jsonl")))
        .unwrap_or_default()
        .lines()
        .map(|line| {
            let mut event: Value = serde_json::from_str(line).expect("json");
            let at = event
                .as_object_mut()
                .expect("object")
                .remove("at")
                .expect("at");
            assert!(at.as_u64().is_some_and(|at| at > 0), "{at}");
            event
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_events_reach_exactly_the_sinks_that_take_them() {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let file = |name: &str| json!({ "type": "file", "path": format!("logs/{name}.jsonl") });
    let mut config: DitchConfig = serde_json::from_value(json!({
        "node_id": "edge-test",
        "event_export": { "sinks": [
            { "name": "stopped", "target": file("stopped"), "events": ["request"] },
            { "name": "all3", "target": file("all3"), "events": ["request"], "requests": "all", "sample_one_in": 3 },
            { "name": "shop", "target": file("shop"), "events": ["request"], "requests": "all", "domains": ["Shop.Example"] },
            { "name": "notice", "target": file("notice"), "events": ["request"], "requests": "all", "min_severity": "notice" },
            { "name": "none", "target": file("none"), "events": ["request"], "requests": "none" },
            { "name": "bans", "target": file("bans"), "events": ["ban"], "requests": "all" },
        ] },
    }))
    .expect("config");
    config.listeners.panel_bind = "127.0.0.1:0".into();
    ditchddos_l7::config_check::validate_config(&config).expect("valid");
    ConfigEngine::write_file(layout.config_file(), &config).expect("write");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("engine");
    let service = ExportService::start(engine, layout.clone());
    let deadline = Instant::now() + Duration::from_secs(15);
    while counters().len() < 6 || !wants_requests() {
        assert!(Instant::now() < deadline, "sinks did not start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let client: IpAddr = "2001:db8::7".parse().expect("ip");
    let mut want: Vec<(&str, Vec<Value>)> = ["stopped", "all3", "shop", "notice", "none", "bans"]
        .into_iter()
        .map(|name| (name, Vec::new()))
        .collect();
    for (sample, case) in cases().iter().enumerate() {
        let mut builder = Request::builder().method(case.method).uri(&case.uri);
        if let Some(host) = &case.host {
            builder = builder.header(http::header::HOST, host);
        }
        let req = builder.body(()).expect("request");
        let record = RequestRecord::capture(&req, client, case.domain);
        record.finish(case.status, case.action, case.rule, 7);
        for (sink, event) in expected(case, client, sample as u64) {
            want.iter_mut()
                .find(|(name, _)| *name == sink)
                .expect("sink")
                .1
                .push(event);
        }
    }

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let sent: u64 = counters().iter().map(|(_, sent, _)| sent).sum();
        let total: usize = want.iter().map(|(_, events)| events.len()).sum();
        if sent >= total as u64 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "sinks did not write {total} events"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for (sink, events) in &want {
        assert_eq!(&read_events(&tmp, sink), events, "sink {sink}");
    }
    assert!(
        counters().iter().all(|(_, _, dropped)| *dropped == 0),
        "{:?}",
        counters()
    );
    service.shutdown().await;
}
