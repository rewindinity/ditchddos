//! What every request pays while an export sink takes requests: capture before the WAF, finish
//! after the response.

use criterion::{Criterion, criterion_group, criterion_main};
use ditchddos_l7::config::{ConfigEngine, DitchConfig};
use ditchddos_l7::export::{ExportService, RequestRecord, counters, wants_requests};
use ditchddos_l7::layout::DirectoryLayout;
use http::Request;
use serde_json::json;
use std::hint::black_box;
use std::net::IpAddr;
use std::time::Duration;

fn export(c: &mut Criterion) {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let mut config: DitchConfig = serde_json::from_value(json!({
        "event_export": { "sinks": [
            { "name": "stopped", "target": { "type": "file", "path": "logs/stopped.jsonl" }, "events": ["request"] },
            { "name": "sampled", "target": { "type": "file", "path": "logs/sampled.jsonl" }, "events": ["request"], "requests": "all", "sample_one_in": 100 },
        ] },
    }))
    .expect("config");
    config.listeners.panel_bind = "127.0.0.1:0".into();
    ConfigEngine::write_file(layout.config_file(), &config).expect("write");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("engine");
    let service = runtime.block_on(async {
        let service = ExportService::start(engine, layout.clone());
        while counters().len() < 2 || !wants_requests() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        service
    });

    let client: IpAddr = "203.0.113.9".parse().expect("ip");
    let req = Request::builder()
        .uri("/products/42/reviews?page=2")
        .header(http::header::HOST, "shop.example")
        .body(())
        .expect("request");
    c.bench_function("request_export_passed", |b| {
        b.iter(|| {
            let record = RequestRecord::capture(black_box(&req), client, Some("shop.example"));
            record.finish(200, black_box("pass"), None, 3);
        });
    });
    c.bench_function("request_export_stopped", |b| {
        b.iter(|| {
            let record = RequestRecord::capture(black_box(&req), client, Some("shop.example"));
            record.finish(403, black_box("drop"), Some("waf.path"), 3);
        });
    });
    runtime.block_on(service.shutdown());
}

criterion_group!(benches, export);
criterion_main!(benches);
