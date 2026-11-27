use bytes::Bytes;
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig, TelemetryMode};
use ditchddos_l7::server::{
    ConnectionMetadata, RequestContext, RespBody, empty_response_body, full_response_body,
};
use ditchddos_l7::telemetry::{
    LogRecord, OverallRow, RetentionCutoffs, Telemetry, TelemetryStore, TelemetryStoreError,
};
use ditchddos_l7::waf::{WafDecision, WafVerdict};
use futures_util::future::BoxFuture;
use http::header::USER_AGENT;
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::runtime::Runtime;

const AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0";

struct NullStore;

impl TelemetryStore for NullStore {
    fn save_overall<'a>(
        &'a mut self,
        _rows: &'a [OverallRow],
    ) -> BoxFuture<'a, Result<(), TelemetryStoreError>> {
        Box::pin(async { Ok(()) })
    }

    fn save_logs<'a>(
        &'a mut self,
        _rows: &'a [LogRecord],
    ) -> BoxFuture<'a, Result<(), TelemetryStoreError>> {
        Box::pin(async { Ok(()) })
    }

    fn delete_expired(
        &mut self,
        _cutoffs: RetentionCutoffs,
    ) -> BoxFuture<'_, Result<bool, TelemetryStoreError>> {
        Box::pin(async { Ok(false) })
    }
}

fn config(mode: TelemetryMode) -> DitchConfig {
    let domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": "example.com",
        "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
    }))
    .expect("domain");

    let mut config = DitchConfig {
        domains: vec![domain],
        ..DitchConfig::default()
    };
    config.telemetry.mode = mode;
    config.telemetry.postgres_url = Some("postgres://unused".to_string());
    config
}

fn context(config: DitchConfig) -> RequestContext {
    let peer = "198.51.100.1:1000".parse().expect("peer");
    let local = "127.0.0.1:443".parse().expect("local");
    RequestContext::new(
        Arc::new(ConnectionMetadata::plaintext(peer, local)),
        Arc::new(config),
        "example.com".to_string(),
        Some(0),
    )
}

fn one_request(telemetry: &Telemetry, ctx: &RequestContext) -> Response<RespBody> {
    let req = Request::builder()
        .uri("/assets/app.js?v=3")
        .header(USER_AGENT, AGENT)
        .body(empty_response_body())
        .expect("request");

    let probe = telemetry.begin(&req, ctx);
    let response = Response::new(full_response_body(Bytes::from_static(b"<html></html>")));
    match probe {
        Some(probe) => probe.finish(response, None),
        None => response,
    }
}

/// A request refused during a flood: `logged` is the one in a stride that still gets a log row.
fn one_blocked(telemetry: &Telemetry, ctx: &RequestContext, logged: bool) -> Response<RespBody> {
    let probe = if logged {
        let req = Request::builder()
            .uri("/wp-login.php")
            .header(USER_AGENT, AGENT)
            .body(empty_response_body())
            .expect("request");
        telemetry.begin(&req, ctx)
    } else {
        telemetry.begin_counting(ctx)
    };
    let status = StatusCode::FORBIDDEN;
    let mut response = Response::new(empty_response_body());
    *response.status_mut() = status;
    let decision = WafDecision::new("ban:ratelimit", WafVerdict::Drop { status });
    match probe {
        Some(probe) => probe.finish(response, Some(decision)),
        None => response,
    }
}

fn record(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let _entered = runtime.enter();
    let tmp = TempDir::new().expect("tempdir");

    for (name, mode) in [
        ("off", TelemetryMode::Off),
        ("overall", TelemetryMode::Overall),
        ("full", TelemetryMode::Full),
    ] {
        let engine =
            ConfigEngine::load_or_init_local(tmp.path().join(format!("{name}.json"))).expect("cfg");
        engine.save_local(config(mode)).expect("save");

        let telemetry =
            Telemetry::with_store_opener(Arc::new(|_, _| Ok(Box::new(NullStore) as Box<_>)));
        let service = telemetry.start(engine, None).expect("store configured");
        runtime.block_on(async {
            while (mode != TelemetryMode::Off) != telemetry.is_running() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });

        let ctx = context(config(mode));
        c.bench_function(&format!("telemetry_record/{name}"), |b| {
            b.iter_batched(
                || (),
                |()| black_box(one_request(&telemetry, &ctx)),
                BatchSize::SmallInput,
            );
        });
        for (case, logged) in [("blocked_logged", true), ("blocked_counted", false)] {
            c.bench_function(&format!("telemetry_record_{case}/{name}"), |b| {
                b.iter(|| black_box(one_blocked(&telemetry, &ctx, logged)));
            });
        }
        c.bench_function(&format!("telemetry_record_and_body/{name}"), |b| {
            b.iter(|| {
                let (_, body) = one_request(&telemetry, &ctx).into_parts();
                black_box(runtime.block_on(body.collect()).expect("body"))
            });
        });

        eprintln!("{name}: {} events lost", telemetry.lost_events());
        runtime.block_on(service.shutdown());
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(30).measurement_time(Duration::from_secs(2));
    targets = record
}
criterion_main!(benches);
