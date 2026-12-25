use bytes::Bytes;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::simulation::l7::{self, Check, Outcome, Target};
use ditchddos_l7::waf::WafEngine;
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;

const SITE: &str = "check.example.test";

async fn edge(waf: Value) -> (TempDir, L7Server) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let domain: DomainConfig = serde_json::from_value(json!({
        "domain": SITE,
        "mode": { "type": "proxy", "backend_url": format!("http://{origin}") },
        "protocols": { "http3": false },
        "uptime_monitor": { "enabled": false },
        "waf": waf,
    }))
    .expect("domain");
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("layout");
    let mut config = DitchConfig {
        domains: vec![domain],
        ..DitchConfig::default()
    };
    config.allow_private_outbound = true;
    config.listeners.http1.header_read_timeout_secs = 1;
    ConfigEngine::write_file(layout.config_file(), &config).expect("write");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("engine");
    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
    let server = L7Server::builder(engine)
        .ip_sets(ip_sets.clone())
        .waf_engine(WafEngine::standard(ip_sets))
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind");
    (tmp, server)
}

async fn bot_outcome(server: &L7Server) -> l7::CheckResult {
    let target = Target {
        http: server.http_addr(),
        https: None,
        host: SITE.to_string(),
        loopback: true,
    };
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    l7::run(&target, &[Check::Bot], stop, move |result| {
        sink.lock().unwrap().push(result)
    })
    .await;
    let results = seen.lock().unwrap().clone();
    results.into_iter().next().expect("one result")
}

#[tokio::test]
async fn the_bot_check_sees_the_anti_bot_layer_act() {
    let (_tmp, server) = edge(json!({ "rate_limit": { "enabled": false } })).await;
    let result = bot_outcome(&server).await;
    assert_eq!(result.outcome, Outcome::Acted, "{result:?}");
}

#[tokio::test]
async fn the_bot_check_reports_a_domain_that_lets_scripts_through() {
    let (_tmp, server) = edge(json!({
        "rate_limit": { "enabled": false },
        "anti_bot": { "cli_tools_action": "pass" },
    }))
    .await;
    let result = bot_outcome(&server).await;
    assert_eq!(result.outcome, Outcome::NotActed, "{result:?}");
}

#[tokio::test]
async fn slowloris_is_cut_off_by_the_header_timeout() {
    let (_tmp, server) = edge(json!({ "rate_limit": { "enabled": false } })).await;
    let target = Target {
        http: server.http_addr(),
        https: None,
        host: SITE.to_string(),
        loopback: true,
    };
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    l7::run(&target, &[Check::Slowloris], stop, move |result| {
        sink.lock().unwrap().push(result)
    })
    .await;
    let result = seen.lock().unwrap()[0].clone();
    assert_eq!(result.outcome, Outcome::Acted, "{result:?}");
}
