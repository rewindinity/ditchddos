use bytes::Bytes;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::waf::WafEngine;
use http::header::{CONTENT_TYPE, HOST, USER_AGENT};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};

const SITE: &str = "crs.example.test";
const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0";

async fn backend() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let service = service_fn(move |_req: Request<Incoming>| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    async {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, seen)
}

async fn edge(crs: Value) -> (TempDir, L7Server, Arc<AtomicUsize>) {
    let (origin, seen) = backend().await;
    let domain: DomainConfig = serde_json::from_value(json!({
        "domain": SITE,
        "mode": { "type": "proxy", "backend_url": format!("http://{origin}") },
        "protocols": { "http3": false },
        "uptime_monitor": { "enabled": false },
        "waf": { "rate_limit": { "enabled": false }, "anti_bot": { "cli_tools_action": "pass" }, "crs": crs },
    }))
    .expect("domain");
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("layout");
    let mut config = DitchConfig {
        domains: vec![domain],
        ..DitchConfig::default()
    };
    ditchddos_l7::config_check::validate_config(&config).expect("valid");
    config.allow_private_outbound = true;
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
    (tmp, server, seen)
}

async fn send(server: &L7Server, method: Method, path: &str, kind: &str, body: &str) -> StatusCode {
    let stream = TcpStream::connect(server.http_addr())
        .await
        .expect("connect");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection);
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, SITE)
        .header(USER_AGENT, BROWSER)
        .header(CONTENT_TYPE, kind)
        .body(Full::new(Bytes::from(body.to_owned())))
        .expect("request");
    let response = sender.send_request(req).await.expect("send");
    let status = response.status();
    let _ = response.into_body().collect().await;
    status
}

const JSON: &str = "application/json";
const FORM: &str = "application/x-www-form-urlencoded";

#[tokio::test]
async fn enforce_refuses_attacks_in_the_query_and_the_body() {
    let (_tmp, server, seen) = edge(json!({ "mode": "enforce" })).await;
    let get = |path: &'static str| send(&server, Method::GET, path, "text/plain", "");
    assert_eq!(get("/products?page=2&q=red+shoes").await, StatusCode::OK);
    assert_eq!(
        get("/p?id=1%20union%20select%20name%20from%20users").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get("/view?file=..%2f..%2fetc%2fpasswd").await,
        StatusCode::FORBIDDEN
    );
    let post = |kind: &'static str, body: &'static str| {
        send(&server, Method::POST, "/comment", kind, body)
    };
    assert_eq!(
        post(JSON, r#"{"text":"Nice shoes, thanks!"}"#).await,
        StatusCode::OK
    );
    assert_eq!(
        post(JSON, r#"{"text":"<script>alert(1)</script>"}"#).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(FORM, "user=admin%27--&pass=x").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(FORM, "name=Anne&note=ring+twice").await,
        StatusCode::OK
    );
    assert_eq!(
        seen.load(Ordering::SeqCst),
        3,
        "only the clean requests reach the backend"
    );
}

#[tokio::test]
async fn log_mode_and_exclusions_let_requests_through() {
    let (_tmp, server, seen) = edge(json!({
        "mode": "log",
    }))
    .await;
    let attack = "/p?id=1%20union%20select%20name%20from%20users";
    assert_eq!(
        send(&server, Method::GET, attack, "text/plain", "").await,
        StatusCode::OK
    );
    let (_tmp2, excluded, _) = edge(json!({
        "mode": "enforce",
        "exclusions": [{ "rules": "942000-942999", "path": "/p" }],
    }))
    .await;
    assert_eq!(
        send(&excluded, Method::GET, attack, "text/plain", "").await,
        StatusCode::OK
    );
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}
