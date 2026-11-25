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

const SITE: &str = "api.example.test";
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

async fn edge(api: Value) -> (TempDir, L7Server, Arc<AtomicUsize>) {
    let (origin, seen) = backend().await;
    let domain: DomainConfig = serde_json::from_value(json!({
        "domain": SITE,
        "mode": { "type": "proxy", "backend_url": format!("http://{origin}") },
        "protocols": { "http3": false },
        "uptime_monitor": { "enabled": false },
        "waf": { "rate_limit": { "enabled": false }, "anti_bot": { "cli_tools_action": "pass" }, "api": api },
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

async fn send(server: &L7Server, method: Method, path: &str, body: &str) -> StatusCode {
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
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_owned())))
        .expect("request");
    let response = sender.send_request(req).await.expect("send");
    let status = response.status();
    let _ = response.into_body().collect().await;
    status
}

fn contract(mode: &str) -> Value {
    json!({
        "mode": mode,
        "paths": ["/api/"],
        "endpoints": [{
            "path": "/api/orders", "methods": ["POST"],
            "body": { "type": "object", "required": ["sku"], "properties": { "sku": { "type": "string", "max_length": 8 } } },
        }],
    })
}

#[tokio::test]
async fn enforce_refuses_what_breaks_the_contract_and_passes_the_rest() {
    let (_tmp, server, seen) = edge(contract("enforce")).await;
    assert_eq!(
        send(&server, Method::POST, "/api/orders", r#"{"sku":"A1"}"#).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&server, Method::POST, "/api/orders", r#"{"qty":1}"#).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&server, Method::POST, "/api/orders", "not json").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&server, Method::GET, "/api/orders", "").await,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        send(&server, Method::GET, "/api/users", "").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&server, Method::GET, "/index.html", "").await,
        StatusCode::OK,
        "not an API path"
    );
    assert_eq!(
        seen.load(Ordering::SeqCst),
        2,
        "only the valid order and the page reach the backend"
    );
}

#[tokio::test]
async fn log_mode_lets_every_request_through() {
    let (_tmp, server, seen) = edge(contract("log")).await;
    for (method, path, body) in [
        (Method::POST, "/api/orders", r#"{"sku":"A1"}"#),
        (Method::POST, "/api/orders", r#"{"qty":1}"#),
        (Method::GET, "/api/users", ""),
    ] {
        assert_eq!(
            send(&server, method, path, body).await,
            StatusCode::OK,
            "{path} {body}"
        );
    }
    assert_eq!(seen.load(Ordering::SeqCst), 3);
}
