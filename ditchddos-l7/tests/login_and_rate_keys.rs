//! Failed sign-ins counted from the backend's answers, rate limits by other keys than the
//! address, observing rules, and the HTTP/2 fingerprint of a real connection.

use bytes::Bytes;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::metrics::metrics;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::waf::WafEngine;
use http::header::{CONTENT_TYPE, HOST};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use tempfile::TempDir;
use tokio::net::TcpListener;

mod common;
use common::connect_from;

const SITE: &str = "site.example.com";

/// `/login` accepts the password `right`; anything else answers 200.
async fn backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|req: Request<Incoming>| async move {
                    let login = req.uri().path() == "/login";
                    let body = req.into_body().collect().await.expect("body").to_bytes();
                    let right = body.windows(5).any(|window| window == b"right");
                    let mut response = Response::new(Full::new(body));
                    if login && !right {
                        *response.status_mut() = StatusCode::UNAUTHORIZED;
                    }
                    Ok::<_, Infallible>(response)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

struct Edge {
    _tmp: TempDir,
    server: L7Server,
}

impl Edge {
    /// `name` is the domain, its own in each test since the metrics are shared.
    async fn start(name: &str, waf: Value) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        std::fs::write(
            layout.ipsets_asn_dir().join("AS64500.cidr"),
            "127.0.6.0/23\n",
        )
        .expect("ASN set");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        let mut waf = waf;
        waf["anti_bot"] = json!({"enabled": false});
        let domain: DomainConfig = serde_json::from_value(json!({
            "domain": name,
            "mode": {"type": "proxy", "backend_url": format!("http://{}", backend().await)},
            "waf": waf,
        }))
        .expect("domain");
        engine
            .save_local(DitchConfig {
                domains: vec![domain],
                ..DitchConfig::default()
            })
            .expect("save config");
        let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
        let server = L7Server::builder(engine)
            .ip_sets(ip_sets.clone())
            .waf_engine(WafEngine::standard(ip_sets))
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");
        Self { _tmp: tmp, server }
    }

    async fn send(&self, source: &str, req: Request<Full<Bytes>>) -> StatusCode {
        let stream = connect_from(source, self.server.http_addr()).await;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("handshake");
        tokio::spawn(connection);
        sender.send_request(req).await.expect("answer").status()
    }

    async fn login(&self, name: &str, source: &str, account: &str, password: &str) -> StatusCode {
        let body = json!({"user": {"name": account}, "password": password}).to_string();
        let req = request(name, Method::POST, "/login")
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .expect("request");
        self.send(source, req).await
    }

    async fn get(&self, name: &str, source: &str, header: (&str, &str)) -> StatusCode {
        let req = request(name, Method::GET, "/api")
            .header(header.0, header.1)
            .body(Full::default())
            .expect("request");
        self.send(source, req).await
    }
}

fn request(host: &str, method: Method, path: &str) -> http::request::Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, host)
        .header("user-agent", "key-test/1.0")
}

fn login(change: Value) -> Value {
    let mut login = json!({
        "mode": "on", "account_failures": 3, "client_failures": 5, "account_action": "drop",
        "endpoints": [{"path": "/login", "account_field": "user.name"}],
    });
    for (name, value) in change.as_object().expect("object") {
        login[name] = value.clone();
    }
    json!({ "login": login })
}

#[tokio::test]
async fn failed_sign_ins_count_per_account_and_per_client() {
    let edge = Edge::start(SITE, login(json!({}))).await;
    // One account from many addresses.
    for source in ["127.0.1.1", "127.0.1.2", "127.0.1.3"] {
        let status = edge.login(SITE, source, "ada", "wrong").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        edge.login(SITE, "127.0.1.4", "Ada", "right").await,
        StatusCode::TOO_MANY_REQUESTS,
        "the account is closed to everyone, in any letter case"
    );
    assert_eq!(
        edge.login(SITE, "127.0.1.4", "bob", "right").await,
        StatusCode::OK
    );
    // One address over many accounts.
    for account in ["a", "b", "c", "d", "e"] {
        let status = edge.login(SITE, "127.0.1.9", account, "wrong").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{account}");
    }
    assert_eq!(
        edge.login(SITE, "127.0.1.9", "f", "right").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    let elsewhere = edge.get(SITE, "127.0.1.9", ("x-a", "1")).await;
    assert_eq!(elsewhere, StatusCode::OK, "only sign-ins are refused");
}

#[tokio::test]
async fn successful_sign_ins_are_not_counted() {
    let name = "success.example.com";
    let edge = Edge::start(name, login(json!({}))).await;
    for _ in 0..8 {
        let status = edge.login(name, "127.0.1.1", "ada", "right").await;
        assert_eq!(status, StatusCode::OK);
    }
}

#[tokio::test]
async fn observing_sign_ins_only_counts() {
    let name = "observe.example.com";
    let edge = Edge::start(name, login(json!({"mode": "observe"}))).await;
    for _ in 0..5 {
        let status = edge.login(name, "127.0.1.1", "ada", "wrong").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let observed = metrics().observed_requests(name);
    assert!(
        observed
            .get("login:account")
            .is_some_and(|count| *count >= 1),
        "{observed:?}"
    );
}

fn limited(key: &str) -> Value {
    json!({"rate_limit": {"path_rules": [{
        "id": "api", "match_type": "prefix", "pattern": "/api", "key": key,
        "window_secs": 60, "soft_limit_requests": 100, "soft_limit_action": "drop",
        "hard_limit_requests": 3, "hard_limit_ban_secs": 600,
    }]}})
}

#[tokio::test]
async fn rate_limits_count_by_the_key_of_the_rule() {
    // Each address or header value of the first list is one key; the last one is another.
    let cases = [
        (
            "header:X-Api-Key",
            ["127.0.1.1", "127.0.2.1"],
            ["k1", "k1"],
            ("127.0.1.1", "k2"),
        ),
        (
            "cookie:sid",
            ["127.0.1.1", "127.0.2.1"],
            ["sid=1", "sid=1"],
            ("127.0.1.1", "sid=2"),
        ),
        (
            "network",
            ["127.0.1.1", "127.0.1.200"],
            ["a", "b"],
            ("127.0.2.1", "a"),
        ),
        (
            "asn",
            ["127.0.6.1", "127.0.7.1"],
            ["a", "b"],
            ("127.0.8.1", "a"),
        ),
    ];
    for (key, sources, values, (other_source, other_value)) in cases {
        let name = format!("{}.example.com", key.split(':').next().expect("kind"));
        let edge = Edge::start(&name, limited(key)).await;
        let header = if key.starts_with("cookie") {
            "cookie"
        } else {
            "x-api-key"
        };
        let mut last = StatusCode::OK;
        for turn in 0..5 {
            let one = turn % 2;
            last = edge.get(&name, sources[one], (header, values[one])).await;
            if turn < 3 {
                assert_eq!(last, StatusCode::OK, "{key} {turn}");
            }
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS, "{key}");
        let other = edge.get(&name, other_source, (header, other_value)).await;
        assert_eq!(
            other,
            StatusCode::OK,
            "{key}: another key has its own count"
        );
    }
}

#[tokio::test]
async fn an_http2_fingerprint_can_be_matched_and_observed() {
    let name = "h2.example.com";
    let rule = |observe: bool| {
        json!({"mode": "advanced", "expression_rules": [{
            "name": "h2", "observe": observe,
            "when": {"type": "match", "field": "http2_fingerprint", "op": "contains", "value": "m,s,a,p"},
            "then": "block",
        }]})
    };
    for (name, observe) in [(name, false), ("h2-observe.example.com", true)] {
        let edge = Edge::start(name, rule(observe)).await;
        let stream = connect_from("127.0.0.1", edge.server.http_addr()).await;
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .expect("handshake");
        tokio::spawn(connection);
        let req = Request::builder()
            .uri(format!("http://{name}/"))
            .header("user-agent", "key-test/1.0")
            .body(Full::<Bytes>::default())
            .expect("request");
        let status = sender.send_request(req).await.expect("answer").status();
        let expected = if observe {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(status, expected);
        assert_eq!(
            edge.get(name, "127.0.0.1", ("x-a", "1")).await,
            StatusCode::OK,
            "HTTP/1.1"
        );
        let observed = metrics().observed_requests(name);
        assert_eq!(
            observed.get("expr:h2").copied(),
            observe.then_some(1),
            "{observed:?}"
        );
    }
}
