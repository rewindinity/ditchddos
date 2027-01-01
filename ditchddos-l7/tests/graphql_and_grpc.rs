use bytes::{Buf, Bytes};
use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::waf::WafEngine;
use http::header::{CONTENT_TYPE, HOST, USER_AGENT};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::channel::{Channel, Sender};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::{backend, eventually};

const SITE: &str = "api.example.test";
const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";

async fn edge(origin: SocketAddr, extra: Value) -> (TempDir, L7Server) {
    let (tmp, server, _) = edge_with_engine(origin, extra).await;
    (tmp, server)
}

async fn edge_with_engine(origin: SocketAddr, extra: Value) -> (TempDir, L7Server, ConfigEngine) {
    let mut domain = json!({
        "domain": SITE,
        "mode": { "type": "proxy", "backend_url": format!("http://{origin}") },
        "protocols": { "http3": false },
        "uptime_monitor": { "enabled": false },
        "waf": { "rate_limit": { "enabled": false }, "anti_bot": { "cli_tools_action": "pass" } },
    });
    for (key, value) in extra.as_object().expect("an object") {
        match (domain.get_mut(key), value) {
            (Some(Value::Object(held)), Value::Object(new)) => held.extend(new.clone()),
            _ => domain[key] = value.clone(),
        }
    }
    let domain: DomainConfig = serde_json::from_value(domain).expect("domain");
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
    let server = L7Server::builder(engine.clone())
        .ip_sets(ip_sets.clone())
        .waf_engine(WafEngine::standard(ip_sets))
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind");
    (tmp, server, engine)
}

async fn graphql(server: &L7Server, path: &str, kind: &str, body: String) -> (StatusCode, String) {
    let method = if body.is_empty() {
        Method::GET
    } else {
        Method::POST
    };
    graphql_by(method, server, path, kind, body).await
}

async fn graphql_by(
    method: Method,
    server: &L7Server,
    path: &str,
    kind: &str,
    body: String,
) -> (StatusCode, String) {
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
        .body(Full::new(Bytes::from(body)))
        .expect("request");
    let response = sender.send_request(req).await.expect("send");
    let status = response.status();
    let body = response.into_body().collect().await.expect("body");
    (
        status,
        String::from_utf8_lossy(&body.to_bytes()).into_owned(),
    )
}

#[tokio::test]
async fn graphql_limits_hold_before_the_backend_and_only_on_their_paths() {
    let (origin, seen) = backend().await;
    let limits = |mode: &str| {
        json!({ "waf": { "graphql": {
            "mode": mode, "paths": ["/graphql"], "max_depth": 3, "max_cost": 1000,
            "max_body_bytes": 4096,
        } } })
    };
    let (_tmp, server) = edge(origin, limits("enforce")).await;
    let json_of = |query: &str| json!({ "query": query }).to_string();
    let deep = json_of("{ a { b { c { d } } } }");
    let json_type = "application/json; charset=utf-8";

    let (status, _) = graphql(&server, "/graphql", json_type, json_of("{ me { id } }")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = graphql(&server, "/graphql", json_type, deep.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let body: Value = serde_json::from_str(&body).expect("a GraphQL error");
    assert_eq!(body["errors"][0]["extensions"]["code"], "graphql:depth");
    for (path, kind, body) in [
        ("/%67raphql", json_type, deep.clone()),
        ("/graphql?query={a{b{c{d}}}}", json_type, String::new()),
        (
            "/graphql?query={a{b{c{d}}}}",
            json_type,
            json_of("{ me { id } }"),
        ),
        (
            "/graphql",
            "application/graphql",
            "{ a { b { c { d } } } }".to_string(),
        ),
        (
            "/graphql",
            "application/x-www-form-urlencoded",
            "query={a{b{c{d}}}}".to_string(),
        ),
        (
            "/graphql",
            json_type,
            json_of("{ users(first: 5000) { id } }"),
        ),
    ] {
        let (status, _) = graphql(&server, path, kind, body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {kind} {body}");
    }
    let (status, _) = graphql(&server, "/graphql", "text/plain", deep.clone()).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // Graphene and others read it there too.
    let (status, _) = graphql_by(Method::GET, &server, "/graphql", json_type, deep.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        seen.load(Ordering::SeqCst),
        1,
        "nothing refused got through"
    );
    let (status, _) = graphql(&server, "/other", json_type, deep.clone()).await;
    assert_eq!(status, StatusCode::OK);

    let (_tmp, server) = edge(origin, limits("log")).await;
    let (status, _) = graphql(&server, "/graphql", json_type, deep).await;
    assert_eq!(status, StatusCode::OK, "log mode only notes it");
    let long = json_of(&format!("{{ {} }}", "a ".repeat(4096)));
    let (status, _) = graphql(&server, "/graphql", json_type, long).await;
    assert_eq!(status, StatusCode::OK, "log mode passes a long body on");
}

type Answer = BoxBody<Bytes, Infallible>;

fn status_trailers() -> HeaderMap {
    HeaderMap::from_iter([(
        "grpc-status".parse().expect("name"),
        "0".parse().expect("0"),
    )])
}

/// Calls of `/Held` whose client side the backend still sees open.
static HELD: AtomicUsize = AtomicUsize::new(0);

/// A gRPC server that echoes, with one method that never says a word and one that never stops.
async fn answer(req: Request<Incoming>) -> Result<Response<Answer>, Infallible> {
    assert_eq!(req.headers()["te"], "trailers");
    assert_eq!(req.uri().scheme_str(), Some("http"));
    assert_eq!(req.uri().authority().expect("authority").host(), SITE);
    if req.uri().path().ends_with("/Silent") {
        std::future::pending::<()>().await;
    }
    let held = req.uri().path().ends_with("/Held");
    let flood = req.uri().path().ends_with("/Flood");
    let (mut sender, body) = Channel::<Bytes, Infallible>::new(4);
    tokio::spawn(async move {
        let mut incoming = req.into_body();
        if held {
            HELD.fetch_add(1, Ordering::SeqCst);
            while let Some(Ok(_)) = incoming.frame().await {}
            HELD.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        if flood {
            while sender.send_data(vec![0; 16 * 1024].into()).await.is_ok() {}
            return;
        }
        while let Some(Ok(frame)) = incoming.frame().await {
            if let Ok(data) = frame.into_data()
                && sender.send_data(data).await.is_err()
            {
                return;
            }
        }
        let _ = sender.send(Frame::trailers(status_trailers())).await;
    });
    Ok(Response::builder()
        .header(CONTENT_TYPE, "application/grpc")
        .body(body.boxed())
        .expect("response"))
}

async fn grpc_backend() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connections);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(
                hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service_fn(answer)),
            );
        }
    });
    (addr, connections)
}

type Client = hyper::client::conn::http2::SendRequest<Channel<Bytes, Infallible>>;

async fn client(server: &L7Server) -> Client {
    client_from("127.0.0.1", server).await
}

/// Open calls are counted by address across the servers of one process.
async fn client_from(address: &str, server: &L7Server) -> Client {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket
        .bind(format!("{address}:0").parse().expect("address"))
        .expect("bind");
    let stream = socket.connect(server.http_addr()).await.expect("connect");
    let (sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .expect("handshake");
    tokio::spawn(connection);
    sender
}

fn message(text: &str) -> Bytes {
    let mut bytes = vec![0];
    bytes.extend_from_slice(&u32::try_from(text.len()).expect("short").to_be_bytes());
    bytes.extend_from_slice(text.as_bytes());
    bytes.into()
}

async fn call(
    client: &mut Client,
    method: &str,
) -> (Sender<Bytes, Infallible>, Response<Incoming>) {
    let (upload, body) = Channel::new(4);
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{SITE}{method}"))
        .header(CONTENT_TYPE, "application/grpc")
        .header("te", "trailers")
        .header(USER_AGENT, "grpc-go/1.70.0")
        .body(body)
        .expect("request");
    client.ready().await.expect("ready");
    let response = client.send_request(req).await.expect("send");
    (upload, response)
}

/// What the call ended with, wherever the status is.
async fn status(response: Response<Incoming>) -> String {
    assert_eq!(response.status(), StatusCode::OK);
    if let Some(status) = response.headers().get("grpc-status") {
        assert!(response.body().is_end_stream());
        return status.to_str().expect("text").to_string();
    }
    let body = response.into_body().collect().await.expect("a clean end");
    body.trailers().expect("trailers")["grpc-status"]
        .to_str()
        .expect("text")
        .to_string()
}

#[tokio::test]
async fn a_grpc_call_streams_both_ways_and_ends_with_the_backends_status() {
    let (origin, connections) = grpc_backend().await;
    let (_tmp, server) = edge(origin, json!({ "grpc": { "enabled": true } })).await;
    let mut client = client(&server).await;
    let (mut upload, mut response) = call(&mut client, "/shop.v1.Orders/Watch").await;
    // Each message comes back before the next one is sent: nothing is held for a whole body.
    for word in ["one", "two", "three"] {
        upload.send_data(message(word)).await.expect("send");
        let frame = tokio::time::timeout(Duration::from_secs(5), response.body_mut().frame());
        let data = frame.await.expect("at once").expect("a frame");
        let mut data = data.expect("ok").into_data().expect("data");
        data.advance(5);
        assert_eq!(data, word);
    }
    drop(upload);
    assert_eq!(status(response).await, "0");

    let mut calls = Vec::new();
    for _ in 0..40 {
        calls.push(call(&mut client, "/shop.v1.Orders/Watch").await);
    }
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "one shared connection"
    );
}

#[tokio::test]
async fn grpc_limits_answer_in_grpc() {
    let (origin, _) = grpc_backend().await;
    let grpc = json!({ "grpc": {
        "enabled": true, "methods": ["shop.v1.Orders"], "max_message_bytes": 64,
        "idle_timeout_secs": 1, "max_calls_per_client": 2,
    } });
    let (_tmp, server) = edge(origin, grpc).await;
    let mut client = client_from("127.0.0.77", &server).await;

    let (_upload, unknown) = call(&mut client, "/shop.v1.Admin/Drop").await;
    assert_eq!(status(unknown).await, "12", "a method that is not listed");

    let (mut upload, response) = call(&mut client, "/shop.v1.Orders/Put").await;
    upload
        .send_data(message(&"x".repeat(65)))
        .await
        .expect("send");
    assert_eq!(status(response).await, "8", "a message that is too large");

    let (_upload, silent) = call(&mut client, "/shop.v1.Orders/Silent").await;
    assert_eq!(status(silent).await, "4", "no word for a second");
    let (_upload, idle) = call(&mut client, "/shop.v1.Orders/Watch").await;
    assert_eq!(status(idle).await, "4", "an open call without messages");

    let mut open = Vec::new();
    for _ in 0..2 {
        open.push(call(&mut client, "/shop.v1.Orders/Watch").await);
    }
    let (_upload, third) = call(&mut client, "/shop.v1.Orders/Watch").await;
    assert_eq!(status(third).await, "8", "more calls than one client gets");
    drop(open);
    eventually("the calls are given back", async || {
        let (upload, response) = call(&mut client.clone(), "/shop.v1.Orders/Watch").await;
        drop(upload);
        status(response).await == "0"
    })
    .await;
}

#[tokio::test]
async fn a_backend_that_is_away_is_unavailable_and_a_block_is_a_denial() {
    let gone = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin = gone.local_addr().expect("addr");
    drop(gone);
    let (_tmp, server) = edge(origin, json!({ "grpc": { "enabled": true } })).await;
    let (_upload, response) = call(&mut client(&server).await, "/shop.v1.Orders/Get").await;
    assert_eq!(status(response).await, "14");

    let blocked = json!({
        "grpc": { "enabled": true }, "waf": { "geoip_default_action": "pass", "ip_blacklist": ["127.0.0.0/8"] },
    });
    let (_tmp, server) = edge(origin, blocked).await;
    let (_upload, response) = call(&mut client(&server).await, "/shop.v1.Orders/Get").await;
    assert_eq!(status(response).await, "7");
}

#[tokio::test]
async fn a_call_that_is_over_leaves_nothing_open_at_the_backend() {
    let (origin, _) = grpc_backend().await;
    let grpc = json!({ "grpc": { "enabled": true, "idle_timeout_secs": 1 } });
    let (_tmp, server) = edge(origin, grpc).await;
    let mut client = client_from("127.0.0.78", &server).await;
    let mut uploads = Vec::new();
    for _ in 0..3 {
        let (upload, response) = call(&mut client, "/shop.v1.Orders/Held").await;
        uploads.push(upload);
        assert_eq!(status(response).await, "4", "nothing was sent for a second");
    }
    eventually("the backend sees the calls end", async || {
        HELD.load(Ordering::SeqCst) == 0
    })
    .await;
    drop(uploads);
}

#[tokio::test]
async fn the_method_list_holds_for_calls_in_disguise() {
    let (origin, seen) = backend().await;
    let grpc = json!({ "grpc": { "enabled": true, "methods": ["shop.v1.Orders"] } });
    let (_tmp, server) = edge(origin, grpc).await;
    let call = message("x");
    let body = String::from_utf8_lossy(&call).into_owned();
    // HTTP/1.1 is no gRPC to this node, but a backend reached over HTTP/2 would take it for one.
    for kind in ["application/grpc", "Application/GRPC+proto"] {
        let (status, _) = graphql(&server, "/shop.v1.Admin/Drop", kind, body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{kind}");
    }
    assert_eq!(seen.load(Ordering::SeqCst), 0, "nothing got through");
    let (status, _) = graphql(&server, "/page", "text/plain", body).await;
    assert_eq!(status, StatusCode::OK, "other requests are not calls");
}

#[tokio::test]
async fn a_client_cannot_make_a_backend_look_broken() {
    let (origin, _) = grpc_backend().await;
    let config = json!({
        "grpc": { "enabled": true, "idle_timeout_secs": 1 },
        "mode": { "type": "proxy", "backend_url": format!("http://{origin}"), "max_fails": 1 },
    });
    let (_tmp, server) = edge(origin, config).await;
    let mut client = client_from("127.0.0.79", &server).await;
    let (_upload, silent) = call(&mut client, "/shop.v1.Orders/Silent").await;
    assert_eq!(status(silent).await, "4");
    let state = server.upstream_health().snapshot();
    assert!(state[0].backends[0].up, "{state:?}");
}

#[tokio::test]
async fn an_open_call_ends_when_its_domain_is_paused() {
    let (origin, _) = grpc_backend().await;
    let grpc = json!({ "grpc": { "enabled": true } });
    let (_tmp, server, engine) = edge_with_engine(origin, grpc).await;
    let mut client = client_from("127.0.0.80", &server).await;
    let (_upload, response) = call(&mut client, "/shop.v1.Orders/Watch").await;
    let (_other, busy) = call(&mut client, "/shop.v1.Orders/Flood").await;
    let mut config = DitchConfig::clone(&engine.snapshot());
    config.domains[0].waf.paused = true;
    engine.save_local(config).expect("save");
    let ended = tokio::time::timeout(Duration::from_secs(20), status(response)).await;
    assert_eq!(ended.expect("within one check"), "14");

    // Read slower than the backend sends, so that there is always something to pass on.
    let mut body = busy.into_body();
    let ended = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let frame = body.frame().await.expect("a frame").expect("sound");
            if let Ok(trailers) = frame.into_trailers() {
                return trailers["grpc-status"].clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    assert_eq!(ended.await.expect("within one check"), "14");
}
