use bytes::Bytes;
use ditchddos_l7::OperatingMode;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, FeedsConfig};
use ditchddos_l7::config_check::validate_config;
use ditchddos_l7::feeds::{Feeds, Fetcher, Outcome, RunRecord};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::tls::ring_crypto_provider;
use http::header::IF_NONE_MATCH;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Default)]
struct Route {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

impl Route {
    fn list(body: &str, etag: Option<&str>) -> Self {
        Self {
            status: 200,
            headers: etag
                .map(|etag| vec![("etag", format!("\"{etag}\""))])
                .unwrap_or_default(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn redirect(status: u16, location: String) -> Self {
        Self {
            status,
            headers: vec![("location", location)],
            body: Vec::new(),
        }
    }
}

type Seen = Arc<Mutex<Vec<(String, HeaderMap)>>>;

/// Serves canned lists, answers `If-None-Match` with a `304`, and remembers every request.
struct ListServer {
    addr: SocketAddr,
    tls: bool,
    routes: Arc<Mutex<HashMap<String, Route>>>,
    seen: Seen,
}

impl ListServer {
    async fn start(acceptor: Option<TlsAcceptor>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let routes: Arc<Mutex<HashMap<String, Route>>> = Arc::default();
        let seen: Seen = Arc::default();
        let tls = acceptor.is_some();
        let (task_routes, task_seen) = (Arc::clone(&routes), Arc::clone(&seen));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (routes, seen, acceptor) = (
                    Arc::clone(&task_routes),
                    Arc::clone(&task_seen),
                    acceptor.clone(),
                );
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let (routes, seen) = (Arc::clone(&routes), Arc::clone(&seen));
                        async move { Ok::<_, Infallible>(answer(&routes, &seen, &req)) }
                    });
                    let builder = hyper::server::conn::http1::Builder::new();
                    match acceptor {
                        Some(acceptor) => {
                            if let Ok(tls) = acceptor.accept(stream).await {
                                let _ = builder.serve_connection(TokioIo::new(tls), service).await;
                            }
                        }
                        None => {
                            let _ = builder
                                .serve_connection(TokioIo::new(stream), service)
                                .await;
                        }
                    }
                });
            }
        });
        Self {
            addr,
            tls,
            routes,
            seen,
        }
    }

    fn serve(&self, path: &str, route: Route) {
        self.routes
            .lock()
            .expect("routes")
            .insert(path.to_owned(), route);
    }

    fn url(&self, path: &str) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}{path}", self.addr)
    }

    fn last_request(&self, path: &str) -> HeaderMap {
        self.seen
            .lock()
            .expect("seen")
            .iter()
            .rev()
            .find(|(seen, _)| seen == path)
            .map(|(_, headers)| headers.clone())
            .expect("requested")
    }
}

fn answer(
    routes: &Mutex<HashMap<String, Route>>,
    seen: &Mutex<Vec<(String, HeaderMap)>>,
    req: &Request<Incoming>,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    seen.lock()
        .expect("seen")
        .push((path.clone(), req.headers().clone()));
    let Some(route) = routes.lock().expect("routes").get(&path).cloned() else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::default())
            .expect("response");
    };
    let etag = route
        .headers
        .iter()
        .find(|(name, _)| *name == "etag")
        .map(|(_, value)| value.clone());
    let unchanged = etag.is_some()
        && req
            .headers()
            .get(IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            == etag.as_deref();
    let mut response = Response::builder().status(if unchanged { 304 } else { route.status });
    for (name, value) in &route.headers {
        response = response.header(*name, value);
    }
    let body = if unchanged { Vec::new() } else { route.body };
    response
        .body(Full::new(Bytes::from(body)))
        .expect("response")
}

fn tls_material() -> (TlsAcceptor, Fetcher) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).expect("cert");
    let key = rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
        .expect("key");
    let mut server = rustls::ServerConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)
        .expect("server config");
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certified.cert.der().clone()).expect("root");
    let client = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    (
        TlsAcceptor::from(Arc::new(server)),
        Fetcher::with_tls_config(Arc::new(client)),
    )
}

struct Node {
    _tmp: TempDir,
    layout: DirectoryLayout,
    engine: ConfigEngine,
    ip_sets: IpSetManager,
    feeds: Feeds,
}

impl Node {
    async fn start(feeds: Value) -> Self {
        Self::start_with(feeds, OperatingMode::All, None, |_| {}).await
    }

    async fn start_with(
        feeds: Value,
        mode: OperatingMode,
        fetcher: Option<Fetcher>,
        seed: impl FnOnce(&DirectoryLayout),
    ) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        seed(&layout);
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        let config = DitchConfig {
            node_id: "edge-1".to_string(),
            feeds: serde_json::from_value::<FeedsConfig>(feeds).expect("feeds"),
            ..DitchConfig::default()
        };
        validate_config(&config).expect("valid configuration");
        engine.save_local(config).expect("save");
        let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
        let fetcher = fetcher.unwrap_or_else(|| Fetcher::new().expect("fetcher"));
        let feeds = Feeds::with_fetcher(
            engine.clone(),
            layout.clone(),
            ip_sets.clone(),
            mode,
            None,
            fetcher,
            Duration::ZERO,
        );
        Self {
            _tmp: tmp,
            layout,
            engine,
            ip_sets,
            feeds,
        }
    }

    async fn update(&self, name: &str) -> RunRecord {
        let mut runs = self.feeds.update_now(Some(name)).await.expect("update");
        runs.remove(0).record.expect("record")
    }

    fn file(&self, category: &str, name: &str) -> PathBuf {
        self.layout
            .ipsets_dir()
            .join(category)
            .join(format!("{name}.cidr"))
    }

    fn read(&self, category: &str, name: &str) -> String {
        std::fs::read_to_string(self.file(category, name)).expect("feed file")
    }

    fn lookup(&self, raw: &str) -> (bool, bool) {
        let ip: IpAddr = raw.parse().expect("ip");
        let snapshot = self.ip_sets.load();
        let found = snapshot.lookup(ip);
        (found.is_uptime_monitor(), found.is_malicious())
    }
}

fn source(name: &str, category: &str, url: String, extra: Value) -> Value {
    let mut source = json!({
        "name": name,
        "category": category,
        "url": url,
        "allow_insecure": true,
        "min_entries": 1,
    });
    if let (Some(source), Some(extra)) = (source.as_object_mut(), extra.as_object()) {
        source.extend(extra.clone());
    }
    source
}

fn addresses(prefix: &str, count: u32) -> String {
    (1..=count)
        .map(|last| format!("{prefix}.{last}\n"))
        .collect()
}

#[tokio::test]
async fn a_monitor_feed_fills_the_uptime_set_and_an_unchanged_list_costs_a_304() {
    let server = ListServer::start(None).await;
    server.serve(
        "/ips.txt",
        Route::list(
            "wk1.hetrixtools.com 52.207.41.187\nwk1-1.hetrixtools.com 96.126.106.201\n\
             # a comment\nwk9.example 2a01:4f8::1\n",
            Some("v1"),
        ),
    );
    let node = Node::start(json!({ "sources": [source(
        "monitors",
        "uptime",
        server.url("/ips.txt"),
        json!({ "format": "columns", "min_entries": 3 }),
    )] }))
    .await;

    let first = node.update("monitors").await;
    assert_eq!(first.outcome, Outcome::Updated, "{:?}", first.error);
    assert_eq!((first.entries_before, first.entries_after), (0, 3));
    let written = node.read("uptime", "monitors");
    assert!(written.contains("# source: http://127.0.0.1"), "{written}");
    assert!(written.contains("# etag: \"v1\""), "{written}");
    assert!(written.contains("52.207.41.187/32\n96.126.106.201/32\n2a01:4f8::1/128\n"));
    assert_eq!(node.lookup("52.207.41.187"), (true, false));
    let request = server.last_request("/ips.txt");
    assert!(request.get(IF_NONE_MATCH).is_none());
    assert_eq!(
        request["user-agent"],
        concat!("ditchddos/", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(request["accept-encoding"], "gzip");

    let generation = node.ip_sets.load().generation();
    let second = node.update("monitors").await;
    assert_eq!(second.outcome, Outcome::NotModified);
    assert_eq!(server.last_request("/ips.txt")[IF_NONE_MATCH], "\"v1\"");
    assert_eq!(node.read("uptime", "monitors"), written);
    assert_eq!(
        node.ip_sets.load().generation(),
        generation,
        "nothing reloaded"
    );

    let report = node.feeds.report();
    assert!(report.fetches_here);
    let view = &report.feeds[0];
    assert_eq!(view.file, "uptime/monitors.cidr");
    assert_eq!(view.state.entries, 3);
    assert_eq!(view.state.etag.as_deref(), Some("\"v1\""));
    assert!(view.state.last_success.is_some());
    assert!(
        view.state.history.is_empty(),
        "the report leaves the history out"
    );
    let history = node.feeds.history("monitors").expect("history");
    assert_eq!(
        history.iter().map(|run| run.outcome).collect::<Vec<_>>(),
        [Outcome::NotModified, Outcome::Updated]
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let state = std::fs::metadata(node.layout.feeds_state_file()).expect("state file");
        assert_eq!(state.permissions().mode() & 0o777, 0o600);
    }
}

#[tokio::test]
async fn the_same_set_listed_differently_is_not_rewritten() {
    let server = ListServer::start(None).await;
    server.serve("/l", Route::list("45.1.1.0\n45.1.1.1\n", None));
    let node =
        Node::start(json!({ "sources": [source("l", "uptime", server.url("/l"), json!({}))] }))
            .await;
    assert_eq!(node.update("l").await.outcome, Outcome::Updated);
    let before = std::fs::metadata(node.file("uptime", "l"))
        .expect("file")
        .modified()
        .expect("mtime");

    server.serve("/l", Route::list("45.1.1.0/31\n# reordered\n", None));
    let run = node.update("l").await;
    assert_eq!(run.outcome, Outcome::Unchanged);
    let after = std::fs::metadata(node.file("uptime", "l"))
        .expect("file")
        .modified()
        .expect("mtime");
    assert_eq!(before, after);
}

#[tokio::test]
async fn a_list_that_shrinks_by_half_is_held_until_applied() {
    let server = ListServer::start(None).await;
    server.serve("/l", Route::list(&addresses("45.1.1", 10), Some("full")));
    let node =
        Node::start(json!({ "sources": [source("l", "uptime", server.url("/l"), json!({}))] }))
            .await;
    assert_eq!(node.update("l").await.outcome, Outcome::Updated);

    server.serve("/l", Route::list(&addresses("45.1.1", 3), Some("short")));
    let held = node.update("l").await;
    assert_eq!(held.outcome, Outcome::Held);
    assert_eq!((held.entries_before, held.entries_after), (10, 3));
    assert!(node.lookup("45.1.1.9").0, "the previous list stays");
    let health = node.feeds.health();
    let first_hold = health[0].held.clone().expect("held");
    assert_eq!((first_hold.entries, first_hold.previous_entries), (3, 10));
    assert!(!health[0].failing);
    assert!(node.layout.feeds_held_dir().join("l.held.cidr").is_file());

    let again = node.update("l").await;
    assert_eq!(
        again.outcome,
        Outcome::NotModified,
        "the held copy's ETag is sent"
    );
    assert_eq!(
        node.feeds.health()[0].held.as_ref().map(|held| held.at),
        Some(first_hold.at)
    );

    let applied = node.feeds.apply_held("l").await.expect("apply");
    assert_eq!(applied.outcome, Outcome::Updated);
    assert!(!node.lookup("45.1.1.9").0);
    assert!(node.lookup("45.1.1.3").0);
    assert!(node.feeds.health()[0].held.is_none());
    assert!(!node.layout.feeds_held_dir().join("l.held.cidr").exists());
    assert_eq!(node.update("l").await.outcome, Outcome::NotModified);
    assert!(
        node.feeds.apply_held("l").await.is_err(),
        "nothing is held now"
    );
}

#[tokio::test]
async fn garbage_or_an_empty_download_never_replaces_a_list() {
    let server = ListServer::start(None).await;
    server.serve("/l", Route::list(&addresses("45.1.1", 4), None));
    let node = Node::start(
        json!({ "sources": [source("l", "uptime", server.url("/l"), json!({"min_entries": 2}))] }),
    )
    .await;
    assert_eq!(node.update("l").await.outcome, Outcome::Updated);
    let good = node.read("uptime", "l");

    server.serve(
        "/l",
        Route::list("<html>\n<body>502 Bad Gateway</body>\n", None),
    );
    let garbage = node.update("l").await;
    assert_eq!(garbage.outcome, Outcome::Rejected);
    let error = garbage.error.expect("reason");
    assert!(
        error.contains("min_entries 2") && error.contains("<html>"),
        "{error}"
    );

    server.serve("/l", Route::list("", None));
    assert_eq!(node.update("l").await.outcome, Outcome::Rejected);
    server.serve(
        "/l",
        Route {
            status: 503,
            ..Route::default()
        },
    );
    let down = node.update("l").await;
    assert_eq!(down.outcome, Outcome::Failed);
    assert!(down.error.expect("reason").contains("503"));

    assert_eq!(node.read("uptime", "l"), good);
    let health = node.feeds.health();
    assert_eq!(health[0].consecutive_failures, 3);
    assert!(health[0].failing);
    assert_eq!(
        node.feeds.report().feeds[0].state.next_run,
        None,
        "manual feeds never retry"
    );
}

#[tokio::test]
async fn drop_lists_lose_bogons_and_protected_addresses_and_redownload_when_those_change() {
    let server = ListServer::start(None).await;
    server.serve(
        "/bad",
        Route::list(
            "45.12.0.0/24\n10.0.0.1\n0.0.0.0/0\n203.0.113.9\n46.1.2.3\n2a01:4f8::/32\n",
            Some("bad-1"),
        ),
    );
    let node = Node::start_with(
        json!({ "sources": [source("bad", "malicious", server.url("/bad"), json!({}))] }),
        OperatingMode::All,
        None,
        |layout| {
            std::fs::write(layout.ipsets_uptime_dir().join("own.cidr"), "45.12.0.77\n")
                .expect("uptime set");
        },
    )
    .await;

    let run = node.update("bad").await;
    assert_eq!(run.outcome, Outcome::Updated, "{:?}", run.error);
    assert_eq!(run.removed.too_broad, 1);
    assert_eq!(run.removed.bogons, 2);
    assert_eq!(run.removed.protected, 1);
    assert_eq!(run.entries_after, 3);
    assert_eq!(node.lookup("45.12.0.76"), (false, true));
    assert_eq!(
        node.lookup("45.12.0.77"),
        (true, false),
        "the monitor splits the /24"
    );
    assert_eq!(node.lookup("10.0.0.1"), (false, false));
    assert_eq!(node.lookup("203.0.113.9"), (false, false));
    assert!(!node.read("malicious", "bad").contains("0.0.0.0/0"));

    assert_eq!(node.update("bad").await.outcome, Outcome::NotModified);

    std::fs::write(
        node.layout.ipsets_uptime_dir().join("own.cidr"),
        "45.12.0.77\n45.12.0.5\n",
    )
    .expect("more monitors");
    node.ip_sets.reload().await.expect("reload");
    let rerun = node.update("bad").await;
    assert!(
        server.last_request("/bad").get(IF_NONE_MATCH).is_none(),
        "a full download"
    );
    assert_eq!(rerun.outcome, Outcome::Updated);
    assert_eq!(node.lookup("45.12.0.5"), (true, false));
}

#[tokio::test]
async fn https_redirects_are_followed_but_never_to_plain_http_or_past_three() {
    let (acceptor, fetcher) = tls_material();
    let server = ListServer::start(Some(acceptor)).await;
    let plain = ListServer::start(None).await;
    plain.serve("/list", Route::list("45.2.2.2\n", None));
    server.serve("/list", Route::list("45.2.2.1\n", None));
    server.serve("/moved", Route::redirect(302, "/list".into()));
    for hop in 1..=4 {
        server.serve(
            &format!("/hop{hop}"),
            Route::redirect(307, format!("/hop{}", hop + 1)),
        );
    }
    server.serve("/hop5", Route::list("45.2.2.5\n", None));
    server.serve("/downgrade", Route::redirect(301, plain.url("/list")));

    let sources: Vec<Value> = [
        ("moved", "/moved"),
        ("hops", "/hop1"),
        ("down", "/downgrade"),
        ("short", "/hop2"),
    ]
    .iter()
    .map(|(name, path)| {
        json!({ "name": name, "category": "uptime", "url": server.url(path), "min_entries": 1 })
    })
    .collect();
    let node = Node::start_with(
        json!({ "sources": sources }),
        OperatingMode::All,
        Some(fetcher),
        |_| {},
    )
    .await;

    assert_eq!(node.update("moved").await.outcome, Outcome::Updated);
    assert!(node.lookup("45.2.2.1").0);
    let hops = node.update("hops").await;
    assert_eq!(hops.outcome, Outcome::Failed);
    assert!(
        hops.error
            .expect("reason")
            .contains("more than 3 redirects")
    );
    assert_eq!(
        node.update("short").await.outcome,
        Outcome::Updated,
        "three redirects are fine"
    );
    let down = node.update("down").await;
    assert_eq!(down.outcome, Outcome::Failed);
    assert!(down.error.expect("reason").contains("from HTTPS"));
    assert!(!node.lookup("45.2.2.2").0);

    let untrusting = Node::start(json!({ "sources": [{
        "name": "moved", "category": "uptime", "url": server.url("/list"),
    }] }))
    .await;
    let refused = untrusting.update("moved").await;
    assert_eq!(refused.outcome, Outcome::Failed);
    assert!(refused.error.expect("reason").contains("TLS"));
}

#[tokio::test]
async fn gzip_bodies_are_streamed_and_size_and_line_limits_hold() {
    use tokio::io::AsyncWriteExt;
    async fn gzip(raw: &[u8]) -> Vec<u8> {
        let mut encoder = async_compression::tokio::write::GzipEncoder::new(Vec::new());
        encoder.write_all(raw).await.expect("write");
        encoder.shutdown().await.expect("finish");
        encoder.into_inner()
    }
    let server = ListServer::start(None).await;
    let mut listed = addresses("45.3.3", 200);
    listed.push_str(&"x".repeat(5000));
    listed.push_str("\n45.3.4.1\n");
    server.serve(
        "/gz",
        Route {
            status: 200,
            headers: vec![("content-encoding", "gzip".into())],
            body: gzip(listed.as_bytes()).await,
        },
    );
    let bomb = vec![b'#'; 64 * 1024];
    server.serve(
        "/bomb",
        Route {
            status: 200,
            headers: vec![("content-encoding", "gzip".into())],
            body: gzip(&bomb).await,
        },
    );
    server.serve("/big", Route::list(&addresses("45.3.5", 200), None));
    let node = Node::start(json!({ "sources": [
        source("gz", "uptime", server.url("/gz"), json!({})),
        source("bomb", "uptime", server.url("/bomb"), json!({ "max_bytes": 4096 })),
        source("big", "uptime", server.url("/big"), json!({ "max_bytes": 100 })),
    ] }))
    .await;

    let gz = node.update("gz").await;
    assert_eq!(gz.outcome, Outcome::Updated, "{:?}", gz.error);
    assert_eq!(gz.entries_after, 201);
    assert_eq!(gz.invalid_lines, 1, "the overlong line");
    assert_eq!(gz.bytes, listed.len() as u64);
    assert!(node.lookup("45.3.4.1").0);

    for name in ["bomb", "big"] {
        let run = node.update(name).await;
        assert_eq!(run.outcome, Outcome::Failed, "{name}");
        assert!(run.error.expect("reason").contains("max_bytes"), "{name}");
    }
}

#[tokio::test]
async fn a_scheduled_feed_runs_after_start_and_failures_retry_within_a_minute() {
    let server = ListServer::start(None).await;
    server.serve("/ok", Route::list("45.4.4.4\n", None));
    server.serve(
        "/down",
        Route {
            status: 503,
            ..Route::default()
        },
    );
    let node = Node::start(json!({ "sources": [
        source("ok", "uptime", server.url("/ok"), json!({ "schedule": { "every": "15m" } })),
        source("down", "uptime", server.url("/down"), json!({ "schedule": { "cron": "0 */2 * * *" } })),
    ] }))
    .await;
    let service = node.feeds.spawn();

    let mut ran = false;
    for _ in 0..100 {
        let report = node.feeds.report();
        let done = report
            .feeds
            .iter()
            .all(|feed| feed.state.last_attempt.is_some() && !feed.running);
        if done && node.file("uptime", "ok").is_file() {
            ran = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    service.shutdown().await;
    assert!(ran, "both feeds ran at start");
    assert!(node.lookup("45.4.4.4").0);

    let now = ditchddos_l7::challenge::unix_now();
    let report = node.feeds.report();
    let ok = report
        .feeds
        .iter()
        .find(|feed| feed.name == "ok")
        .expect("ok");
    let next = ok.state.next_run.expect("scheduled");
    assert!((now + 890..=now + 990).contains(&next), "{next} vs {now}");
    let down = report
        .feeds
        .iter()
        .find(|feed| feed.name == "down")
        .expect("down");
    let retry = down.state.next_run.expect("retry");
    assert!((now + 55..=now + 61).contains(&retry), "{retry} vs {now}");
    assert_eq!(down.state.retry_step, 1);
}

#[tokio::test]
async fn a_worker_fetches_only_when_each_node_fetches_for_itself() {
    let server = ListServer::start(None).await;
    server.serve("/l", Route::list("45.5.5.5\n", None));
    let sources = json!([source("l", "uptime", server.url("/l"), json!({}))]);

    let managed = Node::start_with(
        json!({ "sources": sources }),
        OperatingMode::WafOnly,
        None,
        |_| {},
    )
    .await;
    let err = managed
        .feeds
        .update_now(Some("l"))
        .await
        .expect_err("panel fetches");
    assert!(err.contains("panel"), "{err}");
    assert!(managed.feeds.health().is_empty());
    assert!(!managed.feeds.report().fetches_here);

    let own = Node::start_with(
        json!({ "fetch_on": "each_node", "sources": sources }),
        OperatingMode::WafOnly,
        None,
        |_| {},
    )
    .await;
    assert_eq!(own.update("l").await.outcome, Outcome::Updated);
    let config = own.engine.snapshot();
    let excluded = ditchddos_l7::feeds::sync_exclusions(&config);
    assert!(excluded.contains(&(
        ditchddos_l7::cluster::FileKind::Uptime,
        "l.cidr".to_string()
    )));

    let panel_only = Node::start_with(
        json!({ "fetch_on": "each_node", "sources": sources }),
        OperatingMode::PanelOnly,
        None,
        |_| {},
    )
    .await;
    assert!(panel_only.feeds.update_now(None).await.is_err());
}

#[tokio::test]
async fn a_file_that_differs_only_in_case_blocks_the_feed() {
    let server = ListServer::start(None).await;
    server.serve("/l", Route::list("45.6.6.6\n", None));
    let node = Node::start_with(
        json!({ "sources": [source("monitors", "uptime", server.url("/l"), json!({}))] }),
        OperatingMode::All,
        None,
        |layout| {
            std::fs::write(
                layout.ipsets_uptime_dir().join("Monitors.cidr"),
                "45.6.6.7\n",
            )
            .expect("twin");
        },
    )
    .await;
    let run = node.update("monitors").await;
    assert_eq!(run.outcome, Outcome::Failed);
    assert!(run.error.expect("reason").contains("Monitors.cidr"));
    assert!(!node.file("uptime", "monitors").exists());
    assert!(node.lookup("45.6.6.7").0);
}

#[cfg(unix)]
#[tokio::test]
async fn the_control_socket_runs_every_feed_and_reports_each() {
    use ditchddos_l7::control::{
        ControlReply, ControlRequest, ControlServer, ControlTargets, send,
    };
    let server = ListServer::start(None).await;
    server.serve("/a", Route::list("45.7.7.1\n", None));
    server.serve(
        "/b",
        Route {
            status: 404,
            ..Route::default()
        },
    );
    let node = Node::start(json!({ "sources": [
        source("a", "uptime", server.url("/a"), json!({})),
        source("b", "uptime", server.url("/b"), json!({})),
    ] }))
    .await;
    let socket = node.layout.control_socket();
    let control = ControlServer::start_with(
        &socket,
        ControlTargets {
            acme: None,
            feeds: Some(node.feeds.clone()),
        },
    )
    .await
    .expect("control socket");

    let reply = send(&socket, &ControlRequest::UpdateFeeds { name: None })
        .await
        .expect("reply");
    let ControlReply::FeedsUpdated { runs } = reply else {
        panic!("unexpected reply {reply:?}");
    };
    let outcomes: Vec<(String, Option<Outcome>)> = runs
        .iter()
        .map(|run| {
            (
                run.feed.clone(),
                run.record.as_ref().map(|record| record.outcome),
            )
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            ("a".into(), Some(Outcome::Updated)),
            ("b".into(), Some(Outcome::Failed))
        ]
    );

    let unknown = send(
        &socket,
        &ControlRequest::UpdateFeeds {
            name: Some("zzz".into()),
        },
    )
    .await
    .expect("reply");
    assert!(matches!(unknown, ControlReply::Failed { error } if error.contains("zzz")));
    let renew = send(
        &socket,
        &ControlRequest::RenewCertificate {
            domain: "a.example".into(),
        },
    )
    .await
    .expect("reply");
    assert!(matches!(renew, ControlReply::Failed { .. }));
    control.shutdown().await;
}
