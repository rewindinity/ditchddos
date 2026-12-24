use bytes::Bytes;
use ditchddos_l7::OperatingMode;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, FeedsConfig};
use ditchddos_l7::config_check::validate_config;
use ditchddos_l7::feeds::{Feeds, Fetcher, ImportRequest, Outcome, Pacing, RunRecord, Trigger};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::tls::crypto_provider;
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
            .find(|(seen, _)| seen == path || seen.starts_with(&format!("{path}?")))
            .map(|(_, headers)| headers.clone())
            .expect("requested")
    }

    fn requests(&self, full: &str) -> usize {
        self.seen
            .lock()
            .expect("seen")
            .iter()
            .filter(|(seen, _)| seen == full)
            .count()
    }
}

fn answer(
    routes: &Mutex<HashMap<String, Route>>,
    seen: &Mutex<Vec<(String, HeaderMap)>>,
    req: &Request<Incoming>,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    let full = req
        .uri()
        .path_and_query()
        .map_or_else(|| path.clone(), |full| full.as_str().to_owned());
    seen.lock()
        .expect("seen")
        .push((full.clone(), req.headers().clone()));
    let route = {
        let routes = routes.lock().expect("routes");
        routes.get(&full).or_else(|| routes.get(&path)).cloned()
    };
    let Some(route) = route else {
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
    let mut server = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)
        .expect("server config");
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certified.cert.der().clone()).expect("root");
    let client = rustls::ClientConfig::builder_with_provider(crypto_provider())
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
        Self::start_full(feeds, mode, fetcher, seed, None).await
    }

    async fn start_ripe(feeds: Value, ripe: &ListServer) -> Self {
        Self::start_full(feeds, OperatingMode::All, None, |_| {}, Some(ripe.url(""))).await
    }

    async fn start_full(
        feeds: Value,
        mode: OperatingMode,
        fetcher: Option<Fetcher>,
        seed: impl FnOnce(&DirectoryLayout),
        ripe: Option<String>,
    ) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        seed(&layout);
        let config = DitchConfig {
            node_id: "edge-1".to_string(),
            feeds: serde_json::from_value::<FeedsConfig>(feeds).expect("feeds"),
            // The list servers of these tests listen on loopback.
            allow_private_outbound: true,
            ..DitchConfig::default()
        };
        validate_config(&config).expect("valid configuration");
        // Written before the engine loads it: loading a default first would switch the
        // process-wide outbound policy back off under another test's fetch.
        ConfigEngine::write_file(layout.config_file(), &config).expect("write");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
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
        let feeds = match ripe {
            Some(base) => feeds.with_ripe(&base, FAST_RIPE),
            None => feeds,
        };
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

    fn country(&self, raw: &str) -> Option<String> {
        let ip: IpAddr = raw.parse().expect("ip");
        self.ip_sets.load().lookup(ip).country().map(str::to_owned)
    }

    fn has_country_file(&self, iso: &str) -> bool {
        self.file("geoip", iso).is_file()
    }
}

const FAST_RIPE: Pacing = Pacing {
    gap: Duration::from_millis(40),
    backoff: [Duration::from_millis(5); 3],
};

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
            feeds: Some(node.feeds.clone()),
            ..ControlTargets::default()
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

fn ripe_path(iso: &str) -> String {
    format!("/data/country-resource-list/data.json?resource={iso}&sourceapp=ditchddos")
}

fn ripe_answer(ipv4: &[&str], ipv6: &[&str]) -> Route {
    Route::list(
        &json!({
            "status": "ok",
            "messages": [],
            "data": { "query_time": "2026-11-04T00:00:00", "resources": { "asn": [], "ipv4": ipv4, "ipv6": ipv6 } },
        })
        .to_string(),
        None,
    )
}

#[tokio::test]
async fn a_user_agent_source_is_normalized_guarded_and_loaded() {
    let server = ListServer::start(None).await;
    server.serve(
        "/agents.csv",
        Route::list(
            "http_user_agent,metadata_fp_risk\n\
             *EvilScanner*,low\n\
             AcmeRipper/*,none\n\
             *Chrome*,low\n\
             curl/*,high\n",
            Some("\"v1\""),
        ),
    );
    let node = Node::start(json!({})).await;
    let mut config = (*node.engine.snapshot()).clone();
    config.agents = serde_json::from_value(json!({ "sources": [{
        "name": "suspicious",
        "category": "malicious",
        "url": server.url("/agents.csv"),
        "allow_insecure": true,
        "format": "csv",
        "syntax": "glob",
        "keep": { "column": "metadata_fp_risk", "values": ["none", "low"] },
        "min_entries": 2,
    }] }))
    .expect("agents");
    validate_config(&config).expect("valid");
    node.engine.save_local(config).expect("save");

    let run = node.update("suspicious").await;
    assert_eq!(run.outcome, Outcome::Updated, "{:?}", run.error);
    assert_eq!(run.entries_after, 3);
    let file = node.layout.agents_dir().join("malicious/suspicious.txt");
    let written = std::fs::read_to_string(&file).expect("set file");
    assert!(
        written.contains("User-Agent source `suspicious`"),
        "{written}"
    );
    assert!(
        written.contains("\n*evilscanner*\nacmeripper/*\n*chrome*\n"),
        "{written}"
    );

    let snapshot = node.ip_sets.snapshot();
    let agents = snapshot.agents();
    let set = agents
        .sets()
        .iter()
        .find(|set| set.name == "suspicious")
        .expect("loaded");
    assert_eq!(
        (set.patterns, set.browser_matches),
        (2, 1),
        "*chrome* matches browsers"
    );
    assert!(agents.has(agents.classify(b"AcmeRipper/2.0"), "malicious"));

    let again = node.update("suspicious").await;
    assert_eq!(again.outcome, Outcome::NotModified);
    let report = node.feeds.report();
    assert_eq!(report.agents.len(), 1);
    assert_eq!(report.agents[0].file, "malicious/suspicious.txt");

    server.serve(
        "/agents.csv",
        Route::list(
            "http_user_agent,metadata_fp_risk\n*Only*,low\n",
            Some("\"v2\""),
        ),
    );
    let refused = node.update("suspicious").await;
    assert_eq!(refused.outcome, Outcome::Rejected, "below min_entries");
    assert!(file.is_file(), "the previous set stays");
}

#[tokio::test]
async fn a_country_added_later_is_fetched_at_once_and_alone() {
    let ripe = ListServer::start(None).await;
    ripe.serve(&ripe_path("PL"), ripe_answer(&["45.10.0.0/16"], &[]));
    ripe.serve(&ripe_path("DE"), ripe_answer(&["45.20.0.0/16"], &[]));
    let node = Node::start_ripe(
        json!({ "countries": { "codes": ["PL"], "schedule": { "every": "24h" } } }),
        &ripe,
    )
    .await;
    let service = node.feeds.spawn();
    let wait_for = |iso: &'static str| {
        let node = &node;
        async move {
            for _ in 0..100 {
                if node.has_country_file(iso) && !node.feeds.countries_running() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            false
        }
    };
    assert!(wait_for("PL").await, "the first run fills PL");

    let mut config = (*node.engine.snapshot()).clone();
    config
        .feeds
        .countries
        .as_mut()
        .expect("countries")
        .codes
        .push("DE".into());
    node.engine.save_local(config).expect("save");
    let filled = wait_for("DE").await;
    service.shutdown().await;

    assert!(filled, "DE is fetched without waiting a day");
    assert_eq!(node.country("45.20.1.1").as_deref(), Some("DE"));
    assert_eq!(
        ripe.requests(&ripe_path("PL")),
        1,
        "PL is not fetched again"
    );
}

#[tokio::test]
async fn countries_configured_again_are_fetched_at_once() {
    let ripe = ListServer::start(None).await;
    ripe.serve(&ripe_path("PL"), ripe_answer(&["45.10.0.0/16"], &[]));
    ripe.serve(&ripe_path("DE"), ripe_answer(&["45.20.0.0/16"], &[]));
    let node = Node::start_ripe(json!({ "countries": { "codes": ["PL"] } }), &ripe).await;
    let service = node.feeds.spawn();
    let filled = async |iso: &str| {
        for _ in 0..100 {
            if node.has_country_file(iso) && !node.feeds.countries_running() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    };
    assert!(filled("PL").await);

    let mut config = (*node.engine.snapshot()).clone();
    let mut countries = config.feeds.countries.take().expect("countries");
    node.engine.save_local(config.clone()).expect("save");
    tokio::time::sleep(Duration::from_millis(300)).await;
    countries.codes = vec!["DE".into()];
    config.feeds.countries = Some(countries);
    node.engine.save_local(config).expect("save");

    let again = filled("DE").await;
    service.shutdown().await;
    assert!(again, "DE does not wait for the next scheduled run");
}

#[tokio::test]
async fn a_territory_without_addresses_does_not_fail_the_job() {
    let ripe = ListServer::start(None).await;
    ripe.serve(&ripe_path("PL"), ripe_answer(&["45.10.0.0/16"], &[]));
    ripe.serve(&ripe_path("BV"), ripe_answer(&[], &[]));
    let node = Node::start_ripe(
        json!({ "countries": { "codes": ["PL", "BV"], "schedule": "manual" } }),
        &ripe,
    )
    .await;
    let run = node
        .feeds
        .update_countries(None, Trigger::Manual)
        .await
        .expect("job");
    assert_eq!((run.outcome, run.error), (Outcome::Updated, None));
    assert!(!node.has_country_file("BV"));
    assert!(
        node.feeds
            .update_countries(None, Trigger::Retry)
            .await
            .is_err(),
        "nothing is left to retry"
    );

    ripe.serve(&ripe_path("PL"), ripe_answer(&[], &[]));
    let run = node
        .feeds
        .update_countries(None, Trigger::Manual)
        .await
        .expect("job");
    assert_eq!(
        run.outcome,
        Outcome::Failed,
        "a country that had addresses is not emptied"
    );
    assert_eq!(node.country("45.10.1.1").as_deref(), Some("PL"));
}

#[tokio::test]
async fn country_sets_come_from_ripestat_one_country_at_a_time() {
    let ripe = ListServer::start(None).await;
    ripe.serve(
        &ripe_path("PL"),
        ripe_answer(
            &["45.10.0.0/16", "46.174.211.0-46.174.215.255", "10.0.0.0/8"],
            &["2a01:110::/32"],
        ),
    );
    ripe.serve(&ripe_path("DE"), ripe_answer(&["45.20.0.0/16"], &[]));
    ripe.serve(
        &ripe_path("CN"),
        Route::list(
            r#"{"status":"error","messages":[["error","boom"]],"data":{}}"#,
            None,
        ),
    );
    let node = Node::start_ripe(
        json!({ "countries": {
            "codes": ["pl", "DE", "CN", "LI", "PL"],
            "overrides": { "LI": "upload" },
            "schedule": "manual",
        } }),
        &ripe,
    )
    .await;

    let started = std::time::Instant::now();
    let run = node
        .feeds
        .update_countries(None, Trigger::Manual)
        .await
        .expect("job");
    assert_eq!(run.outcome, Outcome::Failed, "one country failed");
    let error = run.error.expect("reason");
    assert!(
        error.contains("CN: RIPEstat answered status `error`: error: boom"),
        "{error}"
    );
    assert_eq!(ripe.requests(&ripe_path("CN")), 4, "three retries");
    assert_eq!(
        ripe.requests(&ripe_path("LI")),
        0,
        "uploaded countries are left alone"
    );
    assert!(
        started.elapsed() >= FAST_RIPE.gap * 5,
        "requests are paced: {:?}",
        started.elapsed()
    );
    let request = ripe.last_request("/data/country-resource-list/data.json");
    assert_eq!(request["accept"], "application/json");
    assert_eq!(
        request["user-agent"],
        concat!("ditchddos/", env!("CARGO_PKG_VERSION"))
    );

    let poland = node.read("geoip", "PL");
    assert!(
        poland.contains("country set `PL` from RIPEstat"),
        "{poland}"
    );
    assert!(
        poland.contains("resource=PL&sourceapp=ditchddos"),
        "{poland}"
    );
    assert!(
        poland.contains("46.174.211.0/24\n46.174.212.0/22\n"),
        "dashed ranges become prefixes: {poland}"
    );
    assert!(!poland.contains("10.0.0.0/8"), "bogons go");
    assert_eq!(node.country("46.174.212.9").as_deref(), Some("PL"));
    assert_eq!(node.country("2a01:110::1").as_deref(), Some("PL"));
    assert_eq!(node.country("45.20.1.1").as_deref(), Some("DE"));
    assert!(!node.has_country_file("CN"));

    let report = node.feeds.countries_report();
    let view = |iso: &str| {
        report
            .countries
            .iter()
            .find(|country| country.iso == iso)
            .cloned()
            .expect("listed")
    };
    assert_eq!(view("PL").provider.as_deref(), Some("ripe"));
    assert_eq!(view("PL").state.entries, 4);
    assert_eq!(view("PL").state.removed.bogons, 1);
    assert_eq!(view("LI").provider.as_deref(), Some("upload"));
    assert!(view("CN").state.last_error.is_some());
    let progress = report.progress.expect("progress");
    assert_eq!((progress.done, progress.total), (3, 3));
    assert!(progress.finished_at.is_some());
    assert_eq!(
        node.feeds.history("countries").expect("job history").len(),
        1
    );

    let config = node.engine.snapshot();
    assert_eq!(
        ditchddos_l7::feeds::owner_of(
            &config.feeds,
            ditchddos_l7::cluster::FileKind::Geoip,
            "pl.cidr"
        )
        .as_deref(),
        Some("countries")
    );
    assert_eq!(
        ditchddos_l7::feeds::owner_of(
            &config.feeds,
            ditchddos_l7::cluster::FileKind::Geoip,
            "LI.cidr"
        ),
        None
    );
    let err = node
        .feeds
        .update_countries(Some(vec!["li".into()]), Trigger::Manual)
        .await
        .expect_err("not from RIPEstat");
    assert!(err.contains("LI is filled by upload"), "{err}");

    ripe.serve(&ripe_path("CN"), ripe_answer(&["45.30.0.0/16"], &[]));
    let generation = node.ip_sets.load().generation();
    let retry = node
        .feeds
        .update_countries(None, Trigger::Retry)
        .await
        .expect("retry");
    assert_eq!(retry.outcome, Outcome::Updated);
    assert_eq!(
        ripe.requests(&ripe_path("PL")),
        1,
        "a retry asks only for what failed"
    );
    assert_eq!(node.country("45.30.0.1").as_deref(), Some("CN"));
    assert_eq!(node.ip_sets.load().generation(), generation + 1);

    let generation = node.ip_sets.load().generation();
    let again = node
        .feeds
        .update_countries(None, Trigger::Manual)
        .await
        .expect("again");
    assert_eq!(again.outcome, Outcome::Unchanged);
    assert_eq!(
        node.read("geoip", "PL"),
        poland,
        "an unchanged country is not rewritten"
    );
    assert_eq!(node.ip_sets.load().generation(), generation, "nor reloaded");

    ripe.serve(&ripe_path("DE"), ripe_answer(&[], &[]));
    ripe.serve(&ripe_path("PL"), ripe_answer(&["45.10.0.0/16"], &[]));
    let shrunk = node
        .feeds
        .update_countries(None, Trigger::Manual)
        .await
        .expect("shrunk");
    assert_eq!(shrunk.outcome, Outcome::Failed);
    assert!(
        shrunk
            .error
            .as_deref()
            .is_some_and(|e| e.contains("DE: 0 usable entries"))
    );
    assert_eq!(
        node.country("45.20.1.1").as_deref(),
        Some("DE"),
        "an empty answer keeps the set"
    );
    assert_eq!(
        node.country("46.174.212.9").as_deref(),
        Some("PL"),
        "a shrink is held"
    );
    let health = node.feeds.health();
    let job = health
        .iter()
        .find(|feed| feed.name == "countries")
        .expect("job health");
    assert!(job.held.is_some());
    let applied = node.feeds.apply_held_country("pl").await.expect("apply");
    assert_eq!(applied.outcome, Outcome::Updated);
    assert_eq!(node.country("46.174.212.9"), None);
    assert_eq!(node.country("45.10.0.1").as_deref(), Some("PL"));

    let each_node: DitchConfig = DitchConfig {
        feeds: serde_json::from_value(json!({
            "fetch_on": "each_node",
            "countries": { "codes": ["PL", "LI"], "overrides": { "LI": "upload" } },
        }))
        .expect("feeds"),
        ..DitchConfig::default()
    };
    let excluded = ditchddos_l7::feeds::sync_exclusions(&each_node);
    assert!(excluded.contains(&(ditchddos_l7::cluster::FileKind::Geoip, "PL.cidr".into())));
    assert!(!excluded.contains(&(ditchddos_l7::cluster::FileKind::Geoip, "LI.cidr".into())));
}

#[tokio::test]
async fn the_control_socket_name_countries_runs_the_ripestat_job() {
    let ripe = ListServer::start(None).await;
    ripe.serve(&ripe_path("DE"), ripe_answer(&["45.20.0.0/16"], &[]));
    let node = Node::start_ripe(
        json!({ "countries": { "codes": ["DE"], "schedule": { "every": "24h" } } }),
        &ripe,
    )
    .await;
    let runs = node.feeds.update_now(Some("countries")).await.expect("job");
    assert_eq!(runs[0].feed, "countries");
    assert_eq!(
        runs[0].record.as_ref().map(|r| r.outcome),
        Some(Outcome::Updated)
    );
    let all = node.feeds.update_now(None).await.expect("all");
    assert_eq!(all.len(), 1, "every feed includes the job");
    let job = node.feeds.countries_report().job;
    assert!(job.next_run.is_some(), "the job is scheduled after a run");

    let refused = validate_config(&DitchConfig {
        feeds: serde_json::from_value(json!({ "sources": [
            { "name": "Countries", "url": "https://lists.example/x", "category": "uptime" },
        ] }))
        .expect("feeds"),
        ..DitchConfig::default()
    });
    assert!(refused.expect_err("reserved").contains("RIPEstat job"));
}

fn announced_path(asn: u32) -> String {
    format!("/data/announced-prefixes/data.json?resource=AS{asn}&sourceapp=ditchddos")
}

fn overview_path(asn: u32) -> String {
    format!("/data/as-overview/data.json?resource=AS{asn}&sourceapp=ditchddos")
}

fn ripe_data(data: &Value) -> Route {
    Route::list(
        &json!({ "status": "ok", "messages": [["info", "low visibility excluded"]], "data": data })
            .to_string(),
        None,
    )
}

fn announced(prefixes: &[&str]) -> Route {
    let prefixes: Vec<Value> = prefixes
        .iter()
        .map(|prefix| json!({ "prefix": prefix, "timelines": [{ "starttime": "2026-10-23T08:00:00" }] }))
        .collect();
    ripe_data(&json!({ "prefixes": prefixes, "resource": "1" }))
}

fn holder(name: &str) -> Route {
    ripe_data(&json!({ "type": "as", "holder": name, "announced": true }))
}

#[tokio::test]
async fn asn_sets_and_groups_come_from_ripestat_announcements() {
    let ripe = ListServer::start(None).await;
    ripe.serve(
        &announced_path(64500),
        announced(&[
            "45.60.0.0/16",
            "45.60.0.0/16",
            "45.70.0.0/16",
            "45.80.0.0/16",
            "10.0.0.0/8",
            "2a0a:1000::/32",
        ]),
    );
    ripe.serve(&overview_path(64500), holder("EXAMPLE-NET Example Hosting"));
    ripe.serve(&announced_path(64501), announced(&["46.70.0.0/16"]));
    ripe.serve(&overview_path(64501), holder(""));
    ripe.serve(&announced_path(64502), announced(&["46.70.8.0/24"]));
    ripe.serve(
        &announced_path(64503),
        Route::list(
            r#"{"status":"error","messages":[["error","boom"]],"data":{}}"#,
            None,
        ),
    );
    let node = Node::start_ripe(
        json!({ "asns": {
            "numbers": ["AS64500", "64500"],
            "groups": { "Hosting": ["AS64501", "AS64502", "AS64503"] },
            "schedule": "manual",
        } }),
        &ripe,
    )
    .await;

    let run = node
        .feeds
        .update_asns(None, Trigger::Manual)
        .await
        .expect("job");
    assert_eq!(run.outcome, Outcome::Failed, "one AS failed");
    let error = run.error.expect("reason");
    assert!(
        error.contains("AS64503: RIPEstat answered status `error`"),
        "{error}"
    );
    assert_eq!(ripe.requests(&announced_path(64503)), 4, "three retries");
    assert_eq!(
        ripe.requests(&announced_path(64500)),
        1,
        "duplicates collapse"
    );

    let own = node.read("asn", "AS64500");
    assert!(
        own.contains("ASN set `AS64500` from RIPEstat announced-prefixes"),
        "{own}"
    );
    assert!(
        own.contains("resource=AS64500&sourceapp=ditchddos"),
        "{own}"
    );
    assert!(
        own.contains("45.60.0.0/16\n") && own.contains("2a0a:1000::/32\n"),
        "{own}"
    );
    assert!(!own.contains("10.0.0.0/8"), "bogons go");
    let group = node.read("asn", "group-hosting");
    assert!(group.contains("ASN group `hosting`"), "{group}");
    assert!(group.contains("46.70.0.0/16\n"), "{group}");
    assert!(
        !group.contains("46.70.8.0/24"),
        "the union is aggregated: {group}"
    );
    assert!(!node.file("asn", "AS64503").exists());

    let asn = |raw: &str| {
        let ip: IpAddr = raw.parse().expect("ip");
        node.ip_sets.load().lookup(ip).asn().map(str::to_owned)
    };
    assert_eq!(asn("45.60.1.1").as_deref(), Some("AS64500"));
    assert_eq!(asn("46.70.1.1").as_deref(), Some("AS64501"));
    assert_eq!(
        asn("46.70.8.9").as_deref(),
        Some("AS64502"),
        "the more-specific announcement names the AS"
    );

    let report = node.feeds.asns_report();
    let view = |name: &str| {
        report
            .asns
            .iter()
            .find(|view| view.name == name)
            .cloned()
            .expect("listed")
    };
    assert_eq!(
        view("AS64500").holder.as_deref(),
        Some("EXAMPLE-NET Example Hosting")
    );
    assert_eq!(view("AS64500").state.removed.bogons, 1);
    assert_eq!(view("AS64501").holder, None, "an empty holder is no name");
    assert_eq!(view("AS64502").groups, ["hosting"]);
    assert_eq!(
        view("group-hosting").members,
        ["AS64501", "AS64502", "AS64503"]
    );
    let group_error = view("group-hosting").state.last_error.unwrap_or_default();
    assert!(
        group_error.contains("no set yet for AS64503"),
        "{group_error}"
    );
    assert!(view("AS64503").state.last_error.is_some());
    let progress = report.progress.expect("progress");
    assert_eq!((progress.done, progress.total), (5, 5));

    let config = node.engine.snapshot();
    for file in ["AS64500.cidr", "as64501.cidr", "group-hosting.cidr"] {
        assert_eq!(
            ditchddos_l7::feeds::owner_of(
                &config.feeds,
                ditchddos_l7::cluster::FileKind::Asn,
                file
            )
            .as_deref(),
            Some("asns"),
            "{file}"
        );
    }
    assert_eq!(
        ditchddos_l7::feeds::owner_of(
            &config.feeds,
            ditchddos_l7::cluster::FileKind::Asn,
            "AS1.cidr"
        ),
        None
    );

    ripe.serve(&announced_path(64503), announced(&["47.80.0.0/16"]));
    let again = node
        .feeds
        .update_asns(None, Trigger::Manual)
        .await
        .expect("again");
    assert_eq!(again.outcome, Outcome::Updated, "{:?}", again.error);
    assert_eq!(
        ripe.requests(&overview_path(64500)),
        1,
        "a holder is asked for once"
    );
    let report = node.feeds.asns_report();
    let state = |name: &str| {
        report
            .asns
            .iter()
            .find(|view| view.name == name)
            .map(|view| view.state.clone())
            .expect("listed")
    };
    assert_eq!(
        state("AS64500").history.len(),
        0,
        "the report leaves history out"
    );
    assert_eq!(
        node.feeds.asn_history("AS64500").expect("history")[0].outcome,
        Outcome::Unchanged
    );
    assert!(node.read("asn", "group-hosting").contains("47.80.0.0/16"));

    ripe.serve(&announced_path(64500), announced(&["45.60.0.0/24"]));
    let only = node
        .feeds
        .update_asns(Some(vec!["as64500".into()]), Trigger::Manual)
        .await
        .expect("only one");
    assert_eq!(only.outcome, Outcome::Held, "{:?}", only.error);
    assert_eq!(
        asn("45.60.200.1").as_deref(),
        Some("AS64500"),
        "held, not applied"
    );
    let applied = node.feeds.apply_held_asn("AS64500").await.expect("apply");
    assert_eq!(applied.outcome, Outcome::Updated);
    assert_eq!(asn("45.60.200.1"), None);
    assert!(
        node.feeds
            .update_asns(Some(vec!["AS1".into()]), Trigger::Manual)
            .await
            .expect_err("unknown")
            .contains("not in feeds.asns")
    );

    let runs = node.feeds.update_now(Some("asns")).await.expect("by name");
    assert_eq!(runs[0].feed, "asns");
    assert!(node.feeds.history("asns").expect("job history").len() >= 3);
}

#[tokio::test]
async fn asn_pass_sets_are_protected_from_other_drop_lists() {
    let ripe = ListServer::start(None).await;
    ripe.serve(&announced_path(64510), announced(&["46.1.0.0/16"]));
    ripe.serve(&overview_path(64510), holder("PAY"));
    let server = ListServer::start(None).await;
    server.serve("/bad", Route::list("46.1.2.0/24\n45.9.9.0/24\n", None));
    let node = Node::start_ripe(
        json!({
            "sources": [source("bad", "malicious", server.url("/bad"), json!({}))],
            "asns": { "numbers": ["AS64510"], "schedule": "manual" },
        }),
        &ripe,
    )
    .await;
    node.feeds
        .update_asns(None, Trigger::Manual)
        .await
        .expect("job");
    assert_eq!(node.update("bad").await.outcome, Outcome::Updated);
    assert!(node.read("malicious", "bad").contains("46.1.2.0/24"));

    let mut config = (*node.engine.snapshot()).clone();
    config.xdp.xdp_asn_pass_sets = vec!["as64510".into()];
    validate_config(&config).expect("valid");
    node.engine.save_local(config).expect("save");
    assert_eq!(node.update("bad").await.outcome, Outcome::Updated);
    let bad = node.read("malicious", "bad");
    assert!(!bad.contains("46.1.2.0/24"), "{bad}");
    assert!(bad.contains("45.9.9.0/24"), "{bad}");

    let again = node
        .feeds
        .update_asns(None, Trigger::Manual)
        .await
        .expect("job");
    assert!(
        again.outcome.succeeded(),
        "a pass set never subtracts itself: {:?}",
        again.error
    );
    assert!(node.read("asn", "AS64510").contains("46.1.0.0/16"));
}

#[tokio::test]
async fn which_as_an_address_is_asked_once_a_day() {
    let ripe = ListServer::start(None).await;
    let path = "/data/network-info/data.json?resource=45.60.1.1&sourceapp=ditchddos";
    ripe.serve(
        path,
        ripe_data(&json!({ "asns": ["64500", "64999"], "prefix": "45.60.0.0/16" })),
    );
    ripe.serve(&overview_path(64500), holder("EXAMPLE"));
    ripe.serve(&overview_path(64999), holder("OTHER"));
    let node = Node::start_ripe(
        json!({ "asns": { "numbers": ["AS64500"], "schedule": "manual" } }),
        &ripe,
    )
    .await;
    let ip: IpAddr = "::ffff:45.60.1.1".parse().expect("ip");
    let lookup = node.feeds.lookup_network(ip).await.expect("lookup");
    assert_eq!(lookup.ip.to_string(), "45.60.1.1");
    assert_eq!(lookup.prefix.as_deref(), Some("45.60.0.0/16"));
    let found: Vec<(&str, Option<&str>, bool)> = lookup
        .asns
        .iter()
        .map(|asn| (asn.name.as_str(), asn.holder.as_deref(), asn.configured))
        .collect();
    assert_eq!(
        found,
        [
            ("AS64500", Some("EXAMPLE"), true),
            ("AS64999", Some("OTHER"), false)
        ]
    );
    let mut config = (*node.engine.snapshot()).clone();
    if let Some(asns) = &mut config.feeds.asns {
        asns.numbers.push("AS64999".into());
    }
    node.engine.save_local(config).expect("save");
    let cached = node.feeds.lookup_network(ip).await.expect("cached");
    assert_eq!(ripe.requests(path), 1);
    assert!(
        cached.asns.iter().all(|asn| asn.configured),
        "whether an AS is configured is current, not cached"
    );
}

#[test]
fn asn_configurations_are_checked_and_their_files_kept_out_of_each_node_sync() {
    let each_node = DitchConfig {
        feeds: serde_json::from_value(json!({
            "fetch_on": "each_node",
            "asns": { "numbers": ["AS1"], "groups": { "g": ["AS2"] } },
        }))
        .expect("feeds"),
        ..DitchConfig::default()
    };
    validate_config(&each_node).expect("valid");
    let excluded = ditchddos_l7::feeds::sync_exclusions(&each_node);
    for file in ["AS1.cidr", "AS2.cidr", "group-g.cidr"] {
        assert!(
            excluded.contains(&(ditchddos_l7::cluster::FileKind::Asn, file.into())),
            "{file}"
        );
    }
    for (feeds, needle) in [
        (json!({ "asns": { "numbers": ["ASX"] } }), "no AS number"),
        (
            json!({ "asns": { "groups": { "a b": ["AS1"] } } }),
            "no group name",
        ),
        (
            json!({ "asns": { "numbers": ["AS1"], "schedule": { "every": "1h" } } }),
            "6 hours",
        ),
        (
            json!({ "sources": [{ "name": "ASNS", "url": "https://l.example/x", "category": "uptime" }] }),
            "RIPEstat job",
        ),
    ] {
        let config = DitchConfig {
            feeds: serde_json::from_value(feeds).expect("feeds"),
            ..DitchConfig::default()
        };
        let err = validate_config(&config).expect_err(needle);
        assert!(err.contains(needle), "{needle}: {err}");
    }
}

/// A ustar archive, as `tar czf` writes one.
fn tar_gz(files: &[(&str, &str)]) -> Vec<u8> {
    use std::io::Write;
    let mut archive = Vec::new();
    for (name, body) in files {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..107].copy_from_slice(b"0000644");
        header[108..115].copy_from_slice(b"0000000");
        header[116..123].copy_from_slice(b"0000000");
        header[124..135].copy_from_slice(format!("{:011o}", body.len()).as_bytes());
        header[136..147].copy_from_slice(b"00000000000");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        archive.extend_from_slice(&header);
        archive.extend_from_slice(body.as_bytes());
        archive.resize(archive.len().next_multiple_of(512), 0);
    }
    archive.extend_from_slice(&[0; 1024]);
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&archive).expect("gzip");
    encoder.finish().expect("gzip")
}

fn gzip_bytes(raw: &str) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(raw.as_bytes()).expect("gzip");
    encoder.finish().expect("gzip")
}

const DBIP: &str = "0.0.0.0,0.255.255.255,ZZ\n\
                    45.10.0.0,45.10.255.255,PL\n\
                    46.174.211.0,46.174.215.255,PL\n\
                    45.20.0.0,45.20.255.255,DE\n\
                    45.30.0.0,45.30.255.255,CN\n\
                    45.40.0.0,45.40.255.255,FR\n\
                    2a01:110::,2a01:110:ffff:ffff:ffff:ffff:ffff:ffff,PL\n";

#[tokio::test]
async fn a_country_database_feed_fills_only_its_countries_and_keeps_its_url_secret() {
    let server = ListServer::start(None).await;
    server.serve(
        "/db.csv.gz",
        Route {
            status: 200,
            headers: vec![("etag", "\"db-1\"".into())],
            body: gzip_bytes(DBIP),
        },
    );
    let url = format!("{}?license_key=vendor-secret", server.url("/db.csv.gz"));
    let node = Node::start(json!({
        "sources": [{
            "name": "dbip", "category": "geoip", "format": "csv", "url": url,
            "allow_insecure": true, "csv": { "layout": "dbip_country_lite" },
        }],
        "countries": {
            "provider": "upload",
            "codes": ["PL", "DE", "FR"],
            "overrides": { "PL": "dbip", "DE": "dbip" },
        },
    }))
    .await;

    let run = node.update("dbip").await;
    assert_eq!(run.outcome, Outcome::Updated, "{:?}", run.error);
    assert_eq!(
        run.entries_after, 5,
        "a range counts once per prefix it covers"
    );
    assert_eq!(node.country("46.174.212.1").as_deref(), Some("PL"));
    assert_eq!(node.country("2a01:110::5").as_deref(), Some("PL"));
    assert_eq!(node.country("45.20.0.1").as_deref(), Some("DE"));
    assert!(
        !node.has_country_file("FR"),
        "FR is uploaded by the operator"
    );
    assert!(!node.has_country_file("CN"), "CN is assigned to nobody");
    let poland = node.read("geoip", "PL");
    assert!(poland.contains("from feed `dbip`"), "{poland}");
    assert!(!poland.contains("vendor-secret"), "{poland}");

    let report = node.feeds.report();
    let view = &report.feeds[0];
    assert_eq!(view.file, "geoip/DE.cidr, geoip/PL.cidr");
    let shown = serde_json::to_string(&report).expect("json");
    assert!(!shown.contains("vendor-secret"), "{shown}");
    let countries = serde_json::to_string(&node.feeds.countries_report()).expect("json");
    assert!(!countries.contains("vendor-secret"), "{countries}");

    // The state still holds the old URL once the feed has another one.
    let before = (*node.engine.snapshot()).clone();
    let mut config = before.clone();
    config.feeds.sources[0].url = Some(server.url("/other.csv.gz"));
    node.engine.save_local(config).expect("save");
    let countries = serde_json::to_string(&node.feeds.countries_report()).expect("json");
    assert!(!countries.contains("vendor-secret"), "{countries}");
    node.engine.save_local(before).expect("save");

    assert_eq!(node.update("dbip").await.outcome, Outcome::NotModified);

    let archive = ListServer::start(None).await;
    archive.serve(
        "/countries.tar.gz",
        Route {
            status: 200,
            headers: Vec::new(),
            body: tar_gz(&[
                ("db/PL.cidr", "45.50.0.0/16\n"),
                ("db/de.txt", "45.60.0.0/16\n"),
                ("db/README", "not a list"),
            ]),
        },
    );
    let tarred = Node::start(json!({
        "sources": [{
            "name": "own", "category": "geoip", "format": "archive",
            "url": archive.url("/countries.tar.gz"), "allow_insecure": true,
        }],
        "countries": { "provider": "own", "codes": ["PL", "DE", "CZ"] },
    }))
    .await;
    let run = tarred.update("own").await;
    assert_eq!(
        run.outcome,
        Outcome::Failed,
        "CZ is missing from the archive"
    );
    assert!(run.error.expect("reason").contains("CZ: 0 usable entries"));
    assert_eq!(tarred.country("45.60.0.1").as_deref(), Some("DE"));
    assert_eq!(tarred.country("45.50.0.1").as_deref(), Some("PL"));
}

#[tokio::test]
async fn an_imported_database_writes_what_no_feed_fills() {
    let ripe = ListServer::start(None).await;
    let node = Node::start_ripe(
        json!({ "countries": {
            "codes": ["PL", "DE"], "overrides": { "DE": "upload" }, "schedule": "manual",
        } }),
        &ripe,
    )
    .await;
    let request = |dry_run, only: Option<Vec<String>>, format| ImportRequest {
        format,
        csv: Default::default(),
        only,
        dry_run,
    };
    let csv = ditchddos_l7::config::FeedFormat::Csv;
    let preview = node
        .feeds
        .import_countries(DBIP.as_bytes().to_vec(), request(true, None, csv))
        .await
        .expect("preview");
    assert_eq!(preview.database.rows, 7);
    assert_eq!(preview.database.unknown_country, 1);
    assert_eq!(preview.database.sample.len(), 5);
    assert_eq!(preview.skipped.len(), 1);
    assert_eq!(preview.skipped[0].written_by, "countries");
    let previewed: Vec<&str> = preview.countries.iter().map(|c| c.iso.as_str()).collect();
    assert_eq!(previewed, ["CN", "DE", "FR"]);
    assert!(!node.has_country_file("DE"), "a preview writes nothing");

    let imported = node
        .feeds
        .import_countries(gzip_bytes(DBIP), request(false, None, csv))
        .await
        .expect("import");
    assert!(
        imported
            .countries
            .iter()
            .all(|c| c.outcome == Outcome::Updated)
    );
    assert_eq!(node.country("45.20.0.1").as_deref(), Some("DE"));
    assert_eq!(node.country("45.40.0.1").as_deref(), Some("FR"));
    assert!(!node.has_country_file("PL"), "RIPEstat fills PL");

    let archive = tar_gz(&[("CZ.cidr", "45.70.0.0/16\n"), ("FR.cidr", "45.80.0.0/16\n")]);
    let only = node
        .feeds
        .import_countries(
            archive,
            request(
                false,
                Some(vec!["cz".into()]),
                ditchddos_l7::config::FeedFormat::Archive,
            ),
        )
        .await
        .expect("archive");
    assert_eq!(only.countries.len(), 1);
    assert_eq!(node.country("45.70.0.1").as_deref(), Some("CZ"));
    assert_eq!(
        node.country("45.40.0.1").as_deref(),
        Some("FR"),
        "only CZ was asked for"
    );
    let report = node.feeds.countries_report();
    let cz = report
        .countries
        .iter()
        .find(|c| c.iso == "CZ")
        .expect("listed");
    assert_eq!(cz.provider, None);
    assert_eq!(cz.state.url.as_deref(), Some("upload"));
}

#[tokio::test]
async fn an_xdp_only_set_stays_listed_but_leaves_the_l7_table() {
    let server = ListServer::start(None).await;
    server.serve("/bad", Route::list("45.9.9.0/24\n", None));
    let node = Node::start(json!({ "sources": [source(
        "bad",
        "malicious",
        server.url("/bad"),
        json!({ "layers": ["xdp"] }),
    )] }))
    .await;
    assert_eq!(node.update("bad").await.outcome, Outcome::Updated);
    assert_eq!(node.lookup("45.9.9.1"), (false, true));
    assert!(node.feeds.report().feeds[0].xdp_only);

    let key = (
        ditchddos_l7::ipset::IpSetCategory::Malicious,
        "bad".to_string(),
    );
    let changed = node
        .ip_sets
        .set_xdp_only([key].into_iter().collect())
        .await
        .expect("reload");
    assert!(changed);
    assert_eq!(node.lookup("45.9.9.1"), (false, false));
    let snapshot = node.ip_sets.load();
    let set = snapshot
        .sets()
        .iter()
        .find(|set| set.name == "bad")
        .expect("listed");
    assert!(!set.in_l7);

    node.ip_sets
        .set_xdp_only(Default::default())
        .await
        .expect("reload");
    assert_eq!(node.lookup("45.9.9.1"), (false, true));

    for (layers, needle) in [
        (json!(["l7"]), "must include"),
        (json!(["xdp"]), "only malicious"),
    ] {
        let config = DitchConfig {
            feeds: serde_json::from_value(json!({ "sources": [
                { "name": "m", "url": "https://lists.example/m", "category": "uptime", "layers": layers },
            ] }))
            .expect("feeds"),
            ..DitchConfig::default()
        };
        let err = validate_config(&config).expect_err(needle);
        assert!(err.contains(needle), "{err}");
    }
}

fn rss_kib(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .expect("status")
        .lines()
        .find_map(|line| {
            line.strip_prefix(field)?
                .trim()
                .strip_suffix("kB")?
                .trim()
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

/// `DITCHDDOS_TEST_BITWIRE=<inbound.txt> cargo test --release --test feeds bitwire -- --ignored
/// --nocapture --exact`: the real list through the whole feed path, with timings and memory.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the downloaded bitwire list"]
async fn bitwire_scale() {
    let path = std::env::var_os("DITCHDDOS_TEST_BITWIRE")
        .expect("set DITCHDDOS_TEST_BITWIRE to the downloaded bitwire inbound.txt");
    let list = std::fs::read(path).expect("list");
    let server = ListServer::start(None).await;
    server.serve(
        "/inbound.txt",
        Route {
            status: 200,
            headers: vec![("etag", "\"bitwire\"".into())],
            body: list,
        },
    );
    let node = Node::start(json!({ "sources": [{
        "name": "bitwire", "preset": "bitwire_inbound", "url": server.url("/inbound.txt"),
        "allow_insecure": true, "layers": ["xdp"],
    }] }))
    .await;
    let baseline = rss_kib("VmRSS:");

    let first = node.update("bitwire").await;
    assert_eq!(first.outcome, Outcome::Updated, "{:?}", first.error);
    let after_first = rss_kib("VmRSS:");
    let peak = rss_kib("VmHWM:");
    let state = node.feeds.report().feeds[0].state.clone();
    println!(
        "first update: {} ms, {} bytes, {} entries, {} IPv4 + {} IPv6 prefixes, removed {:?}",
        first.duration_ms,
        first.bytes,
        first.entries_after,
        state.prefixes_v4,
        state.prefixes_v6,
        first.removed
    );
    println!(
        "RSS: {baseline} KiB before, {after_first} KiB with the set in the L7 table, peak {peak} KiB"
    );

    let unchanged = node.update("bitwire").await;
    println!(
        "304 update: {} ms, outcome {:?}",
        unchanged.duration_ms, unchanged.outcome
    );
    let without_etag = Route {
        headers: Vec::new(),
        ..server.routes.lock().expect("routes")["/inbound.txt"].clone()
    };
    server.serve("/inbound.txt", without_etag);
    let generation = node.ip_sets.load().generation();
    let full = node.update("bitwire").await;
    assert_eq!(full.outcome, Outcome::Unchanged);
    assert_eq!(
        node.ip_sets.load().generation(),
        generation,
        "nothing reloads"
    );
    println!(
        "full download of an unchanged list: {} ms",
        full.duration_ms
    );

    let started = std::time::Instant::now();
    node.ip_sets.reload().await.expect("reload");
    println!(
        "an L7 reload with the set: {} ms",
        started.elapsed().as_millis()
    );
    let key = (
        ditchddos_l7::ipset::IpSetCategory::Malicious,
        "bitwire".to_string(),
    );
    let started = std::time::Instant::now();
    node.ip_sets
        .set_xdp_only([key].into_iter().collect())
        .await
        .expect("skip");
    println!(
        "an L7 reload leaving it to XDP: {} ms, RSS {} KiB",
        started.elapsed().as_millis(),
        rss_kib("VmRSS:")
    );
}
