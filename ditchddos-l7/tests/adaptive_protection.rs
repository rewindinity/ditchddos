use bytes::Bytes;
use ditchddos_l7::adaptive;
use ditchddos_l7::config::{
    AdaptiveMode, ConfigEngine, DitchConfig, DomainConfig, RepeatBansConfig,
};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::metrics::metrics;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::under_attack::UnderAttack;
use ditchddos_l7::waf::WafEngine;
use http::header::{HOST, USER_AGENT};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

mod common;
use common::connect_from;

const BROWSER: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36";

/// A backend with four workers: `/slow` keeps one busy for 300 ms and anything else for 5 ms, so
/// requests queue up in it as they do in a real application.
#[derive(Clone)]
struct Backend {
    addr: SocketAddr,
    most_at_once: Arc<AtomicUsize>,
}

impl Backend {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let backend = Self {
            addr: listener.local_addr().expect("addr"),
            most_at_once: Arc::default(),
        };
        let workers = Arc::new(Semaphore::new(4));
        let waiting = Arc::new(AtomicUsize::new(0));
        let most = Arc::clone(&backend.most_at_once);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (workers, waiting, most) = (
                    Arc::clone(&workers),
                    Arc::clone(&waiting),
                    Arc::clone(&most),
                );
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let (workers, waiting, most) = (
                            Arc::clone(&workers),
                            Arc::clone(&waiting),
                            Arc::clone(&most),
                        );
                        async move {
                            let now = waiting.fetch_add(1, Ordering::SeqCst) + 1;
                            most.fetch_max(now, Ordering::SeqCst);
                            let work = if req.uri().path() == "/slow" { 300 } else { 5 };
                            {
                                let _worker = workers.acquire().await.expect("worker");
                                tokio::time::sleep(Duration::from_millis(work)).await;
                            }
                            waiting.fetch_sub(1, Ordering::SeqCst);
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        backend
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

struct Edge {
    _tmp: TempDir,
    server: L7Server,
    host: &'static str,
}

impl Edge {
    /// Each test has a domain of its own, as the counters belong to the process.
    async fn start(
        host: &'static str,
        backend: &Backend,
        change: impl FnOnce(&mut DitchConfig),
    ) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": host,
            "mode": { "type": "proxy", "backend_url": format!("http://{}", backend.addr) },
            "uptime_monitor": { "enabled": false },
        }))
        .expect("domain");
        domain.waf.rate_limit.enabled = false;
        let mut config = DitchConfig {
            server_secret_key: "0123456789abcdef0123456789abcdef".to_string(),
            domains: vec![domain],
            ..DitchConfig::default()
        };
        config.adaptive.mode = AdaptiveMode::Enforce;
        config.notifications.attack_detection.start_after_secs = 3;
        change(&mut config);
        ditchddos_l7::config_check::validate_config(&config).expect("valid");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        engine.save_local(config).expect("save");
        let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
        let under_attack =
            UnderAttack::load(layout.under_attack_file(), layout.under_attack_local_file())
                .expect("state");
        // What an earlier run learnt: a page takes 10 ms and three are in flight at most.
        let baselines = layout.detector_baselines_file();
        let saved = serde_json::json!({ "domains": { host: {
            "baseline": 2.0, "samples": 600, "saved_at": now(),
            "backend": { "latency_secs": 0.01, "in_flight": 3.0, "samples": 600 },
        } } });
        std::fs::write(&baselines, saved.to_string()).expect("baselines");
        let server = L7Server::builder(engine)
            .detector_baselines(baselines)
            .ip_sets(ip_sets.clone())
            .waf_engine(WafEngine::standard(ip_sets))
            .under_attack(under_attack)
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");
        Self {
            _tmp: tmp,
            server,
            host,
        }
    }

    async fn get(&self, from: &str, path: &str) -> StatusCode {
        get(self.server.http_addr(), self.host, from, path).await
    }

    fn hits(&self, rule: &str) -> u64 {
        metrics().rule_hits(self.host, rule)
    }

    fn observed(&self, rule: &str) -> u64 {
        metrics()
            .observed_requests(self.host)
            .get(rule)
            .copied()
            .unwrap_or_default()
    }

    /// `bots` addresses that each ask for the slow page over and over, below any limit on the
    /// number of requests, until `done` or for 15 s. Returns the statuses they got.
    async fn flood_until(&self, bots: u8, done: impl AsyncFn() -> bool) -> Vec<StatusCode> {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let (statuses, ()) = tokio::join!(self.flood(bots, 15, stopped), async {
            while !done().await && !stop.is_closed() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let _ = stop.send(true);
        });
        statuses
    }

    async fn flood(
        &self,
        bots: u8,
        secs: u64,
        stopped: tokio::sync::watch::Receiver<bool>,
    ) -> Vec<StatusCode> {
        let addr = self.server.http_addr();
        let host = self.host;
        let until = tokio::time::Instant::now() + Duration::from_secs(secs);
        let mut tasks = tokio::task::JoinSet::new();
        for bot in 0..bots {
            let stopped = stopped.clone();
            tasks.spawn(async move {
                let mut statuses = Vec::new();
                while tokio::time::Instant::now() < until && !*stopped.borrow() {
                    statuses.push(get(addr, host, &format!("127.0.2.{}", bot + 1), "/slow").await);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                statuses
            });
        }
        drop(stopped);
        tasks.join_all().await.into_iter().flatten().collect()
    }
}

async fn get(addr: SocketAddr, host: &str, from: &str, path: &str) -> StatusCode {
    let tcp = connect_from(from, addr).await;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("http1");
    tokio::spawn(connection);
    let req = Request::builder()
        .uri(path)
        .header(HOST, host)
        .header(USER_AGENT, BROWSER)
        .body(Empty::<Bytes>::new())
        .expect("request");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let _ = resp.into_body().collect().await;
    status
}

#[tokio::test(flavor = "multi_thread")]
async fn few_but_expensive_requests_are_held_back_and_open_an_incident() {
    let backend = Backend::spawn().await;
    let edge = Edge::start("strained.example", &backend, |config| {
        // Judged by the backend alone: neither the clients' budgets nor their number.
        config.adaptive.client_backend_secs = 0;
        config.adaptive.behaviour_score = 0;
        config.under_attack.auto = false;
        config.domains[0].optimization.cache.rules = Some(vec![
            serde_json::from_value(serde_json::json!({
                "id": "errors", "action": "cache",
                "when": { "match_type": "prefix", "pattern": "/cached" },
                "edge_ttl": { "mode": "override", "secs": 0 },
                "status_ttl": { "5xx": 600 },
            }))
            .expect("rule"),
        ]);
    })
    .await;
    let flood = edge
        .flood_until(80, async || {
            edge.hits(adaptive::BACKEND_RULE_ID) > 0
                && edge
                    .server
                    .detector()
                    .incidents(now())
                    .iter()
                    .any(|incident| incident.strained)
        })
        .await;

    assert!(edge.hits(adaptive::BACKEND_RULE_ID) > 0, "{flood:?}");
    assert!(flood.contains(&StatusCode::SERVICE_UNAVAILABLE));
    let incidents = edge.server.detector().incidents(now());
    let incident = incidents.first().expect("an incident");
    assert!(incident.strained, "{incident:?}");
    assert!(
        incident.peak.rps < 200,
        "far under the 200 requests a second that open one by number: {incident:?}"
    );

    backend.most_at_once.store(0, Ordering::SeqCst);
    let (_stop, never) = tokio::sync::watch::channel(false);
    let (limited, refused) = tokio::join!(edge.flood(80, 4, never), async {
        for _ in 0..200 {
            if edge.get("127.0.7.1", "/cached").await == StatusCode::SERVICE_UNAVAILABLE {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    });
    assert!(refused, "a stranger was held back on the cached page");
    assert_eq!(
        edge.get("127.0.7.2", "/cached").await,
        StatusCode::OK,
        "one client's refusal must not be served to others from the cache"
    );
    let most = backend.most_at_once.load(Ordering::SeqCst);
    assert!(most <= 60, "{most} at the backend at once, of 80 bots");
    assert!(limited.contains(&StatusCode::OK), "some still get through");
}

#[tokio::test(flavor = "multi_thread")]
async fn observing_counts_and_stops_nothing() {
    let backend = Backend::spawn().await;
    let edge = Edge::start("watched.example", &backend, |config| {
        config.adaptive.mode = AdaptiveMode::Observe;
        config.adaptive.client_backend_secs = 1;
        config.under_attack.auto = false;
    })
    .await;

    for _ in 0..8 {
        assert_eq!(edge.get("127.0.3.1", "/slow").await, StatusCode::OK);
    }

    assert!(edge.observed(adaptive::COST_RULE_ID) > 0);
    assert_eq!(edge.hits(adaptive::COST_RULE_ID), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_uses_up_its_backend_time_is_challenged_then_refused() {
    let backend = Backend::spawn().await;
    let edge = Edge::start("costly.example", &backend, |config| {
        config.adaptive.client_backend_secs = 1;
        config.adaptive.behaviour_score = 0;
        config.under_attack.auto = false;
        config.under_attack.bypass_paths = vec![
            serde_json::from_str(r#"{ "match_type": "prefix", "pattern": "/slow" }"#)
                .expect("path"),
        ];
    })
    .await;

    // An API path: never challenged, refused only at four times the budget.
    let mut api = Vec::new();
    for _ in 0..16 {
        api.push(edge.get("127.0.4.1", "/slow").await);
    }
    assert_eq!(api[..13], [StatusCode::OK; 13], "{api:?}");
    assert_eq!(api.last(), Some(&StatusCode::TOO_MANY_REQUESTS), "{api:?}");
    assert!(edge.hits(adaptive::EXCESS_RULE_ID) > 0);

    for _ in 0..4 {
        assert_eq!(edge.get("127.0.4.2", "/slow").await, StatusCode::OK);
    }
    assert_ne!(edge.get("127.0.4.2", "/").await, StatusCode::OK);
    assert!(edge.hits(adaptive::COST_RULE_ID) > 0);
    assert_eq!(edge.get("127.0.4.3", "/").await, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cache_busting_client_is_challenged_and_a_reader_is_not() {
    let backend = Backend::spawn().await;
    let edge = Edge::start("busted.example", &backend, |config| {
        config.under_attack.auto = false;
    })
    .await;

    let mut statuses = Vec::new();
    for n in 0..200 {
        statuses.push(edge.get("127.0.5.1", &format!("/search?q={n}")).await);
    }
    assert_eq!(statuses[..100], [StatusCode::OK; 100]);
    assert_ne!(statuses.last(), Some(&StatusCode::OK));
    assert!(edge.hits(adaptive::BEHAVIOUR_RULE_ID) > 0);

    for n in 0..200 {
        let path = format!("/articles/{}", n % 50);
        assert_eq!(edge.get("127.0.5.2", &path).await, StatusCode::OK);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_overloaded_backend_turns_under_attack_on() {
    let backend = Backend::spawn().await;
    let edge = Edge::start("auto.example", &backend, |config| {
        config.adaptive.client_backend_secs = 0;
        config.adaptive.behaviour_score = 0;
        config.repeat_bans = RepeatBansConfig::default();
    })
    .await;
    edge.flood_until(80, async || {
        edge.get("127.0.6.1", "/").await != StatusCode::OK && edge.hits("under-attack") > 0
    })
    .await;

    assert_ne!(edge.get("127.0.6.2", "/").await, StatusCode::OK);
    assert!(edge.hits("under-attack") > 0);
}
