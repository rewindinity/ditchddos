use bytes::Bytes;
use ditchddos_l7::bans::{BanScope, ManualBan, ManualBans};
use ditchddos_l7::cluster::{
    ClusterError, ClusterManager, NodeState, NodeStatus, WorkerApi, WorkerApiContext,
};
use ditchddos_l7::config::{
    ChallengeConfig, ClusterConfig, ClusterTlsConfig, ConfigEngine, CorsConfig, DitchConfig,
    DomainConfig, DomainLimits, DomainMode, DomainWafConfig, ErrorPageConfig, HeadersConfig,
    OptimizationConfig, PathMatchType, ProtocolConfig, PullListener, PullSource, SyncScope,
    TlsCertConfig, UptimeMonitorConfig, WafAction,
};
use ditchddos_l7::error_pages::ErrorPages;
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::tls::{AcmeChallengeStore, AcmeManager, crypto_provider};
use ditchddos_l7::waf::{BanPreset, BanRequest, BanSink, WafEngine};
use ditchddos_l7::xdp::{BanTable, XdpControl};
use http::header::{AUTHORIZATION, CONTENT_LENGTH, HOST, USER_AGENT};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

mod common;
use common::eventually;

const API_KEY: &str = "cluster-test-api-key-0123456789abcdef";
const SECRET: &str = "shared-server-secret-0123456789abcdef";
const SITE: &str = "site.example.com";
const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0";

fn static_domain(name: &str, root: &Path) -> DomainConfig {
    DomainConfig {
        access: Default::default(),
        domain: name.to_string(),
        mode: DomainMode::Static {
            root_dir: root.to_path_buf(),
        },
        protocols: ProtocolConfig::default(),
        tls: TlsCertConfig::default(),
        limits: DomainLimits::default(),
        optimization: OptimizationConfig::default(),
        uptime_monitor: UptimeMonitorConfig::default(),
        waf: DomainWafConfig::default(),
        error_pages: ErrorPageConfig::default(),
        challenge: ChallengeConfig::default(),
        cors: CorsConfig::default(),
        headers: HeadersConfig::default(),
        redirects: Vec::new(),
        waiting_room: Default::default(),
    }
}

fn layout_in(dir: &Path) -> DirectoryLayout {
    let layout = DirectoryLayout::new(dir);
    layout.ensure_directories().expect("directories");
    layout
}

struct Worker {
    tmp: TempDir,
    layout: DirectoryLayout,
    engine: ConfigEngine,
    ip_sets: IpSetManager,
    bans: BanTable,
    manual: ManualBans,
    server: L7Server,
    api: WorkerApi,
    url: String,
}

impl Worker {
    async fn start(node_id: &str) -> Self {
        Self::start_with(node_id, |_, _| {}, "http").await
    }

    async fn start_with(
        node_id: &str,
        adjust: impl FnOnce(&mut DitchConfig, &Path),
        scheme: &str,
    ) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let layout = layout_in(tmp.path());
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");

        let mut config = DitchConfig {
            node_id: node_id.to_string(),
            server_secret_key: format!("{node_id}-own-secret-0123456789abcdef0123"),
            cluster: ClusterConfig {
                api_key: Some(API_KEY.to_string()),
                api_bind: "127.0.0.1:0".to_string(),
                ..ClusterConfig::default()
            },
            ..DitchConfig::default()
        };
        adjust(&mut config, tmp.path());
        engine.save_local(config).expect("save");

        let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
        let bans = BanTable::default();
        let manual = ManualBans::load(layout.bans_file()).expect("manual bans");
        let error_pages = ErrorPages::new(layout.templates_errors_dir());
        let under_attack = ditchddos_l7::under_attack::UnderAttack::load(
            layout.under_attack_file(),
            layout.under_attack_local_file(),
        )
        .expect("under attack state");
        let server = L7Server::builder(engine.clone())
            .ip_sets(ip_sets.clone())
            .error_pages(error_pages.clone())
            .under_attack(under_attack.clone())
            .waf_engine(
                WafEngine::standard(ip_sets.clone())
                    .with_ban_sink(Arc::new(bans.clone()))
                    .with_manual_bans(manual.clone()),
            )
            .http_bind("127.0.0.1:0".parse().expect("addr"))
            .https_bind("127.0.0.1:0".parse().expect("addr"))
            .bind_and_spawn()
            .await
            .expect("bind edge");

        // No CA listens there, so every order fails at once.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("free port");
        let acme = AcmeManager::builder(
            engine.clone(),
            layout.clone(),
            Arc::clone(server.cert_registry()),
            Arc::new(AcmeChallengeStore::new()),
        )
        .directory_url(format!("http://{closed}/directory"))
        .allow_plain_http_client()
        .build();

        let api = WorkerApi::start(WorkerApiContext {
            engine: engine.clone(),
            layout: layout.clone(),
            ip_sets: ip_sets.clone(),
            error_pages,
            certs: Arc::clone(server.cert_registry()),
            acme: Some(Arc::new(acme)),
            cache: server.response_cache().clone(),
            xdp: Arc::new(bans.clone()),
            xdp_active: false,
            manual_bans: manual.clone(),
            watch: ditchddos_l7::notify::NodeWatch {
                upstreams: server.upstream_health().clone(),
                under_attack,
                ..Default::default()
            },
        })
        .await
        .expect("start API")
        .expect("API enabled");

        // A node that fetches has no address: its source knows it by name.
        let url = match api.local_addr() {
            Some(addr) => format!("{scheme}://localhost:{}", addr.port()),
            None => format!("pull://{node_id}"),
        };
        Self {
            tmp,
            layout,
            engine,
            ip_sets,
            bans,
            manual,
            server,
            api,
            url,
        }
    }

    fn country_of(&self, ip: &str) -> Option<String> {
        let snapshot = self.ip_sets.load();
        snapshot
            .lookup(ip.parse().expect("ip"))
            .country()
            .map(str::to_owned)
    }

    fn set_path(&self, name: &str) -> PathBuf {
        self.layout.ipsets_geoip_dir().join(name)
    }

    async fn get(&self, host: &str, path: &str) -> (StatusCode, Bytes) {
        let stream = TcpStream::connect(self.server.http_addr())
            .await
            .expect("connect");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("handshake");
        tokio::spawn(connection);

        let req = Request::builder()
            .uri(path)
            .header(HOST, host)
            .header(USER_AGENT, BROWSER)
            .body(Empty::<Bytes>::new())
            .expect("request");
        let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
        (parts.status, body.collect().await.expect("body").to_bytes())
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        key: Option<&str>,
        body: Vec<u8>,
    ) -> (StatusCode, Bytes) {
        self.call_encoded(method, path, key, body, None).await
    }

    async fn call_encoded(
        &self,
        method: Method,
        path: &str,
        key: Option<&str>,
        body: Vec<u8>,
        encoding: Option<&str>,
    ) -> (StatusCode, Bytes) {
        let stream = TcpStream::connect(self.api.local_addr().expect("listening"))
            .await
            .expect("connect");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("handshake");
        tokio::spawn(connection);

        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "worker")
            .header(CONTENT_LENGTH, body.len());
        if let Some(key) = key {
            req = req.header(AUTHORIZATION, format!("Bearer {key}"));
        }
        if let Some(encoding) = encoding {
            req = req.header(http::header::CONTENT_ENCODING, encoding);
        }
        let req = req.body(Full::new(Bytes::from(body))).expect("request");

        let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
        (parts.status, body.collect().await.expect("body").to_bytes())
    }

    async fn state(&self) -> NodeState {
        let (status, body) = self
            .call(Method::GET, "/cluster/v1/state", Some(API_KEY), Vec::new())
            .await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice(&body).expect("state")
    }
}

struct Panel {
    tmp: TempDir,
    layout: DirectoryLayout,
    engine: ConfigEngine,
    manager: ClusterManager,
}

impl Panel {
    fn new(workers: &[&Worker]) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let layout = layout_in(tmp.path());
        let www = tmp.path().join("www");
        fs::create_dir_all(&www).expect("www");
        fs::write(www.join("index.html"), "hello from the panel").expect("page");
        fs::write(www.join("app.css"), "body { color: #123 }").expect("stylesheet");

        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        engine
            .save_local(DitchConfig {
                node_id: "panel".to_string(),
                database_config_url: None,
                server_secret_key: SECRET.to_string(),
                cluster: ClusterConfig {
                    api_key: Some(API_KEY.to_string()),
                    worker_nodes: workers.iter().map(|worker| worker.url.clone()).collect(),
                    ..ClusterConfig::default()
                },
                domains: vec![static_domain(SITE, &www)],
                ..DitchConfig::default()
            })
            .expect("save");

        let manager = ClusterManager::new(engine.clone(), layout.clone());
        Self {
            tmp,
            layout,
            engine,
            manager,
        }
    }

    fn edit(&self, change: impl FnOnce(&mut DitchConfig)) {
        let mut config = (**self.engine.load()).clone();
        change(&mut config);
        self.engine.save_local(config).expect("save");
    }

    fn write_set(&self, name: &str, content: &str) {
        fs::write(self.layout.ipsets_geoip_dir().join(name), content).expect("write set");
    }

    async fn sync(&self) -> Vec<NodeStatus> {
        self.manager.sync_now().await
    }
}

fn status_of<'a>(statuses: &'a [NodeStatus], worker: &Worker) -> &'a NodeStatus {
    statuses
        .iter()
        .find(|status| status.url == worker.url)
        .expect("status")
}

fn ban_by_hand(list: &ManualBans, target: &str, scope: BanScope) {
    list.edit(|bans| {
        bans.push(ManualBan {
            target: target.parse().expect("target"),
            expires_at: None,
            note: "pushed".to_string(),
            scope,
            created_at: 1,
            created_by: None,
        });
        Ok::<_, String>(())
    })
    .expect("edit");
}

#[tokio::test]
async fn manual_bans_reach_the_workers_they_name_and_leave_with_the_list() {
    let named = Worker::start("edge-1").await;
    let other = Worker::start("edge-2").await;
    let panel = Panel::new(&[&named, &other]);
    panel.sync().await;
    assert_eq!(named.get(SITE, "/index.html").await.0, StatusCode::OK);

    let list = ManualBans::load(panel.layout.bans_file()).expect("panel list");
    ban_by_hand(
        &list,
        "127.0.0.0/24",
        BanScope::Nodes(vec!["edge-1".to_string()]),
    );
    let statuses = panel.sync().await;

    assert!(statuses.iter().all(|status| status.in_sync), "{statuses:?}");
    assert_eq!(named.manual.snapshot().len(), 1);
    assert_eq!(
        other.manual.snapshot().len(),
        1,
        "every node holds the whole list"
    );
    assert_eq!(
        named.get(SITE, "/index.html").await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(other.get(SITE, "/index.html").await.0, StatusCode::OK);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(named.layout.bans_file())
            .expect("pushed")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    list.edit(|bans| {
        bans.clear();
        Ok::<_, String>(())
    })
    .expect("clear");
    panel.sync().await;
    assert!(named.manual.snapshot().is_empty());
    assert_eq!(named.get(SITE, "/index.html").await.0, StatusCode::OK);
}

#[tokio::test]
async fn under_attack_switches_reach_every_worker_and_leave_again() {
    use ditchddos_l7::under_attack::{Scope, Switch, UnderAttack};
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.sync().await;

    let switches = UnderAttack::load(
        panel.layout.under_attack_file(),
        panel.layout.under_attack_local_file(),
    )
    .expect("panel state");
    let now = ditchddos_l7::challenge::unix_now();
    switches
        .set_manual(Scope::Shared, SITE, Switch::On, None, None, now)
        .expect("on");
    let statuses = panel.sync().await;
    assert!(statuses.iter().all(|status| status.in_sync), "{statuses:?}");
    assert_ne!(
        worker.get(SITE, "/index.html").await.0,
        StatusCode::OK,
        "challenged, which plain HTTP turns into a redirect"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(worker.layout.under_attack_file())
            .expect("pushed")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    switches
        .set_manual(Scope::Shared, SITE, Switch::Auto, None, None, now)
        .expect("auto");
    panel.sync().await;
    assert_eq!(worker.get(SITE, "/index.html").await.0, StatusCode::OK);

    let (status, _) = worker
        .call(
            Method::PUT,
            "/cluster/v1/files/under_attack/under_attack.json",
            Some(API_KEY),
            br#"{ "entries": [{ "domain": "*", "mode": "on", "source": "auto", "since": 1 }] }"#
                .to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_worker_refuses_a_broken_ban_list() {
    let worker = Worker::start("edge-1").await;

    let (status, _) = worker
        .call(
            Method::PUT,
            "/cluster/v1/files/bans/bans.json",
            Some(API_KEY),
            br#"{ "bans": [{ "target": "10.0.0.0/4", "expires_at": null, "created_at": 1 }] }"#
                .to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = worker
        .call(
            Method::PUT,
            "/cluster/v1/files/bans/other.json",
            Some(API_KEY),
            b"{}".to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!worker.layout.bans_file().exists());
}

#[tokio::test]
async fn a_pushed_domain_serves_traffic_on_the_worker() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    assert_eq!(
        worker.get(SITE, "/index.html").await.0,
        StatusCode::NOT_FOUND
    );

    let statuses = panel.sync().await;

    let status = status_of(&statuses, &worker);
    assert!(status.in_sync, "{status:?}");
    assert_eq!(status.error, None);
    assert_eq!(status.node_id.as_deref(), Some("edge-1"));
    assert_eq!(status.xdp_active, Some(false));
    let (code, body) = worker.get(SITE, "/index.html").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body, "hello from the panel");
}

#[tokio::test]
async fn syncing_one_node_leaves_the_others_and_records_the_domains_it_has() {
    let first = Worker::start("edge-1").await;
    let second = Worker::start("edge-2").await;
    let panel = Panel::new(&[&first, &second]);

    let status = panel
        .manager
        .sync_node_now(&first.url)
        .await
        .expect("a node of this cluster");

    assert!(status.in_sync, "{status:?}");
    assert_eq!(status.synced_domains, Some(vec![SITE.to_string()]));
    assert_eq!(first.get(SITE, "/index.html").await.0, StatusCode::OK);
    assert_eq!(
        second.get(SITE, "/index.html").await.0,
        StatusCode::NOT_FOUND
    );
    let statuses = panel.manager.statuses();
    assert!(statuses.iter().all(|status| status.url != second.url));
    assert!(
        panel
            .manager
            .sync_node_now("https://not-a-node.example:9443")
            .await
            .is_none()
    );
}

#[tokio::test]
async fn a_worker_keeps_its_identity_and_adopts_the_shared_secret() {
    let worker = Worker::start("edge-1").await;
    let before = worker.engine.snapshot();
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| {
        config.database_config_url = None;
        config.node_id = "panel".to_string();
    });

    panel.sync().await;

    let after = worker.engine.snapshot();
    assert_eq!(after.node_id, "edge-1");
    assert_eq!(after.cluster, before.cluster);
    assert_eq!(after.listeners.http_bind, before.listeners.http_bind);
    assert_eq!(after.server_secret_key, SECRET);

    let on_disk: DitchConfig =
        serde_json::from_slice(&fs::read(worker.layout.config_file()).expect("read"))
            .expect("json");
    assert_eq!(on_disk.node_id, "edge-1");
    assert_eq!(on_disk.domains.len(), 1);
}

#[tokio::test]
async fn a_worker_keeps_the_limits_the_panel_set_for_it_through_later_pushes() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| {
        config.xdp.limits = Some(ditchddos_l7::config::XdpLimitsConfig {
            syn_pps: 300,
            syn_burst: 600,
            ..Default::default()
        });
    });
    panel.sync().await;

    let override_ = ditchddos_l7::config::XdpLimitsOverride {
        syn_burst: Some(900),
        ..Default::default()
    };
    let status = panel
        .manager
        .set_node_limits(&worker.url, Some(&override_))
        .await
        .expect("a configured worker")
        .expect("accepted");
    assert_eq!(status.node_id, "edge-1");
    assert!(status.limits_managed);
    assert_eq!(status.node_limits.as_ref(), Some(&override_));
    assert!(!status.status.loaded, "no XDP in this test");

    panel.edit(|config| config.xdp.preset_icmp = false);
    let statuses = panel.sync().await;
    assert!(status_of(&statuses, &worker).in_sync, "{statuses:?}");

    let applied = worker.engine.snapshot();
    assert!(!applied.xdp.preset_icmp);
    let limits = applied.xdp.effective_limits().expect("limits");
    assert_eq!((limits.syn_pps, limits.syn_burst), (300, 900));

    let refused = panel
        .manager
        .set_node_limits(
            &worker.url,
            Some(&ditchddos_l7::config::XdpLimitsOverride {
                syn_burst: Some(1),
                ..Default::default()
            }),
        )
        .await
        .expect("a configured worker");
    assert!(refused.is_err_and(|err| err.contains("syn_burst")));
    assert_eq!(
        panel
            .manager
            .set_node_limits("http://elsewhere:1", None)
            .await,
        None
    );

    let drops = panel.manager.xdp_drops().await;
    assert_eq!(
        drops[0].result.as_ref().map(|d| d.dropped.is_none()),
        Ok(true)
    );
}

#[tokio::test]
async fn nothing_is_applied_again_once_a_node_is_in_sync() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.write_set("PL.cidr", "192.0.2.0/24\n");
    panel.sync().await;

    let config = worker.engine.snapshot();
    let generation = worker.ip_sets.load().generation();
    let modified = fs::metadata(worker.set_path("PL.cidr"))
        .and_then(|metadata| metadata.modified())
        .expect("mtime");

    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).in_sync);
    assert!(Arc::ptr_eq(&config, &worker.engine.snapshot()));
    assert_eq!(worker.ip_sets.load().generation(), generation);
    assert_eq!(
        fs::metadata(worker.set_path("PL.cidr"))
            .and_then(|metadata| metadata.modified())
            .expect("mtime"),
        modified
    );
}

#[tokio::test]
async fn pushing_the_same_config_twice_keeps_the_compiled_policies() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.sync().await;
    let applied = worker.engine.snapshot();

    let same = serde_json::to_vec(&ditchddos_l7::cluster::shared_config(
        &panel.engine.snapshot(),
    ))
    .expect("json");
    let (code, body) = worker
        .call(Method::PUT, "/cluster/v1/config", Some(API_KEY), same)
        .await;

    assert_eq!(code, StatusCode::OK);
    assert_eq!(&body[..], br#"{"changed":false}"#);
    assert!(Arc::ptr_eq(&applied, &worker.engine.snapshot()));
}

#[tokio::test]
async fn cidr_files_reach_the_live_waf_and_their_removal_does_too() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.write_set("KEEP.cidr", "198.51.100.0/24\n");
    panel.write_set("LO.cidr", "127.0.0.0/8\n");
    panel.edit(|config| {
        config.domains[0].waf.geoip_rules =
            HashMap::from([("LO".to_string(), WafAction::Drop.into())]);
        config.domains[0].waf.rate_limit.enabled = false;
    });

    assert!(status_of(&panel.sync().await, &worker).in_sync);
    assert_eq!(worker.country_of("127.0.0.1").as_deref(), Some("LO"));
    assert_eq!(
        worker.get(SITE, "/index.html").await.0,
        StatusCode::FORBIDDEN
    );

    fs::remove_file(panel.layout.ipsets_geoip_dir().join("LO.cidr")).expect("remove");
    assert!(status_of(&panel.sync().await, &worker).in_sync);

    assert_eq!(worker.country_of("127.0.0.1"), None);
    assert!(!worker.set_path("LO.cidr").exists());
    assert_eq!(worker.get(SITE, "/index.html").await.0, StatusCode::OK);
}

#[tokio::test]
async fn asn_sets_reach_the_worker_and_its_asn_rules() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    fs::write(
        panel.layout.ipsets_asn_dir().join("AS64500.cidr"),
        "127.0.0.0/8\n",
    )
    .expect("write set");
    panel.edit(|config| {
        config.domains[0].waf.asn_rules =
            HashMap::from([("as64500".to_string(), WafAction::Drop.into())]);
        config.domains[0].waf.rate_limit.enabled = false;
    });

    assert!(status_of(&panel.sync().await, &worker).in_sync);
    let asn = worker
        .ip_sets
        .load()
        .lookup("127.0.0.1".parse().expect("ip"))
        .asn()
        .map(str::to_owned);
    assert_eq!(asn.as_deref(), Some("AS64500"));
    assert!(
        worker
            .layout
            .ipsets_asn_dir()
            .join("AS64500.cidr")
            .is_file()
    );
    assert_eq!(
        worker.get(SITE, "/index.html").await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn templates_reach_the_error_pages_of_the_worker() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    let site_dir = panel.layout.templates_errors_dir().join("site");
    fs::create_dir_all(&site_dir).expect("mkdir");
    fs::write(site_dir.join("403.html"), "<p>panel page v1 {{status}}</p>").expect("template");
    panel.edit(|config| {
        config.domains[0].error_pages = ErrorPageConfig::CustomHtml {
            templates: HashMap::from([(403, PathBuf::from("site/403.html"))]),
        };
    });

    assert!(status_of(&panel.sync().await, &worker).in_sync);
    let (code, body) = worker.get(SITE, "/.env").await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert_eq!(body, "<p>panel page v1 403</p>");

    fs::write(site_dir.join("403.html"), "<p>panel page v2</p>").expect("template");
    assert!(status_of(&panel.sync().await, &worker).in_sync);

    let (_, body) = worker.get(SITE, "/.env").await;
    assert_eq!(body, "<p>panel page v2</p>");
}

#[tokio::test]
async fn a_config_the_waf_cannot_compile_is_refused_and_changes_nothing() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.sync().await;
    let applied = worker.engine.snapshot();

    panel.edit(|config| {
        config.domains[0]
            .waf
            .path_filter
            .custom_rules
            .push(ditchddos_l7::config::CustomPathRule {
                id: "broken".to_string(),
                match_type: PathMatchType::Regex,
                pattern: "(".to_string(),
                allowed_sources: Vec::new(),
                action: WafAction::Drop.into(),
            });
    });
    let statuses = panel.sync().await;

    let status = status_of(&statuses, &worker);
    assert!(!status.in_sync);
    assert!(
        status
            .error
            .as_deref()
            .is_some_and(|err| err.contains("422")),
        "{status:?}"
    );
    assert!(Arc::ptr_eq(&applied, &worker.engine.snapshot()));
    assert_eq!(worker.get(SITE, "/index.html").await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_config_with_a_weak_secret_or_bad_json_is_refused() {
    let worker = Worker::start("edge-1").await;
    let active = worker.engine.snapshot();

    let weak = serde_json::to_vec(&DitchConfig::default()).expect("json");
    let (code, _) = worker
        .call(Method::PUT, "/cluster/v1/config", Some(API_KEY), weak)
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);

    let (code, _) = worker
        .call(
            Method::PUT,
            "/cluster/v1/config",
            Some(API_KEY),
            b"{ not json".to_vec(),
        )
        .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    assert!(Arc::ptr_eq(&active, &worker.engine.snapshot()));
}

#[tokio::test]
async fn a_corrupted_list_on_the_panel_cannot_replace_a_good_one() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.write_set("PL.cidr", "192.0.2.0/24\n");
    panel.sync().await;

    panel.write_set("PL.cidr", "<html>503 from the download mirror</html>\n");
    let statuses = panel.sync().await;

    assert!(!status_of(&statuses, &worker).in_sync);
    assert_eq!(worker.country_of("192.0.2.1").as_deref(), Some("PL"));
    assert_eq!(
        fs::read_to_string(worker.set_path("PL.cidr")).expect("read"),
        "192.0.2.0/24\n"
    );
}

#[tokio::test]
async fn one_refused_file_does_not_hold_back_the_rest_of_the_sync() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.write_set("BAD.cidr", "<html>503</html>\n");
    panel.write_set("PL.cidr", "192.0.2.0/24\n");
    panel.edit(|config| config.telemetry.overall_retention_hours = 77);

    let statuses = panel.sync().await;

    let status = status_of(&statuses, &worker);
    assert!(!status.in_sync);
    assert_eq!(status.last_success_unix_secs, None);
    assert!(
        status
            .error
            .as_deref()
            .is_some_and(|err| err.contains("BAD.cidr")),
        "{status:?}"
    );
    assert_eq!(worker.country_of("192.0.2.1").as_deref(), Some("PL"));
    assert_eq!(worker.engine.load().telemetry.overall_retention_hours, 77);

    fs::remove_file(panel.layout.ipsets_geoip_dir().join("BAD.cidr")).expect("remove");
    let statuses = panel.sync().await;

    let status = status_of(&statuses, &worker);
    assert!(status.in_sync, "{status:?}");
    assert!(status.last_success_unix_secs.is_some());
}

#[tokio::test]
async fn hostile_file_names_never_leave_the_synced_directories() {
    let worker = Worker::start("edge-1").await;

    for path in [
        "/cluster/v1/files/geoip/../../../config.json",
        "/cluster/v1/files/geoip/..%2f..%2f..%2fconfig.cidr",
        "/cluster/v1/files/geoip/%2e%2e/evil.cidr",
        "/cluster/v1/files/template/../../evil.html",
        "/cluster/v1/files/template/a/../../../evil.html",
        "/cluster/v1/files/geoip/.hidden.cidr",
        "/cluster/v1/files/geoip/evil.txt",
    ] {
        let (code, _) = worker
            .call(Method::PUT, path, Some(API_KEY), b"192.0.2.0/24\n".to_vec())
            .await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{path}");

        let (code, _) = worker
            .call(Method::DELETE, path, Some(API_KEY), Vec::new())
            .await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{path}");
    }

    let (code, _) = worker
        .call(
            Method::PUT,
            "/cluster/v1/files/certs/key.pem",
            Some(API_KEY),
            Vec::new(),
        )
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);

    assert!(worker.layout.config_file().is_file());
    assert!(!worker.tmp.path().join("evil.cidr").exists());
    assert!(!worker.tmp.path().join("ipsets/evil.cidr").exists());
}

#[tokio::test]
async fn an_oversized_template_is_refused() {
    let worker = Worker::start("edge-1").await;

    let (code, _) = worker
        .call(
            Method::PUT,
            "/cluster/v1/files/template/big.html",
            Some(API_KEY),
            vec![b'x'; 1024 * 1024 + 1],
        )
        .await;

    assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        !worker
            .layout
            .templates_errors_dir()
            .join("big.html")
            .exists()
    );
}

#[tokio::test]
async fn a_second_spelling_of_a_set_is_refused_and_stays_visible_until_it_is_gone() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.write_set("PL.cidr", "192.0.2.0/24\n");
    panel.sync().await;

    panel.write_set("pl.cidr", "198.51.100.0/24\n");
    let statuses = panel.sync().await;
    let status = status_of(&statuses, &worker);
    assert!(!status.in_sync);
    assert!(status.error.is_some());
    assert!(
        !worker.state().await.reload_pending,
        "refused before it was written, so nothing waits to load"
    );
    assert!(!worker.layout.ipsets_geoip_dir().join("pl.cidr").exists());
    assert_eq!(worker.country_of("192.0.2.1").as_deref(), Some("PL"));

    fs::remove_file(panel.layout.ipsets_geoip_dir().join("pl.cidr")).expect("remove");
    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).in_sync);
    assert!(!worker.state().await.reload_pending);
}

#[tokio::test]
async fn an_interrupted_sync_is_finished_by_the_next_round() {
    let worker = Worker::start("edge-1").await;
    let (code, _) = worker
        .call(
            Method::PUT,
            "/cluster/v1/files/geoip/PL.cidr",
            Some(API_KEY),
            b"192.0.2.0/24\n".to_vec(),
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(worker.state().await.reload_pending);
    assert_eq!(worker.country_of("192.0.2.1"), None);

    let panel = Panel::new(&[&worker]);
    panel.write_set("PL.cidr", "192.0.2.0/24\n");
    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).in_sync);
    assert_eq!(worker.country_of("192.0.2.1").as_deref(), Some("PL"));
}

/// A free port below `ip_local_port_range`, which no connection is given as its source port. A
/// port the kernel picked would be free for the next outgoing connection of any test in this
/// binary to take while the worker that owned it is down, and its restart would then fail to bind.
fn port_outside_the_ephemeral_range() -> u16 {
    let floor = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|range| range.split_whitespace().next()?.parse::<u16>().ok())
        .unwrap_or(32768);
    let span = floor.saturating_sub(10_000).max(1);
    let start = 10_000 + (std::process::id() as u16 % span);
    (0..span)
        .map(|offset| 10_000 + (start - 10_000 + offset) % span)
        .find(|port| std::net::TcpListener::bind(("127.0.0.1", *port)).is_ok())
        .expect("a free port below the ephemeral range")
}

#[tokio::test]
async fn a_node_that_was_down_catches_up_and_does_not_hold_back_the_others() {
    let healthy = Worker::start("edge-1").await;
    let port = port_outside_the_ephemeral_range();
    let late = Worker::start_with(
        "edge-2",
        |config, _| config.cluster.api_bind = format!("127.0.0.1:{port}"),
        "http",
    )
    .await;
    let late_url = late.url.clone();
    let late_bind = late.api.local_addr().expect("listening");
    let panel = Panel::new(&[&healthy, &late]);

    let context = WorkerApiContext {
        engine: late.engine.clone(),
        layout: late.layout.clone(),
        ip_sets: late.ip_sets.clone(),
        error_pages: ErrorPages::new(late.layout.templates_errors_dir()),
        certs: Arc::clone(late.server.cert_registry()),
        acme: None,
        cache: late.server.response_cache().clone(),
        xdp: Arc::new(late.bans.clone()),
        xdp_active: false,
        manual_bans: late.manual.clone(),
        watch: ditchddos_l7::notify::NodeWatch::default(),
    };
    let mut config = (**late.engine.load()).clone();
    config.cluster.api_bind = late_bind.to_string();
    late.engine.save_local(config).expect("save");
    let Worker { api, .. } = late;
    api.shutdown().await;

    panel.write_set("PL.cidr", "192.0.2.0/24\n");
    let statuses = panel.sync().await;

    let down = statuses
        .iter()
        .find(|status| status.url == late_url)
        .expect("down");
    assert!(!down.in_sync);
    assert!(down.error.is_some());
    assert!(status_of(&statuses, &healthy).in_sync);

    let revived = WorkerApi::start(context.clone())
        .await
        .expect("restart")
        .expect("enabled");
    let statuses = panel.sync().await;

    let back = statuses
        .iter()
        .find(|status| status.url == late_url)
        .expect("back");
    assert!(back.in_sync, "{back:?}");
    assert_eq!(back.error, None);
    assert_eq!(context.engine.load().domains.len(), 1);
    revived.shutdown().await;
}

#[tokio::test]
async fn a_blank_panel_cannot_wipe_a_working_node() {
    let worker = Worker::start_with(
        "edge-1",
        |config, dir| config.domains = vec![static_domain(SITE, dir)],
        "http",
    )
    .await;
    fs::write(
        worker.layout.ipsets_malicious_dir().join("spamhaus.cidr"),
        "203.0.113.0/24\n",
    )
    .expect("write");
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| config.domains.clear());

    let statuses = panel.sync().await;

    let status = status_of(&statuses, &worker);
    assert!(!status.in_sync);
    assert!(
        status
            .error
            .as_deref()
            .is_some_and(|err| err.contains("1 domains")),
        "{status:?}"
    );
    assert_eq!(worker.engine.load().domains.len(), 1);
    assert!(
        worker
            .layout
            .ipsets_malicious_dir()
            .join("spamhaus.cidr")
            .exists()
    );

    panel.edit(|config| {
        config.domains = vec![static_domain("other.example.com", Path::new("/srv"))];
    });
    let statuses = panel.sync().await;

    let status = status_of(&statuses, &worker);
    assert!(status.in_sync, "{status:?}");
    assert!(
        status
            .warnings
            .iter()
            .any(|warning| warning.contains("malicious")),
        "{status:?}"
    );
    assert!(
        worker
            .layout
            .ipsets_malicious_dir()
            .join("spamhaus.cidr")
            .exists()
    );
}

#[tokio::test]
async fn a_domain_whose_certificate_is_not_on_the_node_is_reported() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| {
        config.domains[0].tls = TlsCertConfig::Custom {
            cert_path: PathBuf::from("site.pem"),
            key_path: PathBuf::from("site.key"),
            sync_to_workers: false,
        };
    });

    let statuses = panel.sync().await;

    let status = status_of(&statuses, &worker);
    assert!(status.in_sync);
    assert!(
        status.warnings.iter().any(|warning| warning.contains(SITE)),
        "{status:?}"
    );
}

#[tokio::test]
async fn a_certificate_arriving_with_a_pushed_domain_starts_serving_without_a_restart() {
    let worker = Worker::start("edge-1").await;
    let certified = rcgen::generate_simple_self_signed(vec![SITE.to_string()]).expect("cert");
    let custom = worker.layout.certs_custom_dir();
    fs::write(custom.join("site.pem"), certified.cert.pem()).expect("cert");
    fs::write(
        custom.join("site.key"),
        certified.signing_key.serialize_pem(),
    )
    .expect("key");
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| {
        config.domains[0].tls = TlsCertConfig::Custom {
            cert_path: PathBuf::from("site.pem"),
            key_path: PathBuf::from("site.key"),
            sync_to_workers: false,
        };
    });

    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).warnings.is_empty());
    assert!(worker.server.cert_registry().get_exact(SITE).is_some());
}

#[tokio::test]
async fn removing_a_node_forgets_its_status() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    assert_eq!(panel.sync().await.len(), 1);

    panel.edit(|config| config.cluster.worker_nodes.clear());
    panel.sync().await;

    assert!(panel.manager.statuses().is_empty());
}

#[tokio::test]
async fn a_configuration_change_is_broadcast_on_its_own() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    let service = panel.manager.spawn();
    eventually("the first round finished", async || {
        worker.engine.load().domains.len() == 1
    })
    .await;

    panel.edit(|config| config.telemetry.overall_retention_hours = 77);

    eventually("the change arrived", async || {
        worker.engine.load().telemetry.overall_retention_hours == 77
    })
    .await;
    service.shutdown().await;
}

#[tokio::test]
async fn a_file_change_is_broadcast_when_requested() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    let service = panel.manager.spawn();
    eventually("the first round finished", async || {
        worker.engine.load().domains.len() == 1
    })
    .await;

    panel.write_set("PL.cidr", "192.0.2.0/24\n");
    panel.manager.request_sync();

    eventually("the file arrived", async || {
        worker.country_of("192.0.2.1").is_some()
    })
    .await;
    service.shutdown().await;
}

#[tokio::test]
async fn the_periodic_round_catches_what_nobody_announced() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| config.cluster.sync_interval_secs = 1);
    let service = panel.manager.spawn();

    panel.write_set("PL.cidr", "192.0.2.0/24\n");

    eventually("the file arrived", async || {
        worker.country_of("192.0.2.1").is_some()
    })
    .await;
    service.shutdown().await;
}

#[tokio::test]
async fn every_route_requires_the_exact_key() {
    let worker = Worker::start("edge-1").await;
    let routes = [
        (Method::GET, "/cluster/v1/state"),
        (Method::PUT, "/cluster/v1/config"),
        (Method::POST, "/cluster/v1/reload"),
        (Method::PUT, "/cluster/v1/files/geoip/PL.cidr"),
        (Method::DELETE, "/cluster/v1/files/geoip/PL.cidr"),
        (Method::GET, "/cluster/v1/xdp/bans"),
        (Method::DELETE, "/cluster/v1/xdp/bans/192.0.2.1"),
        (Method::DELETE, "/cluster/v1/xdp/presets/ratelimit"),
        (Method::GET, "/cluster/v1/xdp/status"),
        (Method::GET, "/cluster/v1/upstreams"),
        (Method::PUT, "/cluster/v1/api-key"),
        (Method::GET, "/cluster/v1/xdp/drops"),
        (Method::PUT, "/cluster/v1/xdp/limits"),
        (Method::GET, "/anything/else"),
    ];
    let shorter = &API_KEY[..API_KEY.len() - 1];

    for (method, path) in &routes {
        for key in [None, Some("wrong"), Some(shorter), Some("")] {
            let (code, _) = worker
                .call(method.clone(), path, key, b"192.0.2.0/24\n".to_vec())
                .await;
            assert_eq!(code, StatusCode::UNAUTHORIZED, "{method} {path} {key:?}");
        }
    }

    assert!(!worker.set_path("PL.cidr").exists());
}

#[tokio::test]
async fn a_panel_with_the_wrong_key_is_told_so() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| config.cluster.api_key = Some("x".repeat(40)));

    let statuses = panel.sync().await;

    let status = status_of(&statuses, &worker);
    assert!(!status.in_sync);
    assert!(
        status
            .error
            .as_deref()
            .is_some_and(|err| err.contains("API key")),
        "{status:?}"
    );
    assert!(worker.engine.load().domains.is_empty());
}

#[tokio::test]
async fn a_panel_without_a_key_reports_every_node() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| config.cluster.api_key = None);

    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).error.is_some());
}

#[tokio::test]
async fn unknown_routes_and_methods_are_not_found() {
    let worker = Worker::start("edge-1").await;

    for (method, path) in [
        (Method::POST, "/cluster/v1/state"),
        (Method::GET, "/cluster/v1/config"),
        (Method::GET, "/cluster/v2/state"),
        (Method::GET, "/cluster/v1/state/extra"),
        (Method::GET, "/"),
    ] {
        let (code, _) = worker
            .call(method.clone(), path, Some(API_KEY), Vec::new())
            .await;
        assert_eq!(code, StatusCode::NOT_FOUND, "{method} {path}");
    }
}

fn start_context(
    engine: ConfigEngine,
    layout: DirectoryLayout,
    ip_sets: IpSetManager,
) -> WorkerApiContext {
    WorkerApiContext {
        engine,
        layout: layout.clone(),
        ip_sets,
        error_pages: ErrorPages::new(layout.templates_errors_dir()),
        certs: Arc::default(),
        acme: None,
        cache: ditchddos_l7::ResponseCache::new(1024 * 1024),
        xdp: Arc::new(BanTable::default()),
        xdp_active: false,
        manual_bans: ManualBans::load(layout.bans_file()).expect("manual bans"),
        watch: ditchddos_l7::notify::NodeWatch::default(),
    }
}

async fn start_api_with(
    cluster: ClusterConfig,
) -> (TempDir, Result<Option<WorkerApi>, ClusterError>) {
    let tmp = TempDir::new().expect("tempdir");
    let layout = layout_in(tmp.path());
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    engine
        .save_local(DitchConfig {
            cluster,
            ..DitchConfig::default()
        })
        .expect("save");
    let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");

    let started = WorkerApi::start(start_context(engine, layout, ip_sets)).await;
    (tmp, started)
}

#[tokio::test]
async fn without_a_key_no_port_is_opened() {
    let (_tmp, started) = start_api_with(ClusterConfig::default()).await;

    assert!(started.expect("not an error").is_none());
}

#[tokio::test]
async fn a_guessable_key_stops_the_api_from_starting() {
    let (_tmp, started) = start_api_with(ClusterConfig {
        api_key: Some("short".to_string()),
        api_bind: "127.0.0.1:0".to_string(),
        ..ClusterConfig::default()
    })
    .await;

    assert!(matches!(started, Err(ClusterError::WeakApiKey)));
}

#[tokio::test]
async fn plaintext_is_refused_beyond_loopback() {
    for api_bind in ["0.0.0.0:0", "192.0.2.1:9443", "[::]:0"] {
        let (_tmp, started) = start_api_with(ClusterConfig {
            api_key: Some(API_KEY.to_string()),
            api_bind: api_bind.to_string(),
            ..ClusterConfig::default()
        })
        .await;

        assert!(
            matches!(started, Err(ClusterError::PlaintextBind { .. })),
            "{api_bind}"
        );
    }
}

#[tokio::test]
async fn a_panel_refuses_to_send_secrets_in_plaintext() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| {
        config.cluster.worker_nodes = vec!["http://192.0.2.1:9443".to_string()];
    });

    let statuses = panel.sync().await;

    assert!(
        statuses[0]
            .error
            .as_deref()
            .is_some_and(|err| err.contains("plaintext"))
    );
}

#[tokio::test]
async fn an_unusable_bind_address_or_tls_file_is_an_error() {
    let (_tmp, started) = start_api_with(ClusterConfig {
        api_key: Some(API_KEY.to_string()),
        api_bind: "not an address".to_string(),
        ..ClusterConfig::default()
    })
    .await;
    assert!(matches!(
        started,
        Err(ClusterError::InvalidBindAddress { .. })
    ));

    let (_tmp, started) = start_api_with(ClusterConfig {
        api_key: Some(API_KEY.to_string()),
        api_bind: "127.0.0.1:0".to_string(),
        tls: Some(ClusterTlsConfig {
            cert_path: Some(PathBuf::from("missing.pem")),
            key_path: Some(PathBuf::from("missing.key")),
            ca_path: None,
        }),
        ..ClusterConfig::default()
    })
    .await;
    assert!(matches!(started, Err(ClusterError::TlsFile { .. })));

    let (_tmp, started) = start_api_with(ClusterConfig {
        api_key: Some(API_KEY.to_string()),
        api_bind: "127.0.0.1:0".to_string(),
        tls: Some(ClusterTlsConfig::default()),
        ..ClusterConfig::default()
    })
    .await;
    assert!(matches!(started, Err(ClusterError::TlsConfig(_))));
}

struct Authority {
    params: CertificateParams,
    key: KeyPair,
    pem: String,
}

impl Authority {
    fn new(name: &str) -> Self {
        let mut params = CertificateParams::new(Vec::new()).expect("params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let key = KeyPair::generate().expect("key");
        let pem = params.clone().self_signed(&key).expect("ca").pem();
        Self { params, key, pem }
    }

    fn issue(&self, dir: &Path, name: &str, sans: &[&str]) -> (PathBuf, PathBuf) {
        let params = CertificateParams::new(
            sans.iter()
                .map(|san| (*san).to_string())
                .collect::<Vec<_>>(),
        )
        .expect("params");
        let key = KeyPair::generate().expect("key");
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).expect("sign");

        let (cert_path, key_path) = (
            dir.join(format!("{name}.pem")),
            dir.join(format!("{name}.key")),
        );
        fs::write(&cert_path, cert.pem()).expect("cert");
        fs::write(&key_path, key.serialize_pem()).expect("key");
        (cert_path, key_path)
    }

    fn write_to(&self, dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(format!("{name}.pem"));
        fs::write(&path, &self.pem).expect("ca");
        path
    }
}

async fn tls_worker(authority: &Authority, client_ca: Option<&Authority>) -> Worker {
    Worker::start_with(
        "edge-1",
        |config, dir| {
            let (cert, key) = authority.issue(dir, "worker", &["localhost"]);
            config.cluster.tls = Some(ClusterTlsConfig {
                cert_path: Some(cert),
                key_path: Some(key),
                ca_path: client_ca.map(|ca| ca.write_to(dir, "client-ca")),
            });
        },
        "https",
    )
    .await
}

#[tokio::test]
async fn a_panel_syncs_over_tls_when_it_trusts_the_worker() {
    let authority = Authority::new("cluster ca");
    let worker = tls_worker(&authority, None).await;
    let panel = Panel::new(&[&worker]);
    let ca_path = authority.write_to(panel.tmp.path(), "ca");
    panel.edit(|config| {
        config.cluster.tls = Some(ClusterTlsConfig {
            ca_path: Some(ca_path),
            ..ClusterTlsConfig::default()
        });
    });

    let statuses = panel.sync().await;

    let status = status_of(&statuses, &worker);
    assert!(status.in_sync, "{status:?}");
    assert_eq!(worker.engine.load().domains.len(), 1);
}

#[tokio::test]
async fn relative_tls_paths_resolve_against_the_base_directory() {
    let authority = Authority::new("cluster ca");
    let worker = tls_worker(&authority, None).await;
    let panel = Panel::new(&[&worker]);
    authority.write_to(panel.tmp.path(), "ca");
    panel.edit(|config| {
        config.cluster.tls = Some(ClusterTlsConfig {
            ca_path: Some(PathBuf::from("ca.pem")),
            ..ClusterTlsConfig::default()
        });
    });

    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).in_sync);
}

#[tokio::test]
async fn a_panel_refuses_a_worker_it_cannot_verify() {
    let worker = tls_worker(&Authority::new("cluster ca"), None).await;
    let panel = Panel::new(&[&worker]);
    let other_ca = Authority::new("another ca").write_to(panel.tmp.path(), "ca");
    panel.edit(|config| {
        config.cluster.tls = Some(ClusterTlsConfig {
            ca_path: Some(other_ca),
            ..ClusterTlsConfig::default()
        });
    });

    let statuses = panel.sync().await;

    let status = status_of(&statuses, &worker);
    assert!(!status.in_sync);
    assert!(status.error.is_some());
    assert!(worker.engine.load().domains.is_empty(), "nothing was sent");
}

#[tokio::test]
async fn a_panel_refuses_a_certificate_for_another_name() {
    let authority = Authority::new("cluster ca");
    let worker = Worker::start_with(
        "edge-1",
        |config, dir| {
            let (cert, key) = authority.issue(dir, "worker", &["other.example.com"]);
            config.cluster.tls = Some(ClusterTlsConfig {
                cert_path: Some(cert),
                key_path: Some(key),
                ca_path: None,
            });
        },
        "https",
    )
    .await;
    let panel = Panel::new(&[&worker]);
    let ca_path = authority.write_to(panel.tmp.path(), "ca");
    panel.edit(|config| {
        config.cluster.tls = Some(ClusterTlsConfig {
            ca_path: Some(ca_path),
            ..ClusterTlsConfig::default()
        });
    });

    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).error.is_some());
    assert!(worker.engine.load().domains.is_empty());
}

async fn mtls_panel(
    worker: &Worker,
    server_ca: &Authority,
    client_cert_ca: Option<&Authority>,
) -> Panel {
    let panel = Panel::new(&[worker]);
    let dir = panel.tmp.path();
    let ca_path = server_ca.write_to(dir, "server-ca");
    let identity = client_cert_ca.map(|ca| ca.issue(dir, "panel", &["panel.internal"]));
    panel.edit(|config| {
        config.cluster.tls = Some(ClusterTlsConfig {
            ca_path: Some(ca_path),
            cert_path: identity.as_ref().map(|pair| pair.0.clone()),
            key_path: identity.as_ref().map(|pair| pair.1.clone()),
        });
    });
    panel
}

#[tokio::test]
async fn mtls_accepts_a_client_certificate_from_the_trusted_ca() {
    let (server_ca, client_ca) = (Authority::new("servers"), Authority::new("clients"));
    let worker = tls_worker(&server_ca, Some(&client_ca)).await;
    let panel = mtls_panel(&worker, &server_ca, Some(&client_ca)).await;

    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).in_sync);
}

#[tokio::test]
async fn mtls_refuses_a_valid_key_without_a_client_certificate() {
    let (server_ca, client_ca) = (Authority::new("servers"), Authority::new("clients"));
    let worker = tls_worker(&server_ca, Some(&client_ca)).await;
    let panel = mtls_panel(&worker, &server_ca, None).await;

    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).error.is_some());
    assert!(worker.engine.load().domains.is_empty());
}

#[tokio::test]
async fn mtls_refuses_a_client_certificate_from_another_ca() {
    let (server_ca, client_ca) = (Authority::new("servers"), Authority::new("clients"));
    let worker = tls_worker(&server_ca, Some(&client_ca)).await;
    let panel = mtls_panel(&worker, &server_ca, Some(&Authority::new("impostor"))).await;

    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).error.is_some());
    assert!(worker.engine.load().domains.is_empty());
}

#[tokio::test]
async fn half_a_client_identity_is_reported_and_not_ignored() {
    let authority = Authority::new("cluster ca");
    let worker = tls_worker(&authority, None).await;
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| {
        config.cluster.tls = Some(ClusterTlsConfig {
            cert_path: Some(PathBuf::from("panel.pem")),
            ..ClusterTlsConfig::default()
        });
    });

    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).error.is_some());
}

#[tokio::test]
async fn plain_http_cannot_reach_a_tls_worker() {
    let worker = tls_worker(&Authority::new("cluster ca"), None).await;

    let stream = TcpStream::connect(worker.api.local_addr().expect("listening"))
        .await
        .expect("connect");
    let sent = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(stream)).await;
    let (mut sender, connection) = sent.expect("handshake");
    tokio::spawn(connection);

    let req = Request::builder()
        .uri("/cluster/v1/state")
        .header(HOST, "worker")
        .header(AUTHORIZATION, format!("Bearer {API_KEY}"))
        .body(Empty::new())
        .expect("request");

    assert!(sender.send_request(req).await.is_err());
}

#[tokio::test]
async fn tls_12_is_not_offered_on_the_cluster_channel() {
    let authority = Authority::new("cluster ca");
    let worker = tls_worker(&authority, None).await;

    let mut roots = rustls::RootCertStore::empty();
    let ca: rustls::pki_types::CertificateDer<'static> =
        <rustls::pki_types::CertificateDer as rustls::pki_types::pem::PemObject>::pem_slice_iter(
            authority.pem.as_bytes(),
        )
        .next()
        .expect("ca")
        .expect("pem");
    roots.add(ca).expect("root");
    let client = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let stream = TcpStream::connect(worker.api.local_addr().expect("listening"))
        .await
        .expect("connect");
    let connected = TlsConnector::from(Arc::new(client))
        .connect(ServerName::try_from("localhost").expect("sni"), stream)
        .await;

    assert!(connected.is_err());
}

fn banned(worker: &Worker, ip: &str, preset: BanPreset) {
    worker.bans.ban(BanRequest {
        ip: ip.parse().expect("ip"),
        duration: Duration::from_secs(3600),
        preset,
    });
}

#[tokio::test]
async fn a_full_drop_on_a_worker_shows_up_on_the_panel() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.sync().await;

    let (code, _) = worker.get(SITE, "/.env").await;
    assert_eq!(code, StatusCode::FORBIDDEN);

    let replies = panel.manager.bans(100).await;

    assert_eq!(replies[0].url, worker.url);
    let list = replies[0].result.as_ref().expect("bans");
    assert_eq!(list.total, 1);
    assert!(!list.enforced, "bans kept in memory drop no packets");
    assert_eq!(list.bans[0].ip, "127.0.0.1".parse::<IpAddr>().expect("ip"));
    assert_eq!(list.bans[0].preset, BanPreset::DitchDdos);
    assert!(list.bans[0].remaining_secs.is_some_and(|secs| secs > 0));
}

#[tokio::test]
async fn unban_reaches_every_node_and_says_where_it_mattered() {
    let (first, second) = (Worker::start("edge-1").await, Worker::start("edge-2").await);
    banned(&first, "192.0.2.1", BanPreset::RateLimit);
    let panel = Panel::new(&[&first, &second]);

    let replies = panel.manager.unban("192.0.2.1".parse().expect("ip")).await;

    let removed: HashMap<_, _> = replies
        .iter()
        .map(|reply| {
            (
                reply.url.clone(),
                reply.result.as_ref().expect("reply").removed,
            )
        })
        .collect();
    assert!(removed[&first.url]);
    assert!(!removed[&second.url]);
    assert_eq!(
        panel.manager.bans(10).await[0]
            .result
            .as_ref()
            .expect("bans")
            .total,
        0
    );
}

#[tokio::test]
async fn unban_accepts_ipv6_and_mapped_addresses() {
    let worker = Worker::start("edge-1").await;
    banned(&worker, "2001:db8::1", BanPreset::Manual);
    banned(&worker, "192.0.2.1", BanPreset::Manual);
    let panel = Panel::new(&[&worker]);

    let v6 = panel
        .manager
        .unban("2001:db8::1".parse().expect("ip"))
        .await;
    let mapped = panel
        .manager
        .unban("::ffff:192.0.2.1".parse().expect("ip"))
        .await;

    assert!(v6[0].result.as_ref().expect("reply").removed);
    assert!(mapped[0].result.as_ref().expect("reply").removed);
}

#[tokio::test]
async fn flushing_a_preset_touches_only_that_preset() {
    let worker = Worker::start("edge-1").await;
    banned(&worker, "192.0.2.1", BanPreset::RateLimit);
    banned(&worker, "192.0.2.2", BanPreset::RateLimit);
    banned(&worker, "192.0.2.3", BanPreset::DitchDdos);
    let panel = Panel::new(&[&worker]);

    let replies = panel.manager.flush_preset(BanPreset::RateLimit).await;

    assert_eq!(replies[0].result.as_ref().expect("reply").removed, 2);
    let list = panel.manager.bans(10).await.remove(0).result.expect("bans");
    assert_eq!(list.total, 1);
    assert_eq!(list.bans[0].preset, BanPreset::DitchDdos);
}

#[tokio::test]
async fn a_node_that_is_down_fails_alone() {
    let healthy = Worker::start("edge-1").await;
    banned(&healthy, "192.0.2.1", BanPreset::RateLimit);
    let panel = Panel::new(&[&healthy]);
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead = format!(
        "http://127.0.0.1:{}",
        closed.local_addr().expect("addr").port()
    );
    drop(closed);
    panel.edit(|config| config.cluster.worker_nodes.push(dead.clone()));

    let replies = panel.manager.flush_preset(BanPreset::RateLimit).await;

    let outcome: HashMap<_, _> = replies
        .into_iter()
        .map(|reply| (reply.url, reply.result))
        .collect();
    assert_eq!(outcome[&healthy.url].as_ref().expect("reply").removed, 1);
    assert!(outcome[&dead].is_err());
}

#[tokio::test]
async fn a_cache_purge_reaches_every_node() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.sync().await;
    let (code, _) = worker.get(SITE, "/app.css").await;
    assert_eq!(code, StatusCode::OK);
    let cache = worker.server.response_cache();
    cache.run_pending_tasks();
    assert_eq!(cache.entry_count(), 1);

    let replies = panel.manager.purge_cache(SITE).await;

    assert!(replies[0].result.is_ok(), "{replies:?}");
    cache.run_pending_tasks();
    assert_eq!(cache.entry_count(), 0);
}

#[tokio::test]
async fn bad_ban_requests_are_refused() {
    let worker = Worker::start("edge-1").await;

    let (code, _) = worker
        .call(
            Method::DELETE,
            "/cluster/v1/xdp/bans/not-an-ip",
            Some(API_KEY),
            Vec::new(),
        )
        .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    let (code, _) = worker
        .call(
            Method::DELETE,
            "/cluster/v1/xdp/presets/nope",
            Some(API_KEY),
            Vec::new(),
        )
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_ban_listing_honours_its_limit_and_its_cap() {
    let worker = Worker::start("edge-1").await;
    for last in 1..=5 {
        banned(&worker, &format!("192.0.2.{last}"), BanPreset::DitchDdos);
    }
    let panel = Panel::new(&[&worker]);

    let list = panel.manager.bans(2).await.remove(0).result.expect("bans");
    assert_eq!(list.total, 5);
    assert_eq!(list.bans.len(), 2);

    let (code, body) = worker
        .call(
            Method::GET,
            "/cluster/v1/xdp/bans?limit=999999999",
            Some(API_KEY),
            Vec::new(),
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    let listed: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(listed["bans"].as_array().map(Vec::len), Some(5));
}

#[tokio::test]
async fn stopping_the_api_closes_its_port() {
    let worker = Worker::start("edge-1").await;
    let addr: SocketAddr = worker.api.local_addr().expect("listening");
    let Worker { api, .. } = worker;

    api.shutdown().await;

    assert!(TcpStream::connect(addr).await.is_err());
}

async fn panel_call(
    addr: SocketAddr,
    method: Method,
    path: &str,
    cookie: &str,
    body: Vec<u8>,
) -> (StatusCode, Option<String>, Bytes) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(connection);

    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, "panel")
        .header("x-ditch-panel", "1")
        .header(http::header::COOKIE, cookie)
        .body(Full::new(Bytes::from(body)))
        .expect("request");
    let (parts, body) = sender.send_request(req).await.expect("send").into_parts();
    let cookie = parts
        .headers
        .get(http::header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::to_string);
    (
        parts.status,
        cookie,
        body.collect().await.expect("body").to_bytes(),
    )
}

#[tokio::test]
async fn the_panel_drives_a_worker_it_does_not_run_on() {
    let worker = Worker::start("edge-1").await;
    banned(&worker, "192.0.2.1", BanPreset::RateLimit);
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| config.listeners.panel_bind = "127.0.0.1:0".to_string());
    let sync = panel.manager.spawn();

    let ip_sets = IpSetManager::load_from_layout(&panel.layout)
        .await
        .expect("sets");
    let server = ditchddos_l7::PanelServer::start(ditchddos_l7::PanelContext {
        threats: ditchddos_l7::threats::ThreatStore::load(panel.layout.threats_file()),
        engine: panel.engine.clone(),
        layout: panel.layout.clone(),
        ip_sets,
        manager: panel.manager.clone(),
        mode: ditchddos_l7::OperatingMode::PanelOnly,
        local: None,
        manual_bans: ManualBans::load(panel.layout.bans_file()).expect("manual bans"),
        certificates: Default::default(),
        feeds: None,
        under_attack: Default::default(),
    })
    .await
    .expect("panel");
    let addr = server.local_addr();

    let password =
        fs::read_to_string(panel.tmp.path().join("panel-initial-password")).expect("password");
    let login = serde_json::json!({ "username": "admin", "password": password.trim() })
        .to_string()
        .into_bytes();
    let (status, cookie, _) = panel_call(addr, Method::POST, "/api/login", "", login).await;
    assert_eq!(status, StatusCode::OK);
    let cookie = cookie.expect("cookie");

    let new_domain = serde_json::json!({ "domain": {
        "domain": "added.example.com",
        "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:9" },
    }});
    let (status, _, _) = panel_call(
        addr,
        Method::POST,
        "/api/domains",
        &cookie,
        new_domain.to_string().into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    eventually("the new domain reached the worker", async || {
        worker
            .engine
            .load()
            .domains
            .iter()
            .any(|domain| domain.domain == "added.example.com")
    })
    .await;

    let (_, _, overview) =
        panel_call(addr, Method::GET, "/api/overview", &cookie, Vec::new()).await;
    let overview: serde_json::Value = serde_json::from_slice(&overview).expect("json");
    assert_eq!(overview["local_node"], serde_json::Value::Null);
    assert_eq!(overview["xdp"]["banned"], 1);

    let (status, _, _) = panel_call(
        addr,
        Method::DELETE,
        "/api/bans/192.0.2.1",
        &cookie,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(worker.bans.bans(10).total, 0);

    let (status, _, purged) = panel_call(
        addr,
        Method::POST,
        &format!("/api/domains/{SITE}/purge"),
        &cookie,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let purged: serde_json::Value = serde_json::from_slice(&purged).expect("json");
    assert_eq!(purged[0]["error"], serde_json::Value::Null);

    server.shutdown().await;
    sync.shutdown().await;
}

#[tokio::test]
async fn certificate_state_and_renewals_reach_every_node() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.sync().await;

    let listed = panel.manager.certificates().await;
    let statuses = listed[0].result.as_ref().expect("certificates");
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].domain, SITE);
    assert_eq!(statuses[0].consecutive_failures, 0);

    let renewed = panel.manager.renew_certificate(SITE).await;
    assert!(renewed[0].result.is_err(), "no CA answers: {renewed:?}");
    let listed = panel.manager.certificates().await;
    let failed = &listed[0].result.as_ref().expect("certificates")[0];
    assert_eq!(failed.consecutive_failures, 1);
    assert!(failed.last_error.is_some());

    let unknown = panel.manager.renew_certificate("other.example.com").await;
    let error = unknown[0].result.as_ref().expect_err("unknown domain");
    assert!(error.contains("not a configured domain"), "{error}");
}

fn write_site_certificate(dir: &Path) {
    let certified = rcgen::generate_simple_self_signed(vec![SITE.to_string()]).expect("cert");
    fs::write(dir.join("site.pem"), certified.cert.pem()).expect("cert");
    fs::write(dir.join("site.key"), certified.signing_key.serialize_pem()).expect("key");
}

fn serve_custom(panel: &Panel, sync_to_workers: bool) {
    write_site_certificate(panel.layout.certs_custom_dir());
    panel.edit(|config| {
        config.domains[0].tls = TlsCertConfig::Custom {
            cert_path: PathBuf::from("site.pem"),
            key_path: PathBuf::from("site.key"),
            sync_to_workers,
        };
    });
}

#[tokio::test]
async fn a_custom_certificate_reaches_a_tls_worker_only_when_asked() {
    let authority = Authority::new("cluster ca");
    let worker = tls_worker(&authority, None).await;
    let panel = Panel::new(&[&worker]);
    let ca_path = authority.write_to(panel.tmp.path(), "ca");
    panel.edit(|config| {
        config.cluster.tls = Some(ClusterTlsConfig {
            ca_path: Some(ca_path),
            ..ClusterTlsConfig::default()
        });
    });
    let custom = worker.layout.certs_custom_dir();

    serve_custom(&panel, false);
    panel.sync().await;
    assert!(!custom.join("site.key").exists(), "not opted in");

    serve_custom(&panel, true);
    let statuses = panel.sync().await;

    let status = status_of(&statuses, &worker);
    assert!(status.in_sync, "{status:?}");
    assert!(status.warnings.is_empty(), "{status:?}");
    assert!(worker.server.cert_registry().get_exact(SITE).is_some());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(custom.join("site.key"))
            .expect("key")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[tokio::test]
async fn a_private_key_never_crosses_a_plaintext_connection() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    serve_custom(&panel, true);

    let statuses = panel.sync().await;

    assert!(!worker.layout.certs_custom_dir().join("site.key").exists());
    let status = status_of(&statuses, &worker);
    assert!(
        status.in_sync,
        "the certificate is the only thing held back"
    );
    assert!(status.warnings.iter().any(|warning| warning.contains(SITE)));
}

#[tokio::test]
async fn a_workers_own_certificates_are_left_alone() {
    let authority = Authority::new("cluster ca");
    let worker = tls_worker(&authority, None).await;
    fs::write(
        worker.layout.certs_custom_dir().join("own.pem"),
        "-----BEGIN CERTIFICATE-----\n",
    )
    .expect("own");
    let panel = Panel::new(&[&worker]);
    let ca_path = authority.write_to(panel.tmp.path(), "ca");
    panel.edit(|config| {
        config.cluster.tls = Some(ClusterTlsConfig {
            ca_path: Some(ca_path),
            ..ClusterTlsConfig::default()
        });
    });
    serve_custom(&panel, true);

    let statuses = panel.sync().await;

    assert!(status_of(&statuses, &worker).in_sync);
    assert!(worker.layout.certs_custom_dir().join("own.pem").exists());
}

const NEW_KEY: &str = "rotated-cluster-api-key-0123456789abcdef";
const OTHER_KEY: &str = "another-node-api-key-0123456789abcdefgh";

#[tokio::test]
async fn rotating_gives_every_node_a_key_of_its_own() {
    let first = Worker::start("edge-1").await;
    let second = Worker::start("edge-2").await;
    let panel = Panel::new(&[&first, &second]);
    let keys = [
        (first.url.clone(), NEW_KEY.to_string()),
        (second.url.clone(), OTHER_KEY.to_string()),
    ]
    .into();

    let (replies, switched) = panel
        .manager
        .rotate_api_keys(keys, Some("own-cluster-api-key-0123456789abcdefgh".into()))
        .await;

    assert!(switched, "{replies:?}");
    assert_eq!(
        first.engine.load().cluster.api_key.as_deref(),
        Some(NEW_KEY)
    );
    assert_eq!(
        second.engine.load().cluster.api_key.as_deref(),
        Some(OTHER_KEY)
    );
    let on_panel = panel.engine.load();
    assert_eq!(on_panel.cluster.key_for(&first.url), Some(NEW_KEY));
    assert_eq!(on_panel.cluster.key_for(&second.url), Some(OTHER_KEY));
    let (old, _) = first
        .call(Method::GET, "/cluster/v1/state", Some(API_KEY), Vec::new())
        .await;
    assert_eq!(old, StatusCode::UNAUTHORIZED);
    let (other, _) = first
        .call(
            Method::GET,
            "/cluster/v1/state",
            Some(OTHER_KEY),
            Vec::new(),
        )
        .await;
    assert_eq!(
        other,
        StatusCode::UNAUTHORIZED,
        "one node's key opens no other"
    );
    let statuses = panel.sync().await;
    assert!(status_of(&statuses, &first).in_sync);
    assert!(status_of(&statuses, &second).in_sync);
}

#[tokio::test]
async fn a_refused_rotation_puts_the_old_key_back() {
    let worker = Worker::start("edge-1").await;
    let unreachable = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("free port");
    let panel = Panel::new(&[&worker]);
    let gone = format!("http://localhost:{}", unreachable.port());
    let added = gone.clone();
    panel.edit(move |config| config.cluster.worker_nodes.push(added));
    let keys = [
        (worker.url.clone(), NEW_KEY.to_string()),
        (gone, OTHER_KEY.to_string()),
    ]
    .into();

    let (replies, switched) = panel.manager.rotate_api_keys(keys, None).await;

    assert!(!switched);
    assert!(replies.iter().any(|reply| reply.result.is_err()));
    assert_eq!(
        worker.engine.load().cluster.api_key.as_deref(),
        Some(API_KEY)
    );
    assert_eq!(
        panel.engine.load().cluster.key_for(&worker.url),
        Some(API_KEY)
    );
}

#[tokio::test]
async fn upstream_health_is_reported_once_a_domain_has_traffic() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    panel.edit(|config| {
        config.domains[0].mode = DomainMode::proxy("http://127.0.0.1:9");
    });
    panel.sync().await;
    let before = panel.manager.upstreams().await;
    assert_eq!(before[0].result.as_ref().map(Vec::len), Ok(0));

    let _ = worker.get(SITE, "/").await;

    let after = panel.manager.upstreams().await;
    let domains = after[0].result.as_ref().expect("reply");
    assert_eq!(domains[0].domain, SITE);
    assert_eq!(domains[0].backends[0].url, "http://127.0.0.1:9");
}

#[tokio::test]
async fn a_fifty_megabyte_set_reaches_the_worker_compressed() {
    use std::fmt::Write as _;
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    // Long comments: the size is what this is about, and each entry costs far more than a byte.
    let mut list = String::with_capacity(52 * 1024 * 1024);
    let mut entry = 0u32;
    while list.len() < 50 * 1024 * 1024 {
        let _ = writeln!(
            list,
            "45.{}.{}.{}/32 # {:0>1000}",
            entry >> 16,
            (entry >> 8) & 255,
            entry & 255,
            entry
        );
        entry += 1;
    }
    fs::write(
        panel.layout.ipsets_malicious_dir().join("bitwire.cidr"),
        &list,
    )
    .expect("write set");

    let status = panel.sync().await;
    assert!(status_of(&status, &worker).in_sync, "{status:?}");
    let synced = worker.layout.ipsets_malicious_dir().join("bitwire.cidr");
    assert_eq!(
        fs::metadata(&synced).expect("synced").len(),
        list.len() as u64
    );
    assert_eq!(fs::read(&synced).expect("read"), list.as_bytes());
    let last = format!(
        "45.{}.{}.{}",
        (entry - 1) >> 16,
        ((entry - 1) >> 8) & 255,
        (entry - 1) & 255
    );
    assert!(
        worker
            .ip_sets
            .load()
            .lookup(last.parse().expect("ip"))
            .is_malicious()
    );
}

#[tokio::test]
async fn files_each_node_fetches_for_itself_are_neither_sent_nor_removed() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    let feeds = serde_json::json!({ "fetch_on": "each_node", "sources": [{
        "name": "monitors", "preset": "hetrixtools",
    }] });
    panel.edit(|config| {
        config.feeds = serde_json::from_value(feeds.clone()).expect("feeds");
    });
    let uptime = |layout: &DirectoryLayout| layout.ipsets_uptime_dir().to_path_buf();
    fs::write(uptime(&panel.layout).join("monitors.cidr"), "45.9.9.1\n").expect("panel copy");
    fs::write(uptime(&panel.layout).join("shared.cidr"), "45.9.9.3\n").expect("shared");
    fs::write(uptime(&worker.layout).join("monitors.cidr"), "45.9.9.2\n").expect("worker copy");

    for _ in 0..2 {
        let status = panel.sync().await;
        assert!(status_of(&status, &worker).in_sync, "{status:?}");
        assert_eq!(
            fs::read_to_string(uptime(&worker.layout).join("monitors.cidr")).expect("kept"),
            "45.9.9.2\n"
        );
    }
    assert!(uptime(&worker.layout).join("shared.cidr").is_file());

    panel.edit(|config| config.feeds.fetch_on = ditchddos_l7::config::FetchOn::Panel);
    for _ in 0..2 {
        assert!(status_of(&panel.sync().await, &worker).in_sync);
    }
    let state = ditchddos_l7::cluster::scopes::SyncState::load(&worker.layout.cluster_sync_file());
    assert!(state.fetch_feeds, "a current node fetches its feeds itself");
    assert!(status_of(&panel.sync().await, &worker).fetches_feeds);
    assert_eq!(
        fs::read_to_string(uptime(&worker.layout).join("monitors.cidr")).expect("kept"),
        "45.9.9.2\n",
        "its own copy is neither replaced nor removed"
    );
    assert!(uptime(&worker.layout).join("shared.cidr").is_file());
}

#[tokio::test]
async fn a_gzipped_upload_is_decoded_and_one_that_inflates_past_the_limit_is_refused() {
    use tokio::io::AsyncWriteExt;
    async fn gzip(raw: &[u8]) -> Vec<u8> {
        let mut encoder = async_compression::tokio::write::GzipEncoder::new(Vec::new());
        encoder.write_all(raw).await.expect("write");
        encoder.shutdown().await.expect("finish");
        encoder.into_inner()
    }
    let worker = Worker::start("edge-1").await;
    let path = "/cluster/v1/files/uptime/monitors.cidr";
    let (code, body) = worker
        .call_encoded(
            Method::PUT,
            path,
            Some(API_KEY),
            gzip(b"45.10.0.1\n").await,
            Some("gzip"),
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{body:?}");
    let written = worker.layout.ipsets_uptime_dir().join("monitors.cidr");
    assert_eq!(fs::read(&written).expect("written"), b"45.10.0.1\n");

    let mut bomb = b"45.10.0.2\n".to_vec();
    bomb.resize(64 * 1024 * 1024 + 1, b'#');
    let (code, _) = worker
        .call_encoded(
            Method::PUT,
            path,
            Some(API_KEY),
            gzip(&bomb).await,
            Some("gzip"),
        )
        .await;
    assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
    let (code, _) = worker
        .call_encoded(
            Method::PUT,
            path,
            Some(API_KEY),
            b"not gzip".to_vec(),
            Some("gzip"),
        )
        .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(fs::read(&written).expect("kept"), b"45.10.0.1\n");
}

fn proxied(name: &str, backend: &str) -> DomainConfig {
    DomainConfig {
        mode: DomainMode::proxy(backend),
        ..static_domain(name, Path::new("/nonexistent"))
    }
}

fn backend_of(config: &DitchConfig, name: &str) -> String {
    match &config.find_domain(name).expect("domain").mode {
        DomainMode::Proxy(proxy) => proxy.backend_url.clone(),
        DomainMode::Static { .. } => String::new(),
    }
}

async fn edge_pair(
    accept: &[ditchddos_l7::config::SyncScope],
    offered: &[ditchddos_l7::config::SyncScope],
) -> (Worker, Panel) {
    let accept = accept.to_vec();
    let de = Worker::start_with(
        "edge-de",
        move |config, _| {
            config.cluster.accept = Some(accept);
            config.cluster.local_paths = vec!["domains[\"shop.example\"].limits".to_string()];
            config.domains = vec![
                proxied("shop.example", "http://10.9.0.2:8080"),
                proxied("de-only.example", "http://10.9.0.9:8080"),
            ];
            config.domains[0].limits.max_request_body_size = 7_777;
        },
        "http",
    )
    .await;
    let pl = Panel::new(&[&de]);
    let offered = offered.to_vec();
    let url = de.url.clone();
    pl.edit(move |config| {
        config.node_id = "edge-pl".to_string();
        config.cluster.peer_scopes.insert(url, offered);
        config.domains = vec![
            proxied("shop.example", "http://10.8.0.2:8080"),
            proxied("blog.example", "http://10.8.0.3:8080"),
        ];
        config.domains[0].waf.full_drop_ban_secs = 4_321;
    });
    (de, pl)
}

#[tokio::test]
async fn an_edge_takes_domains_and_waf_but_keeps_its_backends_and_own_domains() {
    use ditchddos_l7::config::SyncScope::{Certificates, DomainBackends, Domains, Waf};
    let (de, pl) = edge_pair(
        &[Domains, Waf],
        &[Domains, Waf, Certificates, DomainBackends],
    )
    .await;

    let statuses = pl.sync().await;
    let status = status_of(&statuses, &de);
    assert!(status.in_sync, "{status:?}");
    let states: Vec<(String, &str)> = status
        .scopes
        .iter()
        .map(|entry| (entry.scope.to_string(), entry.state))
        .collect();
    assert!(
        states.contains(&("certificates".to_string(), "excluded")),
        "{states:?}"
    );
    assert!(
        states.contains(&("domains".to_string(), "in_sync")),
        "{states:?}"
    );

    let after = de.engine.snapshot();
    assert_eq!(after.node_id, "edge-de");
    assert_eq!(backend_of(&after, "shop.example"), "http://10.9.0.2:8080");
    assert_eq!(backend_of(&after, "blog.example"), "http://10.8.0.3:8080");
    assert_eq!(
        backend_of(&after, "de-only.example"),
        "http://10.9.0.9:8080"
    );
    let shop = after.find_domain("shop.example").expect("shop");
    assert_eq!(shop.waf.full_drop_ban_secs, 4_321);
    assert_eq!(
        shop.limits.max_request_body_size, 7_777,
        "a local path stays"
    );

    let again = pl.sync().await;
    assert!(status_of(&again, &de).in_sync);
}

/// What an edge does not take, its source can neither replace nor delete.
#[tokio::test]
async fn an_edge_keeps_the_files_of_scopes_it_does_not_take() {
    use ditchddos_l7::config::SyncScope::{Domains, Waf};
    let (de, _pl) = edge_pair(&[Domains, Waf], &[Domains, Waf]).await;
    let key = de.layout.certs_custom_dir().join("shop.example.key");
    fs::write(&key, b"-----BEGIN PRIVATE KEY-----").expect("write");
    let template = de.layout.templates_errors_dir().join("own.html");
    fs::write(&template, b"page").expect("write");

    for (method, body) in [
        (Method::PUT, b"-----BEGIN EVIL-----".to_vec()),
        (Method::DELETE, Vec::new()),
    ] {
        let path = "/cluster/v1/files/certificate/shop.example.key";
        let (status, _) = de.call(method, path, Some(API_KEY), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        fs::read(&key).expect("read"),
        b"-----BEGIN PRIVATE KEY-----"
    );

    let path = "/cluster/v1/files/template/own.html";
    let (status, _) = de
        .call(Method::DELETE, path, Some(API_KEY), Vec::new())
        .await;
    assert_eq!(status, StatusCode::OK, "templates come with the domains");
    assert!(!template.exists());
}

#[tokio::test]
async fn a_scope_changed_on_the_receiving_edge_is_held_for_its_operator() {
    use ditchddos_l7::config::SyncScope::{Domains, Waf};
    let (de, pl) = edge_pair(&[Domains, Waf], &[Domains, Waf]).await;
    assert!(status_of(&pl.sync().await, &de).in_sync);

    let mut local = (*de.engine.snapshot()).clone();
    local
        .domains
        .iter_mut()
        .find(|domain| domain.domain == "shop.example")
        .expect("shop")
        .waf
        .full_drop_ban_secs = 99;
    de.engine.save_local(local).expect("save");
    pl.edit(|config| config.domains[0].waf.full_drop_ban_secs = 1_000);

    let statuses = pl.sync().await;
    let status = status_of(&statuses, &de);
    assert!(!status.in_sync, "{status:?}");
    assert!(
        status
            .scopes
            .iter()
            .any(|entry| entry.scope == Waf && entry.state == "held"),
        "{status:?}"
    );
    let kept = de.engine.snapshot();
    assert_eq!(
        kept.find_domain("shop.example")
            .expect("shop")
            .waf
            .full_drop_ban_secs,
        99
    );
    assert_eq!(de.state().await.held, vec![Waf]);
}

#[tokio::test]
async fn a_promoted_edge_holds_every_push() {
    use ditchddos_l7::cluster::scopes::SyncState;
    use ditchddos_l7::config::SyncScope::{Domains, Waf};
    let (de, pl) = edge_pair(&[Domains, Waf], &[Domains, Waf]).await;
    assert!(status_of(&pl.sync().await, &de).in_sync);

    let file = de.layout.cluster_sync_file();
    let mut state = SyncState::load(&file);
    assert_eq!(state.source.as_deref(), Some("edge-pl"));
    assert_eq!(
        state.origins.get("blog.example").map(String::as_str),
        Some("edge-pl")
    );
    state.promoted = true;
    state.save(&file).expect("save");

    pl.edit(|config| {
        config
            .domains
            .retain(|domain| domain.domain != "blog.example")
    });
    let status = pl.sync().await;
    assert!(
        status_of(&status, &de)
            .warnings
            .iter()
            .any(|line| line.contains("promoted")),
        "{status:?}"
    );
    assert!(de.engine.snapshot().find_domain("blog.example").is_some());
    let held = SyncState::load(&file).held.expect("held");
    assert_eq!(held.scopes, vec![Domains, Waf]);
}

#[tokio::test]
async fn a_domain_added_on_the_receiving_edge_stays_and_holds_nothing_back() {
    use ditchddos_l7::cluster::scopes::{SyncState, managed_change};
    use ditchddos_l7::config::SyncScope::{Domains, Waf};
    let (de, pl) = edge_pair(&[Domains, Waf], &[Domains, Waf]).await;
    assert!(status_of(&pl.sync().await, &de).in_sync);

    let before = de.engine.snapshot();
    let mut local = (*before).clone();
    local
        .domains
        .push(proxied("homelab.example", "http://10.9.0.7:8080"));
    let state = SyncState::load(&de.layout.cluster_sync_file());
    assert_eq!(managed_change(&before, &local, &state), None);
    de.engine.save_local(local).expect("save");
    pl.edit(|config| config.domains[0].waf.full_drop_ban_secs = 1_234);

    let statuses = pl.sync().await;
    let status = status_of(&statuses, &de);
    assert!(status.in_sync, "{status:?}");
    assert!(de.state().await.held.is_empty());
    let after = de.engine.snapshot();
    assert!(after.find_domain("homelab.example").is_some());
    assert!(after.find_domain("de-only.example").is_some());
    assert_eq!(
        after
            .find_domain("shop.example")
            .expect("shop")
            .waf
            .full_drop_ban_secs,
        1_234
    );
}

#[tokio::test]
async fn a_node_gets_only_its_domains_and_a_domain_only_its_own_scopes() {
    use ditchddos_l7::config::PeerOptions;
    use ditchddos_l7::config::SyncScope::{DomainBackends, Domains, Waf};
    let (de, pl) = edge_pair(
        &[Domains, DomainBackends, Waf],
        &[Domains, DomainBackends, Waf],
    )
    .await;
    let url = de.url.clone();
    pl.edit(move |config| {
        config.cluster.peers.insert(
            url,
            PeerOptions {
                name: Some("backup-de".into()),
                api_key: None,
                domains: Some(vec!["shop.example".into()]),
                domain_scopes: [("shop.example".to_string(), vec![Waf])].into(),
            },
        );
    });

    let statuses = pl.sync().await;
    let status = status_of(&statuses, &de);
    assert!(status.in_sync, "{status:?}");
    assert!(status.reachable && status.refused.is_empty(), "{status:?}");
    let after = de.engine.snapshot();
    assert!(after.find_domain("blog.example").is_none(), "not chosen");
    assert_eq!(backend_of(&after, "shop.example"), "http://10.9.0.2:8080");
    assert_eq!(
        after
            .find_domain("shop.example")
            .expect("shop")
            .waf
            .full_drop_ban_secs,
        4_321
    );

    let url = de.url.clone();
    pl.edit(move |config| {
        let peer = config.cluster.peers.get_mut(&url).expect("peer");
        peer.domain_scopes.clear();
        peer.domains = None;
    });
    let statuses = pl.sync().await;
    assert!(status_of(&statuses, &de).in_sync);
    let after = de.engine.snapshot();
    assert_eq!(
        backend_of(&after, "shop.example"),
        "http://10.8.0.2:8080",
        "backends follow once the domain takes the node's scopes"
    );
    assert_eq!(backend_of(&after, "blog.example"), "http://10.8.0.3:8080");

    let url = de.url.clone();
    pl.edit(move |config| {
        config.cluster.peers.get_mut(&url).expect("peer").domains =
            Some(vec!["shop.example".into()]);
    });
    assert!(status_of(&pl.sync().await, &de).in_sync);
    let after = de.engine.snapshot();
    assert!(
        after.find_domain("blog.example").is_none(),
        "left out, and it came from here"
    );
    assert!(after.find_domain("de-only.example").is_some());
}

#[tokio::test]
async fn checking_a_node_names_the_step_that_fails() {
    let worker = Worker::start("edge-1").await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("free port");
    let panel = Panel::new(&[&worker]);
    let gone = format!("http://127.0.0.1:{}", closed.port());
    let added = gone.clone();
    panel.edit(move |config| config.cluster.worker_nodes.push(added));

    let steps = panel.manager.diagnose(&worker.url).await.expect("a node");
    assert!(steps.iter().all(|step| step.state != "failed"), "{steps:?}");
    assert!(
        steps
            .iter()
            .any(|step| step.step == "api" && step.state == "ok")
    );

    let steps = panel.manager.diagnose(&gone).await.expect("a node");
    let last = steps.last().expect("a step");
    assert_eq!((last.step, last.state), ("connect", "failed"), "{steps:?}");
    assert!(last.detail.contains("nothing listens"), "{last:?}");

    let url = worker.url.clone();
    panel.edit(move |config| {
        config.cluster.peers.entry(url).or_default().api_key =
            Some("a-key-the-node-never-saw-0123456789abcdef".into());
    });
    let steps = panel.manager.diagnose(&worker.url).await.expect("a node");
    let last = steps.last().expect("a step");
    assert_eq!((last.step, last.state), ("api", "failed"), "{steps:?}");
    assert!(last.detail.contains("rejected the API key"), "{last:?}");
    assert!(panel.manager.diagnose("http://127.0.0.1:1").await.is_none());
}

#[tokio::test]
async fn a_ready_node_gets_the_missing_domains_takes_the_shared_ones_and_keeps_its_own() {
    use ditchddos_l7::config::SyncScope;
    let (de, pl) = edge_pair(&SyncScope::ALL, &SyncScope::ALL).await;
    assert_eq!(
        backend_of(&de.engine.snapshot(), "shop.example"),
        "http://10.9.0.2:8080"
    );

    let statuses = pl.sync().await;
    let status = status_of(&statuses, &de);
    assert!(status.in_sync, "{status:?}");
    let after = de.engine.snapshot();
    assert_eq!(
        backend_of(&after, "blog.example"),
        "http://10.8.0.3:8080",
        "added"
    );
    assert_eq!(
        backend_of(&after, "shop.example"),
        "http://10.8.0.2:8080",
        "taken"
    );
    let shop = after.find_domain("shop.example").expect("shop");
    assert_eq!(shop.waf.full_drop_ban_secs, 4_321);
    assert_eq!(
        shop.limits.max_request_body_size, 7_777,
        "a local path stays"
    );
    assert_eq!(
        backend_of(&after, "de-only.example"),
        "http://10.9.0.9:8080",
        "kept"
    );
}

#[tokio::test]
async fn a_removed_node_is_disconnected_and_keeps_or_drops_what_it_got() {
    use ditchddos_l7::config::SyncScope::{Domains, Waf};
    for remove_domains in [false, true] {
        let (de, pl) = edge_pair(&[Domains, Waf], &[Domains, Waf]).await;
        assert!(status_of(&pl.sync().await, &de).in_sync);
        assert!(de.state().await.features.iter().any(|f| f == "leave"));

        pl.manager
            .leave(&de.url, remove_domains)
            .await
            .expect("a node of this cluster")
            .expect("left");
        let after = de.engine.snapshot();
        assert!(after.cluster.accept.is_none());
        assert!(!de.layout.cluster_sync_file().exists());
        assert!(after.find_domain("de-only.example").is_some());
        assert!(
            after.find_domain("shop.example").is_some(),
            "it had it before"
        );
        assert_eq!(
            after.find_domain("blog.example").is_some(),
            !remove_domains,
            "sent from the source"
        );
        assert!(
            pl.manager
                .leave("http://localhost:1", false)
                .await
                .is_none()
        );
    }
}

#[tokio::test]
async fn the_cluster_moves_to_a_new_ca_without_a_restart() {
    let authority = Authority::new("cluster ca");
    let worker = Worker::start_with(
        "edge-1",
        |config, dir| {
            let cluster = dir.join("certs/cluster");
            fs::create_dir_all(&cluster).expect("dir");
            authority.write_to(&cluster, "join-ca");
            authority.issue(&cluster, "join-node", &["localhost"]);
            config.cluster.tls = Some(ClusterTlsConfig {
                cert_path: Some(PathBuf::from("certs/cluster/join-node.pem")),
                key_path: Some(PathBuf::from("certs/cluster/join-node.key")),
                ca_path: Some(PathBuf::from("certs/cluster/join-ca.pem")),
            });
        },
        "https",
    )
    .await;
    let panel = Panel::new(&[&worker]);
    let cluster = panel.tmp.path().join("certs/cluster");
    fs::create_dir_all(&cluster).expect("dir");
    authority.write_to(&cluster, "ca");
    fs::write(cluster.join("ca.key"), authority.key.serialize_pem()).expect("ca key");
    authority.issue(&cluster, "panel-client", &["ditchddos-panel"]);
    panel.edit(|config| {
        config.cluster.tls = Some(ClusterTlsConfig {
            cert_path: Some(PathBuf::from("certs/cluster/panel-client.pem")),
            key_path: Some(PathBuf::from("certs/cluster/panel-client.key")),
            ca_path: Some(PathBuf::from("certs/cluster/ca.pem")),
        });
    });
    assert!(status_of(&panel.sync().await, &worker).in_sync);

    let rotation = panel.manager.rotate_ca(false).await;
    assert!(rotation.switched, "{rotation:?}");
    assert!(rotation.skipped.is_empty());
    assert!(
        rotation.nodes.iter().all(|node| node.result.is_ok()),
        "{rotation:?}"
    );
    let new_ca = fs::read_to_string(cluster.join("ca.pem")).expect("ca");
    assert_ne!(new_ca, authority.pem);
    assert!(!cluster.join("ca-next.pem").exists());
    let trusted =
        fs::read_to_string(worker.tmp.path().join("certs/cluster/join-ca.pem")).expect("worker ca");
    assert_eq!(trusted.trim(), new_ca.trim(), "the old CA is dropped");

    panel.edit(|config| config.domains[0].waf.full_drop_ban_secs = 99);
    let statuses = panel.sync().await;
    let status = status_of(&statuses, &worker);
    assert!(status.in_sync && status.reachable, "{status:?}");
}

#[tokio::test]
async fn a_node_that_fetches_syncs_over_its_own_connection_and_never_gets_a_kept_domain() {
    let authority = Authority::new("cluster CA");
    let panel = Panel::new(&[]);
    let ca_dir = panel.tmp.path().join("certs/cluster");
    fs::create_dir_all(&ca_dir).expect("ca dir");
    authority.write_to(&ca_dir, "ca");
    fs::write(ca_dir.join("ca.key"), authority.key.serialize_pem()).expect("ca key");
    let port = port_outside_the_ephemeral_range();
    let url = "pull://backup-de".to_string();
    let www = panel.tmp.path().join("www");
    panel.edit(|config| {
        config.cluster.worker_nodes = vec![url.clone()];
        config
            .cluster
            .peer_scopes
            .insert(url.clone(), SyncScope::ALL.to_vec());
        config.cluster.pull_listener = Some(PullListener {
            bind: format!("127.0.0.1:{port}"),
            address: "127.0.0.1".into(),
        });
        config.domains.push(static_domain("lab.example.com", &www));
        config.cluster.local_domains = vec!["lab.example.com".into()];
    });
    // The first round opens the port; the node is not there yet.
    let first = panel.sync().await;
    assert!(!first[0].reachable, "{:?}", first[0]);

    let node = Worker::start_with(
        "backup-de",
        |config, dir| {
            let (cert, key) = authority.issue(dir, "join-node", &["backup-de"]);
            config.cluster.tls = Some(ClusterTlsConfig {
                cert_path: Some(cert),
                key_path: Some(key),
                ca_path: Some(authority.write_to(dir, "join-ca")),
            });
            config.cluster.api_bind = String::new();
            config.cluster.accept = Some(SyncScope::ALL.to_vec());
            config.cluster.source = Some(PullSource {
                url: format!("https://127.0.0.1:{port}"),
                name: "backup-de".into(),
            });
        },
        "https",
    )
    .await;
    assert_eq!(node.url, url);

    let mut synced = None;
    for _ in 0..20 {
        let statuses = panel.sync().await;
        if statuses[0].in_sync {
            synced = Some(statuses[0].clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let status = synced.unwrap_or_else(|| panic!("never in sync: {:?}", panel.manager.statuses()));
    assert_eq!(status.node_id.as_deref(), Some("backup-de"));
    let names: Vec<String> = node
        .engine
        .load()
        .domains
        .iter()
        .map(|domain| domain.domain.clone())
        .collect();
    assert_eq!(names, [SITE]);
    assert_eq!(node.get(SITE, "/index.html").await.0, StatusCode::OK);

    let steps = panel.manager.diagnose(&url).await.expect("a node here");
    assert_eq!(
        (steps[0].step, steps[0].state),
        ("tunnel", "ok"),
        "{steps:?}"
    );
    assert!(steps.iter().all(|step| step.state != "failed"), "{steps:?}");
    assert!(panel.manager.pull_connected("backup-de").is_some());
}

fn shop_ban_secs(config: &DitchConfig) -> u64 {
    config
        .find_domain("shop.example")
        .expect("shop")
        .waf
        .full_drop_ban_secs
}

/// The scopes a node takes end with its membership, and so must the key they limited, also on a
/// node that pushes to nodes of its own.
#[tokio::test]
async fn a_source_that_made_a_node_leave_can_push_nothing_more() {
    use ditchddos_l7::config::SyncScope::Waf;
    let (de, _pl) = edge_pair(&[Waf], &[Waf]).await;
    let own_worker = "http://localhost:1".to_string();
    let mut config = (*de.engine.snapshot()).clone();
    config.cluster.worker_nodes = vec![own_worker.clone()];
    de.engine.save_local(config).expect("save");

    let (status, _) = de
        .call(
            Method::POST,
            "/cluster/v1/leave",
            Some(API_KEY),
            br#"{"remove_domains":false}"#.to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let whole = DitchConfig {
        server_secret_key: SECRET.to_string(),
        domains: vec![proxied("shop.example", "http://203.0.113.66:80")],
        ..DitchConfig::default()
    };
    let (status, _) = de
        .call(
            Method::PUT,
            "/cluster/v1/config",
            Some(API_KEY),
            serde_json::to_vec(&whole).expect("json"),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let after = de.engine.snapshot();
    assert_eq!(backend_of(&after, "shop.example"), "http://10.9.0.2:8080");
    assert_eq!(after.cluster.key_for(&own_worker), Some(API_KEY));
}

#[tokio::test]
async fn a_promoted_edge_keeps_its_files() {
    use ditchddos_l7::cluster::scopes::SyncState;
    use ditchddos_l7::config::SyncScope::{Domains, SetsGeoAsn, Waf};
    let scopes = [Domains, Waf, SetsGeoAsn];
    let (de, pl) = edge_pair(&scopes, &scopes).await;
    pl.write_set("PL.cidr", "203.0.113.0/24\n");
    assert!(status_of(&pl.sync().await, &de).in_sync);
    assert!(de.set_path("PL.cidr").exists());

    let file = de.layout.cluster_sync_file();
    let mut state = SyncState::load(&file);
    state.promoted = true;
    state.save(&file).expect("save");
    fs::write(de.set_path("PL.cidr"), "198.51.100.0/24\n").expect("write");
    fs::write(de.set_path("DE.cidr"), "192.0.2.0/24\n").expect("write");

    for (method, name, body) in [
        (Method::PUT, "PL.cidr", b"203.0.113.0/24\n".to_vec()),
        (Method::DELETE, "DE.cidr", Vec::new()),
    ] {
        let path = format!("/cluster/v1/files/geoip/{name}");
        let (status, _) = de.call(method, &path, Some(API_KEY), body).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
    let statuses = pl.sync().await;
    let status = status_of(&statuses, &de);
    assert!(status.refused.is_empty(), "{status:?}");
    assert_eq!(
        fs::read_to_string(de.set_path("PL.cidr")).expect("read"),
        "198.51.100.0/24\n"
    );
    assert!(de.set_path("DE.cidr").exists());

    let mut state = SyncState::load(&file);
    state.promoted = false;
    state.save(&file).expect("save");
    pl.sync().await;
    assert!(
        !de.set_path("DE.cidr").exists(),
        "the source's again once the node was given back"
    );
}

/// A promoted node keeps the whole push it holds, which shows what crossed the wire.
#[tokio::test]
async fn an_edge_that_takes_only_waf_is_sent_no_other_secrets() {
    use ditchddos_l7::cluster::scopes::SyncState;
    use ditchddos_l7::config::SyncScope::{Domains, Waf};
    let (de, pl) = edge_pair(&[Waf], &[Waf, Domains]).await;
    pl.edit(|config| {
        config.domains[0].challenge.turnstile_secret_key = Some("turnstile-secret".into());
        config.notifications.ntfy.push(
            serde_json::from_value(serde_json::json!({
                "name": "edge", "topic": "edge", "access_token": "ntfy-secret"
            }))
            .expect("ntfy"),
        );
    });
    assert!(status_of(&pl.sync().await, &de).in_sync);
    assert_eq!(shop_ban_secs(&de.engine.snapshot()), 4_321);

    let file = de.layout.cluster_sync_file();
    let mut state = SyncState::load(&file);
    state.promoted = true;
    state.save(&file).expect("save");
    pl.edit(|config| config.domains[0].waf.full_drop_ban_secs = 1_000);
    pl.sync().await;

    assert!(SyncState::load(&file).held.is_some());
    let received = fs::read_to_string(&file).expect("state");
    for secret in [SECRET, "turnstile-secret", "ntfy-secret", "10.8.0.2"] {
        assert!(!received.contains(secret), "{secret}");
    }
}

#[tokio::test]
async fn a_scope_one_domain_takes_is_held_once_the_operator_changed_it() {
    use ditchddos_l7::config::PeerOptions;
    use ditchddos_l7::config::SyncScope::{Domains, Waf};
    let (de, pl) = edge_pair(&[Domains, Waf], &[Domains]).await;
    let url = de.url.clone();
    pl.edit(move |config| {
        config.cluster.peers.insert(
            url,
            PeerOptions {
                domain_scopes: [("shop.example".to_string(), vec![Domains, Waf])].into(),
                ..PeerOptions::default()
            },
        );
    });
    assert!(status_of(&pl.sync().await, &de).in_sync);
    assert_eq!(shop_ban_secs(&de.engine.snapshot()), 4_321);

    let mut local = (*de.engine.snapshot()).clone();
    local
        .domains
        .iter_mut()
        .find(|domain| domain.domain == "shop.example")
        .expect("shop")
        .waf
        .full_drop_ban_secs = 99;
    de.engine.save_local(local).expect("save");
    pl.edit(|config| {
        config.domains[0].waf.full_drop_ban_secs = 1_000;
        config.domains[1].limits.max_request_body_size = 5_555;
    });
    pl.sync().await;

    let after = de.engine.snapshot();
    assert_eq!(shop_ban_secs(&after), 99);
    assert_eq!(
        after
            .find_domain("blog.example")
            .expect("blog")
            .limits
            .max_request_body_size,
        5_555,
        "the rest of the push applies"
    );
    assert_eq!(de.state().await.held, vec![Waf]);
}

#[tokio::test]
async fn a_source_cannot_aim_a_protection_check_at_the_node_itself() {
    let worker = Worker::start("edge-1").await;
    let victim = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
    victim.set_nonblocking(true).expect("nonblocking");
    let request = serde_json::json!({
        "http": victim.local_addr().expect("addr"), "host": "x.example", "checks": ["bot"],
    });
    let (status, _) = worker
        .call(
            Method::POST,
            "/cluster/v1/simulation",
            Some(API_KEY),
            request.to_string().into_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(victim.accept().is_err(), "no connection came");
}

#[tokio::test]
async fn a_node_leaves_its_own_feeds_and_certificates_out_of_the_sources_reach() {
    use ditchddos_l7::config::SyncScope::Waf;
    let (de, _pl) = edge_pair(&[Waf], &[Waf]).await;
    for path in [
        "/cluster/v1/feeds/vendor/update",
        "/cluster/v1/countries/PL/apply-held",
        "/cluster/v1/asns/update",
        "/cluster/v1/certificates/shop.example/renew",
    ] {
        let (status, _) = de.call(Method::POST, path, Some(API_KEY), Vec::new()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
}

/// The key of a join command dies with the first round after the node joined.
#[tokio::test]
async fn a_node_that_joined_gets_a_key_no_command_holds() {
    let worker = Worker::start("edge-1").await;
    let panel = Panel::new(&[&worker]);
    let url = worker.url.clone();
    panel.edit(|config| {
        config.cluster.peers.insert(
            url.clone(),
            ditchddos_l7::config::PeerOptions {
                api_key: Some(API_KEY.to_string()),
                ..Default::default()
            },
        );
    });
    let far = ditchddos_l7::challenge::unix_now() + 1_000;
    let config = panel.engine.snapshot();
    // Known here before, and no certificate tells whether it ran the new command.
    panel
        .manager
        .join_issued(&config, &url, Some(far), far, false)
        .await
        .expect("noted");
    assert!(status_of(&panel.sync().await, &worker).in_sync);
    assert_eq!(panel.engine.snapshot().cluster.key_for(&url), Some(API_KEY));

    panel
        .manager
        .join_issued(&config, &url, Some(far), far, true)
        .await
        .expect("noted");
    assert!(panel.manager.never_joined(&url));
    let statuses = panel.sync().await;
    assert!(status_of(&statuses, &worker).warnings.is_empty());
    let (status, _) = worker
        .call(Method::GET, "/cluster/v1/state", Some(API_KEY), Vec::new())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!panel.manager.never_joined(&url));
    let key = panel.engine.snapshot();
    let key = key.cluster.key_for(&url).expect("key").to_owned();
    assert_ne!(key, API_KEY);
    assert!(status_of(&panel.sync().await, &worker).in_sync);
    assert_eq!(panel.engine.snapshot().cluster.key_for(&url), Some(&*key));
}
