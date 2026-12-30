pub(crate) mod admin;
pub(crate) mod admin_h3;
mod connection;
pub(crate) mod forwarded;
pub mod h2_fingerprint;
mod h3_limit;
pub mod handler;
mod limits;
pub(crate) mod live;
pub(crate) use limits::{ClientDescriptor, client_descriptor, descriptors};
pub mod metadata;
pub(crate) mod proxy_protocol;
pub(crate) mod quic;
pub(crate) mod runtime;
mod tcp;

use crate::RuntimeContext;
use crate::challenge::TurnstileClient;
use crate::config::ConfigEngine;
use crate::error_pages::ErrorPages;
use crate::ipset::IpSetManager;
use crate::notify::{AttackDetector, DetectorService};
use crate::optimization::ResponseCache;
use crate::proxy::{ReverseProxy, UpstreamHealth};
use crate::telemetry::{Telemetry, TelemetryService};
use crate::tls::{AcmeChallengeStore, AcmeManager, CertRegistry, TlsError, TlsPolicyMatrix};
use crate::under_attack::UnderAttack;
use crate::waf::{BanSink, NoopBanSink, WafConfigError, WafEngine};
use crate::xdp::BanBackend;
use crate::xdp::quic::QuicCidKeys;
use futures_util::future::BoxFuture;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

pub use handler::{
    BodyError, DefaultL7Handler, FnRequestHandler, ReqBody, RequestHandler, RespBody,
    empty_response_body, full_response_body,
};
pub use limits::{effective_max_connections, raise_nofile_limit};
pub use metadata::{ClientAddress, ConnectionMetadata, RequestContext, TransportSecurity};

pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("invalid socket bind address `{address}`: {source}")]
    InvalidBindAddress {
        address: String,
        #[source]
        source: std::net::AddrParseError,
    },

    #[error("failed to bind TCP listener on `{addr}`: {source}")]
    BindTcp {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to bind UDP QUIC listener on `{addr}`: {source}")]
    BindUdp {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error(transparent)]
    Tls(#[from] TlsError),

    #[error(transparent)]
    Waf(#[from] WafConfigError),
}

pub struct L7ServerBuilder {
    config_engine: ConfigEngine,
    cert_registry: Option<Arc<CertRegistry>>,
    acme_challenges: Option<Arc<AcmeChallengeStore>>,
    acme_manager: Option<Arc<AcmeManager>>,
    reverse_proxy: Option<ReverseProxy>,
    response_cache: Option<ResponseCache>,
    ip_sets: Option<IpSetManager>,
    waf_engine: Option<WafEngine>,
    error_pages: Option<ErrorPages>,
    turnstile: Option<TurnstileClient>,
    telemetry: Option<Telemetry>,
    custom_handler: Option<Arc<dyn RequestHandler>>,
    ban_sink: Option<Arc<dyn BanSink>>,
    detection_bans: Option<BanBackend>,
    handshake_timeout: Duration,
    send_rate_window: Duration,
    http_bind_override: Option<SocketAddr>,
    https_bind_override: Option<SocketAddr>,
    quic_cids: Option<QuicCidKeys>,
    under_attack: Option<UnderAttack>,
    detector_baselines: Option<std::path::PathBuf>,
}

impl L7ServerBuilder {
    #[must_use]
    pub fn new(config_engine: ConfigEngine) -> Self {
        Self {
            config_engine,
            cert_registry: None,
            acme_challenges: None,
            acme_manager: None,
            reverse_proxy: None,
            response_cache: None,
            ip_sets: None,
            waf_engine: None,
            error_pages: None,
            turnstile: None,
            telemetry: None,
            custom_handler: None,
            ban_sink: None,
            detection_bans: None,
            handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            send_rate_window: connection::SEND_RATE_WINDOW,
            http_bind_override: None,
            https_bind_override: None,
            quic_cids: None,
            under_attack: None,
            detector_baselines: None,
        }
    }

    pub fn from_runtime(runtime: &RuntimeContext) -> Result<Self, ServerError> {
        let cfg = runtime.config_engine.load();
        WafEngine::validate(&cfg)?;
        // One domain's missing or broken certificate must not keep every other domain down;
        // `check-config` still reports it.
        let registry = Arc::new(CertRegistry::new());
        registry.reconcile_from_config_lenient(&cfg, &runtime.layout);
        drop(cfg);

        let challenges = Arc::new(AcmeChallengeStore::new());
        let acme_builder = AcmeManager::builder(
            runtime.config_engine.clone(),
            runtime.layout.clone(),
            Arc::clone(&registry),
            Arc::clone(&challenges),
        );
        let acme_manager = Arc::new(if runtime.mode.runs_panel() {
            acme_builder
                .panel_certificates(Arc::clone(&runtime.panel_certs))
                .build()
        } else {
            acme_builder.build()
        });

        let recorded: Arc<dyn BanSink> = Arc::new(crate::threats::RecordingSink::new(
            Arc::new(crate::bans::repeat::RepeatBanSink::new(
                Arc::new(crate::defense::shared_bans::SharingSink::new(
                    Arc::new(runtime.bans.clone()),
                    runtime.defense.shared_bans().clone(),
                )),
                runtime.config_engine.clone(),
            )),
            runtime.threats.clone(),
        ));

        Ok(Self::new(runtime.config_engine.clone())
            .ban_sink(Arc::clone(&recorded))
            .detection_bans(runtime.bans.clone())
            .cert_registry(registry)
            .acme_challenges(challenges)
            .acme_manager(acme_manager)
            .ip_sets(runtime.ip_sets.clone())
            .waf_engine(
                WafEngine::standard(runtime.ip_sets.clone())
                    .with_ban_sink(recorded)
                    .with_ban_lookup(Arc::new(runtime.bans.clone()))
                    .with_manual_bans(runtime.manual_bans.clone()),
            )
            .error_pages(runtime.error_pages.clone())
            .telemetry(Telemetry::postgres())
            .quic_cids(runtime.quic_cids.clone())
            .under_attack(runtime.under_attack.clone())
            .detector_baselines(runtime.layout.detector_baselines_file()))
    }

    /// Where the attack detector keeps what it learnt across restarts.
    #[must_use]
    pub fn detector_baselines(mut self, path: std::path::PathBuf) -> Self {
        self.detector_baselines = Some(path);
        self
    }

    #[must_use]
    pub fn under_attack(mut self, under_attack: UnderAttack) -> Self {
        self.under_attack = Some(under_attack);
        self
    }

    #[must_use]
    pub fn quic_cids(mut self, keys: QuicCidKeys) -> Self {
        self.quic_cids = Some(keys);
        self
    }

    #[must_use]
    pub fn cert_registry(mut self, registry: Arc<CertRegistry>) -> Self {
        self.cert_registry = Some(registry);
        self
    }

    #[must_use]
    pub fn acme_challenges(mut self, store: Arc<AcmeChallengeStore>) -> Self {
        self.acme_challenges = Some(store);
        self
    }

    #[must_use]
    pub fn acme_manager(mut self, manager: Arc<AcmeManager>) -> Self {
        if self.cert_registry.is_none() {
            self.cert_registry = Some(Arc::clone(manager.cert_registry()));
        }
        if self.acme_challenges.is_none() {
            self.acme_challenges = Some(Arc::clone(manager.challenge_store()));
        }
        self.acme_manager = Some(manager);
        self
    }

    #[must_use]
    pub fn reverse_proxy(mut self, proxy: ReverseProxy) -> Self {
        self.reverse_proxy = Some(proxy);
        self
    }

    #[must_use]
    pub fn response_cache(mut self, cache: ResponseCache) -> Self {
        self.response_cache = Some(cache);
        self
    }

    #[must_use]
    pub fn ip_sets(mut self, ip_sets: IpSetManager) -> Self {
        self.ip_sets = Some(ip_sets);
        self
    }

    #[must_use]
    pub fn waf_engine(mut self, waf_engine: WafEngine) -> Self {
        self.waf_engine = Some(waf_engine);
        self
    }

    #[must_use]
    pub fn error_pages(mut self, error_pages: ErrorPages) -> Self {
        self.error_pages = Some(error_pages);
        self
    }

    #[must_use]
    pub fn turnstile(mut self, turnstile: TurnstileClient) -> Self {
        self.turnstile = Some(turnstile);
        self
    }

    #[must_use]
    pub fn telemetry(mut self, telemetry: Telemetry) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    #[must_use]
    pub fn handler<H: RequestHandler>(mut self, handler: H) -> Self {
        self.custom_handler = Some(Arc::new(handler));
        self
    }

    #[must_use]
    pub fn shared_handler(mut self, handler: Arc<dyn RequestHandler>) -> Self {
        self.custom_handler = Some(handler);
        self
    }

    /// Receives the bans for connection floods (`listeners.connection_flood_ban`).
    #[must_use]
    pub fn ban_sink(mut self, ban_sink: Arc<dyn BanSink>) -> Self {
        self.ban_sink = Some(ban_sink);
        self
    }

    /// Attack detection reads the XDP drop counters from here.
    #[must_use]
    pub fn detection_bans(mut self, bans: BanBackend) -> Self {
        self.detection_bans = Some(bans);
        self
    }

    #[must_use]
    pub const fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// How much waiting on a client one measure of its reading rate covers. Whole seconds; tests
    /// shorten it.
    #[must_use]
    pub const fn send_rate_window(mut self, window: Duration) -> Self {
        self.send_rate_window = window;
        self
    }

    #[must_use]
    pub const fn http_bind(mut self, addr: SocketAddr) -> Self {
        self.http_bind_override = Some(addr);
        self
    }

    #[must_use]
    pub const fn https_bind(mut self, addr: SocketAddr) -> Self {
        self.https_bind_override = Some(addr);
        self
    }

    /// Boxed for the reason given at [`crate::PanelServer::start_with_options`].
    pub fn bind_and_spawn(self) -> BoxFuture<'static, Result<L7Server, ServerError>> {
        Box::pin(self.start())
    }

    async fn start(mut self) -> Result<L7Server, ServerError> {
        let cert_registry = self
            .cert_registry
            .unwrap_or_else(|| Arc::new(CertRegistry::new()));
        let acme_challenges = self
            .acme_challenges
            .unwrap_or_else(|| Arc::new(AcmeChallengeStore::new()));
        let policy_matrix =
            TlsPolicyMatrix::build(self.config_engine.clone(), Arc::clone(&cert_registry))?;

        let cfg = self.config_engine.load();
        let requested_http = match self.http_bind_override {
            Some(addr) => addr,
            None => parse_bind_addr(&cfg.listeners.http_bind)?,
        };
        let requested_https = match self.https_bind_override {
            Some(addr) => addr,
            None => parse_bind_addr(&cfg.listeners.https_bind)?,
        };
        let initial_cache = self
            .response_cache
            .take()
            .unwrap_or_else(|| node_cache(&cfg));
        if !cfg.listeners.trusted_proxies.is_empty() {
            info!(
                trusted_proxies = ?cfg.listeners.trusted_proxies,
                "Clients named by trusted proxies are banned at L7, because XDP only sees the proxy"
            );
        }
        drop(cfg);

        let response_cache = initial_cache;
        let telemetry = self.telemetry.unwrap_or_default();
        let detector = AttackDetector::new(self.ip_sets.clone());
        let mut upstreams = UpstreamHealth::default();
        let waf_engine = self.waf_engine.unwrap_or_default();
        let streams_waf = waf_engine.clone();
        let (handler, telemetry): (Arc<dyn RequestHandler>, _) = match self.custom_handler {
            // Only the default handler records anything.
            Some(custom) => (custom, Telemetry::default()),
            None => {
                let error_pages = self.error_pages.unwrap_or_default();
                error_pages.reload(self.config_engine.snapshot()).await;

                let proxy = self.reverse_proxy.unwrap_or_default();
                upstreams = proxy.upstream_health();
                let default_handler =
                    DefaultL7Handler::with_proxy_and_cache(proxy, response_cache.clone())
                        .with_waf(waf_engine)
                        .with_error_pages(error_pages)
                        .with_turnstile(self.turnstile.unwrap_or_default())
                        .with_telemetry(telemetry.clone())
                        .with_detector(detector.clone());
                let handler = Arc::new(match self.ip_sets.clone() {
                    Some(ip_sets) => default_handler.with_ip_sets(ip_sets),
                    None => default_handler,
                });
                (handler, telemetry)
            }
        };

        // Browsers race IPv6 and IPv4 (RFC 8305) and stay on whichever answers, so a site whose
        // AAAA record points here must take IPv6 on the public ports, QUIC included, whatever
        // `ipv6.prefer` says. A kernel without IPv6 falls back to an IPv4 socket.
        let dual_stack = true;
        // One accept loop for each worker, so that a connection flood is not met by a single core.
        let acceptors = tokio::runtime::Handle::current().metrics().num_workers();
        let (http_listeners, http_addr) = listen_group(requested_http, dual_stack, acceptors)?;

        let quic_base = policy_matrix.quic_server_config();
        let quic_cids = self.quic_cids.unwrap_or_else(|| QuicCidKeys::new(None));
        let (https_listeners, https_tcp_addr, quic_endpoint, https_udp_addr) =
            bind_https_tcp_and_quic_udp(
                requested_https,
                dual_stack,
                acceptors,
                quic::server_config(quic_base.clone(), &self.config_engine.load()),
                &quic_cids,
            )
            .await?;
        let quic_rotation = quic_cids.spawn_rotation();

        let telemetry_service = telemetry.start(self.config_engine.clone(), self.ip_sets.clone());
        let under_attack = self.under_attack.unwrap_or_default();
        let detector_service = detector.spawn(
            self.config_engine.clone(),
            self.detection_bans,
            under_attack.clone(),
            self.detector_baselines,
        );

        let quic_port = https_udp_addr.port();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let shared = Arc::new(tcp::Listening {
            config_engine: self.config_engine.clone(),
            acme_challenges: Arc::clone(&acme_challenges),
            handler,
            limiter: Arc::new(limits::ConnectionLimiter::new(
                self.ban_sink.unwrap_or_else(|| Arc::new(NoopBanSink)),
            )),
            resolver: Arc::new(forwarded::ClientResolver::new(self.ip_sets.clone())),
            alt_svc: handler::alt_svc_value(quic_port),
            handshake_timeout: self.handshake_timeout,
            send_rate_window: self.send_rate_window,
            under_attack: under_attack.clone(),
            runtimes: Arc::default(),
        });
        let http_task = spawn_all(
            "HTTP listener",
            http_listeners.into_iter().map(|listener| {
                tcp::run_http_tcp_listener(listener, shared.clone(), shutdown_rx.clone())
            }),
        );
        let https_task = spawn_all(
            "HTTPS listener",
            https_listeners.into_iter().map(|listener| {
                tcp::run_https_tcp_listener(
                    listener,
                    policy_matrix.clone(),
                    shared.clone(),
                    shutdown_rx.clone(),
                )
            }),
        );
        let h3_task = crate::supervise::spawn_critical(
            "HTTP/3 listener",
            quic::run_h3_udp_listener(quic_endpoint, quic_base, shared, shutdown_rx.clone()),
        );

        let streams_task = crate::streams::spawn(
            self.config_engine.clone(),
            streams_waf,
            self.ip_sets.clone(),
            shutdown_rx.clone(),
        );

        let acme_task = self.acme_manager.as_ref().map(|mgr| {
            crate::supervise::spawn_critical(
                "ACME renewal",
                Arc::clone(mgr).run_renewal_worker(shutdown_rx),
            )
        });

        info!(
            %http_addr,
            %https_tcp_addr,
            %https_udp_addr,
            acme_worker_enabled = acme_task.is_some(),
            "DitchDDoS L7 HTTP/1.1, HTTP/2, and HTTP/3 listeners active"
        );

        Ok(L7Server {
            http_addr,
            https_tcp_addr,
            https_udp_addr,
            cert_registry,
            acme_challenges,
            acme_manager: self.acme_manager,
            response_cache,
            shutdown_tx,
            http_task,
            https_task,
            h3_task,
            streams_task,
            acme_task,
            quic_cids,
            quic_rotation,
            telemetry,
            telemetry_service,
            detector,
            detector_service,
            upstreams,
            under_attack,
        })
    }
}

pub struct L7Server {
    http_addr: SocketAddr,
    https_tcp_addr: SocketAddr,
    https_udp_addr: SocketAddr,
    cert_registry: Arc<CertRegistry>,
    acme_challenges: Arc<AcmeChallengeStore>,
    acme_manager: Option<Arc<AcmeManager>>,
    response_cache: ResponseCache,
    shutdown_tx: watch::Sender<bool>,
    http_task: JoinHandle<()>,
    https_task: JoinHandle<()>,
    h3_task: JoinHandle<()>,
    streams_task: JoinHandle<()>,
    acme_task: Option<JoinHandle<()>>,
    quic_cids: QuicCidKeys,
    quic_rotation: JoinHandle<()>,
    telemetry: Telemetry,
    telemetry_service: Option<TelemetryService>,
    detector: AttackDetector,
    detector_service: DetectorService,
    under_attack: UnderAttack,
    upstreams: UpstreamHealth,
}

impl L7Server {
    #[must_use]
    pub fn builder(config_engine: ConfigEngine) -> L7ServerBuilder {
        L7ServerBuilder::new(config_engine)
    }

    pub fn from_runtime(runtime: &RuntimeContext) -> Result<L7ServerBuilder, ServerError> {
        L7ServerBuilder::from_runtime(runtime)
    }

    #[must_use]
    pub const fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    #[must_use]
    pub const fn https_tcp_addr(&self) -> SocketAddr {
        self.https_tcp_addr
    }

    #[must_use]
    pub const fn https_udp_addr(&self) -> SocketAddr {
        self.https_udp_addr
    }

    #[must_use]
    pub const fn cert_registry(&self) -> &Arc<CertRegistry> {
        &self.cert_registry
    }

    #[must_use]
    pub const fn acme_challenges(&self) -> &Arc<AcmeChallengeStore> {
        &self.acme_challenges
    }

    #[must_use]
    pub const fn acme_manager(&self) -> Option<&Arc<AcmeManager>> {
        self.acme_manager.as_ref()
    }

    #[must_use]
    pub const fn response_cache(&self) -> &ResponseCache {
        &self.response_cache
    }

    #[must_use]
    pub const fn upstream_health(&self) -> &UpstreamHealth {
        &self.upstreams
    }

    #[must_use]
    pub const fn detector(&self) -> &AttackDetector {
        &self.detector
    }

    #[must_use]
    pub const fn under_attack(&self) -> &UnderAttack {
        &self.under_attack
    }

    #[must_use]
    pub const fn telemetry(&self) -> &Telemetry {
        &self.telemetry
    }

    pub fn initiate_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn shutdown(self) {
        self.initiate_shutdown();
        let _ = tokio::join!(
            self.http_task,
            self.https_task,
            self.h3_task,
            self.streams_task
        );
        self.quic_rotation.abort();
        self.quic_cids.release();
        if let Some(acme_task) = self.acme_task {
            let _ = acme_task.await;
        }
        self.detector_service.shutdown().await;
        // Last, so that it also holds what the listeners recorded while draining.
        if let Some(telemetry_service) = self.telemetry_service {
            telemetry_service.shutdown().await;
        }
    }
}

/// Ends when every one of `tasks` has.
fn spawn_all<F>(name: &'static str, tasks: impl Iterator<Item = F>) -> JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let tasks: Vec<_> = tasks
        .map(|task| crate::supervise::spawn_critical(name, task))
        .collect();
    tokio::spawn(async move {
        futures_util::future::join_all(tasks).await;
    })
}

fn listen_group(
    addr: SocketAddr,
    prefer_ipv6: bool,
    acceptors: usize,
) -> Result<(Vec<TcpListener>, SocketAddr), ServerError> {
    let bind_error = |source| ServerError::BindTcp { addr, source };
    let listeners = crate::net::listen_group(addr, prefer_ipv6, acceptors).map_err(bind_error)?;
    let local = listeners
        .first()
        .ok_or_else(|| std::io::Error::other("no listener was opened"))
        .and_then(TcpListener::local_addr)
        .map_err(bind_error)?;
    Ok((listeners, local))
}

fn parse_bind_addr(raw: &str) -> Result<SocketAddr, ServerError> {
    raw.parse::<SocketAddr>()
        .map_err(|source| ServerError::InvalidBindAddress {
            address: raw.to_string(),
            source,
        })
}

/// Ensures TCP HTTPS and UDP QUIC share the same port even when `requested_https` uses port `0`.
/// The endpoint issues connection IDs that XDP can check without state, see [`QuicCidKeys`].
fn quic_endpoint(
    quic_cfg: quinn::ServerConfig,
    addr: SocketAddr,
    keys: &QuicCidKeys,
) -> std::io::Result<quinn::Endpoint> {
    let mut endpoint_config = quinn::EndpointConfig::default();
    let keys = keys.clone();
    endpoint_config.cid_generator(move || keys.generator());
    let socket = crate::net::bind_udp(addr, false)?;
    quinn::Endpoint::new(
        endpoint_config,
        Some(quic_cfg),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
}

async fn bind_https_tcp_and_quic_udp(
    requested_https: SocketAddr,
    prefer_ipv6: bool,
    acceptors: usize,
    quic_cfg: quinn::ServerConfig,
    quic_cids: &QuicCidKeys,
) -> Result<(Vec<TcpListener>, SocketAddr, quinn::Endpoint, SocketAddr), ServerError> {
    let mut attempts_remaining: usize = if requested_https.port() == 0 { 8 } else { 1 };

    loop {
        let (tcp_listener, tcp_addr) = listen_group(requested_https, prefer_ipv6, acceptors)?;

        match quic_endpoint(quic_cfg.clone(), tcp_addr, quic_cids) {
            Ok(endpoint) => {
                let udp_addr = endpoint
                    .local_addr()
                    .map_err(|source| ServerError::BindUdp {
                        addr: tcp_addr,
                        source,
                    })?;
                return Ok((tcp_listener, tcp_addr, endpoint, udp_addr));
            }
            Err(source) => {
                attempts_remaining = attempts_remaining.saturating_sub(1);
                if attempts_remaining == 0 {
                    return Err(ServerError::BindUdp {
                        addr: tcp_addr,
                        source,
                    });
                }
            }
        }
    }
}

/// A disk tier that cannot be opened is left out rather than stopping the node.
fn node_cache(config: &crate::config::DitchConfig) -> ResponseCache {
    let cache = ResponseCache::new(config.global_cache_max_bytes);
    let Some(disk) = &config.cache.disk else {
        return cache;
    };
    match cache.clone().with_disk(disk) {
        Ok(tiered) => tiered,
        Err(err) => {
            warn!(
                %err,
                path = %disk.path.display(),
                "The disk cache is off: its directory cannot be used"
            );
            cache
        }
    }
}
