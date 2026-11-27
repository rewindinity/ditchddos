use super::ClusterError;
use super::files::{FileKind, SyncedFileError, SyncedFiles};
use super::tls::server_config;
use super::wire::{
    API_PREFIX, ApiKeyChange, ConfigReply, FlushReply, NodeState, UnbanReply, XdpDrops,
    XdpNodeStatus, config_fingerprint,
};
use crate::RuntimeContext;
use crate::bans::ManualBans;
use crate::config::{
    ConfigEngine, DitchConfig, MIN_CLUSTER_API_KEY_BYTES, SyncScope, TlsCertConfig,
    XdpLimitsOverride,
};
use crate::config::{DomainConfig, normalize_domain};
use crate::config_check::validate_config;
use crate::error_pages::ErrorPages;
use crate::ipset::IpSetManager;
use crate::layout::DirectoryLayout;
use crate::notify::{NodeReport, NodeWatch};
use crate::optimization::ResponseCache;
use crate::server::L7Server;
use crate::server::admin::{
    AdminLimits, Admission, ApiResponse, Refusal, read_body, reply, run_admin_listener,
};
use crate::tls::{AcmeError, AcmeManager, CertRegistry, RenewalStatus};
use crate::waf::BanPreset;
use crate::xdp::{BanList, XdpControl, named_drops};
use http::header::{AUTHORIZATION, CONTENT_ENCODING};
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use ring::hmac;
use serde::Serialize;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

const MAX_CONNECTIONS: usize = 32;
/// For peers that are not known; a slot is taken at accept, before TLS or the key check.
const MAX_CONNECTIONS_PER_ADDRESS: usize = 8;
/// A panel syncs every few minutes at most, so its address stays known between rounds.
const KNOWN_FOR: Duration = Duration::from_secs(3600);
const MAX_KNOWN_PEERS: usize = 64;
/// How often a known peer's last check is written out while it keeps calling.
const PERSIST_EVERY: Duration = Duration::from_secs(300);

/// Peers that never present the key must not be able to hold the slots the panel needs. The peers
/// that passed are written to disk, so that after a restart the panel is not left among strangers
/// for the open slots until it gets through once.
struct WorkerAdmission {
    engine: ConfigEngine,
    authenticated: std::sync::Mutex<HashMap<IpAddr, Instant>>,
    peers_file: Option<std::path::PathBuf>,
    persisted: std::sync::Mutex<Option<Instant>>,
}

impl WorkerAdmission {
    fn new(
        engine: ConfigEngine,
        peers_file: Option<std::path::PathBuf>,
        known: HashMap<IpAddr, Instant>,
    ) -> Self {
        Self {
            engine,
            authenticated: std::sync::Mutex::new(known),
            peers_file,
            persisted: std::sync::Mutex::new(None),
        }
    }

    fn authenticated(&self, peer: IpAddr) {
        let now = Instant::now();
        let mut known = self
            .authenticated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        known.retain(|_, seen| now.duration_since(*seen) < KNOWN_FOR);
        if known.len() >= MAX_KNOWN_PEERS
            && let Some(oldest) = known
                .iter()
                .min_by_key(|(_, seen)| **seen)
                .map(|(ip, _)| *ip)
        {
            known.remove(&oldest);
        }
        let new = known
            .insert(crate::net::client_bucket(peer.to_canonical()), now)
            .is_none();
        let Some(path) = &self.peers_file else {
            return;
        };
        let mut persisted = self
            .persisted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !new && persisted.is_some_and(|at| now.duration_since(at) < PERSIST_EVERY) {
            return;
        }
        *persisted = Some(now);
        let bytes = save_peers(&known, now, crate::challenge::unix_now());
        let path = path.clone();
        let write = move || {
            if let Err(err) = super::files::atomic_write_private(&path, &bytes) {
                warn!(%err, path = %path.display(), "Failed to save the known cluster peers");
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(write)),
            Err(_) => write(),
        }
    }
}

/// `{"address": unix seconds of its last key check}`.
fn save_peers(known: &HashMap<IpAddr, Instant>, now: Instant, now_unix: u64) -> Vec<u8> {
    let peers: HashMap<String, u64> = known
        .iter()
        .map(|(ip, seen)| {
            let ago = now.duration_since(*seen).as_secs();
            (ip.to_string(), now_unix.saturating_sub(ago))
        })
        .collect();
    serde_json::to_vec(&peers).unwrap_or_default()
}

fn restore_peers(bytes: &[u8], now_unix: u64) -> HashMap<IpAddr, Instant> {
    let Ok(peers) = serde_json::from_slice::<HashMap<String, u64>>(bytes) else {
        return HashMap::new();
    };
    let now = Instant::now();
    peers
        .into_iter()
        .filter_map(|(ip, seen)| {
            let ip = ip.parse::<IpAddr>().ok()?;
            let ago = Duration::from_secs(now_unix.checked_sub(seen)?);
            (ago < KNOWN_FOR).then_some((crate::net::client_bucket(ip), now.checked_sub(ago)?))
        })
        .take(MAX_KNOWN_PEERS)
        .collect()
}

impl Admission for WorkerAdmission {
    fn allows(&self, peer: IpAddr) -> bool {
        crate::panel::network_allows(&self.engine.load().cluster.allowed_networks, peer)
    }

    fn is_known(&self, peer: IpAddr) -> bool {
        let config = self.engine.load();
        let listed = |entries: &[String]| {
            entries
                .iter()
                .filter_map(|entry| crate::ipset::parse_cidr_entry(entry.trim()))
                .any(|network| network.contains(peer))
        };
        listed(&config.cluster.allowed_networks)
            || listed(&config.xdp.trusted_networks)
            || self
                .authenticated
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&crate::net::client_bucket(peer))
                .is_some_and(|seen| seen.elapsed() < KNOWN_FOR)
    }
}
const MAX_CONFIG_BYTES: usize = 16 * 1024 * 1024;

const DEFAULT_BAN_LIMIT: usize = 10_000;
const MAX_BAN_LIMIT: usize = 100_000;

#[derive(Clone)]
pub struct WorkerApiContext {
    pub engine: ConfigEngine,
    pub layout: DirectoryLayout,
    pub ip_sets: IpSetManager,
    pub error_pages: ErrorPages,
    pub certs: Arc<CertRegistry>,
    pub acme: Option<Arc<AcmeManager>>,
    pub cache: ResponseCache,
    pub xdp: Arc<dyn XdpControl>,
    pub xdp_active: bool,
    pub manual_bans: ManualBans,
    pub watch: NodeWatch,
}

/// Brings along what does not follow the configuration pointer, so that a new domain does not stay
/// without a certificate until the next restart.
#[derive(Clone)]
pub struct NodeRefresh {
    pub layout: DirectoryLayout,
    pub certs: Arc<CertRegistry>,
    pub acme: Option<Arc<AcmeManager>>,
    pub error_pages: ErrorPages,
}

impl NodeRefresh {
    pub async fn refresh(&self, applied: Arc<DitchConfig>) {
        self.certs
            .reconcile_off_runtime(Arc::clone(&applied), self.layout.clone())
            .await;
        if let Some(acme) = &self.acme {
            acme.trigger_reconcile();
        }
        self.error_pages.reload(applied).await;
    }
}

impl WorkerApiContext {
    #[must_use]
    pub fn from_runtime(runtime: &RuntimeContext, server: &L7Server) -> Self {
        let watch = NodeWatch {
            detector: server.detector().clone(),
            telemetry: server.telemetry().clone(),
            bans: Some(runtime.bans.clone()),
            upstreams: server.upstream_health().clone(),
            feeds: Some(runtime.feeds.clone()),
            under_attack: runtime.under_attack.clone(),
        };
        Self {
            engine: runtime.config_engine.clone(),
            layout: runtime.layout.clone(),
            ip_sets: runtime.ip_sets.clone(),
            error_pages: runtime.error_pages.clone(),
            certs: Arc::clone(server.cert_registry()),
            acme: server.acme_manager().cloned(),
            cache: server.response_cache().clone(),
            xdp: Arc::new(runtime.bans.clone()),
            xdp_active: runtime.xdp_active,
            manual_bans: runtime.manual_bans.clone(),
            watch,
        }
    }

    fn refresh(&self) -> NodeRefresh {
        NodeRefresh {
            layout: self.layout.clone(),
            certs: Arc::clone(&self.certs),
            acme: self.acme.clone(),
            error_pages: self.error_pages.clone(),
        }
    }
}

#[derive(Serialize)]
struct Done {}

struct ApiState {
    context: WorkerApiContext,
    admission: Arc<WorkerAdmission>,
    files: SyncedFiles,
    /// A panel works through a batch of requests, and those must not interleave with a reload.
    mutations: Mutex<()>,
    reload_pending: AtomicBool,
}

pub struct WorkerApi {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl WorkerApi {
    /// Without an API key there is nothing to authenticate against, so no port is opened: the node
    /// then serves traffic and cannot be managed. Any other unusable setting is an error, as
    /// silently running without the API would look like a network problem from the panel.
    pub async fn start(context: WorkerApiContext) -> Result<Option<Self>, ClusterError> {
        let config = context.engine.snapshot();
        let cluster = &config.cluster;
        let Some(api_key) = cluster.api_key.as_deref() else {
            warn!("Cluster API disabled: `cluster.api_key` is not set");
            return Ok(None);
        };
        if api_key.len() < MIN_CLUSTER_API_KEY_BYTES {
            return Err(ClusterError::WeakApiKey);
        }
        let sync = super::scopes::SyncState::load(&context.layout.cluster_sync_file());
        super::scopes::set_certificate_handover(super::scopes::handover_domains(
            &sync,
            &super::scopes::accepted(&config),
        ));

        let requested: SocketAddr =
            cluster
                .api_bind
                .parse()
                .map_err(|source| ClusterError::InvalidBindAddress {
                    address: cluster.api_bind.clone(),
                    source,
                })?;
        let acceptor = match &cluster.tls {
            Some(tls) => {
                if tls.ca_path.is_none() {
                    warn!(
                        "The cluster API takes any client with the API key; `cluster.tls.ca_path` \
                         would admit only the panel's client certificate"
                    );
                }
                Some(TlsAcceptor::from(Arc::new(server_config(
                    tls,
                    context.layout.base_dir(),
                )?)))
            }
            // This channel carries `server_secret_key` and every Turnstile secret.
            None if !requested.ip().is_loopback() => {
                return Err(ClusterError::PlaintextBind { addr: requested });
            }
            None => None,
        };

        let listener = crate::net::listen(requested, config.ipv6.prefer)
            .await
            .map_err(|source| ClusterError::Bind {
                addr: requested,
                source,
            })?;
        let addr = listener.local_addr().map_err(|source| ClusterError::Bind {
            addr: requested,
            source,
        })?;
        crate::net::register_admin_listener(addr);

        let peers_file = context.layout.cluster_peers_file();
        let known = tokio::fs::read(&peers_file)
            .await
            .map(|bytes| restore_peers(&bytes, crate::challenge::unix_now()))
            .unwrap_or_default();
        let admission = Arc::new(WorkerAdmission::new(
            context.engine.clone(),
            Some(peers_file),
            known,
        ));
        let state = Arc::new(ApiState {
            files: SyncedFiles::new(context.layout.clone()),
            admission: Arc::clone(&admission),
            context,
            mutations: Mutex::new(()),
            reload_pending: AtomicBool::new(false),
        });
        let (shutdown, shutdown_rx) = watch::channel(false);
        // An idle connection is closed after the header timeout, so the panel's pool holds few.
        let limits = AdminLimits {
            max_connections: MAX_CONNECTIONS,
            keep_alive: true,
            per_address: MAX_CONNECTIONS_PER_ADDRESS,
            reserved: MAX_CONNECTIONS / 2,
        };
        let task = tokio::spawn(run_admin_listener(
            listener,
            acceptor,
            limits,
            Some(admission as Arc<dyn Admission>),
            shutdown_rx,
            move |req, peer| {
                let state = Arc::clone(&state);
                async move { state.handle(req, peer.ip()).await }
            },
        ));

        info!(%addr, "Cluster API listening");
        Ok(Some(Self {
            addr,
            shutdown,
            task,
        }))
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

/// The comparison goes through HMAC so that it takes the same time wherever the bytes differ.
pub(crate) fn key_matches(expected: &str, presented: &[u8]) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, expected.as_bytes());
    let tag = hmac::sign(&key, expected.as_bytes());
    hmac::verify(&key, presented, tag.as_ref()).is_ok()
}

fn is_authorized(config: &DitchConfig, req: &Request<Incoming>) -> bool {
    let Some(expected) = config.cluster.api_key.as_deref() else {
        return false;
    };
    req.headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|presented| key_matches(expected, presented))
}

fn file_target(kind: &str, name: &str) -> Result<(FileKind, String), Refusal> {
    let Some(kind) = FileKind::parse(kind) else {
        return Err(Refusal(
            StatusCode::NOT_FOUND,
            "unknown file kind".to_string(),
        ));
    };
    if !kind.accepts_name(name) {
        return Err(Refusal::bad_request("invalid file name"));
    }
    Ok((kind, name.to_owned()))
}

fn missing_certificates(config: &DitchConfig, certs: &CertRegistry) -> Vec<String> {
    let lacks_certificate = |domain: &&DomainConfig| {
        matches!(domain.tls, TlsCertConfig::Custom { .. })
            && certs.get_exact(&normalize_domain(&domain.domain)).is_none()
    };
    config
        .domains
        .iter()
        .filter(lacks_certificate)
        .map(|domain| domain.domain.clone())
        .collect()
}

impl ApiState {
    async fn handle(&self, req: Request<Incoming>, peer: IpAddr) -> ApiResponse {
        // Ahead of everything else, so that an unauthenticated client cannot make this node read a
        // body or touch the disk.
        if !is_authorized(&self.context.engine.load(), &req) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::UNAUTHORIZED,
                "invalid API key",
            )));
        }
        self.admission.authenticated(peer);

        let path = req.uri().path().to_owned();
        let route = path.strip_prefix(API_PREFIX).unwrap_or_default();
        let method = req.method().clone();
        let segments: Vec<&str> = route.trim_start_matches('/').splitn(3, '/').collect();

        match (&method, segments.as_slice()) {
            (&Method::GET, ["state"]) => reply(self.state().await),
            (&Method::PUT, ["config"]) => {
                let query = req.uri().query().map(str::to_owned);
                reply(self.put_config(req.into_body(), query.as_deref()).await)
            }
            (&Method::POST, ["reload"]) => reply(self.reload().await),
            (&Method::PUT, ["files", kind, name]) => reply(self.put_file(kind, name, req).await),
            (&Method::DELETE, ["files", kind, name]) => reply(self.delete_file(kind, name).await),
            (&Method::GET, ["xdp", "bans"]) => reply(self.bans(req.uri().query()).await),
            (&Method::GET, ["xdp", "status"]) => reply(self.xdp_status().await),
            (&Method::GET, ["xdp", "drops"]) => reply(self.xdp_drops().await),
            (&Method::GET, ["upstreams"]) => {
                reply(Ok::<_, Refusal>(self.context.watch.upstreams.snapshot()))
            }
            (&Method::PUT, ["api-key"]) => reply(self.put_api_key(req.into_body()).await),
            (&Method::PUT, ["xdp", "limits"]) => reply(self.put_node_limits(req.into_body()).await),
            (&Method::GET, ["cache", domain]) => {
                let query = req.uri().query().unwrap_or_default();
                let search = query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("search="))
                    .map(|value| {
                        percent_encoding::percent_decode_str(&value.replace('+', " "))
                            .decode_utf8_lossy()
                            .into_owned()
                    })
                    .unwrap_or_default();
                reply(Ok::<_, Refusal>(
                    self.context
                        .cache
                        .entries_off_reactor(
                            domain,
                            &search,
                            crate::optimization::MAX_CACHE_LISTING,
                        )
                        .await,
                ))
            }
            (&Method::DELETE | &Method::POST, ["cache", domain]) => {
                reply(self.purge_cache(domain, req.into_body()).await)
            }
            (&Method::DELETE, ["xdp", "bans", ip]) => reply(self.unban(ip)),
            (&Method::DELETE, ["xdp", "presets", preset]) => reply(self.flush_preset(preset)),
            (&Method::GET, ["certificates"]) => reply(self.certificates()),
            (&Method::GET, ["report"]) => reply(Ok::<_, Refusal>(self.report())),
            (&Method::GET, ["feeds"]) => reply(self.feeds().map(crate::feeds::Feeds::report)),
            (&Method::POST, ["feeds", name, "update"]) => reply(self.update_feed(name).await),
            (&Method::POST, ["feeds", name, "apply-held"]) => {
                reply(self.apply_held_feed(name).await)
            }
            (&Method::GET, ["feeds", name, "history"]) => reply(self.feed_history(name)),
            (&Method::GET, ["countries"]) => {
                reply(self.feeds().map(crate::feeds::Feeds::countries_report))
            }
            (&Method::POST, ["countries", "update"]) => {
                reply(self.update_countries(req.into_body()).await)
            }
            (&Method::POST, ["countries", iso, "apply-held"]) => {
                reply(self.apply_held_country(iso).await)
            }
            (&Method::GET, ["asns"]) => reply(self.feeds().map(crate::feeds::Feeds::asns_report)),
            (&Method::POST, ["asns", "update"]) => reply(self.update_asns(req.into_body()).await),
            (&Method::POST, ["asns", name, "apply-held"]) => reply(self.apply_held_asn(name).await),
            (&Method::POST, ["certificates", domain, "renew"]) => {
                reply(self.renew_certificate(domain).await)
            }
            (&Method::GET, ["simulation"]) => reply(Ok::<_, Refusal>(crate::simulation::status(
                &self.context.engine.snapshot(),
            ))),
            (&Method::POST, ["simulation"]) => reply(self.start_simulation(req.into_body()).await),
            (&Method::POST, ["simulation", "abort"]) => {
                reply(Ok::<_, Refusal>(crate::simulation::abort()))
            }
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    async fn on_files<T: Send + 'static>(
        &self,
        task: impl FnOnce(SyncedFiles) -> Result<T, SyncedFileError> + Send + 'static,
    ) -> Result<T, Refusal> {
        let files = self.files.clone();
        match tokio::task::spawn_blocking(move || task(files)).await {
            Ok(outcome) => Ok(outcome?),
            Err(err) => Err(Refusal::internal(err)),
        }
    }

    async fn state(&self) -> Result<NodeState, Refusal> {
        let files = self.on_files(|files| files.manifest()).await?;
        let config = self.context.engine.snapshot();
        let own_feeds = crate::feeds::sync_exclusions(&config);
        let files = files
            .into_iter()
            .filter(|file| !own_feeds.contains(&(file.kind, file.name.clone())))
            .collect();

        let sync = super::scopes::SyncState::load(&self.context.layout.cluster_sync_file());
        Ok(NodeState {
            node_id: config.node_id.clone(),
            config_sha256: config_fingerprint(&config).map_err(Refusal::internal)?,
            domains: config.domains.len(),
            files,
            reload_pending: self.reload_pending.load(Ordering::SeqCst),
            missing_certificates: missing_certificates(&config, &self.context.certs),
            xdp_active: self.context.xdp_active,
            accept: config.cluster.accept.clone(),
            applied: sync
                .applied
                .iter()
                .map(|(scope, mark)| (*scope, mark.source.clone()))
                .collect(),
            promoted: sync.promoted,
            held: sync
                .held
                .as_ref()
                .map(|held| held.scopes.clone())
                .unwrap_or_default(),
        })
    }

    async fn put_config(
        &self,
        body: Incoming,
        query: Option<&str>,
    ) -> Result<ConfigReply, Refusal> {
        let bytes = read_body(body, MAX_CONFIG_BYTES).await?;
        // A panel newer than this worker may send keys it does not know yet.
        let (pushed, unknown): (DitchConfig, _) =
            crate::config::parse_reporting_unknown(&bytes).map_err(Refusal::bad_request)?;
        crate::config::warn_unknown_keys(&unknown, "cluster push");
        if !pushed.has_strong_server_secret() {
            return Err(Refusal::unprocessable(
                "refusing a config with a weak `server_secret_key`",
            ));
        }

        let _serialized = self.mutations.lock().await;
        let current = self.context.engine.snapshot();
        let param = |name: &str| {
            query?.split('&').find_map(|pair| {
                pair.strip_prefix(name)
                    .and_then(|rest| rest.strip_prefix('='))
                    .map(|value| {
                        percent_encoding::percent_decode_str(value)
                            .decode_utf8_lossy()
                            .into_owned()
                    })
            })
        };
        let offered = param("scopes").map(|raw| super::scopes::parse_scopes(&raw));
        if offered.is_some() || current.cluster.accept.is_some() {
            let offered = offered.unwrap_or_else(|| SyncScope::ALL.into_iter().collect());
            let source = param("source").unwrap_or_else(|| "unnamed".to_string());
            return self.put_scoped(pushed, &current, &offered, &source).await;
        }
        let merged = pushed.for_node(&current);
        validate_config(&merged).map_err(Refusal::unprocessable)?;

        // A swap recompiles every WAF policy, which the periodic sync must not cause for nothing.
        let wanted = config_fingerprint(&merged).map_err(Refusal::internal)?;
        if wanted == config_fingerprint(&current).map_err(Refusal::internal)? {
            return Ok(ConfigReply {
                changed: false,
                held: Vec::new(),
            });
        }

        let applied = self
            .context
            .engine
            .save(merged)
            .await
            .map_err(Refusal::internal)?;

        self.context.refresh().refresh(applied).await;

        info!("Applied configuration pushed by the panel");
        Ok(ConfigReply {
            changed: true,
            held: Vec::new(),
        })
    }

    /// Merges the scopes this edge accepts. A scope changed here since its last push, or every
    /// scope of a promoted node, is held for the operator instead of overwritten.
    async fn put_scoped(
        &self,
        pushed: DitchConfig,
        current: &Arc<DitchConfig>,
        offered: &BTreeSet<SyncScope>,
        source: &str,
    ) -> Result<ConfigReply, Refusal> {
        use super::scopes::{HeldPush, SyncState};

        let accepted = super::scopes::accepted(current);
        let effective: BTreeSet<SyncScope> = offered.intersection(&accepted).copied().collect();
        let path = self.context.layout.cluster_sync_file();
        let mut state = SyncState::load(&path);
        let local_paths = current.cluster.local_paths.clone();
        let held: BTreeSet<SyncScope> = if state.promoted {
            effective.clone()
        } else {
            state.changed_locally(current, &effective, &local_paths)
        };
        let apply: BTreeSet<SyncScope> = effective.difference(&held).copied().collect();

        let mut changed = false;
        if !apply.is_empty() {
            let merged = super::scopes::apply(current, &pushed, &apply, &mut state, source)
                .map_err(Refusal::unprocessable)?;
            if config_fingerprint(&merged).map_err(Refusal::internal)?
                != config_fingerprint(current).map_err(Refusal::internal)?
                || merged.notifications != current.notifications
                || merged.event_export != current.event_export
            {
                let applied = self
                    .context
                    .engine
                    .save(merged)
                    .await
                    .map_err(Refusal::internal)?;
                self.context.refresh().refresh(applied).await;
                changed = true;
            }
        }
        state.source = Some(source.to_string());
        state.last_push_unix = crate::challenge::unix_now();
        state.held = (!held.is_empty()).then(|| HeldPush {
            received_unix: state.last_push_unix,
            source: source.to_string(),
            scopes: held.iter().copied().collect(),
            config: pushed,
        });
        let saved = state.clone();
        let target = path.clone();
        tokio::task::spawn_blocking(move || saved.save(&target))
            .await
            .map_err(Refusal::internal)?
            .map_err(Refusal::internal)?;
        super::scopes::set_certificate_handover(super::scopes::handover_domains(&state, &accepted));
        if changed {
            info!(source, scopes = %super::scopes::join_scopes(&apply), "Applied scopes pushed by another edge");
        }
        if !held.is_empty() {
            warn!(source, scopes = %super::scopes::join_scopes(&held), "Held scopes of a push for the operator");
        }
        Ok(ConfigReply {
            changed,
            held: held.into_iter().collect(),
        })
    }

    async fn put_file(
        &self,
        kind: &str,
        name: &str,
        req: Request<Incoming>,
    ) -> Result<Done, Refusal> {
        let (kind, name) = file_target(kind, name)?;
        let config = self.context.engine.snapshot();
        if config.cluster.accept.is_some()
            && !super::scopes::file_kinds(&super::scopes::accepted(&config)).contains(&kind)
        {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                format!("this node does not take {} files", kind.as_str()),
            ));
        }
        let gzipped = req
            .headers()
            .get(CONTENT_ENCODING)
            .is_some_and(|encoding| encoding.as_bytes().eq_ignore_ascii_case(b"gzip"));
        let bytes = read_body(req.into_body(), kind.max_bytes()).await?;
        let bytes = if gzipped {
            super::files::gunzip(bytes, kind.max_bytes())
                .await
                .map_err(Refusal::bad_request)?
                .ok_or_else(|| {
                    Refusal::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!("body exceeds {} bytes", kind.max_bytes()),
                    )
                })?
        } else {
            bytes.to_vec()
        };

        let _serialized = self.mutations.lock().await;
        self.on_files(move |files| files.write(kind, &name, &bytes))
            .await?;
        self.reload_pending.store(true, Ordering::SeqCst);
        Ok(Done {})
    }

    async fn delete_file(&self, kind: &str, name: &str) -> Result<Done, Refusal> {
        let (kind, name) = file_target(kind, name)?;

        let _serialized = self.mutations.lock().await;
        self.on_files(move |files| files.remove(kind, &name))
            .await?;
        self.reload_pending.store(true, Ordering::SeqCst);
        Ok(Done {})
    }

    /// A failed IP set reload keeps the active sets and stays pending, so that the panel keeps
    /// seeing the failure instead of a node that merely looks up to date.
    async fn reload(&self) -> Result<Done, Refusal> {
        let _serialized = self.mutations.lock().await;
        let report = self
            .context
            .ip_sets
            .reload()
            .await
            .map_err(Refusal::unprocessable)?;
        info!(?report, "Reloaded IP sets for the panel");

        let manual_bans = self.context.manual_bans.clone();
        tokio::task::spawn_blocking(move || manual_bans.reload())
            .await
            .map_err(Refusal::internal)?
            .map_err(Refusal::unprocessable)?;

        let config = self.context.engine.snapshot();
        let under_attack = self.context.watch.under_attack.clone();
        let applied = Arc::clone(&config);
        tokio::task::spawn_blocking(move || {
            under_attack.reload_shared()?;
            under_attack.refresh(&applied, crate::challenge::unix_now());
            Ok::<_, crate::under_attack::UnderAttackError>(())
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::unprocessable)?;
        self.context
            .certs
            .reconcile_off_runtime(Arc::clone(&config), self.context.layout.clone())
            .await;
        self.context.error_pages.reload(config).await;
        self.reload_pending.store(false, Ordering::SeqCst);
        Ok(Done {})
    }

    async fn purge_cache(&self, domain: &str, body: Incoming) -> Result<Done, Refusal> {
        let bytes = read_body(body, 64 * 1024).await?;
        if bytes.is_empty() {
            self.context
                .cache
                .invalidate_domain_off_reactor(domain)
                .await;
        } else {
            let target: crate::optimization::PurgeRequest =
                serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
            self.context.cache.purge_off_reactor(domain, &target).await;
        }
        Ok(Done {})
    }

    async fn bans(&self, query: Option<&str>) -> Result<BanList, Refusal> {
        let limit = query
            .and_then(|query| query.strip_prefix("limit="))
            .and_then(|limit| limit.parse::<usize>().ok())
            .unwrap_or(DEFAULT_BAN_LIMIT)
            .min(MAX_BAN_LIMIT);
        let xdp = Arc::clone(&self.context.xdp);
        tokio::task::spawn_blocking(move || xdp.bans(limit))
            .await
            .map_err(Refusal::internal)
    }

    /// Takes effect with the reply, so the panel's next call must already carry the new key.
    async fn put_api_key(&self, body: Incoming) -> Result<Done, Refusal> {
        let bytes = read_body(body, 4096).await?;
        let change: ApiKeyChange = serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        if change.api_key.len() < MIN_CLUSTER_API_KEY_BYTES {
            return Err(Refusal::unprocessable(format!(
                "an API key needs at least {MIN_CLUSTER_API_KEY_BYTES} bytes"
            )));
        }

        let _serialized = self.mutations.lock().await;
        let mut next = (*self.context.engine.snapshot()).clone();
        next.cluster.api_key = Some(change.api_key);
        self.context
            .engine
            .save(next)
            .await
            .map_err(Refusal::internal)?;
        info!("Switched to the cluster API key the panel sent");
        Ok(Done {})
    }

    async fn xdp_status(&self) -> Result<XdpNodeStatus, Refusal> {
        let xdp = Arc::clone(&self.context.xdp);
        let status = tokio::task::spawn_blocking(move || xdp.status())
            .await
            .map_err(Refusal::internal)?;
        Ok(XdpNodeStatus::new(&self.context.engine.load(), status))
    }

    async fn xdp_drops(&self) -> Result<XdpDrops, Refusal> {
        let xdp = Arc::clone(&self.context.xdp);
        let dropped = tokio::task::spawn_blocking(move || xdp.drops())
            .await
            .map_err(Refusal::internal)?;
        Ok(XdpDrops {
            dropped: dropped.as_deref().map(named_drops),
        })
    }

    /// A node setting, so the config push that follows keeps it.
    async fn put_node_limits(&self, body: Incoming) -> Result<XdpNodeStatus, Refusal> {
        let bytes = read_body(body, MAX_CONFIG_BYTES).await?;
        let limits: Option<XdpLimitsOverride> =
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;

        let _serialized = self.mutations.lock().await;
        let mut next = (*self.context.engine.snapshot()).clone();
        next.xdp.node_limits = limits.filter(|limits| !limits.is_empty());
        validate_config(&next).map_err(Refusal::unprocessable)?;
        self.context
            .engine
            .save(next)
            .await
            .map_err(Refusal::internal)?;
        drop(_serialized);

        info!("Applied the XDP limits the panel set for this node");
        self.xdp_status().await
    }

    fn unban(&self, ip: &str) -> Result<UnbanReply, Refusal> {
        let ip: IpAddr = ip
            .parse()
            .map_err(|_| Refusal::bad_request("invalid IP address"))?;
        Ok(UnbanReply {
            removed: self.context.xdp.unban(ip.to_canonical()),
        })
    }

    fn acme(&self) -> Result<&AcmeManager, Refusal> {
        self.context
            .acme
            .as_deref()
            .ok_or_else(|| Refusal::new(StatusCode::CONFLICT, "this node orders no certificates"))
    }

    fn feeds(&self) -> Result<&crate::feeds::Feeds, Refusal> {
        self.context
            .watch
            .feeds
            .as_ref()
            .ok_or_else(|| Refusal::new(StatusCode::CONFLICT, "this node runs no feeds"))
    }

    async fn update_feed(&self, name: &str) -> Result<Vec<crate::feeds::RunSummary>, Refusal> {
        self.feeds()?
            .update_now(Some(name))
            .await
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))
    }

    async fn apply_held_feed(&self, name: &str) -> Result<crate::feeds::RunRecord, Refusal> {
        self.feeds()?
            .apply_held(name)
            .await
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))
    }

    async fn update_countries(
        &self,
        body: Incoming,
    ) -> Result<crate::feeds::CountriesReport, Refusal> {
        let bytes = read_body(body, 64 * 1024).await?;
        let codes: Vec<String> = if bytes.is_empty() {
            Vec::new()
        } else {
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?
        };
        let feeds = self.feeds()?;
        feeds
            .start_countries((!codes.is_empty()).then_some(codes))
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))?;
        Ok(feeds.countries_report())
    }

    async fn update_asns(&self, body: Incoming) -> Result<crate::feeds::AsnsReport, Refusal> {
        let bytes = read_body(body, 64 * 1024).await?;
        let numbers: Vec<String> = if bytes.is_empty() {
            Vec::new()
        } else {
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?
        };
        let feeds = self.feeds()?;
        feeds
            .start_asns((!numbers.is_empty()).then_some(numbers))
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))?;
        Ok(feeds.asns_report())
    }

    /// Only checks against another node; the L3 self-test and loopback checks start from the
    /// node's own panel.
    async fn start_simulation(&self, body: Incoming) -> Result<(), Refusal> {
        let bytes = read_body(body, 16 * 1024).await?;
        let request: crate::simulation::RemoteRequest =
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        request
            .start()
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))
    }

    async fn apply_held_asn(&self, name: &str) -> Result<crate::feeds::RunRecord, Refusal> {
        self.feeds()?
            .apply_held_asn(name)
            .await
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))
    }

    async fn apply_held_country(&self, iso: &str) -> Result<crate::feeds::RunRecord, Refusal> {
        self.feeds()?
            .apply_held_country(iso)
            .await
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))
    }

    fn feed_history(&self, name: &str) -> Result<Vec<crate::feeds::RunRecord>, Refusal> {
        self.feeds()?
            .history(name)
            .ok_or_else(|| Refusal::not_found(format!("no history for `{name}`")))
    }

    fn report(&self) -> NodeReport {
        let config = self.context.engine.load();
        self.context.watch.report(
            &config,
            self.context.acme.as_deref(),
            Some(&self.context.certs),
            self.context.xdp_active,
        )
    }

    fn certificates(&self) -> Result<Vec<RenewalStatus>, Refusal> {
        Ok(self.acme()?.renewal_statuses())
    }

    async fn renew_certificate(&self, domain: &str) -> Result<RenewalStatus, Refusal> {
        self.acme()?
            .renew_now(domain)
            .await
            .map_err(|err| match err {
                AcmeError::NotAcmeDomain { .. } => Refusal::unprocessable(err),
                err => Refusal::new(StatusCode::BAD_GATEWAY, err.to_string()),
            })
    }

    fn flush_preset(&self, preset: &str) -> Result<FlushReply, Refusal> {
        let preset: BanPreset = serde_json::from_value(preset.into())
            .map_err(|_| Refusal::not_found("unknown preset"))?;
        Ok(FlushReply {
            removed: self.context.xdp.flush_preset(preset),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_key_matches() {
        let key = "k".repeat(MIN_CLUSTER_API_KEY_BYTES);

        assert!(key_matches(&key, key.as_bytes()));
        assert!(!key_matches(&key, b""));
        assert!(!key_matches(&key, &key.as_bytes()[1..]));
        assert!(!key_matches(&key, format!("{key}k").as_bytes()));
        assert!(!key_matches(&key, "K".repeat(key.len()).as_bytes()));
    }

    #[test]
    fn listed_and_recently_keyed_peers_are_known_and_others_need_the_list() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let engine =
            ConfigEngine::load_or_init_local(base.path().join("config.json")).expect("config");
        let admission = WorkerAdmission::new(engine.clone(), None, HashMap::new());
        let ip = |raw: &str| raw.parse::<IpAddr>().expect("ip");

        assert!(admission.allows(ip("203.0.113.9")));
        assert!(!admission.is_known(ip("203.0.113.9")));
        admission.authenticated(ip("203.0.113.9"));
        assert!(admission.is_known(ip("203.0.113.9")));
        assert!(!admission.is_known(ip("203.0.113.10")));

        let mut config = (*engine.snapshot()).clone();
        config.cluster.allowed_networks = vec!["198.51.100.0/24".to_string()];
        config.xdp.trusted_networks = vec!["192.0.2.7".to_string()];
        engine.save_local(config).expect("save");
        assert!(admission.allows(ip("198.51.100.4")));
        assert!(admission.allows(ip("127.0.0.1")));
        assert!(!admission.allows(ip("203.0.113.11")));
        assert!(admission.is_known(ip("198.51.100.4")));
        assert!(admission.is_known(ip("192.0.2.7")));
    }

    #[test]
    fn keyed_peers_are_known_again_after_a_restart() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let engine =
            ConfigEngine::load_or_init_local(base.path().join("config.json")).expect("config");
        let file = base.path().join("cluster-peers.json");
        let ip = |raw: &str| raw.parse::<IpAddr>().expect("ip");
        WorkerAdmission::new(engine.clone(), Some(file.clone()), HashMap::new())
            .authenticated(ip("203.0.113.9"));

        let bytes = std::fs::read(&file).expect("saved");
        let restarted = WorkerAdmission::new(
            engine.clone(),
            Some(file),
            restore_peers(&bytes, crate::challenge::unix_now()),
        );
        assert!(restarted.is_known(ip("203.0.113.9")));
        assert!(!restarted.is_known(ip("203.0.113.10")));

        let later = crate::challenge::unix_now() + KNOWN_FOR.as_secs();
        assert!(restore_peers(&bytes, later).is_empty(), "too old to count");
        assert!(restore_peers(b"not json", 0).is_empty());
    }
}
