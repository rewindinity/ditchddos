use super::ClusterError;
use super::tls::client_config;
use super::wire::{
    API_PREFIX, ApiKeyChange, ConfigReply, FeedsMode, FileDigest, FlushReply, LeaveRequest,
    NodeState, TlsRenewal, UnbanReply, XdpDrops, XdpNodeStatus,
};
use crate::config::DitchConfig;
use crate::server::admin::ErrorReply;
use crate::tls::RenewalStatus;
use crate::waf::BanPreset;
use crate::xdp::BanList;
use bytes::Bytes;
use http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, HOST, HeaderValue,
};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Kept short because a sync round waits for its slowest node.
const QUERY_TIMEOUT: Duration = Duration::from_secs(15);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(120);
/// An ACME order waits for the CA to validate the domain.
const RENEW_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// A feed may take five minutes to download, and the node waits for its guards.
const FEED_TIMEOUT: Duration = Duration::from_secs(6 * 60);
/// Below the notifier's poll interval, so one slow node does not hold back the next round.
const REPORT_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_REPLY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NodeAddress {
    pub(super) url: String,
    host: String,
    port: u16,
    tls: bool,
    /// The node connects to this one; `host` is its name.
    pull: bool,
}

impl NodeAddress {
    pub(super) const fn is_tls(&self) -> bool {
        self.tls
    }

    pub(super) fn host(&self) -> &str {
        &self.host
    }

    pub(super) const fn port(&self) -> u16 {
        self.port
    }
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

impl NodeAddress {
    pub(super) fn parse(url: &str) -> Result<Self, ClusterError> {
        let invalid = |reason: &str| ClusterError::InvalidNodeUrl {
            url: url.to_owned(),
            reason: reason.to_owned(),
        };
        if let Some(name) = url.strip_prefix(crate::config::PULL_SCHEME) {
            if !crate::config::is_pull_name(name) {
                return Err(invalid(crate::config::PULL_NAME_RULE));
            }
            // The tunnel it opens is TLS with the cluster CA both ways.
            return Ok(Self {
                url: url.to_owned(),
                host: name.to_owned(),
                port: 0,
                tls: true,
                pull: true,
            });
        }

        let uri: Uri = url.parse().map_err(|_| invalid("not a URL"))?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(invalid("the scheme must be `https` or `http`")),
        };
        let authority = uri.authority().ok_or_else(|| invalid("no host"))?;
        if uri.path() != "/" || uri.query().is_some() {
            return Err(invalid("it must not have a path"));
        }

        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        if !tls && !is_loopback_host(&host) {
            return Err(ClusterError::PlaintextNode {
                url: url.to_owned(),
            });
        }

        Ok(Self {
            url: url.to_owned(),
            port: authority.port_u16().unwrap_or(if tls { 443 } else { 80 }),
            host,
            tls,
            pull: false,
        })
    }
}

type Sender = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

/// Below the worker's 10 s wait for the next request, so a pooled connection is never one the
/// worker is closing.
const IDLE_FOR: Duration = Duration::from_secs(6);
const MAX_IDLE_PER_NODE: usize = 2;

/// Keeps a few idle connections per node, so that a sync round or a report poll reuses the TLS
/// session instead of handshaking for every call.
pub(super) struct ClusterClient {
    /// By node URL; a node without its own key gets `cluster.api_key`.
    authorization: HashMap<String, HeaderValue>,
    connector: Option<TlsConnector>,
    idle: std::sync::Mutex<HashMap<String, Vec<(Instant, Sender)>>>,
    /// Connections that nodes which fetch keep open to this one.
    tunnels: Option<Arc<super::tunnel::Tunnels>>,
}

impl ClusterClient {
    pub(super) fn from_config(config: &DitchConfig, base_dir: &Path) -> Result<Self, ClusterError> {
        let mut authorization = HashMap::new();
        for url in &config.cluster.worker_nodes {
            let key = config
                .cluster
                .key_for(url)
                .ok_or(ClusterError::MissingApiKey)?;
            let mut header = HeaderValue::from_str(&format!("Bearer {key}"))
                .map_err(|_| ClusterError::WeakApiKey)?;
            header.set_sensitive(true);
            authorization.insert(url.clone(), header);
        }

        let needs_tls = config
            .cluster
            .worker_nodes
            .iter()
            .any(|url| url.starts_with("https:"));
        let connector = if needs_tls {
            let tls = client_config(config.cluster.tls.as_ref(), base_dir)?;
            Some(TlsConnector::from(Arc::new(tls)))
        } else {
            None
        };

        Ok(Self {
            authorization,
            connector,
            idle: std::sync::Mutex::default(),
            tunnels: None,
        })
    }

    pub(super) fn with_tunnels(mut self, tunnels: Arc<super::tunnel::Tunnels>) -> Self {
        self.tunnels = Some(tunnels);
        self
    }

    fn idle(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<(Instant, Sender)>>> {
        self.idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn take_idle(&self, node: &NodeAddress) -> Option<Sender> {
        let mut idle = self.idle();
        let pooled = idle.get_mut(&node.url)?;
        while let Some((since, sender)) = pooled.pop() {
            if since.elapsed() < IDLE_FOR && sender.is_ready() {
                return Some(sender);
            }
        }
        None
    }

    fn keep_idle(&self, node: &NodeAddress, sender: Sender) {
        let mut idle = self.idle();
        let pooled = idle.entry(node.url.clone()).or_default();
        pooled.retain(|(since, sender)| since.elapsed() < IDLE_FOR && !sender.is_closed());
        if pooled.len() < MAX_IDLE_PER_NODE {
            pooled.push((Instant::now(), sender));
        }
    }

    async fn open(&self, node: &NodeAddress) -> Result<Sender, ClusterError> {
        if node.pull {
            let tunnels = self
                .tunnels
                .as_ref()
                .ok_or_else(|| ClusterError::NotConnected(node.host.clone()))?;
            return handshake(tunnels.take(&node.host, CONNECT_TIMEOUT).await?).await;
        }
        let connect = crate::net::connect_tcp(&node.host, node.port);
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| ClusterError::Timeout)?
            .map_err(ClusterError::Connect)?;
        let _ = stream.set_nodelay(true);
        if !node.tls {
            return handshake(stream).await;
        }
        let connector = self
            .connector
            .as_ref()
            .ok_or_else(|| ClusterError::TlsConfig("no TLS client configured".to_string()))?;
        let server_name = ServerName::try_from(node.host.clone())
            .map_err(|err| ClusterError::TlsConfig(err.to_string()))?;
        let tls = connector
            .connect(server_name, stream)
            .await
            .map_err(ClusterError::Connect)?;
        handshake(tls).await
    }

    async fn request(
        &self,
        node: &NodeAddress,
        method: Method,
        path: &str,
        body: Bytes,
        time_limit: Duration,
    ) -> Result<Bytes, ClusterError> {
        self.request_encoded(node, method, path, (body, false), time_limit)
            .await
    }

    async fn request_encoded(
        &self,
        node: &NodeAddress,
        method: Method,
        path: &str,
        body: (Bytes, bool),
        time_limit: Duration,
    ) -> Result<Bytes, ClusterError> {
        tokio::time::timeout(time_limit, self.exchange(node, method, path, body))
            .await
            .map_err(|_| ClusterError::Timeout)?
    }

    async fn exchange(
        &self,
        node: &NodeAddress,
        method: Method,
        path: &str,
        (body, gzipped): (Bytes, bool),
    ) -> Result<Bytes, ClusterError> {
        let host = HeaderValue::from_str(&node.host)
            .map_err(|err| ClusterError::Protocol(err.to_string()))?;
        let mut req = Request::builder()
            .method(method)
            .uri(format!("{API_PREFIX}/{path}"))
            .header(HOST, host)
            .header(
                AUTHORIZATION,
                self.authorization
                    .get(&node.url)
                    .cloned()
                    .ok_or(ClusterError::MissingApiKey)?,
            )
            .header(CONTENT_LENGTH, body.len());
        if gzipped {
            req = req.header(CONTENT_ENCODING, "gzip");
        }
        let req = req
            .body(Full::new(body))
            .map_err(|err| ClusterError::Protocol(err.to_string()))?;

        let protocol = |err: hyper::Error| ClusterError::Protocol(with_causes(&err));
        let (mut sender, response) = match self.take_idle(node) {
            Some(mut sender) => match sender.try_send_request(req).await {
                Ok(response) => (sender, response),
                // The worker closed it before taking the request, so it is safe to send again.
                Err(mut failed) => match failed.take_message() {
                    Some(req) => {
                        let mut sender = self.open(node).await?;
                        let response = sender.send_request(req).await.map_err(protocol)?;
                        (sender, response)
                    }
                    None => return Err(protocol(failed.into_error())),
                },
            },
            None => {
                let mut sender = self.open(node).await?;
                let response = sender.send_request(req).await.map_err(protocol)?;
                (sender, response)
            }
        };
        let reusable = !response
            .headers()
            .get(CONNECTION)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"close"));
        let body = read_reply(response).await?;
        if reusable && sender.ready().await.is_ok() {
            self.keep_idle(node, sender);
        }
        Ok(body)
    }

    async fn json<T: DeserializeOwned>(
        &self,
        node: &NodeAddress,
        method: Method,
        path: &str,
        body: Bytes,
        time_limit: Duration,
    ) -> Result<T, ClusterError> {
        let reply = self.request(node, method, path, body, time_limit).await?;
        serde_json::from_slice(&reply).map_err(|err| ClusterError::Protocol(err.to_string()))
    }

    pub(super) async fn state(&self, node: &NodeAddress) -> Result<NodeState, ClusterError> {
        self.json(node, Method::GET, "state", Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn put_file(
        &self,
        node: &NodeAddress,
        file: &FileDigest,
        bytes: Vec<u8>,
    ) -> Result<(), ClusterError> {
        let path = format!("files/{}/{}", file.kind.as_str(), file.name);
        let body = if bytes.len() > super::files::GZIP_ABOVE_BYTES {
            let packed = super::files::gzip(bytes)
                .await
                .map_err(|err| ClusterError::Protocol(err.to_string()))?;
            (Bytes::from(packed), true)
        } else {
            (Bytes::from(bytes), false)
        };
        self.request_encoded(node, Method::PUT, &path, body, UPLOAD_TIMEOUT)
            .await
            .map(drop)
    }

    pub(super) async fn delete_file(
        &self,
        node: &NodeAddress,
        file: &FileDigest,
    ) -> Result<(), ClusterError> {
        let path = format!("files/{}/{}", file.kind.as_str(), file.name);
        self.request(node, Method::DELETE, &path, Bytes::new(), QUERY_TIMEOUT)
            .await
            .map(drop)
    }

    pub(super) async fn reload(&self, node: &NodeAddress) -> Result<(), ClusterError> {
        self.request(node, Method::POST, "reload", Bytes::new(), UPLOAD_TIMEOUT)
            .await
            .map(drop)
    }

    /// `scoped` names the offered scopes and this node, for an edge that merges them into its own.
    pub(super) async fn put_config(
        &self,
        node: &NodeAddress,
        config: Bytes,
        scoped: Option<(&str, &str, &str)>,
    ) -> Result<ConfigReply, ClusterError> {
        let encode =
            |raw| percent_encoding::utf8_percent_encode(raw, percent_encoding::NON_ALPHANUMERIC);
        let path = match scoped {
            Some((scopes, source, "")) => {
                format!("config?scopes={scopes}&source={}", encode(source))
            }
            Some((scopes, source, domain_scopes)) => format!(
                "config?scopes={scopes}&source={}&domain_scopes={}",
                encode(source),
                encode(domain_scopes)
            ),
            None => "config".to_string(),
        };
        self.json(node, Method::PUT, &path, config, QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn bans(
        &self,
        node: &NodeAddress,
        limit: usize,
    ) -> Result<BanList, ClusterError> {
        let path = format!("xdp/bans?limit={limit}");
        self.json(node, Method::GET, &path, Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn unban(
        &self,
        node: &NodeAddress,
        ip: IpAddr,
    ) -> Result<UnbanReply, ClusterError> {
        let path = format!("xdp/bans/{ip}");
        self.json(node, Method::DELETE, &path, Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn purge_cache(
        &self,
        node: &NodeAddress,
        domain: &str,
        target: &crate::optimization::PurgeRequest,
    ) -> Result<(), ClusterError> {
        let path = format!("cache/{domain}");
        let body = if target.is_empty() {
            Bytes::new()
        } else {
            Bytes::from(serde_json::to_vec(target).unwrap_or_default())
        };
        self.request(node, Method::DELETE, &path, body, QUERY_TIMEOUT)
            .await
            .map(drop)
    }

    pub(super) async fn cache_entries(
        &self,
        node: &NodeAddress,
        domain: &str,
        search: &str,
    ) -> Result<crate::optimization::CacheListing, ClusterError> {
        let search =
            percent_encoding::utf8_percent_encode(search, percent_encoding::NON_ALPHANUMERIC);
        let path = format!("cache/{domain}?search={search}");
        self.json(node, Method::GET, &path, Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn connections(
        &self,
        node: &NodeAddress,
        domain: &str,
        filter: &str,
    ) -> Result<crate::server::live::ConnectionListing, ClusterError> {
        let filter =
            percent_encoding::utf8_percent_encode(filter, percent_encoding::NON_ALPHANUMERIC);
        let path = format!("connections/{domain}?filter={filter}");
        self.json(node, Method::GET, &path, Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn replay(
        &self,
        node: &NodeAddress,
        body: Bytes,
    ) -> Result<crate::replay::ReplayReport, ClusterError> {
        self.json(
            node,
            Method::POST,
            "replay",
            body,
            crate::replay::CALL_TIMEOUT,
        )
        .await
    }

    pub(super) async fn flush_preset(
        &self,
        node: &NodeAddress,
        preset: BanPreset,
    ) -> Result<FlushReply, ClusterError> {
        let name = serde_json::to_value(preset)
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_default();
        let path = format!("xdp/presets/{name}");
        self.json(node, Method::DELETE, &path, Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn certificates(
        &self,
        node: &NodeAddress,
    ) -> Result<Vec<RenewalStatus>, ClusterError> {
        self.json(
            node,
            Method::GET,
            "certificates",
            Bytes::new(),
            QUERY_TIMEOUT,
        )
        .await
    }

    pub(super) async fn report(
        &self,
        node: &NodeAddress,
    ) -> Result<crate::notify::NodeReport, ClusterError> {
        self.json(node, Method::GET, "report", Bytes::new(), REPORT_TIMEOUT)
            .await
    }

    pub(super) async fn xdp_status(
        &self,
        node: &NodeAddress,
    ) -> Result<XdpNodeStatus, ClusterError> {
        self.json(node, Method::GET, "xdp/status", Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn xdp_drops(&self, node: &NodeAddress) -> Result<XdpDrops, ClusterError> {
        self.json(node, Method::GET, "xdp/drops", Bytes::new(), REPORT_TIMEOUT)
            .await
    }

    pub(super) async fn upstreams(
        &self,
        node: &NodeAddress,
    ) -> Result<Vec<crate::proxy::DomainUpstreams>, ClusterError> {
        self.json(node, Method::GET, "upstreams", Bytes::new(), REPORT_TIMEOUT)
            .await
    }

    pub(super) async fn put_api_key(
        &self,
        node: &NodeAddress,
        change: &ApiKeyChange,
    ) -> Result<(), ClusterError> {
        let body = serde_json::to_vec(change).map_err(ClusterError::Serialize)?;
        self.request(node, Method::PUT, "api-key", body.into(), QUERY_TIMEOUT)
            .await
            .map(drop)
    }

    pub(super) async fn put_tls(
        &self,
        node: &NodeAddress,
        renewal: &TlsRenewal,
    ) -> Result<(), ClusterError> {
        let body = serde_json::to_vec(renewal).map_err(ClusterError::Serialize)?;
        self.request(node, Method::PUT, "tls", body.into(), QUERY_TIMEOUT)
            .await
            .map(drop)
    }

    pub(super) async fn leave(
        &self,
        node: &NodeAddress,
        request: LeaveRequest,
    ) -> Result<(), ClusterError> {
        let body = serde_json::to_vec(&request).map_err(ClusterError::Serialize)?;
        self.request(node, Method::POST, "leave", body.into(), QUERY_TIMEOUT)
            .await
            .map(drop)
    }

    pub(super) async fn put_feeds_mode(
        &self,
        node: &NodeAddress,
        mode: FeedsMode,
    ) -> Result<(), ClusterError> {
        let body = serde_json::to_vec(&mode).map_err(ClusterError::Serialize)?;
        self.request(node, Method::PUT, "feeds/mode", body.into(), QUERY_TIMEOUT)
            .await
            .map(drop)
    }

    pub(super) async fn put_node_limits(
        &self,
        node: &NodeAddress,
        limits: Bytes,
    ) -> Result<XdpNodeStatus, ClusterError> {
        self.json(node, Method::PUT, "xdp/limits", limits, QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn feeds(
        &self,
        node: &NodeAddress,
    ) -> Result<crate::feeds::FeedsReport, ClusterError> {
        self.json(node, Method::GET, "feeds", Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn update_feed(
        &self,
        node: &NodeAddress,
        name: &str,
    ) -> Result<Vec<crate::feeds::RunSummary>, ClusterError> {
        let path = format!("feeds/{name}/update");
        self.json(node, Method::POST, &path, Bytes::new(), FEED_TIMEOUT)
            .await
    }

    pub(super) async fn apply_held_feed(
        &self,
        node: &NodeAddress,
        name: &str,
    ) -> Result<crate::feeds::RunRecord, ClusterError> {
        let path = format!("feeds/{name}/apply-held");
        self.json(node, Method::POST, &path, Bytes::new(), UPLOAD_TIMEOUT)
            .await
    }

    pub(super) async fn feed_history(
        &self,
        node: &NodeAddress,
        name: &str,
    ) -> Result<Vec<crate::feeds::RunRecord>, ClusterError> {
        let path = format!("feeds/{name}/history");
        self.json(node, Method::GET, &path, Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn countries(
        &self,
        node: &NodeAddress,
    ) -> Result<crate::feeds::CountriesReport, ClusterError> {
        self.json(node, Method::GET, "countries", Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn update_countries(
        &self,
        node: &NodeAddress,
        codes: Bytes,
    ) -> Result<crate::feeds::CountriesReport, ClusterError> {
        self.json(node, Method::POST, "countries/update", codes, QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn apply_held_country(
        &self,
        node: &NodeAddress,
        iso: &str,
    ) -> Result<crate::feeds::RunRecord, ClusterError> {
        let path = format!("countries/{iso}/apply-held");
        self.json(node, Method::POST, &path, Bytes::new(), UPLOAD_TIMEOUT)
            .await
    }

    pub(super) async fn asns(
        &self,
        node: &NodeAddress,
    ) -> Result<crate::feeds::AsnsReport, ClusterError> {
        self.json(node, Method::GET, "asns", Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn update_asns(
        &self,
        node: &NodeAddress,
        numbers: Bytes,
    ) -> Result<crate::feeds::AsnsReport, ClusterError> {
        self.json(node, Method::POST, "asns/update", numbers, QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn apply_held_asn(
        &self,
        node: &NodeAddress,
        name: &str,
    ) -> Result<crate::feeds::RunRecord, ClusterError> {
        let path = format!("asns/{name}/apply-held");
        self.json(node, Method::POST, &path, Bytes::new(), UPLOAD_TIMEOUT)
            .await
    }

    pub(super) async fn act_on_defense(
        &self,
        node: &NodeAddress,
        body: Bytes,
    ) -> Result<crate::defense::mitigation::Mitigation, ClusterError> {
        self.json(node, Method::POST, "defense", body, QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn shared_bans(
        &self,
        node: &NodeAddress,
        epoch: u64,
        after: u64,
    ) -> Result<crate::defense::shared_bans::Outgoing, ClusterError> {
        let path = format!("shared-bans?epoch={epoch}&after={after}");
        self.json(node, Method::GET, &path, Bytes::new(), QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn share_bans(
        &self,
        node: &NodeAddress,
        body: Bytes,
    ) -> Result<crate::defense::shared_bans::Accepted, ClusterError> {
        self.json(node, Method::POST, "shared-bans", body, QUERY_TIMEOUT)
            .await
    }

    pub(super) async fn renew_certificate(
        &self,
        node: &NodeAddress,
        domain: &str,
    ) -> Result<RenewalStatus, ClusterError> {
        let path = format!("certificates/{domain}/renew");
        self.json(node, Method::POST, &path, Bytes::new(), RENEW_TIMEOUT)
            .await
    }
}

/// hyper names only the kind of a failure; the cause, such as the TLS alert a node sent when it
/// refused this panel's certificate, is in its sources.
fn with_causes(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// One stage of [`ClusterClient::diagnose`]: `ok`, `warning`, `failed` or `skipped`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CheckStep {
    pub step: &'static str,
    pub state: &'static str,
    pub detail: String,
}

impl CheckStep {
    pub(super) fn new_failed(step: &'static str, detail: String) -> Self {
        Self::new(step, "failed", detail)
    }

    fn new(step: &'static str, state: &'static str, detail: impl Into<String>) -> Self {
        Self {
            step,
            state,
            detail: detail.into(),
        }
    }
}

fn rustls_error(err: &std::io::Error) -> Option<&rustls::Error> {
    err.get_ref()?.downcast_ref::<rustls::Error>()
}

/// What an operator should do about a failed TLS handshake with a node.
fn explain_tls(error: &rustls::Error, host: &str) -> String {
    use rustls::{AlertDescription, CertificateError, Error};
    match error {
        Error::InvalidCertificate(CertificateError::UnknownIssuer | CertificateError::BadSignature) => {
            "the node's certificate is not from this cluster's CA: issue a new join command and run \
             it on the node"
                .to_string()
        }
        Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => format!(
            "the node's certificate was made for another address than {host}: issue a join \
             command for the address this panel reaches it at"
        ),
        Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        ) => "the node's certificate expired: issue a new join command and run it on the node"
            .to_string(),
        Error::AlertReceived(
            AlertDescription::CertificateRequired
            | AlertDescription::BadCertificate
            | AlertDescription::UnknownCA
            | AlertDescription::CertificateUnknown,
        ) => "the node does not accept this panel's client certificate: it trusts another CA; \
              issue a new join command and run it on the node"
            .to_string(),
        Error::AlertReceived(AlertDescription::ProtocolVersion) => {
            "the node offers no TLS 1.3: it is not a DitchDDoS cluster API".to_string()
        }
        other => format!("TLS failed: {other}"),
    }
}

/// A clearer reason than the transport's for the usual ways a node is out of reach.
#[must_use]
pub(crate) fn explain(err: &ClusterError, host: &str, port: u16) -> Option<String> {
    match err {
        ClusterError::Connect(io) => Some(match (rustls_error(io), io.kind()) {
            (Some(tls), _) => explain_tls(tls, host),
            (None, std::io::ErrorKind::ConnectionRefused) => format!(
                "nothing listens on port {port} there: the cluster API is not running (run the \
                 join command on the node and restart its service)"
            ),
            (None, std::io::ErrorKind::TimedOut) => format!(
                "no answer from port {port}: a firewall drops the connection, or the address is \
                 wrong"
            ),
            _ => return None,
        }),
        ClusterError::NotConnected(name) => Some(format!(
            "the node `{name}` has not connected to this one: on it, run the join command and \
             restart the service, and let it reach this node's address and port"
        )),
        ClusterError::Timeout => Some(format!(
            "no answer from port {port} in time: a firewall drops the connection, or the address \
             is wrong"
        )),
        ClusterError::Unauthorized => Some(
            "the node rejected the API key of this panel: issue a new join command and run it on the node"
                .to_string(),
        ),
        ClusterError::Protocol(message)
            if message.contains("CertificateRequired") || message.contains("UnknownCA") =>
        {
            Some(
                "the node does not accept this panel's client certificate: issue a new join \
                 command and run it on the node"
                    .to_string(),
            )
        }
        _ => None,
    }
}

/// [`explain`] for the node at `url`, or the error as it is.
pub(super) fn describe(url: &str, err: &ClusterError) -> String {
    NodeAddress::parse(url)
        .ok()
        .and_then(|node| explain(err, &node.host, node.port))
        .unwrap_or_else(|| err.to_string())
}

impl ClusterClient {
    /// Goes through reaching the node one stage at a time and stops at the first that fails, so
    /// the operator learns which one it was.
    pub(super) async fn diagnose(&self, node: &NodeAddress) -> Vec<CheckStep> {
        let mut steps = Vec::new();
        if node.pull {
            let seen = self
                .tunnels
                .as_ref()
                .filter(|tunnels| tunnels.connected(&node.host))
                .and_then(|tunnels| tunnels.last_seen(&node.host));
            match seen {
                Some((_, peer)) => steps.push(CheckStep::new(
                    "tunnel",
                    "ok",
                    format!("the node keeps connections open to this one, from {peer}"),
                )),
                None => {
                    steps.push(CheckStep::new(
                        "tunnel",
                        "failed",
                        "the node has not connected to this one in the last two minutes: on it, \
                         run the join command and restart the service, and check that it reaches \
                         this node's address and port (its log says why it cannot)",
                    ));
                    return steps;
                }
            }
            return self.diagnose_api(node, steps).await;
        }
        let host = node
            .host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let resolved = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::lookup_host((host.as_str(), node.port)),
        )
        .await;
        match resolved {
            Ok(Ok(addresses)) => {
                let list: Vec<String> = addresses.map(|address| address.ip().to_string()).collect();
                steps.push(CheckStep::new("address", "ok", list.join(", ")));
            }
            Ok(Err(err)) => {
                steps.push(CheckStep::new(
                    "address",
                    "failed",
                    format!("cannot resolve {host}: {err}"),
                ));
                return steps;
            }
            Err(_) => {
                steps.push(CheckStep::new(
                    "address",
                    "failed",
                    format!("resolving {host} took too long"),
                ));
                return steps;
            }
        }

        let connected = tokio::time::timeout(
            CONNECT_TIMEOUT,
            crate::net::connect_tcp(&node.host, node.port),
        )
        .await;
        let stream = match connected {
            Ok(Ok(stream)) => {
                steps.push(CheckStep::new(
                    "connect",
                    "ok",
                    format!("port {} answers", node.port),
                ));
                stream
            }
            Ok(Err(err)) => {
                let reason = explain(&ClusterError::Connect(err), &node.host, node.port)
                    .unwrap_or_else(|| "the connection failed".to_string());
                steps.push(CheckStep::new("connect", "failed", reason));
                return steps;
            }
            Err(_) => {
                let reason =
                    explain(&ClusterError::Timeout, &node.host, node.port).unwrap_or_default();
                steps.push(CheckStep::new("connect", "failed", reason));
                return steps;
            }
        };

        if node.tls {
            let Some(connector) = &self.connector else {
                steps.push(CheckStep::new(
                    "tls",
                    "failed",
                    "this panel has no cluster TLS settings",
                ));
                return steps;
            };
            let Ok(server_name) = ServerName::try_from(node.host.clone()) else {
                steps.push(CheckStep::new(
                    "tls",
                    "failed",
                    "the host is no valid TLS name",
                ));
                return steps;
            };
            match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, stream))
                .await
            {
                Ok(Ok(_)) => steps.push(CheckStep::new(
                    "tls",
                    "ok",
                    "the node's certificate is from this cluster's CA",
                )),
                Ok(Err(err)) => {
                    let reason = rustls_error(&err).map_or_else(
                        || format!("TLS failed: {err}"),
                        |tls| explain_tls(tls, &node.host),
                    );
                    steps.push(CheckStep::new("tls", "failed", reason));
                    return steps;
                }
                Err(_) => {
                    steps.push(CheckStep::new(
                        "tls",
                        "failed",
                        "the TLS handshake took too long",
                    ));
                    return steps;
                }
            }
        } else {
            drop(stream);
            steps.push(CheckStep::new("tls", "skipped", "plain HTTP on loopback"));
        }

        self.diagnose_api(node, steps).await
    }

    async fn diagnose_api(&self, node: &NodeAddress, mut steps: Vec<CheckStep>) -> Vec<CheckStep> {
        let state = match self.state(node).await {
            Ok(state) => {
                steps.push(CheckStep::new(
                    "api",
                    "ok",
                    format!("the node {} takes this panel's key", state.node_id),
                ));
                state
            }
            Err(err) => {
                let reason =
                    explain(&err, &node.host, node.port).unwrap_or_else(|| err.to_string());
                steps.push(CheckStep::new("api", "failed", reason));
                return steps;
            }
        };

        let ours = env!("CARGO_PKG_VERSION");
        match state.version.as_deref() {
            Some(version) if version == ours => {
                steps.push(CheckStep::new("version", "ok", format!("both run {ours}")));
            }
            Some(version) => steps.push(CheckStep::new(
                "version",
                "warning",
                format!(
                    "the node runs {version}, this panel {ours}: update both to the same release"
                ),
            )),
            None => steps.push(CheckStep::new(
                "version",
                "warning",
                format!("the node runs a release before 0.0.5, this panel {ours}: update the node"),
            )),
        }
        if state.accept.is_none() {
            steps.push(CheckStep::new(
                "receiving",
                "warning",
                "the node takes the whole configuration as a worker: it keeps no domains of its own",
            ));
        }
        steps
    }
}

async fn handshake<I>(io: I) -> Result<Sender, ClusterError>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|err| ClusterError::Protocol(err.to_string()))?;
    // Ends once every sender for it is dropped.
    tokio::spawn(connection);
    Ok(sender)
}

async fn read_reply(
    response: http::Response<hyper::body::Incoming>,
) -> Result<Bytes, ClusterError> {
    let status = response.status();
    let body = Limited::new(response.into_body(), MAX_REPLY_BYTES)
        .collect()
        .await
        .map_err(|err| ClusterError::Protocol(err.to_string()))?
        .to_bytes();

    if status.is_success() {
        return Ok(body);
    }
    if status == StatusCode::UNAUTHORIZED {
        return Err(ClusterError::Unauthorized);
    }
    let message = serde_json::from_slice::<ErrorReply>(&body).map_or_else(
        |_| String::from_utf8_lossy(&body).into_owned(),
        |reply| reply.error,
    );
    Err(ClusterError::Rejected {
        status: status.as_u16(),
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A plain local server that answers `{}` and counts the connections it accepted.
    async fn counting_server(keep_alive: bool) -> (NodeAddress, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .keep_alive(keep_alive)
                        .serve_connection(
                            TokioIo::new(stream),
                            hyper::service::service_fn(|_| async {
                                Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(
                                    Bytes::from_static(b"{}"),
                                )))
                            }),
                        ),
                );
            }
        });
        let node = NodeAddress::parse(&format!("http://127.0.0.1:{port}")).expect("node");
        (node, accepted)
    }

    fn plain_client(node: &NodeAddress) -> ClusterClient {
        ClusterClient {
            authorization: [(node.url.clone(), HeaderValue::from_static("Bearer test"))].into(),
            connector: None,
            idle: std::sync::Mutex::default(),
            tunnels: None,
        }
    }

    #[tokio::test]
    async fn calls_to_one_node_reuse_an_idle_connection() {
        let (node, accepted) = counting_server(true).await;
        let client = plain_client(&node);
        for _ in 0..3 {
            client
                .request(&node, Method::GET, "state", Bytes::new(), QUERY_TIMEOUT)
                .await
                .expect("call");
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_node_that_closes_each_connection_still_answers_every_call() {
        let (node, accepted) = counting_server(false).await;
        let client = plain_client(&node);
        for _ in 0..3 {
            client
                .request(&node, Method::GET, "state", Bytes::new(), QUERY_TIMEOUT)
                .await
                .expect("call");
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn https_nodes_get_their_host_and_port() {
        let node = NodeAddress::parse("https://edge.example.com:9443").expect("node");

        assert_eq!(node.host, "edge.example.com");
        assert_eq!(node.port, 9443);
        assert!(node.tls);
        assert_eq!(
            NodeAddress::parse("https://10.0.0.2")
                .expect("default port")
                .port,
            443
        );
    }

    #[test]
    fn ipv6_hosts_lose_their_brackets() {
        let node = NodeAddress::parse("https://[2001:db8::1]:9443").expect("node");

        assert_eq!(node.host, "2001:db8::1");
    }

    #[test]
    fn plaintext_reaches_loopback_only() {
        for url in [
            "http://127.0.0.1:9443",
            "http://127.0.0.9:9443",
            "http://localhost:9443",
            "http://[::1]:9443",
        ] {
            assert!(NodeAddress::parse(url).is_ok(), "{url}");
        }

        for url in [
            "http://10.0.0.2:9443",
            "http://edge.example.com:9443",
            "http://[2001:db8::1]:9443",
            "http://127.0.0.1.evil.example:9443",
        ] {
            assert!(
                matches!(
                    NodeAddress::parse(url),
                    Err(ClusterError::PlaintextNode { .. })
                ),
                "{url}"
            );
        }
    }

    #[test]
    fn malformed_node_urls_are_rejected() {
        for url in [
            "",
            "10.0.0.2:9443",
            "ftp://10.0.0.2",
            "https://edge/extra/path",
            "https://edge?query=1",
        ] {
            assert!(
                matches!(
                    NodeAddress::parse(url),
                    Err(ClusterError::InvalidNodeUrl { .. })
                ),
                "{url:?}"
            );
        }
    }
}
