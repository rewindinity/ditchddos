use super::ClusterError;
use super::tls::client_config;
use super::wire::{
    API_PREFIX, ApiKeyChange, ConfigReply, FileDigest, FlushReply, NodeState, UnbanReply, XdpDrops,
    XdpNodeStatus,
};
use crate::config::DitchConfig;
use crate::server::admin::ErrorReply;
use crate::tls::RenewalStatus;
use crate::waf::BanPreset;
use crate::xdp::BanList;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, HOST, HeaderValue};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::de::DeserializeOwned;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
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
}

impl NodeAddress {
    pub(super) const fn is_tls(&self) -> bool {
        self.tls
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
        })
    }
}

/// Opens one connection per request: these are rare, and it keeps a dropped or half-closed
/// connection from ever being a state to handle.
pub(super) struct ClusterClient {
    authorization: HeaderValue,
    connector: Option<TlsConnector>,
}

impl ClusterClient {
    pub(super) fn from_config(config: &DitchConfig, base_dir: &Path) -> Result<Self, ClusterError> {
        let key = config
            .cluster
            .api_key
            .as_deref()
            .ok_or(ClusterError::MissingApiKey)?;
        let mut authorization = HeaderValue::from_str(&format!("Bearer {key}"))
            .map_err(|_| ClusterError::WeakApiKey)?;
        authorization.set_sensitive(true);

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
        })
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
        let connect = TcpStream::connect((node.host.as_str(), node.port));
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| ClusterError::Timeout)?
            .map_err(ClusterError::Connect)?;
        let _ = stream.set_nodelay(true);

        let host = HeaderValue::from_str(&node.host)
            .map_err(|err| ClusterError::Protocol(err.to_string()))?;
        let mut req = Request::builder()
            .method(method)
            .uri(format!("{API_PREFIX}/{path}"))
            .header(HOST, host)
            .header(AUTHORIZATION, self.authorization.clone())
            .header(CONTENT_LENGTH, body.len());
        if gzipped {
            req = req.header(CONTENT_ENCODING, "gzip");
        }
        let req = req
            .body(Full::new(body))
            .map_err(|err| ClusterError::Protocol(err.to_string()))?;

        if !node.tls {
            return round_trip(stream, req).await;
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
        round_trip(tls, req).await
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

    pub(super) async fn put_config(
        &self,
        node: &NodeAddress,
        config: Bytes,
    ) -> Result<ConfigReply, ClusterError> {
        self.json(node, Method::PUT, "config", config, QUERY_TIMEOUT)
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

async fn round_trip<I>(io: I, req: Request<Full<Bytes>>) -> Result<Bytes, ClusterError>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|err| ClusterError::Protocol(err.to_string()))?;
    let driver = tokio::spawn(connection);

    let response = sender
        .send_request(req)
        .await
        .map_err(|err| ClusterError::Protocol(err.to_string()))?;
    let status = response.status();
    let body = Limited::new(response.into_body(), MAX_REPLY_BYTES)
        .collect()
        .await
        .map_err(|err| ClusterError::Protocol(err.to_string()))?
        .to_bytes();
    driver.abort();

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
