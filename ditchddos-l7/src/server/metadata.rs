use crate::config::{DitchConfig, DomainConfig, OfferedChallenges};
use crate::metrics::DomainMetrics;
use crate::optimization::CacheRules;
use crate::server::h2_fingerprint::Http2Fingerprint;
use crate::server::runtime::{ConfigRuntime, DomainRuntime, RuntimeHandle};
use crate::tls::{Ja4Fingerprint, NegotiatedAlpn, TlsProtocolVersion};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportSecurity {
    Plaintext,
    Tls {
        version: TlsProtocolVersion,
        sni: Option<String>,
        alpn: Option<NegotiatedAlpn>,
        ja4: Option<Ja4Fingerprint>,
    },
    /// QUIC / HTTP/3 always negotiates TLS 1.3 per RFC 9001.
    Quic {
        sni: Option<String>,
        alpn: Option<NegotiatedAlpn>,
        ja4: Option<Ja4Fingerprint>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionMetadata {
    pub peer_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub security: TransportSecurity,
    /// Named by a trusted proxy's PROXY protocol header.
    pub proxied_client: Option<SocketAddr>,
    /// The key exchange the TLS handshake used, when it is known.
    pub key_exchange: Option<crate::metrics::KeyExchange>,
    /// Written by the connection when it reads the first HTTP/2 request.
    pub http2_fingerprint: Option<Arc<Http2Fingerprint>>,
    /// Checked in the handshake against the authorities of the domain it names.
    pub client_certificate: Option<Arc<crate::access::ClientIdentity>>,
}

impl ConnectionMetadata {
    #[must_use]
    pub const fn plaintext(peer_addr: SocketAddr, local_addr: SocketAddr) -> Self {
        Self {
            peer_addr,
            local_addr,
            security: TransportSecurity::Plaintext,
            proxied_client: None,
            key_exchange: None,
            http2_fingerprint: None,
            client_certificate: None,
        }
    }

    #[must_use]
    pub const fn tls(
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        version: TlsProtocolVersion,
        sni: Option<String>,
        alpn: Option<NegotiatedAlpn>,
        ja4: Option<Ja4Fingerprint>,
    ) -> Self {
        Self {
            peer_addr,
            local_addr,
            security: TransportSecurity::Tls {
                version,
                sni,
                alpn,
                ja4,
            },
            proxied_client: None,
            key_exchange: None,
            http2_fingerprint: None,
            client_certificate: None,
        }
    }

    #[must_use]
    pub const fn quic(
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        sni: Option<String>,
        alpn: Option<NegotiatedAlpn>,
        ja4: Option<Ja4Fingerprint>,
    ) -> Self {
        Self {
            peer_addr,
            local_addr,
            security: TransportSecurity::Quic { sni, alpn, ja4 },
            proxied_client: None,
            key_exchange: None,
            http2_fingerprint: None,
            client_certificate: None,
        }
    }

    #[must_use]
    pub const fn with_proxied_client(mut self, client: Option<SocketAddr>) -> Self {
        self.proxied_client = client;
        self
    }

    #[must_use]
    pub const fn with_key_exchange(
        mut self,
        key_exchange: Option<crate::metrics::KeyExchange>,
    ) -> Self {
        self.key_exchange = key_exchange;
        self
    }

    #[must_use]
    pub fn with_http2_fingerprint(mut self, slot: Arc<Http2Fingerprint>) -> Self {
        self.http2_fingerprint = Some(slot);
        self
    }

    #[must_use]
    pub fn with_client_certificate(
        mut self,
        identity: Option<crate::access::ClientIdentity>,
    ) -> Self {
        self.client_certificate = identity.map(Arc::new);
        self
    }

    /// `None` outside HTTP/2 over TCP.
    #[must_use]
    pub fn http2_fingerprint(&self) -> Option<&str> {
        self.http2_fingerprint.as_ref()?.get().map(String::as_str)
    }

    /// Whether the connection's key exchange holds up against a quantum computer.
    #[must_use]
    pub const fn is_post_quantum(&self) -> bool {
        match self.key_exchange {
            Some(key_exchange) => key_exchange.post_quantum(),
            None => false,
        }
    }

    /// The PROXY protocol client if there is one, otherwise the TCP peer.
    #[must_use]
    pub fn client_ip(&self) -> IpAddr {
        self.proxied_client
            .unwrap_or(self.peer_addr)
            .ip()
            .to_canonical()
    }

    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        match &self.security {
            TransportSecurity::Plaintext => false,
            TransportSecurity::Tls { .. } | TransportSecurity::Quic { .. } => true,
        }
    }

    #[must_use]
    pub const fn is_quic(&self) -> bool {
        matches!(self.security, TransportSecurity::Quic { .. })
    }

    #[must_use]
    pub const fn tls_version(&self) -> Option<TlsProtocolVersion> {
        match &self.security {
            TransportSecurity::Plaintext => None,
            TransportSecurity::Tls { version, .. } => Some(*version),
            TransportSecurity::Quic { .. } => Some(TlsProtocolVersion::Tls13),
        }
    }

    #[must_use]
    pub fn sni(&self) -> Option<&str> {
        match &self.security {
            TransportSecurity::Plaintext => None,
            TransportSecurity::Tls { sni, .. } | TransportSecurity::Quic { sni, .. } => {
                sni.as_deref()
            }
        }
    }

    #[must_use]
    pub const fn alpn(&self) -> Option<&NegotiatedAlpn> {
        match &self.security {
            TransportSecurity::Plaintext => None,
            TransportSecurity::Tls { alpn, .. } | TransportSecurity::Quic { alpn, .. } => {
                alpn.as_ref()
            }
        }
    }

    #[must_use]
    pub const fn ja4(&self) -> Option<&Ja4Fingerprint> {
        match &self.security {
            TransportSecurity::Plaintext => None,
            TransportSecurity::Tls { ja4, .. } | TransportSecurity::Quic { ja4, .. } => {
                ja4.as_ref()
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAddress {
    pub ip: IpAddr,
    /// The TCP peer, when trusted proxies named someone else.
    pub proxy: Option<IpAddr>,
    /// Every hop was a trusted proxy, so `ip` is one of them and must never be banned.
    pub is_trusted_proxy: bool,
    /// The sender of the HTTP request (the PROXY-protocol client, or else the TCP peer) is a trusted
    /// proxy. A balancer that only speaks PROXY protocol never writes HTTP headers.
    pub sender_trusted: bool,
    /// From the client to the TCP peer, left to right, when trusted proxies stand between them.
    /// Empty means just `ip`.
    pub hops: Vec<IpAddr>,
}

impl ClientAddress {
    #[must_use]
    pub fn direct(connection: &ConnectionMetadata) -> Self {
        let ip = connection.client_ip();
        let peer = connection.peer_addr.ip().to_canonical();
        Self {
            ip,
            proxy: (ip != peer).then_some(peer),
            is_trusted_proxy: false,
            sender_trusted: false,
            hops: if ip == peer {
                Vec::new()
            } else {
                vec![ip, peer]
            },
        }
    }
}

/// Holds a configuration snapshot + index so handlers borrow [`DomainConfig`] without cloning.
#[derive(Debug, Clone)]
pub struct RequestContext {
    connection: Arc<ConnectionMetadata>,
    runtime: RuntimeHandle,
    host: String,
    domain_index: Option<usize>,
    client: ClientAddress,
    /// The rules that only observed the request, when it is a made-up one of the rule test.
    dry_run: Option<Arc<std::sync::Mutex<Vec<String>>>>,
}

impl RequestContext {
    #[must_use]
    pub fn new(
        connection: Arc<ConnectionMetadata>,
        config: Arc<DitchConfig>,
        host: String,
        domain_index: Option<usize>,
    ) -> Self {
        let runtime = RuntimeHandle::detached(ConfigRuntime::new(&config));
        Self::with_runtime(connection, runtime, host, domain_index)
    }

    /// The request path's constructor: `runtime` is shared by a worker's requests.
    #[must_use]
    pub(crate) fn with_runtime(
        connection: Arc<ConnectionMetadata>,
        runtime: RuntimeHandle,
        host: String,
        domain_index: Option<usize>,
    ) -> Self {
        let client = ClientAddress::direct(&connection);
        Self {
            connection,
            runtime,
            host,
            domain_index,
            client,
            dry_run: None,
        }
    }

    /// For a request that nobody sent: it must leave no trace in metrics, logs, exports or the
    /// counters that outlive a [`crate::waf::WafEngine`].
    #[must_use]
    pub(crate) fn into_dry_run(mut self) -> Self {
        self.dry_run = Some(Arc::default());
        self
    }

    pub(crate) const fn is_dry_run(&self) -> bool {
        self.dry_run.is_some()
    }

    /// Notes a rule that would have stopped the request, had it not only been observing.
    pub(crate) fn observed(&self, rule: &str) {
        if let Some(seen) = &self.dry_run {
            let mut seen = seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !seen.iter().any(|known| known == rule) {
                seen.push(rule.to_owned());
            }
        } else if let Some(metrics) = self.domain_metrics() {
            metrics.observed(rule);
        }
    }

    /// What [`Self::observed`] noted in a dry run.
    pub(crate) fn observations(&self) -> Vec<String> {
        self.dry_run.as_ref().map_or_else(Vec::new, |seen| {
            seen.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        })
    }

    #[must_use]
    pub fn with_client(mut self, client: ClientAddress) -> Self {
        self.client = client;
        self
    }

    /// What the WAF, rate limits, bans, telemetry and clearance cookies see.
    #[must_use]
    pub const fn client(&self) -> &ClientAddress {
        &self.client
    }

    #[must_use]
    pub const fn client_ip(&self) -> IpAddr {
        self.client.ip
    }

    #[must_use]
    pub fn connection(&self) -> &ConnectionMetadata {
        &self.connection
    }

    #[must_use]
    pub fn connection_arc(&self) -> &Arc<ConnectionMetadata> {
        &self.connection
    }

    #[must_use]
    pub fn config(&self) -> &DitchConfig {
        self.runtime.config()
    }

    #[must_use]
    pub fn config_arc(&self) -> &Arc<DitchConfig> {
        self.runtime.config()
    }

    pub(crate) const fn runtime(&self) -> &RuntimeHandle {
        &self.runtime
    }

    pub(crate) fn domain_runtime(&self) -> Option<&DomainRuntime> {
        Some(self.runtime.domain(self.domain_index?)?.1)
    }

    pub(crate) fn domain_metrics(&self) -> Option<&DomainMetrics> {
        if self.is_dry_run() {
            return None;
        }
        let (domain, runtime) = self.runtime.domain(self.domain_index?)?;
        Some(runtime.metrics(domain))
    }

    /// Empty without a domain.
    pub(crate) fn offered_challenges(&self) -> OfferedChallenges {
        self.domain_index
            .and_then(|index| self.runtime.domain(index))
            .map(|(domain, runtime)| runtime.offered_challenges(domain))
            .unwrap_or_default()
    }

    pub(crate) fn cache_rules(&self) -> Option<&CacheRules> {
        let (domain, runtime) = self.runtime.domain(self.domain_index?)?;
        Some(runtime.cache_rules(domain))
    }

    #[must_use]
    pub const fn domain_index(&self) -> Option<usize> {
        self.domain_index
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[must_use]
    pub fn domain(&self) -> Option<&DomainConfig> {
        self.domain_index
            .and_then(|idx| self.runtime.config().domains.get(idx))
    }
}
