use crate::config::{DitchConfig, DomainConfig};
use crate::tls::{Ja4Fingerprint, NegotiatedAlpn, TlsProtocolVersion};
use std::net::SocketAddr;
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
}

impl ConnectionMetadata {
    #[must_use]
    pub const fn plaintext(peer_addr: SocketAddr, local_addr: SocketAddr) -> Self {
        Self {
            peer_addr,
            local_addr,
            security: TransportSecurity::Plaintext,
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
        }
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

/// Holds an `Arc<DitchConfig>` snapshot + index so handlers borrow [`DomainConfig`] without cloning.
#[derive(Debug, Clone)]
pub struct RequestContext {
    connection: Arc<ConnectionMetadata>,
    config: Arc<DitchConfig>,
    host: String,
    domain_index: Option<usize>,
}

impl RequestContext {
    #[must_use]
    pub(crate) const fn new(
        connection: Arc<ConnectionMetadata>,
        config: Arc<DitchConfig>,
        host: String,
        domain_index: Option<usize>,
    ) -> Self {
        Self {
            connection,
            config,
            host,
            domain_index,
        }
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
        &self.config
    }

    #[must_use]
    pub fn config_arc(&self) -> &Arc<DitchConfig> {
        &self.config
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
            .and_then(|idx| self.config.domains.get(idx))
    }
}
