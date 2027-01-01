use crate::config::{ConfigEngine, ProtocolConfig, normalize_domain};
use crate::tls::cert::{CertRegistry, TlsError};
use crate::tls::crypto_provider;
use crate::tls::ja4::{Ja4QuicServerConfig, ParsedClientHello};
use arc_swap::ArcSwap;
use quinn_proto::crypto::rustls::QuicServerConfig;
use rustls::ProtocolVersion;
use rustls::server::{
    ClientHello, ProducesTickets, ResolvesServerCert, ServerSessionMemoryCache,
    StoresServerSessions,
};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::debug;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TlsProtocolVersion {
    Tls12,
    Tls13,
}

impl TlsProtocolVersion {
    #[must_use]
    pub const fn from_rustls(version: ProtocolVersion) -> Option<Self> {
        match version {
            ProtocolVersion::TLSv1_2 => Some(Self::Tls12),
            ProtocolVersion::TLSv1_3 => Some(Self::Tls13),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_permitted_by(self, protocols: &ProtocolConfig) -> bool {
        match self {
            Self::Tls12 => protocols.tls12,
            Self::Tls13 => protocols.tls13,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls12 => "TLSv1.2",
            Self::Tls13 => "TLSv1.3",
        }
    }
}

impl fmt::Display for TlsProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NegotiatedAlpn {
    Http11,
    Http2,
    Http3,
    Other(Vec<u8>),
}

impl NegotiatedAlpn {
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        match bytes {
            b"http/1.1" => Self::Http11,
            b"h2" => Self::Http2,
            b"h3" => Self::Http3,
            other => Self::Other(other.to_vec()),
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Http11 => b"http/1.1",
            Self::Http2 => b"h2",
            Self::Http3 => b"h3",
            Self::Other(raw) => raw.as_slice(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsVersionPolicy {
    Tls12And13,
    Tls13Only,
    Tls12Only,
    Disabled,
}

impl TlsVersionPolicy {
    #[must_use]
    pub const fn from_protocols(protocols: &ProtocolConfig) -> Self {
        match (protocols.tls12, protocols.tls13) {
            (true, true) => Self::Tls12And13,
            (false, true) => Self::Tls13Only,
            (true, false) => Self::Tls12Only,
            (false, false) => Self::Disabled,
        }
    }

    #[must_use]
    pub fn allows_client_hello(self, parsed: &ParsedClientHello) -> bool {
        match self {
            Self::Tls12And13 => parsed.offers_tls12() || parsed.offers_tls13(),
            Self::Tls13Only => parsed.offers_tls13(),
            Self::Tls12Only => parsed.offers_tls12(),
            Self::Disabled => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum EnabledTlsVersions {
    Tls12And13,
    Tls13Only,
    Tls12Only,
}

impl EnabledTlsVersions {
    const fn index(self) -> usize {
        match self {
            Self::Tls12And13 => 0,
            Self::Tls13Only => 1,
            Self::Tls12Only => 2,
        }
    }

    const fn to_policy(self) -> TlsVersionPolicy {
        match self {
            Self::Tls12And13 => TlsVersionPolicy::Tls12And13,
            Self::Tls13Only => TlsVersionPolicy::Tls13Only,
            Self::Tls12Only => TlsVersionPolicy::Tls12Only,
        }
    }

    fn rustls_versions(self) -> &'static [&'static rustls::SupportedProtocolVersion] {
        static BOTH: &[&rustls::SupportedProtocolVersion] =
            &[&rustls::version::TLS13, &rustls::version::TLS12];
        static ONLY_13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        static ONLY_12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

        match self {
            Self::Tls12And13 => BOTH,
            Self::Tls13Only => ONLY_13,
            Self::Tls12Only => ONLY_12,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlpnPolicy {
    H2AndHttp11,
    H2Only,
    Http11Only,
    Disabled,
}

impl AlpnPolicy {
    #[must_use]
    pub const fn from_protocols(protocols: &ProtocolConfig) -> Self {
        match (protocols.http2, protocols.http1) {
            (true, true) => Self::H2AndHttp11,
            (true, false) => Self::H2Only,
            (false, true) => Self::Http11Only,
            (false, false) => Self::Disabled,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum EnabledAlpn {
    H2AndHttp11,
    H2Only,
    Http11Only,
}

impl EnabledAlpn {
    const fn index(self) -> usize {
        match self {
            Self::H2AndHttp11 => 0,
            Self::H2Only => 1,
            Self::Http11Only => 2,
        }
    }

    fn alpn_bytes(self) -> Vec<Vec<u8>> {
        match self {
            Self::H2AndHttp11 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            Self::H2Only => vec![b"h2".to_vec()],
            Self::Http11Only => vec![b"http/1.1".to_vec()],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverScope {
    Tcp { version_policy: TlsVersionPolicy },
    Quic,
}

#[derive(Debug)]
pub struct DynamicSniResolver {
    config_engine: ConfigEngine,
    cert_registry: Arc<CertRegistry>,
    scope: ResolverScope,
}

impl DynamicSniResolver {
    #[must_use]
    pub fn new(
        config_engine: ConfigEngine,
        cert_registry: Arc<CertRegistry>,
        scope: ResolverScope,
    ) -> Self {
        Self {
            config_engine,
            cert_registry,
            scope,
        }
    }
}

impl ResolvesServerCert for DynamicSniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let raw_sni = client_hello.server_name()?;
        let sni = normalize_domain(raw_sni);
        if sni.is_empty() {
            return None;
        }

        let cfg = self.config_engine.load();
        let Some(domain_cfg) = self.config_engine.find_domain(&cfg, &sni) else {
            debug!(sni = %sni, "Rejecting TLS ClientHello: domain not configured");
            return None;
        };

        match self.scope {
            ResolverScope::Quic => {
                if !domain_cfg.protocols.http3 || !domain_cfg.protocols.tls13 {
                    debug!(
                        sni = %sni,
                        http3 = domain_cfg.protocols.http3,
                        tls13 = domain_cfg.protocols.tls13,
                        "Rejecting QUIC ClientHello: HTTP/3 or TLS 1.3 disabled for domain"
                    );
                    return None;
                }
            }
            ResolverScope::Tcp { version_policy } => {
                let domain_tls_policy = TlsVersionPolicy::from_protocols(&domain_cfg.protocols);
                if !policies_compatible(domain_tls_policy, version_policy) {
                    debug!(
                        sni = %sni,
                        ?domain_tls_policy,
                        ?version_policy,
                        "Rejecting TCP ClientHello: TLS version policy disallowed for domain"
                    );
                    return None;
                }

                // rustls `ClientHello` omits `supported_versions`; verify 0x13xx suite presence if invoked directly.
                if matches!(domain_tls_policy, TlsVersionPolicy::Tls13Only)
                    && !client_offers_tls13_cipher(client_hello.cipher_suites())
                {
                    debug!(
                        sni = %sni,
                        "Rejecting TCP ClientHello: domain requires TLS 1.3, client offered no TLS 1.3 cipher suites"
                    );
                    return None;
                }
            }
        }

        let cert = self
            .cert_registry
            .resolve(&sni)
            .or_else(|| self.cert_registry.resolve(&domain_cfg.domain));

        if cert.is_none() {
            debug!(sni = %sni, "Rejecting TLS ClientHello: no certificate loaded for domain");
        }

        cert
    }
}

#[derive(Debug)]
struct RejectAllCertResolver;

impl ResolvesServerCert for RejectAllCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        None
    }
}

const fn policies_compatible(domain: TlsVersionPolicy, scope: TlsVersionPolicy) -> bool {
    match (domain, scope) {
        (TlsVersionPolicy::Disabled, _) | (_, TlsVersionPolicy::Disabled) => false,
        (TlsVersionPolicy::Tls13Only, TlsVersionPolicy::Tls12Only)
        | (TlsVersionPolicy::Tls12Only, TlsVersionPolicy::Tls13Only) => false,
        (
            TlsVersionPolicy::Tls12And13
            | TlsVersionPolicy::Tls13Only
            | TlsVersionPolicy::Tls12Only,
            TlsVersionPolicy::Tls12And13
            | TlsVersionPolicy::Tls13Only
            | TlsVersionPolicy::Tls12Only,
        ) => true,
    }
}

fn client_offers_tls13_cipher(suites: &[rustls::CipherSuite]) -> bool {
    suites
        .iter()
        .any(|suite| matches!(u16::from(*suite), 0x1301..=0x1305))
}

/// The settings of a handshake, the domain it is for, and its client authorities.
type Selected = (Arc<rustls::ServerConfig>, String, Option<Arc<str>>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsPolicyRejection {
    MissingSni,
    UnknownDomain { sni: String },
    TlsDisabledForDomain { sni: String },
    HttpOverTlsDisabledForDomain { sni: String },
}

/// Pre-built `(TlsVersionPolicy x AlpnPolicy)` matrix of [`rustls::ServerConfig`]s plus QUIC TLS 1.3 config.
#[derive(Clone)]
pub struct TlsPolicyMatrix {
    config_engine: ConfigEngine,
    cert_registry: Arc<CertRegistry>,
    tcp_configs: [[Arc<rustls::ServerConfig>; 3]; 3],
    rejecting_tcp_config: Arc<rustls::ServerConfig>,
    quic_server_config: quinn::ServerConfig,
    gated: Arc<dashmap::DashMap<(String, usize, usize), GatedConfig>>,
}

/// A configuration that asks for client certificates, and the authorities it was built for.
type GatedConfig = (Arc<str>, Arc<rustls::ServerConfig>);

impl fmt::Debug for TlsPolicyMatrix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsPolicyMatrix")
            .field("cert_count", &self.cert_registry.len())
            .finish_non_exhaustive()
    }
}

impl TlsPolicyMatrix {
    pub fn build(
        config_engine: ConfigEngine,
        cert_registry: Arc<CertRegistry>,
    ) -> Result<Self, TlsError> {
        let provider = crypto_provider();

        let build_row =
            |ver: EnabledTlsVersions| -> Result<[Arc<rustls::ServerConfig>; 3], TlsError> {
                let session_cache: Arc<dyn StoresServerSessions> = Arc::new(
                    GenerationSessionCache::new(Arc::clone(&cert_registry), 1024),
                );
                let ticketer: Arc<dyn ProducesTickets> =
                    Arc::new(GenerationTicketer::new(Arc::clone(&cert_registry)));
                let resolver: Arc<dyn ResolvesServerCert> = Arc::new(DynamicSniResolver::new(
                    config_engine.clone(),
                    Arc::clone(&cert_registry),
                    ResolverScope::Tcp {
                        version_policy: ver.to_policy(),
                    },
                ));

                let build_cell =
                    |alpn: EnabledAlpn| -> Result<Arc<rustls::ServerConfig>, TlsError> {
                        let mut server_cfg =
                            rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                                .with_protocol_versions(ver.rustls_versions())?
                                .with_no_client_auth()
                                .with_cert_resolver(Arc::clone(&resolver));

                        server_cfg.alpn_protocols = alpn.alpn_bytes();
                        // Tickets carry resumption without the cache's lock on every
                        // handshake; the cache is left for TLS 1.2 clients that resume by ID.
                        server_cfg.ticketer = Arc::clone(&ticketer);
                        server_cfg.session_storage = Arc::clone(&session_cache);
                        Ok(Arc::new(server_cfg))
                    };

                Ok([
                    build_cell(EnabledAlpn::H2AndHttp11)?,
                    build_cell(EnabledAlpn::H2Only)?,
                    build_cell(EnabledAlpn::Http11Only)?,
                ])
            };

        let tcp_configs = [
            build_row(EnabledTlsVersions::Tls12And13)?,
            build_row(EnabledTlsVersions::Tls13Only)?,
            build_row(EnabledTlsVersions::Tls12Only)?,
        ];

        let rejecting_tcp_config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(RejectAllCertResolver)),
        );

        let quic_resolver = Arc::new(DynamicSniResolver::new(
            config_engine.clone(),
            Arc::clone(&cert_registry),
            ResolverScope::Quic,
        ));
        let mut quic_rustls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(quic_resolver);
        quic_rustls.alpn_protocols = vec![b"h3".to_vec()];
        quic_rustls.max_early_data_size = u32::MAX;
        quic_rustls.session_storage = Arc::new(GenerationSessionCache::new(
            Arc::clone(&cert_registry),
            1024,
        ));

        let quic_crypto = QuicServerConfig::try_from(Arc::new(quic_rustls))
            .map_err(|_| TlsError::QuicInitialCipherSuite)?;
        let ja4_quic_crypto = Arc::new(Ja4QuicServerConfig::new(Arc::new(quic_crypto)));
        let quic_server_config = quinn::ServerConfig::with_crypto(ja4_quic_crypto);

        Ok(Self {
            config_engine,
            cert_registry,
            tcp_configs,
            rejecting_tcp_config,
            quic_server_config,
            gated: Arc::default(),
        })
    }

    pub fn select_tcp_server_config(
        &self,
        sni: Option<&str>,
        parsed_hello: Option<&ParsedClientHello>,
    ) -> Result<(Arc<rustls::ServerConfig>, String), TlsPolicyRejection> {
        self.select_with_authorities(sni, parsed_hello)
            .map(|(selected, domain, _)| (selected, domain))
    }

    /// Also names the client authorities the handshake checks against. A certificate must be
    /// recorded under those, not under the ones in force once the handshake is over.
    pub(crate) fn select_with_authorities(
        &self,
        sni: Option<&str>,
        parsed_hello: Option<&ParsedClientHello>,
    ) -> Result<Selected, TlsPolicyRejection> {
        let raw_sni = sni.ok_or(TlsPolicyRejection::MissingSni)?;
        let canonical_sni = normalize_domain(raw_sni).into_owned();
        if canonical_sni.is_empty() {
            return Err(TlsPolicyRejection::MissingSni);
        }

        let cfg = self.config_engine.load();
        let domain_cfg = self
            .config_engine
            .find_domain(&cfg, &canonical_sni)
            .ok_or_else(|| TlsPolicyRejection::UnknownDomain {
                sni: canonical_sni.clone(),
            })?;

        let enabled_ver = match TlsVersionPolicy::from_protocols(&domain_cfg.protocols) {
            TlsVersionPolicy::Tls12And13 => EnabledTlsVersions::Tls12And13,
            TlsVersionPolicy::Tls13Only => EnabledTlsVersions::Tls13Only,
            TlsVersionPolicy::Tls12Only => EnabledTlsVersions::Tls12Only,
            TlsVersionPolicy::Disabled => {
                return Err(TlsPolicyRejection::TlsDisabledForDomain { sni: canonical_sni });
            }
        };

        let enabled_alpn = match AlpnPolicy::from_protocols(&domain_cfg.protocols) {
            AlpnPolicy::H2AndHttp11 => EnabledAlpn::H2AndHttp11,
            AlpnPolicy::H2Only => EnabledAlpn::H2Only,
            AlpnPolicy::Http11Only => EnabledAlpn::Http11Only,
            AlpnPolicy::Disabled => {
                return Err(TlsPolicyRejection::HttpOverTlsDisabledForDomain {
                    sni: canonical_sni,
                });
            }
        };

        // Return `selected` even on version mismatch so rustls emits a standard `protocol_version` alert.
        if let Some(hello) = parsed_hello
            && !enabled_ver.to_policy().allows_client_hello(hello)
        {
            debug!(
                sni = %canonical_sni,
                policy = ?enabled_ver.to_policy(),
                "ClientHello TLS versions do not match domain policy; rustls will emit protocol_version alert"
            );
        }

        let selected = &self.tcp_configs[enabled_ver.index()][enabled_alpn.index()];
        let (selected, authorities) =
            if domain_cfg.access.mode == crate::config::AccessMode::ClientCertificate {
                let ca_pem = &domain_cfg.access.client_certificate.ca_pem;
                let asking = self.asking_for_certificate(
                    selected,
                    enabled_ver,
                    enabled_alpn,
                    &domain_cfg.domain,
                    ca_pem,
                );
                (asking.1, Some(asking.0))
            } else {
                (Arc::clone(selected), None)
            };
        Ok((selected, domain_cfg.domain.clone(), authorities))
    }

    /// `base` with the domain's client authorities. Without usable ones it stays as it is, and the
    /// access gate refuses every visitor for want of a certificate.
    fn asking_for_certificate(
        &self,
        base: &Arc<rustls::ServerConfig>,
        ver: EnabledTlsVersions,
        alpn: EnabledAlpn,
        domain: &str,
        ca_pem: &str,
    ) -> GatedConfig {
        let key = (domain.to_owned(), ver.index(), alpn.index());
        if let Some(built) = self.gated.get(&key)
            && *built.0 == *ca_pem
        {
            return built.clone();
        }
        let authorities: Arc<str> = Arc::from(ca_pem);
        let verifier = match crate::access::certificate::verifier(ca_pem) {
            Ok(verifier) => verifier,
            Err(err) => {
                tracing::error!(domain, %err, "The client certificate authorities are unusable");
                return (authorities, Arc::clone(base));
            }
        };
        let builder = match rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(ver.rustls_versions())
        {
            Ok(builder) => builder,
            Err(err) => {
                tracing::error!(domain, %err, "Could not ask for client certificates");
                return (authorities, Arc::clone(base));
            }
        };
        let mut config = builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::clone(&base.cert_resolver));
        config.alpn_protocols = alpn.alpn_bytes();
        // A resumed session would carry a certificate checked against older authorities.
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        let gated = (authorities, Arc::new(config));
        self.gated.insert(key, gated.clone());
        gated
    }

    #[must_use]
    pub fn rejecting_tcp_config(&self) -> Arc<rustls::ServerConfig> {
        Arc::clone(&self.rejecting_tcp_config)
    }

    #[must_use]
    pub fn quic_server_config(&self) -> quinn::ServerConfig {
        self.quic_server_config.clone()
    }
}

/// Issues stateless tickets under keys that are replaced whenever [`CertRegistry`] hot-swaps
/// certificates, as [`GenerationSessionCache`] replaces its store. Each row of server
/// configurations has its own, so a session never resumes under another TLS version policy.
struct GenerationTicketer {
    cert_registry: Arc<CertRegistry>,
    observed_generation: AtomicU64,
    /// `None` after the key generator failed, which turns tickets off until the next swap.
    inner: ArcSwap<Option<Arc<dyn ProducesTickets>>>,
}

impl fmt::Debug for GenerationTicketer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenerationTicketer").finish_non_exhaustive()
    }
}

impl GenerationTicketer {
    fn new(cert_registry: Arc<CertRegistry>) -> Self {
        Self {
            observed_generation: AtomicU64::new(cert_registry.generation()),
            cert_registry,
            inner: ArcSwap::from_pointee(rustls::crypto::ring::Ticketer::new().ok()),
        }
    }

    fn current(&self) -> Option<Arc<dyn ProducesTickets>> {
        let latest = self.cert_registry.generation();
        let seen = self.observed_generation.load(Ordering::Acquire);
        if latest != seen
            && self
                .observed_generation
                .compare_exchange(seen, latest, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.inner
                .store(Arc::new(rustls::crypto::ring::Ticketer::new().ok()));
        }
        Option::clone(&self.inner.load())
    }
}

impl ProducesTickets for GenerationTicketer {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        self.current().map_or(0, |ticketer| ticketer.lifetime())
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.current()?.encrypt(plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.current()?.decrypt(cipher)
    }
}

/// Rotates the in-memory TLS session resumption store whenever [`CertRegistry`] hot-swaps certificates.
struct GenerationSessionCache {
    cert_registry: Arc<CertRegistry>,
    capacity: usize,
    observed_generation: AtomicU64,
    inner: ArcSwap<Arc<dyn StoresServerSessions>>,
}

impl fmt::Debug for GenerationSessionCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenerationSessionCache")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl GenerationSessionCache {
    fn new(cert_registry: Arc<CertRegistry>, capacity: usize) -> Self {
        let initial_gen = cert_registry.generation();
        let initial: Arc<dyn StoresServerSessions> = ServerSessionMemoryCache::new(capacity);
        Self {
            cert_registry,
            capacity,
            observed_generation: AtomicU64::new(initial_gen),
            inner: ArcSwap::from_pointee(initial),
        }
    }

    fn current_cache(&self) -> Arc<dyn StoresServerSessions> {
        let latest = self.cert_registry.generation();
        let seen = self.observed_generation.load(Ordering::Acquire);
        if latest != seen
            && self
                .observed_generation
                .compare_exchange(seen, latest, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let fresh: Arc<dyn StoresServerSessions> = ServerSessionMemoryCache::new(self.capacity);
            self.inner.store(Arc::new(fresh));
        }
        Arc::clone(&self.inner.load())
    }
}

impl StoresServerSessions for GenerationSessionCache {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.current_cache().put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.current_cache().get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.current_cache().take(key)
    }

    fn can_cache(&self) -> bool {
        true
    }
}
