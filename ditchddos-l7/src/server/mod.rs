pub mod handler;
pub mod metadata;
mod quic;
mod tcp;

use crate::RuntimeContext;
use crate::config::ConfigEngine;
use crate::tls::{CertRegistry, TlsError, TlsPolicyMatrix};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::info;

pub use handler::{
    BodyError, DefaultL7Handler, FnRequestHandler, ReqBody, RequestHandler, RespBody,
    empty_response_body, full_response_body,
};
pub use metadata::{ConnectionMetadata, RequestContext, TransportSecurity};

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
}

pub struct L7ServerBuilder {
    config_engine: ConfigEngine,
    cert_registry: Option<Arc<CertRegistry>>,
    handler: Arc<dyn RequestHandler>,
    handshake_timeout: Duration,
    http_bind_override: Option<SocketAddr>,
    https_bind_override: Option<SocketAddr>,
}

impl L7ServerBuilder {
    #[must_use]
    pub fn new(config_engine: ConfigEngine) -> Self {
        Self {
            config_engine,
            cert_registry: None,
            handler: Arc::new(DefaultL7Handler),
            handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            http_bind_override: None,
            https_bind_override: None,
        }
    }

    pub fn from_runtime(runtime: &RuntimeContext) -> Result<Self, ServerError> {
        let cfg = runtime.config_engine.load();
        let registry = CertRegistry::from_config_and_layout(&cfg, &runtime.layout)?;
        Ok(Self::new(runtime.config_engine.clone()).cert_registry(Arc::new(registry)))
    }

    #[must_use]
    pub fn cert_registry(mut self, registry: Arc<CertRegistry>) -> Self {
        self.cert_registry = Some(registry);
        self
    }

    #[must_use]
    pub fn handler<H: RequestHandler>(mut self, handler: H) -> Self {
        self.handler = Arc::new(handler);
        self
    }

    #[must_use]
    pub fn shared_handler(mut self, handler: Arc<dyn RequestHandler>) -> Self {
        self.handler = handler;
        self
    }

    #[must_use]
    pub const fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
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

    pub async fn bind_and_spawn(self) -> Result<L7Server, ServerError> {
        let cert_registry = self
            .cert_registry
            .unwrap_or_else(|| Arc::new(CertRegistry::new()));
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
        drop(cfg);

        let http_listener =
            TcpListener::bind(requested_http)
                .await
                .map_err(|source| ServerError::BindTcp {
                    addr: requested_http,
                    source,
                })?;
        let http_addr = http_listener
            .local_addr()
            .map_err(|source| ServerError::BindTcp {
                addr: requested_http,
                source,
            })?;

        let (https_listener, https_tcp_addr, quic_endpoint, https_udp_addr) =
            bind_https_tcp_and_quic_udp(requested_https, policy_matrix.quic_server_config())
                .await?;

        let quic_port = https_udp_addr.port();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let http_task = tokio::spawn(tcp::run_http_tcp_listener(
            http_listener,
            self.config_engine.clone(),
            Arc::clone(&self.handler),
            quic_port,
            shutdown_rx.clone(),
        ));

        let https_task = tokio::spawn(tcp::run_https_tcp_listener(
            https_listener,
            policy_matrix,
            Arc::clone(&self.handler),
            quic_port,
            self.handshake_timeout,
            shutdown_rx.clone(),
        ));

        let h3_task = tokio::spawn(quic::run_h3_udp_listener(
            quic_endpoint,
            self.config_engine.clone(),
            self.handler,
            quic_port,
            self.handshake_timeout,
            shutdown_rx,
        ));

        info!(
            %http_addr,
            %https_tcp_addr,
            %https_udp_addr,
            "DitchDDoS L7 HTTP/1.1, HTTP/2, and HTTP/3 listeners active"
        );

        Ok(L7Server {
            http_addr,
            https_tcp_addr,
            https_udp_addr,
            cert_registry,
            shutdown_tx,
            http_task,
            https_task,
            h3_task,
        })
    }
}

pub struct L7Server {
    http_addr: SocketAddr,
    https_tcp_addr: SocketAddr,
    https_udp_addr: SocketAddr,
    cert_registry: Arc<CertRegistry>,
    shutdown_tx: watch::Sender<bool>,
    http_task: JoinHandle<()>,
    https_task: JoinHandle<()>,
    h3_task: JoinHandle<()>,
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

    pub fn initiate_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn shutdown(self) {
        self.initiate_shutdown();
        let _ = tokio::join!(self.http_task, self.https_task, self.h3_task);
    }
}

fn parse_bind_addr(raw: &str) -> Result<SocketAddr, ServerError> {
    raw.parse::<SocketAddr>()
        .map_err(|source| ServerError::InvalidBindAddress {
            address: raw.to_string(),
            source,
        })
}

/// Ensures TCP HTTPS and UDP QUIC share the same port even when `requested_https` uses port `0`.
async fn bind_https_tcp_and_quic_udp(
    requested_https: SocketAddr,
    quic_cfg: quinn::ServerConfig,
) -> Result<(TcpListener, SocketAddr, quinn::Endpoint, SocketAddr), ServerError> {
    let mut attempts_remaining: usize = if requested_https.port() == 0 { 8 } else { 1 };

    loop {
        let tcp_listener =
            TcpListener::bind(requested_https)
                .await
                .map_err(|source| ServerError::BindTcp {
                    addr: requested_https,
                    source,
                })?;
        let tcp_addr = tcp_listener
            .local_addr()
            .map_err(|source| ServerError::BindTcp {
                addr: requested_https,
                source,
            })?;

        match quinn::Endpoint::server(quic_cfg.clone(), tcp_addr) {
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
