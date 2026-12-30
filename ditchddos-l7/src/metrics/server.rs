use super::{Exposition, catalog, metrics};
use crate::cluster::{ClusterManager, key_matches};
use crate::config::{ConfigEngine, DitchConfig, MIN_METRICS_TOKEN_BYTES, normalize_domain};
use crate::panel::single_cert_acceptor;
use crate::server::admin::{AdminLimits, ApiResponse, run_admin_listener};
use crate::tls::{CertRegistry, CertSource};
use crate::xdp::{BanBackend, DROP_SLOTS as XDP_DROP_SLOTS, PASSED_SLOTS as XDP_PASSED_SLOTS};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, WWW_AUTHENTICATE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

const MAX_CONNECTIONS: usize = 16;
const METRICS_PATH: &str = "/metrics";
const TEXT_FORMAT: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Debug, Error)]
pub enum MetricsError {
    #[error("invalid `metrics.bind` address `{address}`: {source}")]
    InvalidBindAddress {
        address: String,
        #[source]
        source: std::net::AddrParseError,
    },

    #[error("refusing plaintext metrics on non-loopback `{addr}`: set `metrics.tls`")]
    PlaintextBind { addr: SocketAddr },

    #[error("`metrics.bearer_token` must be at least {MIN_METRICS_TOKEN_BYTES} bytes")]
    WeakToken,

    #[error("failed to bind the metrics endpoint on `{addr}`: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("metrics TLS is unusable: {0}")]
    Tls(String),
}

/// Each is shown when present: a `--panel-only` node has no certificates or bans of its own, and
/// only a panel has workers.
#[derive(Clone)]
pub struct MetricsSources {
    pub engine: ConfigEngine,
    pub base_dir: PathBuf,
    pub bans: Option<BanBackend>,
    pub certs: Option<Arc<CertRegistry>>,
    pub cluster: Option<ClusterManager>,
    pub under_attack: Option<crate::under_attack::UnderAttack>,
    pub defense: Option<crate::defense::Defense>,
}

pub struct MetricsServer {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MetricsServer {
    /// `None` while `metrics.enabled` is off.
    ///
    /// Boxed for the reason given at [`crate::PanelServer::start_with_options`].
    pub fn start(
        sources: MetricsSources,
    ) -> BoxFuture<'static, Result<Option<Self>, MetricsError>> {
        Box::pin(Self::bind_and_spawn(sources))
    }

    async fn bind_and_spawn(sources: MetricsSources) -> Result<Option<Self>, MetricsError> {
        let config = sources.engine.snapshot();
        if !config.metrics.enabled {
            return Ok(None);
        }
        let (requested, acceptor) = listener_settings(&config, &sources.base_dir)?;

        let listener = crate::net::listen(requested, config.ipv6.prefer)
            .await
            .map_err(|source| MetricsError::Bind {
                addr: requested,
                source,
            })?;
        let addr = listener.local_addr().map_err(|source| MetricsError::Bind {
            addr: requested,
            source,
        })?;
        crate::net::register_admin_listener(addr);

        let scraper = Arc::new(Scraper {
            sources,
            scraping: Mutex::new(()),
        });
        let (shutdown, shutdown_rx) = watch::channel(false);
        let limits = AdminLimits::shared(MAX_CONNECTIONS, true);
        let task = tokio::spawn(run_admin_listener(
            listener,
            acceptor,
            limits,
            None,
            shutdown_rx,
            move |req, _peer| {
                let scraper = Arc::clone(&scraper);
                async move { scraper.handle(req).await }
            },
        ));

        info!(%addr, "Metrics endpoint listening");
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

fn listener_settings(
    config: &DitchConfig,
    base_dir: &Path,
) -> Result<(SocketAddr, Option<TlsAcceptor>), MetricsError> {
    let settings = &config.metrics;
    let requested: SocketAddr =
        settings
            .bind
            .parse()
            .map_err(|source| MetricsError::InvalidBindAddress {
                address: settings.bind.clone(),
                source,
            })?;
    if !has_usable_token(config) {
        return Err(MetricsError::WeakToken);
    }
    let acceptor = match &settings.tls {
        Some(tls) => Some(single_cert_acceptor(tls, base_dir).map_err(MetricsError::Tls)?),
        None if !requested.ip().is_loopback() => {
            return Err(MetricsError::PlaintextBind { addr: requested });
        }
        None => None,
    };
    Ok((requested, acceptor))
}

pub(crate) fn has_usable_token(config: &DitchConfig) -> bool {
    config
        .metrics
        .bearer_token
        .as_ref()
        .is_none_or(|token| token.len() >= MIN_METRICS_TOKEN_BYTES)
}

/// What [`MetricsServer::start`] would refuse, short of binding the port.
pub(crate) fn check_metrics_config(
    config: &DitchConfig,
    base_dir: &Path,
) -> Result<(), MetricsError> {
    if !config.metrics.enabled {
        return Ok(());
    }
    listener_settings(config, base_dir).map(|_| ())
}

struct Scraper {
    sources: MetricsSources,
    /// Walking the ban maps costs a syscall per entry, so scrapes take turns.
    scraping: Mutex<()>,
}

impl Scraper {
    async fn handle(&self, req: Request<Incoming>) -> ApiResponse {
        if req.uri().path() != METRICS_PATH {
            return text(StatusCode::NOT_FOUND, "Not Found\n");
        }
        if req.method() != Method::GET {
            return text(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed\n");
        }

        let config = self.sources.engine.snapshot();
        if let Some(expected) = config.metrics.bearer_token.as_deref() {
            let presented = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "));
            if !presented.is_some_and(|presented| key_matches(expected, presented)) {
                let mut refused = text(StatusCode::UNAUTHORIZED, "Unauthorized\n");
                refused
                    .headers_mut()
                    .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
                return refused;
            }
        }

        let _turn = self.scraping.lock().await;
        let sources = self.sources.clone();
        match tokio::task::spawn_blocking(move || render(&sources, &config)).await {
            Ok(body) => {
                let mut response = Response::new(Full::new(Bytes::from(body)));
                response
                    .headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static(TEXT_FORMAT));
                response
            }
            Err(err) => {
                warn!(%err, "Rendering the metrics failed");
                text(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error\n")
            }
        }
    }
}

fn text(status: StatusCode, body: &'static str) -> ApiResponse {
    let mut response = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

pub(crate) fn render(sources: &MetricsSources, config: &DitchConfig) -> String {
    let mut out = Exposition::default();
    let domains: Vec<&str> = config
        .domains
        .iter()
        .map(|domain| domain.domain.as_str())
        .collect();
    metrics().render(&mut out, &domains);
    let mut feeds: Vec<&str> = config
        .feeds
        .sources
        .iter()
        .map(|source| source.name.as_str())
        .collect();
    if config.feeds.countries.is_some() {
        feeds.push(crate::feeds::COUNTRIES_JOB);
    }
    metrics().render_feeds(&mut out, &feeds);
    super::Metrics::render_streams(&mut out, config);

    if let Some(certs) = &sources.certs {
        render_certificates(&mut out, config, certs);
    }
    if let Some(bans) = &sources.bans {
        render_bans(&mut out, bans);
    }
    if let Some(cluster) = &sources.cluster {
        render_cluster(&mut out, config, cluster);
    }
    if let Some(under_attack) = &sources.under_attack {
        render_under_attack(&mut out, config, under_attack);
    }
    if let Some(defense) = &sources.defense {
        render_defense(&mut out, config, &defense.report());
    }
    out.finish()
}

fn render_defense(
    out: &mut Exposition,
    config: &DitchConfig,
    report: &crate::defense::DefenseReport,
) {
    use crate::config::UpstreamMethod;
    use crate::defense::bgp::PeerState;
    use crate::defense::mitigation::MitigationState;

    out.family(&catalog::LINK_BITS_PER_SECOND);
    for link in &report.links {
        for (direction, bits) in [("in", link.rx_bps), ("out", link.tx_bps)] {
            out.sample(
                catalog::LINK_BITS_PER_SECOND.name,
                &[("interface", &link.interface), ("direction", direction)],
                bits,
            );
        }
    }
    out.family(&catalog::LINK_LOST_PACKETS_PER_SECOND);
    for link in &report.links {
        out.sample(
            catalog::LINK_LOST_PACKETS_PER_SECOND.name,
            &[("interface", &link.interface)],
            link.rx_lost_pps,
        );
    }
    out.family(&catalog::LINK_USED_PERCENT);
    for link in &report.links {
        if let Some(percent) = link.percent {
            out.sample(
                catalog::LINK_USED_PERCENT.name,
                &[("interface", &link.interface)],
                percent,
            );
        }
    }
    out.family(&catalog::CARPET_NETWORKS);
    out.sample(catalog::CARPET_NETWORKS.name, &[], report.floods.len());

    out.family(&catalog::ESCALATION_STEP);
    let step_of = |domain: Option<&str>| {
        report
            .steps
            .iter()
            .find(|rung| rung.domain.as_deref() == domain)
            .map_or(0, |rung| rung.step as u8)
    };
    out.sample(
        catalog::ESCALATION_STEP.name,
        &[("domain", "")],
        step_of(None),
    );
    for domain in &config.domains {
        out.sample(
            catalog::ESCALATION_STEP.name,
            &[("domain", &domain.domain)],
            step_of(Some(&domain.domain)),
        );
    }

    out.family(&catalog::UPSTREAM_REQUESTS);
    for (method, name) in [
        (UpstreamMethod::Flowspec, "flowspec"),
        (UpstreamMethod::Http, "http"),
        (UpstreamMethod::Blackhole, "blackhole"),
    ] {
        for (state, label) in [
            (MitigationState::Suggested, "suggested"),
            (MitigationState::Active, "active"),
        ] {
            let count = report
                .mitigations
                .iter()
                .filter(|entry| entry.method == method && entry.state == state)
                .count();
            out.sample(
                catalog::UPSTREAM_REQUESTS.name,
                &[("method", name), ("state", label)],
                count,
            );
        }
    }
    out.family(&catalog::BGP_SESSION_UP);
    for peer in &report.peers {
        out.sample(
            catalog::BGP_SESSION_UP.name,
            &[("peer", &peer.address)],
            u8::from(peer.state == PeerState::Established),
        );
    }
    out.family(&catalog::SHARED_BANS_TOTAL);
    let shared = &report.shared_bans;
    for (outcome, count) in [
        ("offered", shared.offered),
        ("accepted", shared.accepted),
        ("refused_protected", shared.refused_protected),
        ("refused_over_limit", shared.refused_over_limit),
    ] {
        out.sample(
            catalog::SHARED_BANS_TOTAL.name,
            &[("outcome", outcome)],
            count,
        );
    }
}

/// One series per configured domain and source, so the label set stays bounded.
fn render_under_attack(
    out: &mut Exposition,
    config: &DitchConfig,
    under_attack: &crate::under_attack::UnderAttack,
) {
    use crate::under_attack::Source;
    let active = under_attack.active();
    out.family(&catalog::UNDER_ATTACK);
    for domain in &config.domains {
        let current = active
            .get(&domain.domain)
            .map(|activation| activation.source);
        for source in [Source::Manual, Source::Auto] {
            out.sample(
                catalog::UNDER_ATTACK.name,
                &[("domain", &domain.domain), ("source", source.as_str())],
                i64::from(current == Some(source)),
            );
        }
    }
}

fn render_certificates(out: &mut Exposition, config: &DitchConfig, certs: &CertRegistry) {
    let keyed: Vec<(&str, String)> = config
        .domains
        .iter()
        .map(|domain| {
            let key = normalize_domain(&domain.domain).into_owned();
            (domain.domain.as_str(), key)
        })
        .collect();

    out.family(&catalog::CERTIFICATE_EXPIRY_TIMESTAMP_SECONDS);
    for (domain, key) in &keyed {
        let Some(cert) = certs.get_exact(key) else {
            continue;
        };
        if cert.not_after_unix_secs() == i64::MAX {
            continue;
        }
        let source = match cert.source() {
            CertSource::Acme => "acme",
            CertSource::Custom => "custom",
        };
        out.sample(
            catalog::CERTIFICATE_EXPIRY_TIMESTAMP_SECONDS.name,
            &[("domain", domain), ("source", source)],
            cert.not_after_unix_secs(),
        );
    }

    let pairs: Vec<(&str, &str)> = keyed
        .iter()
        .map(|(domain, key)| (*domain, key.as_str()))
        .collect();
    metrics().render_acme(out, &pairs);
}

fn render_bans(out: &mut Exposition, bans: &BanBackend) {
    out.family(&catalog::BANS_ACTIVE);
    for (preset, count) in bans.live_bans_by_preset() {
        out.sample(
            catalog::BANS_ACTIVE.name,
            &[("preset", preset.as_str())],
            count,
        );
    }

    out.family(&catalog::XDP_ENFORCED);
    out.sample(
        catalog::XDP_ENFORCED.name,
        &[],
        u8::from(bans.filters_at_l3()),
    );

    let BanBackend::Xdp(maps) = bans else {
        return;
    };
    let counters = match maps.stat_counters() {
        Ok(counters) => counters,
        Err(err) => {
            warn!(%err, "Failed to read the XDP counters for the metrics");
            return;
        }
    };
    out.family(&catalog::XDP_PACKETS_TOTAL);
    for (slot, verdict) in XDP_PASSED_SLOTS {
        out.sample(
            catalog::XDP_PACKETS_TOTAL.name,
            &[("verdict", verdict)],
            counters[slot as usize],
        );
    }
    out.family(&catalog::XDP_DROPPED_PACKETS_TOTAL);
    for (slot, preset) in XDP_DROP_SLOTS {
        out.sample(
            catalog::XDP_DROPPED_PACKETS_TOTAL.name,
            &[("preset", preset)],
            counters[usize::from(slot)],
        );
    }
    render_synproxy(out, maps);
    render_shield(out, maps);
}

fn render_shield(out: &mut Exposition, maps: &crate::xdp::XdpMaps) {
    let shield = match maps.shield_status() {
        Ok(Some(shield)) => shield,
        Ok(None) => return,
        Err(err) => {
            warn!(%err, "Failed to read the XDP target maps for the metrics");
            return;
        }
    };
    out.family(&catalog::XDP_OBSERVED_PACKETS_TOTAL);
    for observed in &shield.observed {
        out.sample(
            catalog::XDP_OBSERVED_PACKETS_TOTAL.name,
            &[("preset", &observed.preset)],
            observed.packets,
        );
    }
    out.family(&catalog::XDP_TARGET_PACKETS_TOTAL);
    for target in &shield.targets {
        for (verdict, packets) in [
            ("passed", target.passed_packets),
            ("dropped", target.dropped_packets),
        ] {
            out.sample(
                catalog::XDP_TARGET_PACKETS_TOTAL.name,
                &[("target", &target.name), ("verdict", verdict)],
                packets,
            );
        }
    }
    out.family(&catalog::XDP_TARGET_BYTES_TOTAL);
    for target in &shield.targets {
        for (verdict, total) in [
            ("passed", target.passed_bytes),
            ("dropped", target.dropped_bytes),
        ] {
            out.sample(
                catalog::XDP_TARGET_BYTES_TOTAL.name,
                &[("target", &target.name), ("verdict", verdict)],
                total,
            );
        }
    }
    out.family(&catalog::XDP_SERVICE_DROPPED_PACKETS_TOTAL);
    for drop in &shield.service_drops {
        out.sample(
            catalog::XDP_SERVICE_DROPPED_PACKETS_TOTAL.name,
            &[("service", &drop.service), ("reason", &drop.reason)],
            drop.packets,
        );
    }
}

const SYNPROXY_EVENTS: [(usize, &str); 10] = [
    (crate::xdp::maps_stat::SYN, "syn"),
    (crate::xdp::maps_stat::SYNACK_SENT, "synack_sent"),
    (crate::xdp::maps_stat::BUDGET_DROP, "budget_drop"),
    (crate::xdp::maps_stat::EGRESS_DROP, "egress_drop"),
    (crate::xdp::maps_stat::COOKIE_OK, "cookie_ok"),
    (crate::xdp::maps_stat::COOKIE_BAD, "cookie_bad"),
    (crate::xdp::maps_stat::VALIDATED_PASS, "validated_pass"),
    (crate::xdp::maps_stat::ASSIGN_FAILED, "assign_failed"),
    (crate::xdp::maps_stat::SHAPE_DROP, "shape_drop"),
    (crate::xdp::maps_stat::VALIDATED_CAPPED, "validated_capped"),
];

fn render_synproxy(out: &mut Exposition, maps: &crate::xdp::XdpMaps) {
    if !maps.has_proxy_maps() {
        return;
    }
    let read = || -> Result<_, crate::xdp::XdpError> {
        Ok((
            maps.synproxy()?,
            maps.synproxy_counters()?,
            maps.validated_sources()?,
            maps.quic_keys()?,
        ))
    };
    let (cell, counters, validated, keys) = match read() {
        Ok(read) => read,
        Err(err) => {
            warn!(%err, "Failed to read the SYN proxy maps for the metrics");
            return;
        }
    };
    for (family, value) in [
        (&catalog::XDP_SYNPROXY_ACTIVE, u64::from(cell.active)),
        (
            &catalog::XDP_SYNPROXY_KERNEL_SUPPORT,
            u64::from(cell.handshake_ready),
        ),
        (&catalog::XDP_SYNPROXY_VALIDATED_SOURCES, validated),
        (
            &catalog::XDP_QUIC_KEYED,
            u64::from(keys.iter().any(|key| *key != (0, 0))),
        ),
    ] {
        out.family(family);
        out.sample(family.name, &[], value);
    }
    out.family(&catalog::XDP_SYNPROXY_EVENTS_TOTAL);
    for (slot, event) in SYNPROXY_EVENTS {
        out.sample(
            catalog::XDP_SYNPROXY_EVENTS_TOTAL.name,
            &[("event", event)],
            counters[slot],
        );
    }
}

fn render_cluster(out: &mut Exposition, config: &DitchConfig, cluster: &ClusterManager) {
    let statuses: Vec<_> = cluster
        .statuses()
        .into_iter()
        .filter(|status| config.cluster.worker_nodes.contains(&status.url))
        .collect();

    out.family(&catalog::CLUSTER_NODE_IN_SYNC);
    for status in &statuses {
        out.sample(
            catalog::CLUSTER_NODE_IN_SYNC.name,
            &[("node", &status.url)],
            u8::from(status.in_sync),
        );
    }
    out.family(&catalog::CLUSTER_NODE_LAST_SUCCESS_TIMESTAMP_SECONDS);
    for status in &statuses {
        if let Some(at) = status.last_success_unix_secs {
            out.sample(
                catalog::CLUSTER_NODE_LAST_SUCCESS_TIMESTAMP_SECONDS.name,
                &[("node", &status.url)],
                at,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waf::{BanPreset, BanRequest, BanSink};
    use crate::xdp::{BanTable, PRESET_SLOTS};
    use std::time::Duration;
    use tempfile::TempDir;

    #[test]
    fn xdp_slot_names_cover_every_counted_slot_once() {
        let mut slots: Vec<u32> = XDP_PASSED_SLOTS
            .iter()
            .map(|(slot, _)| *slot)
            .chain(XDP_DROP_SLOTS.iter().map(|(slot, _)| u32::from(*slot)))
            .collect();
        slots.sort_unstable();
        slots.dedup();

        assert_eq!(slots.len(), XDP_PASSED_SLOTS.len() + XDP_DROP_SLOTS.len());
        assert!(slots.iter().all(|slot| *slot < PRESET_SLOTS));
    }

    #[tokio::test]
    async fn bans_are_shown_by_preset_and_as_not_enforced_without_xdp() {
        let tmp = TempDir::new().expect("tempdir");
        let engine =
            ConfigEngine::load_or_init_local(tmp.path().join("config.json")).expect("config");
        let table = BanTable::default();
        for last in 1..=2 {
            table.ban(BanRequest {
                ip: format!("192.0.2.{last}").parse().expect("ip"),
                duration: Duration::from_secs(60),
                preset: BanPreset::RateLimit,
            });
        }
        let sources = MetricsSources {
            engine: engine.clone(),
            base_dir: tmp.path().to_path_buf(),
            bans: Some(BanBackend::Memory(table)),
            certs: None,
            cluster: None,
            under_attack: None,
            defense: None,
        };

        let text = render(&sources, &engine.snapshot());

        assert!(text.contains("ditchddos_bans_active{preset=\"ratelimit\"} 2\n"));
        assert!(text.contains("ditchddos_bans_active{preset=\"manual\"} 0\n"));
        assert!(text.contains("ditchddos_xdp_enforced 0\n"));
        assert!(!text.contains("ditchddos_xdp_dropped_packets_total{"));
        assert!(!text.contains(catalog::CERTIFICATE_EXPIRY_TIMESTAMP_SECONDS.name));
    }

    fn config(change: impl FnOnce(&mut DitchConfig)) -> DitchConfig {
        let mut config = DitchConfig::default();
        change(&mut config);
        config
    }

    #[test]
    fn public_metrics_need_tls_and_a_token_needs_length() {
        let tmp = TempDir::new().expect("tempdir");
        let base = tmp.path();

        assert!(check_metrics_config(&DitchConfig::default(), base).is_ok());
        assert!(matches!(
            check_metrics_config(&config(|c| c.metrics.bind = "0.0.0.0:9100".into()), base),
            Err(MetricsError::PlaintextBind { .. })
        ));
        assert!(
            check_metrics_config(
                &config(|c| {
                    c.metrics.bind = "0.0.0.0:9100".into();
                    c.metrics.enabled = false;
                }),
                base
            )
            .is_ok()
        );
        assert!(matches!(
            check_metrics_config(
                &config(|c| c.metrics.bearer_token = Some("short".into())),
                base
            ),
            Err(MetricsError::WeakToken)
        ));
        assert!(matches!(
            check_metrics_config(&config(|c| c.metrics.bind = "localhost:9100".into()), base),
            Err(MetricsError::InvalidBindAddress { .. })
        ));
    }
}
