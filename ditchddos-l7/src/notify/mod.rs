mod detect;
mod discord;
mod notifier;
mod topk;

pub use detect::{AttackDetector, Incident, IncidentKind, Observation, Rates, TopLists, Totals};
pub use discord::{Discord, Message, MessageSlot, escape_markdown};
pub use notifier::{ClusterIncident, LocalSource, Notifier, NotifierService, TestDelivery};
pub use topk::Hitter;

use crate::config::{ConfigEngine, DitchConfig, TlsCertConfig, normalize_domain};
use crate::telemetry::Telemetry;
use crate::tls::{AcmeManager, CertRegistry, RenewalStatus};
use crate::waf::BanLookup;
use crate::xdp::BanBackend;
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::warn;

const TICK: Duration = Duration::from_secs(1);

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// What a node tells the panel about itself, which is all the panel alerts on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReport {
    pub node_id: String,
    pub incidents: Vec<Incident>,
    pub xdp_active: bool,
    /// `None` without XDP.
    pub xdp_enforced: Option<bool>,
    pub telemetry_failing: bool,
    pub certificates: Vec<RenewalStatus>,
    /// ACME certificates are in `certificates`.
    #[serde(default)]
    pub custom_certificates: Vec<CertificateExpiry>,
    #[serde(default)]
    pub feeds: Vec<crate::feeds::FeedHealth>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateExpiry {
    pub domain: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct NodeWatch {
    pub detector: AttackDetector,
    pub telemetry: Telemetry,
    pub bans: Option<BanBackend>,
    pub upstreams: crate::proxy::UpstreamHealth,
    pub feeds: Option<crate::feeds::Feeds>,
}

impl NodeWatch {
    #[must_use]
    pub fn report(
        &self,
        config: &DitchConfig,
        acme: Option<&AcmeManager>,
        certs: Option<&CertRegistry>,
        xdp_active: bool,
    ) -> NodeReport {
        let custom_certificates = config
            .domains
            .iter()
            .filter(|domain| matches!(domain.tls, TlsCertConfig::Custom { .. }))
            .filter_map(|domain| {
                let held = certs?.get_exact(&normalize_domain(&domain.domain))?;
                (held.not_after_unix_secs() != i64::MAX).then(|| CertificateExpiry {
                    domain: domain.domain.clone(),
                    expires_at: held.not_after_unix_secs(),
                })
            })
            .collect();
        NodeReport {
            node_id: config.node_id.clone(),
            custom_certificates,
            incidents: self.detector.incidents(unix_now()),
            xdp_active,
            xdp_enforced: match &self.bans {
                Some(bans) if xdp_active => Some(bans.enforced_at_l3()),
                _ => None,
            },
            telemetry_failing: self.telemetry.is_failing(),
            certificates: acme.map(AcmeManager::renewal_statuses).unwrap_or_default(),
            feeds: self
                .feeds
                .as_ref()
                .map(crate::feeds::Feeds::health)
                .unwrap_or_default(),
        }
    }
}

/// Dropping it also stops the detector's clock.
#[derive(Debug)]
pub struct DetectorService {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl DetectorService {
    pub async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

impl AttackDetector {
    #[must_use]
    pub fn spawn(&self, engine: ConfigEngine, bans: Option<BanBackend>) -> DetectorService {
        let (stop, mut stopped) = oneshot::channel();
        let detector = self.clone();
        let task = tokio::spawn(async move {
            let mut clock = tokio::time::interval(TICK);
            clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut warned = false;
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    _ = clock.tick() => {}
                }
                let xdp = match &bans {
                    Some(BanBackend::Xdp(maps)) => match maps.stat_counters() {
                        Ok(counters) => Some(counters),
                        Err(err) => {
                            if !std::mem::replace(&mut warned, true) {
                                warn!(%err, "Attack detection cannot read the XDP counters");
                            }
                            None
                        }
                    },
                    _ => None,
                };
                detector.tick(&engine.load(), unix_now(), xdp.as_ref().map(|c| &c[..]));
            }
        });
        DetectorService { stop, task }
    }
}
