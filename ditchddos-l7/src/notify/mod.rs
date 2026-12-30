mod blocked_share;
mod detect;
mod discord;
pub(crate) mod hooks;
mod notifier;
mod ntfy;
pub(crate) mod outbox;
mod plain;
mod reports;
mod smtp;
mod topk;

pub use blocked_share::BlockedShare;
pub(crate) use detect::DetectorSlot;
pub use detect::{
    AttackDetector, Incident, IncidentKind, Observation, Rates, SavedBaseline, SavedBaselines,
    Second, TopLists, Totals, Trigger,
};
pub use discord::{Discord, Message, MessageSlot, escape_markdown};
pub use hooks::{Hooks, WEBHOOK_PAYLOAD_VERSION, webhook_payload, webhook_signature};
pub use notifier::{
    ChannelKind, ClusterIncident, LocalSource, Notifier, NotifierService, TestDelivery,
    UnderAttackEvent,
};
pub use ntfy::Ntfy;
pub use plain::plain;
pub use reports::{AttackReport, ReportStore, ReportSummary};
pub use smtp::Mailer;
pub use topk::{ClientTally, Hitter, Mitigation};

use crate::config::{
    ConfigEngine, DitchConfig, NotificationEvent, NotificationsConfig, TlsCertConfig,
    normalize_domain,
};
use crate::defense::{Defense, DefenseReport};
use crate::i18n::Locale;

/// Every way the panel notifies. Tests point each at a local server.
#[derive(Debug, Clone, Default)]
pub struct Channels {
    pub discord: Discord,
    pub ntfy: Ntfy,
    pub email: Mailer,
    pub hooks: Hooks,
}

impl Channels {
    #[must_use]
    pub fn with_discord(discord: Discord) -> Self {
        Self {
            discord,
            ..Self::default()
        }
    }

    fn retain(&self, config: &NotificationsConfig) {
        self.discord.retain(&config.discord);
        self.ntfy.retain(&config.ntfy);
        self.email.retain(&config.email);
        self.hooks.retain(config);
    }

    /// Discord is left out: its messages are posted with a slot so later updates can edit them.
    fn send_unedited(
        &self,
        config: &NotificationsConfig,
        event: NotificationEvent,
        domain: Option<&str>,
        message: &dyn Fn(&Locale) -> Message,
    ) {
        for ntfy in config.ntfy.iter().filter(|ntfy| ntfy.wants(event, domain)) {
            self.ntfy
                .send(ntfy, &message(config.locale_of(ntfy.language.as_deref())));
        }
        for email in config
            .email
            .iter()
            .filter(|email| email.wants(event, domain))
        {
            self.email
                .send(email, &message(config.locale_of(email.language.as_deref())));
        }
        for slack in config
            .slack
            .iter()
            .filter(|slack| slack.wants(event, domain))
        {
            self.hooks
                .send_slack(slack, &message(config.locale_of(slack.language.as_deref())));
        }
        for matrix in config
            .matrix
            .iter()
            .filter(|matrix| matrix.wants(event, domain))
        {
            self.hooks.send_matrix(
                matrix,
                &message(config.locale_of(matrix.language.as_deref())),
            );
        }
        let node = self.hooks.node();
        for hook in config
            .generic_webhooks
            .iter()
            .filter(|hook| hook.wants(event, domain))
        {
            let payload = webhook_payload(
                &node,
                Some(event),
                domain,
                &message(config.locale_of(hook.language.as_deref())),
                unix_now(),
            );
            self.hooks.send_webhook(hook, &payload);
        }
    }

    fn send(
        &self,
        config: &NotificationsConfig,
        event: NotificationEvent,
        domain: Option<&str>,
        message: &dyn Fn(&Locale) -> Message,
    ) {
        for hook in config
            .discord
            .iter()
            .filter(|hook| hook.wants(event, domain))
        {
            self.discord
                .post(hook, &message(config.locale_of(hook.language.as_deref())));
        }
        self.send_unedited(config, event, domain, message);
    }
}
use crate::telemetry::Telemetry;
use crate::tls::{AcmeManager, CertRegistry, RenewalStatus};
use crate::under_attack::{OpenIncident, Scope, Source, UnderAttack};
use crate::xdp::BanBackend;
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::warn;

const TICK: Duration = Duration::from_secs(1);
const BASELINES_SAVED_EVERY: u64 = 60;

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
    /// Only from nodes up to v0.0.5, whose `xdp_enforced` was `false` while XDP ran on some
    /// interfaces and missed these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub xdp_uncovered: Vec<String>,
    pub telemetry_failing: bool,
    pub certificates: Vec<RenewalStatus>,
    /// ACME certificates are in `certificates`.
    #[serde(default)]
    pub custom_certificates: Vec<CertificateExpiry>,
    #[serde(default)]
    pub feeds: Vec<crate::feeds::FeedHealth>,
    /// Domains under attack on this node now.
    #[serde(default)]
    pub under_attack: Vec<UnderAttackReport>,
    /// Since this node started, for the panel to add up across the cluster.
    #[serde(default)]
    pub domain_counters: Vec<DomainCounters>,
    /// `None` from a node before v0.0.6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defense: Option<Box<DefenseReport>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha: Option<Box<crate::defense::ha::HaReport>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCounters {
    pub domain: String,
    pub cache: Vec<crate::metrics::CacheRuleStats>,
    /// By LFI rule ID.
    pub lfi: std::collections::BTreeMap<String, u64>,
    /// What each rule in observe mode would have stopped, by rule ID.
    #[serde(default)]
    pub observed: std::collections::BTreeMap<String, u64>,
}

pub const LFI_RULE_IDS: [&str; 4] = ["lfi-traversal", "lfi-target", "lfi-wrapper", "lfi-nul"];

impl DomainCounters {
    #[must_use]
    pub fn local(domain: &str) -> Self {
        let metrics = crate::metrics::metrics();
        Self {
            domain: domain.to_string(),
            cache: metrics.cache_rule_stats(domain),
            lfi: LFI_RULE_IDS
                .iter()
                .map(|rule| ((*rule).to_string(), metrics.rule_hits(domain, rule)))
                .collect(),
            observed: metrics.observed_requests(domain),
        }
    }

    pub fn add(&mut self, other: &Self) {
        for (rule, count) in &other.lfi {
            *self.lfi.entry(rule.clone()).or_default() += count;
        }
        for (rule, count) in &other.observed {
            *self.observed.entry(rule.clone()).or_default() += count;
        }
        for stats in &other.cache {
            match self.cache.iter_mut().find(|mine| mine.rule == stats.rule) {
                Some(mine) => {
                    mine.hits += stats.hits;
                    mine.misses += stats.misses;
                    mine.stale += stats.stale;
                    mine.collapsed += stats.collapsed;
                    mine.bytes_served += stats.bytes_served;
                }
                None => self.cache.push(stats.clone()),
            }
        }
        self.cache.sort_by(|a, b| a.rule.cmp(&b.rule));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnderAttackReport {
    pub domain: String,
    pub source: Source,
    pub since: u64,
    #[serde(default)]
    pub incident: Option<String>,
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
    pub under_attack: UnderAttack,
    pub defense: Option<Defense>,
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
            incidents: self.label_clients(self.detector.incidents(unix_now())),
            xdp_active,
            xdp_enforced: match &self.bans {
                Some(bans) if xdp_active => Some(bans.filters_at_l3()),
                _ => None,
            },
            xdp_uncovered: Vec::new(),
            telemetry_failing: self.telemetry.is_failing(),
            certificates: acme.map(AcmeManager::renewal_statuses).unwrap_or_default(),
            feeds: self
                .feeds
                .as_ref()
                .map(crate::feeds::Feeds::health)
                .unwrap_or_default(),
            under_attack: {
                let mut active: Vec<UnderAttackReport> = self
                    .under_attack
                    .active()
                    .iter()
                    .map(|(domain, activation)| UnderAttackReport {
                        domain: domain.clone(),
                        source: activation.source,
                        since: activation.since,
                        incident: activation.incident.clone(),
                    })
                    .collect();
                active.sort_by(|a, b| a.domain.cmp(&b.domain));
                active
            },
            domain_counters: config
                .domains
                .iter()
                .map(|domain| DomainCounters::local(&domain.domain))
                .collect(),
            defense: self
                .defense
                .as_ref()
                .map(|defense| Box::new(defense.report())),
            ha: self
                .defense
                .as_ref()
                .and_then(Defense::ha_report)
                .map(Box::new),
        }
    }
}

impl NodeWatch {
    /// What became of each client, from this node's live bans; an L3 flood's clients are the
    /// bans that dropped the most.
    fn label_clients(&self, mut incidents: Vec<Incident>) -> Vec<Incident> {
        use crate::waf::BanLookup;
        let enforced = self.bans.as_ref().is_some_and(BanBackend::filters_at_l3);
        let banned = if enforced {
            Mitigation::BannedXdp
        } else {
            Mitigation::BannedL7
        };
        for incident in &mut incidents {
            match incident.kind {
                IncidentKind::L7 => {
                    for client in &mut incident.clients {
                        let live = self.bans.as_ref().is_some_and(|bans| {
                            client
                                .ip
                                .parse()
                                .is_ok_and(|ip| bans.live_ban(ip).is_some())
                        });
                        client.state = Some(if live {
                            banned
                        } else {
                            client.dominant_action()
                        });
                    }
                }
                IncidentKind::L3 if incident.ended_at.is_none() => {
                    let Some(bans) = &self.bans else {
                        continue;
                    };
                    let Some(summary) = bans.recent_ban_summary() else {
                        continue;
                    };
                    incident.clients = summary
                        .top_dropped
                        .iter()
                        .take(detect::CLIENTS_LISTED)
                        .map(|ban| {
                            let (country, asn) = self.detector.locate(ban.ip);
                            ClientTally {
                                ip: match ban.prefix_len {
                                    Some(prefix) => format!("{}/{prefix}", ban.ip),
                                    None => ban.ip.to_string(),
                                },
                                dropped_packets: ban.dropped_packets,
                                country,
                                asn,
                                state: Some(banned),
                                ..ClientTally::default()
                            }
                        })
                        .collect();
                }
                IncidentKind::L3 => {}
            }
        }
        incidents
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
    /// Also opens and closes automatic Under Attack activations from the incidents it holds.
    pub fn spawn(
        &self,
        engine: ConfigEngine,
        bans: Option<BanBackend>,
        under_attack: UnderAttack,
        baselines_file: Option<std::path::PathBuf>,
    ) -> DetectorService {
        let (stop, mut stopped) = oneshot::channel();
        let detector = self.clone();
        let task = crate::supervise::spawn_critical("attack detector", async move {
            if let Some(path) = baselines_file.clone() {
                let saved = tokio::task::spawn_blocking(move || SavedBaselines::read(&path))
                    .await
                    .unwrap_or_default();
                detector.restore(saved, &engine.snapshot(), unix_now());
            }
            let mut clock = tokio::time::interval(TICK);
            clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut warned = false;
            let mut warned_under_attack = false;
            let mut ticks: u64 = 0;
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    _ = clock.tick() => {}
                }
                ticks += 1;
                if ticks.is_multiple_of(BASELINES_SAVED_EVERY) {
                    save_baselines(&detector, baselines_file.as_deref()).await;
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
                let config = engine.snapshot();
                let now = unix_now();
                crate::adaptive::tick(&config);
                detector.tick(&config, now, xdp.as_ref().map(|c| &c[..]));
                let mut l3_open = false;
                let mut open: Vec<OpenIncident> = detector
                    .incidents(now)
                    .into_iter()
                    .filter(|incident| incident.ended_at.is_none())
                    .inspect(|incident| l3_open |= incident.kind == IncidentKind::L3)
                    .map(|incident| OpenIncident {
                        domain: match incident.kind {
                            IncidentKind::L7 => incident.domain,
                            IncidentKind::L3 => None,
                        },
                        id: incident.id,
                    })
                    .collect();
                under_attack.set_l3_incident(l3_open);
                open.retain(|incident| under_attack.allows_auto(incident.domain.as_deref()));
                let under_attack = under_attack.clone();
                let observed = tokio::task::spawn_blocking(move || {
                    let observed =
                        under_attack.observe(Scope::Local, &config, &open, now, |_| true);
                    under_attack.refresh(&config, now);
                    observed
                })
                .await;
                if let Ok(Err(err)) = observed
                    && !std::mem::replace(&mut warned_under_attack, true)
                {
                    warn!(%err, "Cannot save automatic Under Attack activations");
                }
            }
            save_baselines(&detector, baselines_file.as_deref()).await;
        });
        DetectorService { stop, task }
    }
}

async fn save_baselines(detector: &AttackDetector, path: Option<&std::path::Path>) {
    let Some(path) = path.map(std::path::Path::to_path_buf) else {
        return;
    };
    let saved = detector.baselines(unix_now());
    let written = tokio::task::spawn_blocking(move || saved.write(&path)).await;
    if let Ok(Err(err)) = written {
        warn!(%err, "Cannot save the attack detector's baselines");
    }
}
