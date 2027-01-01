use super::Channels;
use super::detect::{Incident, IncidentKind, Rates, TopLists, Totals, Trigger};
use super::discord::{COLOR_INFO, Message, MessageSlot, escape_markdown};
use super::reports::{AttackReport, ReportStore, Timeline};
use super::{BlockedShare, NodeReport, NodeWatch, unix_now};
use crate::cluster::{ClusterManager, NodeStatus};
use crate::config::{ConfigEngine, DitchConfig, NotificationEvent};
use crate::i18n::Locale;
use crate::tls::{AcmeManager, CertRegistry};
use crate::under_attack::{OpenIncident, Scope, Source, UnderAttack};
use futures_util::FutureExt;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

mod alerts;
mod book;
mod messages;
#[cfg(test)]
mod tests;

const COLLECT_EVERY: Duration = Duration::from_secs(5);
const HISTORY_KEPT: usize = 50;
/// Polls in a row before a node counts as down, or a node's XDP or telemetry as failing.
const UNREACHABLE_POLLS: u32 = 3;
const FAILING_POLLS: u32 = 2;
const EXPIRY_WARNING_SECS: i64 = 3 * 86_400;
const EXPIRY_REPEAT_SECS: u64 = 86_400;
/// A node incident that no report has repeated for this long counts as ended.
const MIN_STALE_SECS: u64 = 60;
const MAX_KEY_CHARS: usize = 96;

/// One attack as the whole cluster saw it: the incidents of every node with the same kind and
/// domain that overlapped in time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterIncident {
    pub id: u64,
    pub kind: IncidentKind,
    pub domain: Option<String>,
    pub nodes: Vec<String>,
    pub layer: String,
    pub started_at: u64,
    pub ended_at: Option<u64>,
    pub threshold: u64,
    #[serde(default)]
    pub trigger: Trigger,
    #[serde(default)]
    pub stopped_pct: u64,
    #[serde(default)]
    pub strained: bool,
    /// The networks an attack is spread over.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    pub current: Rates,
    pub peak: Rates,
    pub totals: Totals,
    pub top: TopLists,
}

impl ClusterIncident {
    #[cfg(test)]
    pub(crate) fn empty_for_tests(started_at: u64, ended_at: Option<u64>) -> Self {
        Self {
            id: 1,
            kind: IncidentKind::L7,
            domain: Some("a.example".to_string()),
            nodes: vec!["edge-1".to_string()],
            layer: "rate limiting".to_string(),
            started_at,
            ended_at,
            threshold: 200,
            trigger: Trigger::Requests,
            stopped_pct: 0,
            strained: false,
            networks: Vec::new(),
            current: Rates::default(),
            peak: Rates::default(),
            totals: Totals::default(),
            top: TopLists::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Discord,
    Ntfy,
    Email,
    Slack,
    Matrix,
    Webhook,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestDelivery {
    pub channel: ChannelKind,
    pub name: String,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct LocalSource {
    pub watch: NodeWatch,
    pub acme: Option<Arc<AcmeManager>>,
    pub certs: Option<Arc<CertRegistry>>,
    pub xdp_active: bool,
}

struct Member {
    incident: Incident,
    seen_at: u64,
}

struct Tracked {
    view: ClusterIncident,
    members: HashMap<(String, String), Member>,
    messages: Vec<(String, MessageSlot)>,
    last_update: u64,
    report_id: String,
    timeline: Timeline,
    saved_at: u64,
}

/// An open attack's report is rewritten at most this often; an ended one at once.
const REPORT_EVERY_SECS: u64 = 30;

#[derive(Default)]
struct NodeHealth {
    unreachable_polls: u32,
    last_error: String,
    down: bool,
    out_of_sync_since: Option<u64>,
    out_of_sync: bool,
    xdp_polls: u32,
    xdp_alerted: bool,
    telemetry_polls: u32,
    telemetry_alerted: bool,
    held_alerted: bool,
    /// The node's release when it was reported as differing from this one.
    version_alerted: Option<String>,
    tls_alerted: bool,
}

#[derive(Default)]
struct Book {
    sequence: u64,
    open: Vec<Tracked>,
    history: VecDeque<ClusterIncident>,
    nodes: HashMap<String, NodeHealth>,
    renewal_failures: HashMap<(String, String), u64>,
    expiry_warnings: HashMap<(String, String), u64>,
    feeds: HashMap<(String, String), FeedSeen>,
    under_attack: BTreeMap<String, AttackSeen>,
    under_attack_history: VecDeque<UnderAttackEvent>,
    /// The last word of each node, kept while it does not answer.
    counters: BTreeMap<String, Vec<crate::notify::DomainCounters>>,
    finished_reports: Vec<AttackReport>,
    blocked_share_alerted: bool,
    /// By node as `counters`: when it was reported, by which `node_id`, and what.
    defense: BTreeMap<String, (u64, String, crate::defense::DefenseReport)>,
    defense_seen: HashMap<String, alerts::defense::DefenseSeen>,
    ha: BTreeMap<String, (u64, String, crate::defense::ha::HaReport)>,
    ha_holders: BTreeMap<IpAddr, alerts::ha::Holders>,
}

/// One switch of a domain as the whole cluster saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnderAttackEvent {
    pub domain: String,
    pub on: bool,
    pub at: u64,
    pub source: Source,
    pub incident: Option<String>,
    pub nodes: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AttackSeen {
    nodes: BTreeSet<String>,
    source: Source,
    incident: Option<String>,
}

#[derive(Default)]
struct FeedSeen {
    failing: bool,
    held_at: Option<u64>,
}

/// Composed for each channel in the channel's language.
type Compose = Box<dyn Fn(&Locale) -> Message>;

struct Outgoing {
    event: NotificationEvent,
    domain: Option<String>,
    message: Compose,
}

/// A message with no fields, from its title and description.
fn alert(
    event: NotificationEvent,
    domain: Option<String>,
    color: u32,
    mention: bool,
    text: impl Fn(&Locale) -> (String, String) + 'static,
) -> Outgoing {
    Outgoing {
        event,
        domain,
        message: Box::new(move |l| {
            let (title, description) = text(l);
            Message {
                title,
                description,
                color,
                mention,
                ..Message::default()
            }
        }),
    }
}

struct Inner {
    engine: ConfigEngine,
    manager: ClusterManager,
    local: Option<LocalSource>,
    channels: Channels,
    book: Mutex<Book>,
    under_attack: Mutex<Option<UnderAttack>>,
    reports: Mutex<Option<ReportStore>>,
    announced: Mutex<Option<Announced>>,
}

/// The newest write wins, whichever blocking task finishes first.
#[derive(Clone)]
struct Announced {
    path: std::path::PathBuf,
    version: Arc<Mutex<u64>>,
    next: Arc<std::sync::atomic::AtomicU64>,
}

/// Runs in the panel process only, so webhook URLs never leave the panel node.
#[derive(Clone)]
pub struct Notifier {
    inner: Arc<Inner>,
}

/// Dropping it also stops the notifier.
#[derive(Debug)]
pub struct NotifierService {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl NotifierService {
    pub async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

impl Notifier {
    #[must_use]
    pub fn new(
        engine: ConfigEngine,
        manager: ClusterManager,
        local: Option<LocalSource>,
        channels: Channels,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                engine,
                manager,
                local,
                channels,
                book: Mutex::default(),
                under_attack: Mutex::new(None),
                reports: Mutex::new(None),
                announced: Mutex::new(None),
            }),
        }
    }

    /// The panel's Under Attack switches, which `cluster_wide` domains follow on every node.
    #[must_use]
    pub fn with_under_attack(self, under_attack: UnderAttack) -> Self {
        *self.inner.under_attack.lock().expect("under attack lock") = Some(under_attack);
        self
    }

    /// Where attacks are kept for the Reports page.
    #[must_use]
    pub fn with_reports(self, store: ReportStore) -> Self {
        *self.inner.reports.lock().expect("reports lock") = Some(store);
        self
    }

    /// Where announced Under Attack switches are kept. Those read back count as announced, so a
    /// restart does not send them again.
    #[must_use]
    pub fn with_announced_file(self, path: std::path::PathBuf) -> Self {
        let restored: BTreeMap<String, AttackSeen> = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        if let Ok(mut book) = self.inner.book.lock() {
            book.under_attack = restored;
        }
        *self.inner.announced.lock().expect("announced lock") = Some(Announced {
            path,
            version: Arc::default(),
            next: Arc::default(),
        });
        self
    }

    /// The report of an attack still going on, which the store holds only as of its last write.
    #[must_use]
    pub fn live_report(&self, id: &str) -> Option<AttackReport> {
        let book = self.inner.book.lock().ok()?;
        book.open
            .iter()
            .find(|tracked| tracked.report_id == id)
            .map(Tracked::report)
    }

    #[must_use]
    pub fn spawn(&self) -> NotifierService {
        let (stop, mut stopped) = oneshot::channel();
        let notifier = self.clone();
        let task = tokio::spawn(async move {
            let mut clock = tokio::time::interval(COLLECT_EVERY);
            clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    _ = clock.tick() => {}
                }
                tokio::select! {
                    _ = &mut stopped => break,
                    // Alerts must not end for good over one message, and nobody would be told.
                    polled = AssertUnwindSafe(notifier.poll()).catch_unwind() => {
                        if polled.is_err() {
                            tracing::error!("Collecting notifications panicked; trying again");
                        }
                    }
                }
            }
        });
        NotifierService { stop, task }
    }

    /// Open incidents first, then those that ended, newest first.
    #[must_use]
    pub fn incidents(&self) -> Vec<ClusterIncident> {
        let Ok(book) = self.inner.book.lock() else {
            return Vec::new();
        };
        book.open
            .iter()
            .map(|tracked| tracked.view.clone())
            .chain(book.history.iter().rev().cloned())
            .collect()
    }

    /// Newest first.
    #[must_use]
    pub fn under_attack_history(&self) -> Vec<UnderAttackEvent> {
        let Ok(book) = self.inner.book.lock() else {
            return Vec::new();
        };
        book.under_attack_history.iter().rev().cloned().collect()
    }

    /// The nodes each domain is under attack on, as of the last round of node reports.
    #[must_use]
    pub fn under_attack_nodes(&self) -> BTreeMap<String, Vec<String>> {
        let Ok(book) = self.inner.book.lock() else {
            return BTreeMap::new();
        };
        book.under_attack
            .iter()
            .map(|(domain, seen)| (domain.clone(), seen.nodes.iter().cloned().collect()))
            .collect()
    }

    /// What each node last said about its answer to attacks, by its URL.
    #[must_use]
    pub fn defense_reports(
        &self,
    ) -> BTreeMap<String, (u64, String, crate::defense::DefenseReport)> {
        self.inner
            .book
            .lock()
            .map(|book| book.defense.clone())
            .unwrap_or_default()
    }

    /// What each node last said about the addresses and networks it shares, by its URL.
    #[must_use]
    pub fn ha_reports(&self) -> BTreeMap<String, (u64, String, crate::defense::ha::HaReport)> {
        self.inner
            .book
            .lock()
            .map(|book| book.ha.clone())
            .unwrap_or_default()
    }

    /// A domain's counters added up over every node that reported them.
    #[must_use]
    pub fn domain_counters(&self, domain: &str) -> Option<crate::notify::DomainCounters> {
        let book = self.inner.book.lock().ok()?;
        let mut total: Option<crate::notify::DomainCounters> = None;
        for counters in book
            .counters
            .values()
            .flatten()
            .filter(|c| c.domain == domain)
        {
            total
                .get_or_insert_with(|| crate::notify::DomainCounters {
                    domain: domain.to_string(),
                    ..Default::default()
                })
                .add(counters);
        }
        total
    }

    /// Every configured channel of `kind`, or of any kind, named `name` or any name. A test pings
    /// the mentions, which is what it checks.
    pub async fn send_test(
        &self,
        kind: Option<ChannelKind>,
        name: Option<&str>,
    ) -> Vec<TestDelivery> {
        let config = self.inner.engine.snapshot();
        let node = escape_markdown(&config.node_id, 100);
        let message = |l: &Locale| Message {
            title: l.tr("DitchDDoS test message").to_owned(),
            description: l.trf(
                "Notifications from the panel on **{node}** reach this channel.",
                &[("node", &node)],
            ),
            color: COLOR_INFO,
            mention: true,
            ..Message::default()
        };
        let notifications = &config.notifications;
        let chosen = |channel: ChannelKind, channel_name: &str| {
            kind.is_none_or(|kind| kind == channel) && name.is_none_or(|name| name == channel_name)
        };
        let channels = &self.inner.channels;
        let message = &message;
        let discord = notifications
            .discord
            .iter()
            .filter(|hook| chosen(ChannelKind::Discord, &hook.name))
            .map(|hook| async move {
                TestDelivery {
                    channel: ChannelKind::Discord,
                    name: hook.name.clone(),
                    error: channels
                        .discord
                        .send_and_wait(
                            hook,
                            &message(notifications.locale_of(hook.language.as_deref())),
                        )
                        .await
                        .err(),
                }
            });
        let ntfy = notifications
            .ntfy
            .iter()
            .filter(|ntfy| chosen(ChannelKind::Ntfy, &ntfy.name))
            .map(|ntfy| async move {
                TestDelivery {
                    channel: ChannelKind::Ntfy,
                    name: ntfy.name.clone(),
                    error: channels
                        .ntfy
                        .send_and_wait(
                            ntfy,
                            &message(notifications.locale_of(ntfy.language.as_deref())),
                        )
                        .await
                        .err(),
                }
            });
        let email = notifications
            .email
            .iter()
            .filter(|email| chosen(ChannelKind::Email, &email.name))
            .map(|email| async move {
                TestDelivery {
                    channel: ChannelKind::Email,
                    name: email.name.clone(),
                    error: channels
                        .email
                        .send_and_wait(
                            email,
                            &message(notifications.locale_of(email.language.as_deref())),
                        )
                        .await
                        .err(),
                }
            });
        let slack = notifications
            .slack
            .iter()
            .filter(|slack| chosen(ChannelKind::Slack, &slack.name))
            .map(|slack| async move {
                TestDelivery {
                    channel: ChannelKind::Slack,
                    name: slack.name.clone(),
                    error: channels
                        .hooks
                        .test_slack(
                            slack,
                            &message(notifications.locale_of(slack.language.as_deref())),
                        )
                        .await
                        .err(),
                }
            });
        let matrix = notifications
            .matrix
            .iter()
            .filter(|matrix| chosen(ChannelKind::Matrix, &matrix.name))
            .map(|matrix| async move {
                TestDelivery {
                    channel: ChannelKind::Matrix,
                    name: matrix.name.clone(),
                    error: channels
                        .hooks
                        .test_matrix(
                            matrix,
                            &message(notifications.locale_of(matrix.language.as_deref())),
                        )
                        .await
                        .err(),
                }
            });
        let node_id = config.node_id.clone();
        let node_id = &node_id;
        let webhooks = notifications
            .generic_webhooks
            .iter()
            .filter(|hook| chosen(ChannelKind::Webhook, &hook.name))
            .map(|hook| async move {
                let payload = crate::notify::webhook_payload(
                    node_id,
                    None,
                    None,
                    &message(notifications.locale_of(hook.language.as_deref())),
                    unix_now(),
                );
                TestDelivery {
                    channel: ChannelKind::Webhook,
                    name: hook.name.clone(),
                    error: channels.hooks.test_webhook(hook, &payload).await.err(),
                }
            });
        let (mut sent, ntfy, email, slack, matrix, webhooks) = futures_util::join!(
            futures_util::future::join_all(discord),
            futures_util::future::join_all(ntfy),
            futures_util::future::join_all(email),
            futures_util::future::join_all(slack),
            futures_util::future::join_all(matrix),
            futures_util::future::join_all(webhooks),
        );
        sent.extend(ntfy);
        sent.extend(email);
        sent.extend(slack);
        sent.extend(matrix);
        sent.extend(webhooks);
        sent
    }

    pub async fn poll(&self) {
        let config = self.inner.engine.snapshot();
        let now = unix_now();
        let mut reports: Vec<(String, Result<NodeReport, String>)> = Vec::new();
        if let Some(local) = &self.inner.local {
            reports.push((
                config.node_id.clone(),
                Ok(local.watch.report(
                    &config,
                    local.acme.as_deref(),
                    local.certs.as_deref(),
                    local.xdp_active,
                )),
            ));
        }
        for reply in self.inner.manager.reports().await {
            reports.push((reply.url, reply.result));
        }
        let statuses = self.inner.manager.statuses();
        self.observe(&config, &reports, &statuses, now);
        self.follow_cluster_incidents(config, now).await;
    }

    pub(crate) fn observe_blocked_share(&self, share: &BlockedShare) {
        let Some(out) = self
            .inner
            .book
            .lock()
            .ok()
            .and_then(|mut book| book.blocked_share_alert(share))
        else {
            return;
        };
        self.inner.channels.send(
            &self.inner.engine.snapshot().notifications,
            out.event,
            None,
            &*out.message,
        );
    }

    /// Switched off: turning it on again tells about a share that is still high.
    pub(crate) fn forget_blocked_share(&self) {
        if let Ok(mut book) = self.inner.book.lock() {
            book.blocked_share_alerted = false;
        }
    }

    async fn follow_cluster_incidents(&self, config: Arc<DitchConfig>, now: u64) {
        let Some(under_attack) = self
            .inner
            .under_attack
            .lock()
            .expect("under attack lock")
            .clone()
        else {
            return;
        };
        let open: Vec<OpenIncident> = self
            .incidents()
            .into_iter()
            .filter(|incident| incident.ended_at.is_none())
            .map(|incident| OpenIncident {
                domain: match incident.kind {
                    IncidentKind::L7 => incident.domain,
                    IncidentKind::L3 => None,
                },
                id: format!("cluster-{}", incident.id),
            })
            .collect();
        let changed = tokio::task::spawn_blocking(move || {
            let before = under_attack.entries(Scope::Shared);
            let observed = under_attack.observe(Scope::Shared, &config, &open, now, |settings| {
                settings.cluster_wide
            });
            under_attack.refresh(&config, now);
            observed.map(|()| under_attack.entries(Scope::Shared) != before)
        })
        .await;
        match changed {
            Ok(Ok(true)) => self.inner.manager.request_sync(),
            Ok(Ok(false)) => {}
            Ok(Err(err)) => {
                tracing::warn!(%err, "Cannot save cluster-wide Under Attack activations")
            }
            Err(err) => tracing::warn!(%err, "The cluster-wide Under Attack task failed"),
        }
    }

    fn observe(
        &self,
        config: &DitchConfig,
        reports: &[(String, Result<NodeReport, String>)],
        statuses: &[NodeStatus],
        now: u64,
    ) {
        let channels = &self.inner.channels;
        channels.retain(&config.notifications);
        channels.hooks.set_node(&config.node_id);
        let Ok(mut book) = self.inner.book.lock() else {
            return;
        };
        for (node, report) in reports {
            if let Ok(report) = report {
                book.counters
                    .insert(node.clone(), report.domain_counters.clone());
            }
        }
        let mut outgoing = book.track_incidents(config, reports, now, channels);
        outgoing.extend(book.node_alerts(config, reports, statuses, now));
        outgoing.extend(book.certificate_alerts(reports, now));
        outgoing.extend(book.feed_alerts(reports));
        outgoing.extend(book.defense_alerts(reports, now));
        outgoing.extend(book.ha_alerts(reports, now));
        let announced_before = book.under_attack.clone();
        outgoing.extend(book.under_attack_alerts(reports, now));
        let announced = (book.under_attack != announced_before)
            .then(|| serde_json::to_vec(&book.under_attack).ok())
            .flatten();
        let due = book.due_reports(now);
        drop(book);

        if let Some(bytes) = announced
            && let Some(target) = self.inner.announced.lock().ok().and_then(|a| a.clone())
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let mine = target
                .next
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            runtime.spawn_blocking(move || {
                let Ok(mut written) = target.version.lock() else {
                    return;
                };
                if *written >= mine {
                    return;
                }
                match crate::cluster::files::atomic_write(&target.path, &bytes) {
                    Ok(()) => *written = mine,
                    Err(err) => {
                        tracing::warn!(%err, "Cannot save the announced Under Attack switches");
                    }
                }
            });
        }

        let store = self
            .inner
            .reports
            .lock()
            .ok()
            .and_then(|store| store.clone());
        if let Some(store) = store
            && !due.is_empty()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let ticket = store.ticket();
            runtime.spawn_blocking(move || {
                for report in &due {
                    if let Err(err) = store.save_ticketed(ticket, report) {
                        tracing::warn!(%err, id = %report.id, "Cannot save an attack report");
                    }
                }
            });
        }

        for out in outgoing {
            channels.send(
                &config.notifications,
                out.event,
                out.domain.as_deref(),
                &*out.message,
            );
        }
    }
}
