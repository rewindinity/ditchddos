use super::Channels;
use super::detect::{
    Incident, IncidentKind, Rates, TOP_LISTED, TopLists, Totals, Trigger, layer_of,
};
use super::discord::{
    COLOR_ALERT, COLOR_INFO, COLOR_RESOLVED, COLOR_WARNING, Discord, MAX_FIELD_CHARS, Message,
    MessageSlot, escape_markdown,
};
use super::reports::{AttackReport, ReportStore, Timeline, merge_clients};
use super::topk::{Hitter, merge};
use super::{NodeReport, NodeWatch, unix_now};
use crate::cluster::{ClusterManager, NodeStatus};
use crate::config::{ConfigEngine, DitchConfig, NotificationEvent, NotificationsConfig};
use crate::i18n::Locale;
use crate::tls::{AcmeManager, CertRegistry};
use crate::under_attack::{OpenIncident, Scope, Source, UnderAttack};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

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
    pub current: Rates,
    pub peak: Rates,
    pub totals: Totals,
    pub top: TopLists,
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
                    () = notifier.poll() => {}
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

fn export_incident(view: &ClusterIncident, started: bool) {
    let mut fields = serde_json::Map::new();
    fields.insert("id".into(), serde_json::Value::from(view.id));
    fields.insert(
        "layer".into(),
        serde_json::Value::String(view.layer.clone()),
    );
    fields.insert("nodes".into(), serde_json::json!(view.nodes));
    fields.insert("threshold".into(), serde_json::Value::from(view.threshold));
    if let Ok(peak) = serde_json::to_value(view.peak) {
        fields.insert("peak".into(), peak);
    }
    if let Ok(totals) = serde_json::to_value(view.totals) {
        fields.insert("totals".into(), totals);
    }
    let what = view.domain.as_deref().unwrap_or("the node");
    crate::export::emit(
        crate::config::ExportEventKind::Incident,
        if started {
            crate::config::ExportSeverity::Warning
        } else {
            crate::config::ExportSeverity::Notice
        },
        view.domain.as_deref(),
        if started {
            format!("Attack on {what} started")
        } else {
            format!("Attack on {what} ended")
        },
        fields,
    );
}

fn thousands(value: u64) -> String {
    crate::i18n::grouped(value)
}

fn duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 => format!("{} min {} s", secs / 60, secs % 60),
        _ => format!("{} h {} min", secs / 3600, secs % 3600 / 60),
    }
}

fn hitters(list: &[Hitter]) -> String {
    let mut lines = String::new();
    for hitter in list.iter().take(TOP_LISTED) {
        let _ = writeln!(
            lines,
            "{} — {}",
            escape_markdown(&hitter.key, MAX_KEY_CHARS),
            thousands(hitter.count)
        );
    }
    lines.chars().take(MAX_FIELD_CHARS).collect()
}

fn nodes_line(nodes: &[String]) -> String {
    nodes
        .iter()
        .map(|node| escape_markdown(node, 80))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The detector names a layer in English; the panel and alerts show it in their language.
fn layer_name(l: &Locale, layer: &str) -> String {
    let known = match layer {
        "bans" => l.tr("bans"),
        "rate limiting" => l.tr("rate limiting"),
        "GeoIP rules" => l.tr("GeoIP rules"),
        "network lists" => l.tr("network lists"),
        "anti-bot" => l.tr("anti-bot"),
        "path rules" => l.tr("path rules"),
        "challenges" => l.tr("challenges"),
        "Under Attack" => l.tr("Under Attack"),
        "protocol checks" => l.tr("protocol checks"),
        "WAF rules" => l.tr("WAF rules"),
        "none: requests reached the backend" => l.tr("none: requests reached the backend"),
        "none: packets passed the filter" => l.tr("none: packets passed the filter"),
        other => other,
    };
    known.to_owned()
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
            current: Rates::default(),
            peak: Rates::default(),
            totals: Totals::default(),
            top: TopLists::default(),
        }
    }

    fn event(&self) -> NotificationEvent {
        match self.kind {
            IncidentKind::L7 => NotificationEvent::AttackL7,
            IncidentKind::L3 => NotificationEvent::AttackL3,
        }
    }

    fn subject(&self, l: &Locale) -> String {
        match (&self.kind, &self.domain) {
            (IncidentKind::L7, Some(domain)) => l.trf(
                "Attack on {domain}",
                &[("domain", &escape_markdown(domain, 200))],
            ),
            _ if self.trigger == Trigger::Passed => l.tr("L3 flood passing XDP").to_owned(),
            _ => l.tr("L3 flood dropped by XDP").to_owned(),
        }
    }

    /// The measure that went over its threshold, as it stands now, and that threshold.
    fn with_trigger(&self, message: Message, l: &Locale) -> Message {
        match self.trigger {
            Trigger::Stopped => {
                let stopped = self.current.blocked_rps + self.current.challenged_rps;
                let share = (stopped * 100).checked_div(self.current.rps).unwrap_or(0);
                message
                    .field(l.tr("Stopped share"), format!("{share}\u{202F}%"), true)
                    .field(
                        l.tr("Threshold"),
                        format!("{}\u{202F}%", self.stopped_pct),
                        true,
                    )
            }
            _ => message.field(l.tr("Threshold"), thousands(self.threshold), true),
        }
    }

    fn layer(&self, l: &Locale) -> String {
        escape_markdown(&layer_name(l, &self.layer), 100)
    }

    fn with_rates(&self, message: Message, rates: &Rates, peak: bool, l: &Locale) -> Message {
        match (self.kind, peak) {
            (IncidentKind::L7, false) => message
                .field(l.tr("requests/s"), thousands(rates.rps), true)
                .field(l.tr("blocked/s"), thousands(rates.blocked_rps), true)
                .field(l.tr("challenged/s"), thousands(rates.challenged_rps), true)
                .field(l.tr("bans/min"), thousands(rates.bans_per_min), true),
            (IncidentKind::L7, true) => message
                .field(l.tr("Peak requests/s"), thousands(rates.rps), true)
                .field(l.tr("Peak blocked/s"), thousands(rates.blocked_rps), true)
                .field(
                    l.tr("Peak challenged/s"),
                    thousands(rates.challenged_rps),
                    true,
                )
                .field(l.tr("Peak bans/min"), thousands(rates.bans_per_min), true),
            (IncidentKind::L3, false) if self.trigger == Trigger::Passed => message
                .field(l.tr("packets passed/s"), thousands(rates.passed_pps), true)
                .field(l.tr("packets dropped/s"), thousands(rates.pps), true),
            (IncidentKind::L3, false) => {
                message.field(l.tr("packets dropped/s"), thousands(rates.pps), true)
            }
            (IncidentKind::L3, true) if self.trigger == Trigger::Passed => message
                .field(
                    l.tr("Peak packets passed/s"),
                    thousands(rates.passed_pps),
                    true,
                )
                .field(l.tr("Peak packets dropped/s"), thousands(rates.pps), true),
            (IncidentKind::L3, true) => {
                message.field(l.tr("Peak packets dropped/s"), thousands(rates.pps), true)
            }
        }
    }

    fn start_message(&self, l: &Locale) -> Message {
        let message = Message {
            title: self.subject(l),
            description: l.trf(
                "Started <t:{at}:R>, caught by **{layer}**.",
                &[("at", &self.started_at), ("layer", &self.layer(l))],
            ),
            color: COLOR_ALERT,
            mention: true,
            ..Message::default()
        }
        .field(l.tr("Nodes"), nodes_line(&self.nodes), false);
        let message = self.with_rates(message, &self.current, false, l);
        self.with_trigger(message, l)
    }

    fn update_message(&self, now: u64, l: &Locale) -> Message {
        let message = Message {
            title: l.trf("{subject} (ongoing)", &[("subject", &self.subject(l))]),
            description: l.trf(
                "Started <t:{at}:R>, caught by **{layer}**. Updated <t:{now}:R>.",
                &[
                    ("at", &self.started_at),
                    ("layer", &self.layer(l)),
                    ("now", &now),
                ],
            ),
            color: COLOR_ALERT,
            ..Message::default()
        }
        .field(l.tr("Nodes"), nodes_line(&self.nodes), false);
        let message = self.with_rates(message, &self.current, false, l);
        self.with_rates(message, &self.peak, true, l)
    }

    fn ended_message(&self, l: &Locale) -> Message {
        let ended = self.ended_at.unwrap_or(self.started_at);
        let message = Message {
            title: l.trf("{subject} (ended)", &[("subject", &self.subject(l))]),
            description: l.trf(
                "Lasted {duration}, from <t:{start}:f> to <t:{end}:t>. See the summary below.",
                &[
                    ("duration", &duration(ended.saturating_sub(self.started_at))),
                    ("start", &self.started_at),
                    ("end", &ended),
                ],
            ),
            color: COLOR_RESOLVED,
            ..Message::default()
        };
        self.with_rates(message, &self.peak, true, l)
    }

    fn summary_message(&self, l: &Locale) -> Message {
        let ended = self.ended_at.unwrap_or(self.started_at);
        let message = Message {
            title: l.trf("Summary: {subject}", &[("subject", &self.subject(l))]),
            description: l.trf(
                "Lasted {duration} from <t:{start}:f>, caught by **{layer}**.",
                &[
                    ("duration", &duration(ended.saturating_sub(self.started_at))),
                    ("start", &self.started_at),
                    ("layer", &self.layer(l)),
                ],
            ),
            color: COLOR_RESOLVED,
            ..Message::default()
        }
        .field(l.tr("Nodes"), nodes_line(&self.nodes), false);
        let message = match self.kind {
            IncidentKind::L7 => message
                .field(l.tr("Peak requests/s"), thousands(self.peak.rps), true)
                .field(l.tr("Requests"), thousands(self.totals.requests), true)
                .field(l.tr("Blocked"), thousands(self.totals.blocked), true)
                .field(l.tr("Challenged"), thousands(self.totals.challenged), true)
                .field(l.tr("Bans issued"), thousands(self.totals.bans), true),
            IncidentKind::L3 => message
                .field(
                    l.tr("Peak packets dropped/s"),
                    thousands(self.peak.pps),
                    true,
                )
                .field(
                    l.tr("Packets dropped"),
                    thousands(self.totals.dropped_packets),
                    true,
                ),
        };
        message
            .field(l.tr("Top client IPs"), hitters(&self.top.ips), true)
            .field(l.tr("Top countries"), hitters(&self.top.countries), true)
            .field(l.tr("Top networks (AS)"), hitters(&self.top.asns), true)
            .field(l.tr("Top rules"), hitters(&self.top.rules), true)
            .field(l.tr("Top JA4 stacks"), hitters(&self.top.ja4), false)
            .field(l.tr("Top paths"), hitters(&self.top.paths), false)
            .field(l.tr("Top XDP presets"), hitters(&self.top.presets), true)
    }
}

impl Tracked {
    fn report(&self) -> AttackReport {
        let (resolution_secs, timeline) = self.timeline.render();
        AttackReport {
            id: self.report_id.clone(),
            incident: self.view.clone(),
            resolution_secs,
            timeline,
            clients: merge_clients(
                self.members
                    .values()
                    .map(|member| member.incident.clients.as_slice()),
            ),
            enriched: false,
            interrupted: false,
        }
    }

    fn refresh(&mut self, now: u64, stale_after: u64) -> bool {
        let active: Vec<&Member> = self
            .members
            .values()
            .filter(|member| {
                member.incident.ended_at.is_none()
                    && now.saturating_sub(member.seen_at) <= stale_after
            })
            .collect();
        let view = &mut self.view;
        view.current = active.iter().fold(Rates::default(), |sum, member| {
            sum.sum(member.incident.current)
        });
        view.peak = self
            .members
            .values()
            .fold(view.peak.max(view.current), |peak, member| {
                peak.max(member.incident.peak)
            });
        view.totals = self
            .members
            .values()
            .fold(Totals::default(), |sum, member| {
                sum.sum(member.incident.totals)
            });
        view.threshold = self
            .members
            .values()
            .map(|member| member.incident.threshold)
            .max()
            .unwrap_or_default();
        view.started_at = self
            .members
            .values()
            .map(|member| member.incident.started_at)
            .min()
            .unwrap_or(view.started_at);
        let nodes: BTreeSet<&str> = self.members.keys().map(|(node, _)| node.as_str()).collect();
        view.nodes = nodes.into_iter().map(str::to_owned).collect();

        let pick = |list: fn(&TopLists) -> &Vec<Hitter>| {
            let lists: Vec<&[Hitter]> = self
                .members
                .values()
                .map(|member| list(&member.incident.top).as_slice())
                .collect();
            merge(&lists, TOP_LISTED)
        };
        view.top = TopLists {
            ips: pick(|top| &top.ips),
            countries: pick(|top| &top.countries),
            asns: pick(|top| &top.asns),
            rules: pick(|top| &top.rules),
            ja4: pick(|top| &top.ja4),
            paths: pick(|top| &top.paths),
            presets: pick(|top| &top.presets),
        };
        view.layer = match (view.kind, view.top.rules.first(), view.top.presets.first()) {
            (IncidentKind::L3, _, Some(preset)) => format!("XDP: {}", preset.key),
            (IncidentKind::L7, Some(rule), _)
                if (view.totals.blocked + view.totals.challenged).saturating_mul(10)
                    >= view.totals.requests =>
            {
                layer_of(&rule.key).to_string()
            }
            _ => self
                .members
                .values()
                .max_by_key(|member| member.incident.totals.requests)
                .map_or_else(String::new, |member| member.incident.layer.clone()),
        };

        for (key, member) in &self.members {
            self.timeline.add(key, &member.incident.timeline);
        }
        if !active.is_empty() {
            return false;
        }
        let view = &mut self.view;
        view.current = Rates::default();
        view.ended_at = Some(
            self.members
                .values()
                .map(|member| member.incident.ended_at.unwrap_or(member.seen_at))
                .max()
                .unwrap_or(now),
        );
        true
    }
}

fn report_id(started_at: u64) -> String {
    let mut random = [0u8; 4];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
    format!("{started_at}-{:08x}", u32::from_be_bytes(random))
}

impl Book {
    /// The reports of attacks that ended, and of open ones not written for a while.
    fn due_reports(&mut self, now: u64) -> Vec<AttackReport> {
        let mut due = std::mem::take(&mut self.finished_reports);
        for tracked in &mut self.open {
            if now.saturating_sub(tracked.saved_at) >= REPORT_EVERY_SECS {
                tracked.saved_at = now;
                due.push(tracked.report());
            }
        }
        due
    }

    fn track_incidents(
        &mut self,
        config: &DitchConfig,
        reports: &[(String, Result<NodeReport, String>)],
        now: u64,
        channels: &Channels,
    ) -> Vec<Outgoing> {
        let detection = &config.notifications.attack_detection;
        let stale_after = u64::from(detection.end_after_secs).max(MIN_STALE_SECS);
        let mut started = Vec::new();

        for (node, report) in reports {
            let Ok(report) = report else {
                continue;
            };
            for incident in &report.incidents {
                let key = (node.clone(), incident.id.clone());
                if let Some(tracked) = self
                    .open
                    .iter_mut()
                    .find(|tracked| tracked.members.contains_key(&key))
                {
                    tracked.members.insert(
                        key,
                        Member {
                            incident: incident.clone(),
                            seen_at: now,
                        },
                    );
                    continue;
                }
                // One that began and ended unseen happened while this panel was down. One that
                // shows no requests yet is left until it does, so a node that has just restarted
                // cannot announce a flood of nothing.
                if incident.ended_at.is_some()
                    || (incident.kind == IncidentKind::L7 && incident.current.rps == 0)
                {
                    continue;
                }
                let member = Member {
                    incident: incident.clone(),
                    seen_at: now,
                };
                if let Some(tracked) = self.open.iter_mut().find(|tracked| {
                    tracked.view.kind == incident.kind && tracked.view.domain == incident.domain
                }) {
                    tracked.members.insert(key, member);
                    continue;
                }
                self.sequence += 1;
                started.push(self.open.len());
                self.open.push(Tracked {
                    view: ClusterIncident {
                        id: self.sequence,
                        kind: incident.kind,
                        domain: incident.domain.clone(),
                        nodes: Vec::new(),
                        layer: incident.layer.clone(),
                        started_at: incident.started_at,
                        ended_at: None,
                        threshold: incident.threshold,
                        trigger: incident.trigger,
                        stopped_pct: incident.stopped_pct,
                        current: Rates::default(),
                        peak: Rates::default(),
                        totals: Totals::default(),
                        top: TopLists::default(),
                    },
                    members: HashMap::from([(key, member)]),
                    messages: Vec::new(),
                    last_update: now,
                    report_id: report_id(incident.started_at),
                    timeline: Timeline::default(),
                    saved_at: 0,
                });
            }
        }

        let notifications = &config.notifications;
        let mut outgoing = Vec::new();
        let mut index = 0;
        while index < self.open.len() {
            let tracked = &mut self.open[index];
            let ended = tracked.refresh(now, stale_after);
            if started.contains(&index) {
                let event = tracked.view.event();
                let domain = tracked.view.domain.clone();
                for hook in notifications
                    .discord
                    .iter()
                    .filter(|hook| hook.wants(event, domain.as_deref()))
                {
                    let message = tracked
                        .view
                        .start_message(notifications.locale_of(hook.language.as_deref()));
                    if let Some(slot) = channels.discord.post(hook, &message) {
                        tracked.messages.push((hook.name.clone(), slot));
                    }
                }
                let view = &tracked.view;
                channels.send_unedited(notifications, event, domain.as_deref(), &|l| {
                    view.start_message(l)
                });
                export_incident(view, true);
            } else if ended {
                let view = &tracked.view;
                export_incident(view, false);
                edit_all(&channels.discord, notifications, &tracked.messages, &|l| {
                    view.ended_message(l)
                });
            } else if now.saturating_sub(tracked.last_update)
                >= u64::from(detection.update_every_secs)
            {
                tracked.last_update = now;
                let view = &tracked.view;
                edit_all(&channels.discord, notifications, &tracked.messages, &|l| {
                    view.update_message(now, l)
                });
            }

            if ended {
                let tracked = self.open.remove(index);
                self.finished_reports.push(tracked.report());
                started.retain(|other| *other != index);
                for other in &mut started {
                    if *other > index {
                        *other -= 1;
                    }
                }
                let view = tracked.view.clone();
                outgoing.push(Outgoing {
                    event: view.event(),
                    domain: view.domain.clone(),
                    message: Box::new(move |l| view.summary_message(l)),
                });
                self.history.push_back(tracked.view);
                while self.history.len() > HISTORY_KEPT {
                    self.history.pop_front();
                }
            } else {
                index += 1;
            }
        }
        outgoing
    }

    fn node_alerts(
        &mut self,
        config: &DitchConfig,
        reports: &[(String, Result<NodeReport, String>)],
        statuses: &[NodeStatus],
        now: u64,
    ) -> Vec<Outgoing> {
        let mut outgoing = Vec::new();

        self.nodes
            .retain(|node, _| reports.iter().any(|(reported, _)| reported == node));
        for (node, report) in reports {
            let health = self.nodes.entry(node.clone()).or_default();
            let name = escape_markdown(node, 200);
            match report {
                Err(error) => {
                    health.unreachable_polls += 1;
                    health.last_error.clone_from(error);
                    if health.unreachable_polls >= UNREACHABLE_POLLS && !health.down {
                        health.down = true;
                        let polls = u64::from(health.unreachable_polls);
                        let error = escape_markdown(error, 500);
                        outgoing.push(alert(
                            NotificationEvent::NodeDown,
                            None,
                            COLOR_ALERT,
                            true,
                            move |l| {
                                (
                                l.trf("Node unreachable: {node}", &[("node", &name)]),
                                l.trn(
                                    polls,
                                    "The panel has not reached this node for {n} poll: {error}",
                                    "The panel has not reached this node for {n} polls: {error}",
                                    &[("error", &error)],
                                ),
                            )
                            },
                        ));
                    }
                    continue;
                }
                Ok(report) => {
                    health.unreachable_polls = 0;
                    if std::mem::take(&mut health.down) {
                        let name = name.clone();
                        outgoing.push(alert(
                            NotificationEvent::NodeDown,
                            None,
                            COLOR_RESOLVED,
                            false,
                            move |l| {
                                (
                                    l.trf("Node reachable again: {node}", &[("node", &name)]),
                                    l.tr("The panel reaches this node again.").to_owned(),
                                )
                            },
                        ));
                    }

                    let unenforced = report.xdp_enforced == Some(false);
                    health.xdp_polls = if unenforced { health.xdp_polls + 1 } else { 0 };
                    if health.xdp_polls >= FAILING_POLLS && !health.xdp_alerted {
                        health.xdp_alerted = true;
                        let name = name.clone();
                        if report.xdp_uncovered.is_empty() {
                            outgoing.push(alert(NotificationEvent::XdpNotEnforced, None, COLOR_ALERT, true, move |l| {
                                (
                                    l.trf("XDP is not filtering on {node}", &[("node", &name)]),
                                    l.tr("No XDP program is attached, or it no longer reads the pinned maps. L7 rejects banned clients itself until it is attached again.").to_owned(),
                                )
                            }));
                        } else {
                            // XDP filters there, so this is no outage and mentions nobody.
                            let interfaces = report.xdp_uncovered.join(", ");
                            outgoing.push(alert(NotificationEvent::XdpNotEnforced, None, COLOR_WARNING, false, move |l| {
                                (
                                    l.trf("XDP does not cover every interface on {node}", &[("node", &name)]),
                                    l.trf("XDP filters, but {interfaces} has an address and no XDP program, so L7 also checks bans for traffic arriving there. Attach XDP to it, or list it under Internal interfaces on the XDP filtering page if no outside traffic arrives on it.", &[("interfaces", &interfaces)]),
                                )
                            }));
                        }
                    } else if report.xdp_enforced == Some(true)
                        && std::mem::take(&mut health.xdp_alerted)
                    {
                        let name = name.clone();
                        outgoing.push(alert(
                            NotificationEvent::XdpNotEnforced,
                            None,
                            COLOR_RESOLVED,
                            false,
                            move |l| {
                                (
                                    l.trf("XDP filters again on {node}", &[("node", &name)]),
                                    l.tr("The XDP program drops banned addresses again.")
                                        .to_owned(),
                                )
                            },
                        ));
                    }

                    health.telemetry_polls = if report.telemetry_failing {
                        health.telemetry_polls + 1
                    } else {
                        0
                    };
                    if health.telemetry_polls >= FAILING_POLLS && !health.telemetry_alerted {
                        health.telemetry_alerted = true;
                        let name = name.clone();
                        outgoing.push(alert(
                            NotificationEvent::TelemetryDown,
                            None,
                            COLOR_WARNING,
                            true,
                            move |l| {
                                (
                                    l.trf(
                                        "Telemetry database unreachable from {node}",
                                        &[("node", &name)],
                                    ),
                                    l.tr(
                                        "Statistics are not being written; traffic is unaffected.",
                                    )
                                    .to_owned(),
                                )
                            },
                        ));
                    } else if !report.telemetry_failing
                        && std::mem::take(&mut health.telemetry_alerted)
                    {
                        let name = name.clone();
                        outgoing.push(alert(
                            NotificationEvent::TelemetryDown,
                            None,
                            COLOR_RESOLVED,
                            false,
                            move |l| {
                                (
                                    l.trf(
                                        "Telemetry database reachable again from {node}",
                                        &[("node", &name)],
                                    ),
                                    l.tr("Statistics are being written again.").to_owned(),
                                )
                            },
                        ));
                    }
                }
            }
        }

        let grace = config.cluster.sync_interval_secs.max(1).saturating_mul(3) + 30;
        for status in statuses {
            let Some(health) = self.nodes.get_mut(&status.url) else {
                continue;
            };
            let name = escape_markdown(&status.url, 200);
            if status.in_sync {
                health.out_of_sync_since = None;
                if std::mem::take(&mut health.out_of_sync) {
                    outgoing.push(alert(
                        NotificationEvent::NodeDown,
                        None,
                        COLOR_RESOLVED,
                        false,
                        move |l| {
                            (
                                l.trf("Node in sync again: {node}", &[("node", &name)]),
                                l.tr("The node runs the panel's configuration again.")
                                    .to_owned(),
                            )
                        },
                    ));
                }
                continue;
            }
            let since = *health
                .out_of_sync_since
                .get_or_insert(status.last_success_unix_secs.unwrap_or(now));
            if !health.out_of_sync && !health.down && now.saturating_sub(since) >= grace {
                health.out_of_sync = true;
                let reason = status
                    .error
                    .clone()
                    .unwrap_or_else(|| status.warnings.join("; "));
                let lasted = duration(now.saturating_sub(since));
                let reason = escape_markdown(&reason, 500);
                outgoing.push(alert(NotificationEvent::NodeDown, None, COLOR_WARNING, true, move |l| {
                    (
                        l.trf("Node out of sync: {node}", &[("node", &name)]),
                        l.trf(
                            "The node has not taken the panel's configuration for {duration}: {reason}",
                            &[("duration", &lasted), ("reason", &reason)],
                        ),
                    )
                }));
            }
        }
        outgoing
    }

    /// Edges only: a feed that keeps failing, or keeps the same result held, is announced once.
    fn feed_alerts(&mut self, reports: &[(String, Result<NodeReport, String>)]) -> Vec<Outgoing> {
        let mut outgoing = Vec::new();
        let mut listed = std::collections::HashSet::new();
        for (node, report) in reports {
            let Ok(report) = report else {
                continue;
            };
            let place = escape_markdown(node, 200);
            for feed in &report.feeds {
                listed.insert((node.clone(), feed.name.clone()));
                let seen = self
                    .feeds
                    .entry((node.clone(), feed.name.clone()))
                    .or_default();
                let name = escape_markdown(&feed.name, 100);
                if feed.failing && !seen.failing {
                    let failures = u64::from(feed.consecutive_failures);
                    let error = feed
                        .last_error
                        .as_deref()
                        .map(|error| escape_markdown(error, 500));
                    let (name, place) = (name.clone(), place.clone());
                    outgoing.push(Outgoing {
                        event: NotificationEvent::FeedUpdateFailed,
                        domain: None,
                        message: Box::new(move |l| {
                            let why = if failures >= 3 {
                                l.trn(
                                    failures,
                                    "failed {n} time in a row",
                                    "failed {n} times in a row",
                                    &[],
                                )
                            } else {
                                l.tr("has not updated for three of its intervals")
                                    .to_owned()
                            };
                            let message = Message {
                                title: l.trf("Feed not updating: {name}", &[("name", &name)]),
                                description: l.trf(
                                    "**{name}** on {place} {why}. The last good list stays in use.",
                                    &[("name", &name), ("place", &place), ("why", &why)],
                                ),
                                color: COLOR_ALERT,
                                mention: true,
                                ..Message::default()
                            };
                            match &error {
                                Some(error) => {
                                    message.field(l.tr("Last error"), error.clone(), false)
                                }
                                None => message,
                            }
                        }),
                    });
                } else if !feed.failing && seen.failing {
                    let (name, place) = (name.clone(), place.clone());
                    outgoing.push(alert(
                        NotificationEvent::FeedUpdateFailed,
                        None,
                        COLOR_RESOLVED,
                        false,
                        move |l| {
                            (
                                l.trf("Feed updating again: {name}", &[("name", &name)]),
                                l.trf(
                                    "**{name}** on {place} updated successfully.",
                                    &[("name", &name), ("place", &place)],
                                ),
                            )
                        },
                    ));
                }
                seen.failing = feed.failing;

                let held_at = feed.held.as_ref().map(|held| held.at);
                if let Some(held) = &feed.held
                    && held_at != seen.held_at
                {
                    let (name, place) = (name.clone(), place.clone());
                    let (entries, previous) =
                        (thousands(held.entries), thousands(held.previous_entries));
                    outgoing.push(alert(NotificationEvent::FeedHeld, None, COLOR_WARNING, false, move |l| {
                        (
                            l.trf("Feed update held: {name}", &[("name", &name)]),
                            l.trf(
                                "A download of **{name}** on {place} lists {entries} entries against {previous} before, so the previous list stays. Review it, then use Apply anyway in the panel if the source really shrank.",
                                &[("name", &name), ("place", &place), ("entries", &entries), ("previous", &previous)],
                            ),
                        )
                    }));
                }
                seen.held_at = held_at;
            }
        }
        self.feeds.retain(|(node, name), _| {
            listed.contains(&(node.clone(), name.clone()))
                || !reports
                    .iter()
                    .any(|(reported, report)| reported == node && report.is_ok())
        });
        outgoing
    }

    /// Once per domain for the whole cluster: on when the first node reports it, off when the last
    /// one stops. A node that did not answer keeps its last word.
    fn under_attack_alerts(
        &mut self,
        reports: &[(String, Result<NodeReport, String>)],
        now: u64,
    ) -> Vec<Outgoing> {
        let answered: BTreeSet<&String> = reports
            .iter()
            .filter(|(_, report)| report.is_ok())
            .map(|(node, _)| node)
            .collect();
        let mut now_active: BTreeMap<String, AttackSeen> = BTreeMap::new();
        for (domain, seen) in &self.under_attack {
            for node in seen.nodes.iter().filter(|node| !answered.contains(node)) {
                now_active
                    .entry(domain.clone())
                    .or_insert_with(|| AttackSeen {
                        nodes: BTreeSet::new(),
                        source: seen.source,
                        incident: seen.incident.clone(),
                    })
                    .nodes
                    .insert(node.clone());
            }
        }
        for (node, report) in reports {
            let Ok(report) = report else {
                continue;
            };
            for active in &report.under_attack {
                now_active
                    .entry(active.domain.clone())
                    .or_insert_with(|| AttackSeen {
                        nodes: BTreeSet::new(),
                        source: active.source,
                        incident: active.incident.clone(),
                    })
                    .nodes
                    .insert(node.clone());
            }
        }

        let mut outgoing = Vec::new();
        let mut record = |domain: &str, on, seen: &AttackSeen| {
            if self.under_attack_history.len() >= HISTORY_KEPT {
                self.under_attack_history.pop_front();
            }
            let event = UnderAttackEvent {
                domain: domain.to_owned(),
                on,
                at: now,
                source: seen.source,
                incident: seen.incident.clone(),
                nodes: seen.nodes.iter().cloned().collect(),
            };
            let mut fields = serde_json::Map::new();
            if let Ok(serde_json::Value::Object(map)) = serde_json::to_value(&event) {
                fields = map;
            }
            crate::export::emit(
                crate::config::ExportEventKind::UnderAttack,
                if on {
                    crate::config::ExportSeverity::Warning
                } else {
                    crate::config::ExportSeverity::Notice
                },
                Some(domain),
                format!(
                    "Under Attack mode {} on {domain}",
                    if on { "on" } else { "off" }
                ),
                fields,
            );
            self.under_attack_history.push_back(event);
        };
        for (domain, seen) in &now_active {
            if self.under_attack.contains_key(domain) {
                continue;
            }
            record(domain, true, seen);
            let name = escape_markdown(domain, 200);
            let source = seen.source;
            let incident = seen
                .incident
                .as_deref()
                .map(|incident| escape_markdown(incident, 80));
            let nodes = nodes_line(&seen.nodes.iter().cloned().collect::<Vec<_>>());
            outgoing.push(alert(
                NotificationEvent::UnderAttackOn,
                Some(domain.clone()),
                COLOR_WARNING,
                false,
                move |l| {
                    let trigger = match (source, &incident) {
                        (Source::Manual, _) => l.tr("switched on by hand").to_owned(),
                        (Source::Auto, Some(incident)) => {
                            l.trf("switched on by incident {incident}", &[("incident", incident)])
                        }
                        (Source::Auto, None) => l.tr("switched on automatically").to_owned(),
                    };
                    (
                        l.trf("Under Attack mode on: {domain}", &[("domain", &name)]),
                        l.trf(
                            "**{domain}** challenges every visitor without a clearance, {trigger}, on {nodes}.",
                            &[("domain", &name), ("trigger", &trigger), ("nodes", &nodes)],
                        ),
                    )
                },
            ));
        }
        for (domain, seen) in &self.under_attack {
            if !now_active.contains_key(domain) {
                record(domain, false, seen);
                let name = escape_markdown(domain, 200);
                outgoing.push(alert(
                    NotificationEvent::UnderAttackOff,
                    Some(domain.clone()),
                    COLOR_RESOLVED,
                    false,
                    move |l| {
                        (
                            l.trf("Under Attack mode off: {domain}", &[("domain", &name)]),
                            l.trf(
                                "**{domain}** is back to its usual protection on every node.",
                                &[("domain", &name)],
                            ),
                        )
                    },
                ));
            }
        }
        self.under_attack = now_active;
        outgoing
    }

    fn certificate_alerts(
        &mut self,
        reports: &[(String, Result<NodeReport, String>)],
        now: u64,
    ) -> Vec<Outgoing> {
        let mut failed: BTreeMap<String, (Vec<String>, String)> = BTreeMap::new();
        let mut expiring: BTreeMap<String, (Vec<String>, i64)> = BTreeMap::new();
        let now_signed = i64::try_from(now).unwrap_or(i64::MAX);

        for (node, report) in reports {
            let Ok(report) = report else {
                continue;
            };
            for status in &report.certificates {
                let key = (node.clone(), status.domain.clone());
                if let (Some(error), Some(attempt)) = (&status.last_error, status.last_attempt)
                    && self.renewal_failures.get(&key) != Some(&attempt)
                {
                    self.renewal_failures.insert(key.clone(), attempt);
                    let entry = failed
                        .entry(status.domain.clone())
                        .or_insert_with(|| (Vec::new(), error.clone()));
                    entry.0.push(node.clone());
                }
                if status.last_error.is_none() {
                    self.renewal_failures.remove(&key);
                }
            }

            let held = report
                .certificates
                .iter()
                .map(|status| (&status.domain, status.expires_at))
                .chain(
                    report
                        .custom_certificates
                        .iter()
                        .map(|custom| (&custom.domain, Some(custom.expires_at))),
                );
            for (domain, expires_at) in held {
                let key = (node.clone(), domain.clone());
                let Some(expires_at) =
                    expires_at.filter(|at| at - now_signed < EXPIRY_WARNING_SECS)
                else {
                    self.expiry_warnings.remove(&key);
                    continue;
                };
                let due = self
                    .expiry_warnings
                    .get(&key)
                    .is_none_or(|at| now.saturating_sub(*at) >= EXPIRY_REPEAT_SECS);
                if due {
                    self.expiry_warnings.insert(key, now);
                    let entry = expiring
                        .entry(domain.clone())
                        .or_insert_with(|| (Vec::new(), expires_at));
                    entry.0.push(node.clone());
                    entry.1 = entry.1.min(expires_at);
                }
            }
        }

        let mut outgoing = Vec::new();
        for (domain, (nodes, error)) in failed {
            let name = escape_markdown(&domain, 200);
            let error = escape_markdown(&error, 1000);
            let nodes = nodes_line(&nodes);
            outgoing.push(Outgoing {
                event: NotificationEvent::CertRenewalFailed,
                domain: Some(domain),
                message: Box::new(move |l| {
                    Message {
                        title: l.trf(
                            "Certificate renewal failed for {domain}",
                            &[("domain", &name)],
                        ),
                        description: error.clone(),
                        color: COLOR_WARNING,
                        mention: true,
                        ..Message::default()
                    }
                    .field(l.tr("Nodes"), nodes.clone(), false)
                }),
            });
        }
        for (domain, (nodes, expires_at)) in expiring {
            let name = escape_markdown(&domain, 200);
            let expired = expires_at <= now_signed;
            let nodes = nodes_line(&nodes);
            outgoing.push(Outgoing {
                event: NotificationEvent::CertExpiring,
                domain: Some(domain),
                message: Box::new(move |l| {
                    let title = if expired {
                        l.trf("Certificate expired for {domain}", &[("domain", &name)])
                    } else {
                        l.trf(
                            "Certificate expires soon for {domain}",
                            &[("domain", &name)],
                        )
                    };
                    Message {
                        title,
                        description: l.trf("Expires <t:{at}:R>.", &[("at", &expires_at)]),
                        color: COLOR_ALERT,
                        mention: true,
                        ..Message::default()
                    }
                    .field(l.tr("Nodes"), nodes.clone(), false)
                }),
            });
        }
        outgoing
    }
}

fn edit_all(
    discord: &Discord,
    notifications: &NotificationsConfig,
    messages: &[(String, MessageSlot)],
    message: &dyn Fn(&Locale) -> Message,
) {
    for (name, slot) in messages {
        if let Some(hook) = notifications.discord.iter().find(|hook| hook.name == *name) {
            discord.edit(
                hook,
                slot,
                &message(notifications.locale_of(hook.language.as_deref())),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NotificationsConfig;
    use crate::layout::DirectoryLayout;
    use crate::tls::RenewalStatus;
    use tempfile::TempDir;

    fn notifier(tmp: &TempDir) -> Notifier {
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("dirs");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        Notifier::new(
            engine.clone(),
            ClusterManager::new(engine, layout),
            None,
            Channels::default(),
        )
    }

    fn incident(id: &str, domain: &str, rps: u64, ended_at: Option<u64>) -> Incident {
        Incident {
            id: id.to_string(),
            kind: IncidentKind::L7,
            domain: Some(domain.to_string()),
            layer: "rate limiting".to_string(),
            started_at: 1000,
            ended_at,
            updated_at: 1000,
            threshold: 200,
            trigger: Trigger::Requests,
            stopped_pct: 0,
            current: Rates {
                rps,
                blocked_rps: rps / 2,
                ..Rates::default()
            },
            peak: Rates {
                rps,
                ..Rates::default()
            },
            totals: Totals {
                requests: rps * 10,
                blocked: rps * 5,
                ..Totals::default()
            },
            top: TopLists {
                ips: vec![Hitter {
                    key: format!("203.0.113.{}", rps % 200),
                    count: rps,
                }],
                rules: vec![Hitter {
                    key: "rate-limit:hard".to_string(),
                    count: rps,
                }],
                ..TopLists::default()
            },
            timeline: (995..1000)
                .map(|at| crate::notify::Second {
                    at,
                    blocked: rps,
                    ..crate::notify::Second::default()
                })
                .collect(),
            clients: vec![crate::notify::ClientTally {
                ip: "203.0.113.9".to_string(),
                requests: rps,
                blocked: rps,
                state: Some(crate::notify::Mitigation::Blocked),
                ..crate::notify::ClientTally::default()
            }],
        }
    }

    #[tokio::test]
    async fn a_report_adds_up_every_node_and_is_written_when_the_attack_ends() {
        let tmp = TempDir::new().expect("tempdir");
        let store = ReportStore::load(tmp.path().join("reports"));
        let notifier = notifier(&tmp).with_reports(store.clone());
        let config = config();
        notifier.observe(
            &config,
            &[
                report("edge-1", vec![incident("1", "a.example", 300, None)]),
                report("edge-2", vec![incident("7", "a.example", 500, None)]),
            ],
            &[],
            1010,
        );
        let id = store.list().first().map(|summary| summary.id.clone());
        let open_id = notifier.inner.book.lock().expect("book").open[0]
            .report_id
            .clone();
        let live = notifier.live_report(&open_id).expect("live report");
        assert_eq!(live.timeline.len(), 5);
        assert_eq!(live.timeline[0].blocked, 800);
        assert_eq!(live.clients.len(), 1);
        assert_eq!(live.clients[0].requests, 800);

        notifier.observe(
            &config,
            &[
                report("edge-1", vec![incident("1", "a.example", 300, Some(1100))]),
                report("edge-2", vec![incident("7", "a.example", 500, Some(1120))]),
            ],
            &[],
            1125,
        );
        for _ in 0..100 {
            if store
                .list()
                .iter()
                .any(|summary| summary.ended_at.is_some())
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let summary = store.list().into_iter().next().expect("written");
        assert!(id.is_none() || id.as_deref() == Some(summary.id.as_str()));
        let saved = store.get(&summary.id).expect("saved");
        assert_eq!(saved.incident.ended_at, Some(1120));
        assert_eq!(
            saved
                .timeline
                .iter()
                .map(|second| second.blocked)
                .sum::<u64>(),
            4000
        );
    }

    fn report(node: &str, incidents: Vec<Incident>) -> (String, Result<NodeReport, String>) {
        (
            node.to_string(),
            Ok(NodeReport {
                node_id: node.to_string(),
                incidents,
                xdp_active: false,
                xdp_enforced: None,
                xdp_uncovered: Vec::new(),
                telemetry_failing: false,
                certificates: Vec::new(),
                custom_certificates: Vec::new(),
                feeds: Vec::new(),
                under_attack: Vec::new(),
                domain_counters: Vec::new(),
            }),
        )
    }

    fn config() -> DitchConfig {
        DitchConfig {
            notifications: NotificationsConfig::default(),
            ..DitchConfig::default()
        }
    }

    #[tokio::test]
    async fn an_attack_seen_by_two_nodes_is_one_incident() {
        let tmp = TempDir::new().expect("tempdir");
        let notifier = notifier(&tmp);
        let config = config();

        notifier.observe(
            &config,
            &[
                report("edge-1", vec![incident("1", "a.example", 300, None)]),
                report("edge-2", vec![incident("7", "a.example", 500, None)]),
            ],
            &[],
            1010,
        );

        let incidents = notifier.incidents();
        assert_eq!(incidents.len(), 1);
        let merged = &incidents[0];
        assert_eq!(merged.nodes, ["edge-1", "edge-2"]);
        assert_eq!(merged.current.rps, 800);
        assert_eq!(merged.peak.rps, 800);
        assert_eq!(merged.totals.requests, 8000);
        assert_eq!(merged.layer, "rate limiting");
        assert_eq!(merged.top.rules[0].count, 800);

        notifier.observe(
            &config,
            &[
                report("edge-1", vec![incident("1", "a.example", 300, Some(1100))]),
                report("edge-2", vec![incident("7", "a.example", 500, None)]),
            ],
            &[],
            1105,
        );
        assert_eq!(notifier.incidents()[0].ended_at, None);

        notifier.observe(
            &config,
            &[
                report("edge-1", vec![incident("1", "a.example", 300, Some(1100))]),
                report("edge-2", vec![incident("7", "a.example", 500, Some(1120))]),
            ],
            &[],
            1125,
        );
        let ended = notifier.incidents();
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].ended_at, Some(1120));
        assert_eq!(ended[0].current, Rates::default());
    }

    #[tokio::test]
    async fn a_node_that_stops_reporting_cannot_hold_an_incident_open() {
        let tmp = TempDir::new().expect("tempdir");
        let notifier = notifier(&tmp);
        let mut config = config();
        config.notifications.attack_detection.end_after_secs = 30;

        notifier.observe(
            &config,
            &[report(
                "edge-1",
                vec![incident("1", "a.example", 300, None)],
            )],
            &[],
            1000,
        );
        let unreachable = [("edge-1".to_string(), Err("timed out".to_string()))];
        notifier.observe(&config, &unreachable, &[], 1050);
        assert_eq!(notifier.incidents()[0].ended_at, None);
        notifier.observe(&config, &unreachable, &[], 1061);

        assert_eq!(notifier.incidents()[0].ended_at, Some(1000));
    }

    #[tokio::test]
    async fn incidents_that_ended_before_the_panel_saw_them_are_not_announced() {
        let tmp = TempDir::new().expect("tempdir");
        let notifier = notifier(&tmp);

        notifier.observe(
            &config(),
            &[report(
                "edge-1",
                vec![incident("1", "a.example", 300, Some(990))],
            )],
            &[],
            1000,
        );

        assert!(notifier.incidents().is_empty());
    }

    #[tokio::test]
    async fn node_alerts_fire_once_per_outage_and_once_on_recovery() {
        let tmp = TempDir::new().expect("tempdir");
        let notifier = notifier(&tmp);
        let config = config();
        let mut book = Book::default();
        let down = [("https://edge".to_string(), Err("refused".to_string()))];

        let fired: Vec<usize> = (0..5)
            .map(|poll| book.node_alerts(&config, &down, &[], 1000 + poll).len())
            .collect();
        assert_eq!(fired, [0, 0, 1, 0, 0]);

        let up = [report("https://edge", Vec::new())];
        assert_eq!(book.node_alerts(&config, &up, &[], 1010).len(), 1);
        assert!(book.node_alerts(&config, &up, &[], 1015).is_empty());
        drop(notifier);
    }

    #[tokio::test]
    async fn a_switch_announced_before_a_restart_is_not_announced_again() {
        use crate::notify::UnderAttackReport;
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("under-attack-announced.json");
        let seen = AttackSeen {
            nodes: BTreeSet::from(["a".to_string()]),
            source: Source::Auto,
            incident: Some("1-1".to_string()),
        };
        std::fs::write(
            &path,
            serde_json::to_vec(&BTreeMap::from([("shop.example".to_string(), seen)]))
                .expect("json"),
        )
        .expect("write");

        let notifier = notifier(&tmp).with_announced_file(path);
        let mut reported = report("a", Vec::new());
        if let Ok(report) = &mut reported.1 {
            report.under_attack = vec![UnderAttackReport {
                domain: "shop.example".to_string(),
                source: Source::Auto,
                since: 1,
                incident: Some("1-1".to_string()),
            }];
        }
        let mut book = notifier.inner.book.lock().expect("book");
        assert!(book.under_attack_alerts(&[reported], 10).is_empty());
        let off = book.under_attack_alerts(&[report("a", Vec::new())], 20);
        assert_eq!(off.len(), 1);
        assert_eq!(off[0].event, NotificationEvent::UnderAttackOff);
    }

    #[test]
    fn an_incident_first_seen_without_requests_is_not_announced_yet() {
        let config = config();
        let mut book = Book::default();
        let quiet = report("edge-1", vec![incident("1", "a.example", 0, None)]);
        let channels = Channels::default();
        book.track_incidents(&config, std::slice::from_ref(&quiet), 1000, &channels);
        assert!(book.open.is_empty());
        let busy = report("edge-1", vec![incident("1", "a.example", 300, None)]);
        book.track_incidents(&config, &[busy], 1005, &channels);
        assert_eq!(book.open.len(), 1);
    }

    #[test]
    fn under_attack_is_announced_once_for_the_cluster() {
        use crate::notify::UnderAttackReport;
        let mut book = Book::default();
        let attacked = |node: &str, domains: &[&str]| {
            let mut reported = report(node, Vec::new());
            if let Ok(report) = &mut reported.1 {
                report.under_attack = domains
                    .iter()
                    .map(|domain| UnderAttackReport {
                        domain: (*domain).to_string(),
                        source: Source::Auto,
                        since: 1,
                        incident: Some("1-1".to_string()),
                    })
                    .collect();
            }
            reported
        };
        let events = |outgoing: Vec<Outgoing>| -> Vec<(NotificationEvent, Option<String>)> {
            outgoing
                .into_iter()
                .map(|out| (out.event, out.domain))
                .collect()
        };
        let on = (
            NotificationEvent::UnderAttackOn,
            Some("shop.example".to_string()),
        );
        let off = (
            NotificationEvent::UnderAttackOff,
            Some("shop.example".to_string()),
        );

        let both = [
            attacked("a", &["shop.example"]),
            attacked("b", &["shop.example"]),
        ];
        assert_eq!(events(book.under_attack_alerts(&both, 10)), [on]);
        assert!(book.under_attack_alerts(&both, 15).is_empty());

        let one = [attacked("a", &[]), attacked("b", &["shop.example"])];
        assert!(book.under_attack_alerts(&one, 20).is_empty());
        let silent = [
            attacked("a", &[]),
            ("b".to_string(), Err("down".to_string())),
        ];
        assert!(
            book.under_attack_alerts(&silent, 25).is_empty(),
            "an unreachable node keeps its last word"
        );
        let none = [attacked("a", &[]), attacked("b", &[])];
        assert_eq!(events(book.under_attack_alerts(&none, 30)), [off]);

        let history: Vec<(bool, u64)> = book
            .under_attack_history
            .iter()
            .map(|event| (event.on, event.at))
            .collect();
        assert_eq!(history, [(true, 10), (false, 30)]);
    }

    #[test]
    fn xdp_and_telemetry_alerts_need_two_failing_polls() {
        let mut book = Book::default();
        let config = config();
        let mut failing = report("edge-1", Vec::new());
        if let Ok(report) = &mut failing.1 {
            report.xdp_active = true;
            report.xdp_enforced = Some(false);
            report.telemetry_failing = true;
        }

        assert!(
            book.node_alerts(&config, &[failing.clone()], &[], 1)
                .is_empty()
        );
        let fired = book.node_alerts(&config, &[failing.clone()], &[], 2);
        let events: Vec<_> = fired.iter().map(|out| out.event).collect();
        assert_eq!(
            events,
            [
                NotificationEvent::XdpNotEnforced,
                NotificationEvent::TelemetryDown
            ]
        );
        assert!(book.node_alerts(&config, &[failing], &[], 3).is_empty());
    }

    #[test]
    fn xdp_missing_one_interface_warns_without_calling_it_an_outage() {
        let mut book = Book::default();
        let config = config();
        let mut partial = report("edge-1", Vec::new());
        if let Ok(report) = &mut partial.1 {
            report.xdp_active = true;
            report.xdp_enforced = Some(false);
            report.xdp_uncovered = vec!["wg0".to_string()];
        }

        assert!(
            book.node_alerts(&config, &[partial.clone()], &[], 1)
                .is_empty()
        );
        let fired = book.node_alerts(&config, &[partial], &[], 2);
        assert_eq!(fired.len(), 1);
        let message = (fired[0].message)(crate::i18n::source());
        assert_eq!(
            message.title,
            "XDP does not cover every interface on edge\\-1"
        );
        assert!(
            message.description.contains("wg0"),
            "{}",
            message.description
        );
        assert_eq!(message.color, COLOR_WARNING);
        assert!(!message.mention);
    }

    #[test]
    fn a_long_out_of_sync_worker_is_reported() {
        let mut book = Book::default();
        let config = config();
        let reports = [report("https://edge", Vec::new())];
        let status = NodeStatus {
            url: "https://edge".to_string(),
            node_id: Some("edge".to_string()),
            in_sync: false,
            xdp_active: Some(false),
            last_attempt_unix_secs: 1000,
            last_success_unix_secs: Some(1000),
            error: Some("config: refused".to_string()),
            warnings: Vec::new(),
            scopes: Vec::new(),
        };

        assert!(
            book.node_alerts(&config, &reports, std::slice::from_ref(&status), 1100)
                .is_empty()
        );
        let fired = book.node_alerts(&config, &reports, std::slice::from_ref(&status), 1300);
        assert_eq!(fired.len(), 1);
        assert!(
            (fired[0].message)(crate::i18n::source())
                .title
                .contains("out of sync")
        );

        let synced = NodeStatus {
            in_sync: true,
            ..status
        };
        assert_eq!(
            book.node_alerts(&config, &reports, &[synced], 1305).len(),
            1
        );
    }

    #[test]
    fn feed_alerts_fire_on_edges_only() {
        use crate::feeds::{FeedHealth, HeldResult};
        let mut book = Book::default();
        let with = |failing: bool, held: Option<u64>| {
            let mut entry = report("panel", Vec::new());
            if let Ok(report) = &mut entry.1 {
                report.feeds = vec![FeedHealth {
                    name: "hetrixtools".into(),
                    failing,
                    consecutive_failures: if failing { 3 } else { 0 },
                    last_error: failing.then(|| "the server answered 503".into()),
                    last_success: None,
                    held: held.map(|at| HeldResult {
                        at,
                        entries: 20,
                        previous_entries: 103,
                        ..HeldResult::default()
                    }),
                }];
            }
            entry
        };
        let events = |out: Vec<Outgoing>| -> Vec<(NotificationEvent, String)> {
            out.into_iter()
                .map(|out| (out.event, (out.message)(crate::i18n::source()).title))
                .collect()
        };

        assert!(book.feed_alerts(&[with(false, None)]).is_empty());
        let failed = events(book.feed_alerts(&[with(true, None)]));
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].0, NotificationEvent::FeedUpdateFailed);
        assert!(failed[0].1.contains("not updating"));
        assert!(book.feed_alerts(&[with(true, None)]).is_empty());
        let unreachable = ("panel".to_string(), Err("down".to_string()));
        assert!(book.feed_alerts(&[unreachable]).is_empty());
        let back = events(book.feed_alerts(&[with(false, None)]));
        assert!(back[0].1.contains("again"));

        let held = events(book.feed_alerts(&[with(false, Some(100))]));
        assert_eq!(
            held,
            [(
                NotificationEvent::FeedHeld,
                "Feed update held: hetrixtools".to_string()
            )]
        );
        assert!(book.feed_alerts(&[with(false, Some(100))]).is_empty());
        assert_eq!(book.feed_alerts(&[with(false, Some(200))]).len(), 1);
    }

    #[test]
    fn certificate_alerts_group_nodes_and_do_not_repeat() {
        let mut book = Book::default();
        let status = |expires_at, error: Option<&str>| RenewalStatus {
            domain: "a.example".to_string(),
            auto_renew: true,
            renew_before_days: 7,
            expires_at: Some(expires_at),
            last_attempt: Some(900),
            last_error: error.map(str::to_owned),
            next_attempt: None,
            consecutive_failures: 1,
            suggested_window: None,
        };
        let with = |node: &str, cert| {
            let mut entry = report(node, Vec::new());
            if let Ok(report) = &mut entry.1 {
                report.certificates = vec![cert];
            }
            entry
        };
        let reports = [
            with("edge-1", status(1000 + 86_400, Some("rateLimited"))),
            with("edge-2", status(1000 + 86_400, Some("rateLimited"))),
        ];

        let fired = book.certificate_alerts(&reports, 1000);
        let events: Vec<_> = fired.iter().map(|out| out.event).collect();
        assert_eq!(
            events,
            [
                NotificationEvent::CertRenewalFailed,
                NotificationEvent::CertExpiring
            ]
        );
        assert_eq!(
            (fired[0].message)(crate::i18n::source()).fields[0].1,
            "edge\\-1, edge\\-2"
        );
        assert!(book.certificate_alerts(&reports, 1060).is_empty());

        let healthy = [with("edge-1", status(1000 + 60 * 86_400, None))];
        assert!(book.certificate_alerts(&healthy, 1100).is_empty());

        let mut custom = report("edge-1", Vec::new());
        if let Ok(report) = &mut custom.1 {
            report.custom_certificates = vec![super::super::CertificateExpiry {
                domain: "own.example".to_string(),
                expires_at: 900,
            }];
        }
        let fired = book.certificate_alerts(&[custom], 1100);
        assert_eq!(fired.len(), 1);
        assert!(
            (fired[0].message)(crate::i18n::source())
                .title
                .starts_with("Certificate expired for own")
        );
    }

    #[test]
    fn alerts_are_written_in_each_language() {
        let view = ClusterIncident::empty_for_tests(1000, Some(1600));
        let polish = crate::i18n::locale("pl");

        let summary = view.summary_message(polish);
        assert_eq!(summary.title, "Podsumowanie: Atak na a\\.example");
        assert!(
            summary
                .description
                .contains("wykryty przez: **limity żądań**")
        );
        assert_eq!(summary.fields[0].0, "Węzły");

        let english = view.summary_message(crate::i18n::source());
        assert_eq!(english.title, "Summary: Attack on a\\.example");
        assert!(english.description.contains("caught by **rate limiting**"));
    }

    #[test]
    fn a_start_notice_names_the_measure_that_crossed_its_threshold() {
        let english = crate::i18n::source();
        let field = |message: &Message, name: &str| {
            message
                .fields
                .iter()
                .find(|(field, _, _)| field == name)
                .map(|(_, value, _)| value.clone())
        };

        let mut passing = ClusterIncident::empty_for_tests(1000, None);
        passing.kind = IncidentKind::L3;
        passing.domain = None;
        passing.trigger = Trigger::Passed;
        passing.threshold = 12_000;
        passing.current = Rates {
            passed_pps: 90_000,
            ..Rates::default()
        };
        let message = passing.start_message(english);
        assert_eq!(message.title, "L3 flood passing XDP");
        assert_eq!(
            field(&message, "packets passed/s").as_deref(),
            Some("90\u{202F}000")
        );
        assert_eq!(
            field(&message, "Threshold").as_deref(),
            Some("12\u{202F}000")
        );

        let mut stopped = ClusterIncident::empty_for_tests(1000, None);
        stopped.trigger = Trigger::Stopped;
        stopped.stopped_pct = 50;
        stopped.current = Rates {
            rps: 41,
            challenged_rps: 40,
            ..Rates::default()
        };
        let message = stopped.start_message(english);
        assert_eq!(
            field(&message, "Stopped share").as_deref(),
            Some("97\u{202F}%")
        );
        assert_eq!(field(&message, "Threshold").as_deref(), Some("50\u{202F}%"));
    }

    #[test]
    fn summaries_list_the_heavy_hitters_escaped() {
        let mut view = ClusterIncident {
            id: 1,
            kind: IncidentKind::L7,
            domain: Some("a.example".to_string()),
            nodes: vec!["edge-1".to_string()],
            layer: "path rules".to_string(),
            started_at: 1000,
            ended_at: Some(1754),
            threshold: 200,
            trigger: Trigger::Requests,
            stopped_pct: 0,
            current: Rates::default(),
            peak: Rates {
                rps: 12_345,
                ..Rates::default()
            },
            totals: Totals::default(),
            top: TopLists::default(),
        };
        view.top.paths = vec![Hitter {
            key: "/@everyone/**x**".to_string(),
            count: 1_234_567,
        }];

        let summary = view.summary_message(crate::i18n::source());
        let paths = summary
            .fields
            .iter()
            .find(|(name, _, _)| name == "Top paths")
            .expect("paths");
        assert_eq!(
            paths.1,
            "/\\@everyone/\\*\\*x\\*\\* — 1\u{202F}234\u{202F}567\n"
        );
        assert!(summary.description.contains("12 min 34 s"));
        assert!(
            summary
                .fields
                .iter()
                .any(|(name, value, _)| name == "Peak requests/s" && value == "12\u{202F}345")
        );
    }
}
