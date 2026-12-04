//! Events sent to syslog, files, stdout, Loki and OpenTelemetry. Emitting never waits: each sink
//! has a bounded queue, and what does not fit is dropped and counted.

mod sinks;

use crate::config::{
    ConfigEngine, EventExportConfig, ExportEventKind, ExportSeverity, ExportSinkConfig,
    RequestExport,
};
use crate::layout::DirectoryLayout;
use arc_swap::ArcSwapOption;
use serde::Serialize;
use serde_json::{Map, Value};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::warn;

/// One exported event. `fields` carries what is particular to its kind.
#[derive(Debug, Clone, Serialize)]
pub struct ExportEvent {
    /// Unix milliseconds.
    pub at: u64,
    pub kind: ExportEventKind,
    pub severity: ExportSeverity,
    #[serde(serialize_with = "as_str")]
    pub node: Arc<str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub fields: Map<String, Value>,
}

fn as_str<S: serde::Serializer>(value: &Arc<str>, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(value)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// What a sink takes, compiled from its configuration.
struct Filter {
    kinds: Vec<ExportEventKind>,
    requests: RequestExport,
    sample_one_in: u64,
    domains: Vec<String>,
    min_severity: ExportSeverity,
}

impl Filter {
    fn new(config: &ExportSinkConfig) -> Self {
        Self {
            kinds: config.events.clone(),
            requests: config.requests,
            sample_one_in: u64::from(config.sample_one_in.max(1)),
            domains: config
                .domains
                .iter()
                .map(|domain| crate::config::normalize_domain(domain).into_owned())
                .collect(),
            min_severity: config.min_severity,
        }
    }

    fn takes(&self, event: &ExportEvent, stopped: bool, sample: u64) -> bool {
        self.takes_parts(
            event.kind,
            event.severity,
            event.domain.as_deref(),
            stopped,
            sample,
        )
    }

    fn takes_parts(
        &self,
        kind: ExportEventKind,
        severity: ExportSeverity,
        domain: Option<&str>,
        stopped: bool,
        sample: u64,
    ) -> bool {
        if !self.kinds.contains(&kind) || severity < self.min_severity {
            return false;
        }
        if kind == ExportEventKind::Request {
            let wanted = match self.requests {
                RequestExport::None => false,
                RequestExport::Stopped => stopped,
                RequestExport::All => true,
            };
            if !wanted || !sample.is_multiple_of(self.sample_one_in) {
                return false;
            }
        }
        match domain {
            Some(domain) if !self.domains.is_empty() => {
                let domain = crate::config::normalize_domain(domain);
                self.domains.iter().any(|wanted| *wanted == *domain)
            }
            _ => true,
        }
    }
}

/// Counted per sink and kept across reloads, for `/metrics`.
#[derive(Debug, Default)]
pub struct SinkCounters {
    pub sent: AtomicU64,
    pub dropped: AtomicU64,
}

struct Sink {
    name: String,
    filter: Filter,
    queue: mpsc::Sender<ExportEvent>,
    counters: Arc<SinkCounters>,
}

struct Exporter {
    node: Arc<str>,
    sinks: Vec<Sink>,
    sample: AtomicU64,
}

impl Exporter {
    fn dispatch(&self, event: ExportEvent, stopped: bool, sample: u64) {
        let mut taker: Option<&Sink> = None;
        for sink in &self.sinks {
            if sink.filter.takes(&event, stopped, sample)
                && let Some(previous) = taker.replace(sink)
            {
                self.send(previous, event.clone());
            }
        }
        if let Some(last) = taker {
            self.send(last, event);
        }
    }

    fn send(&self, sink: &Sink, mut item: ExportEvent) {
        if item.node.is_empty() {
            item.node = Arc::clone(&self.node);
        }
        if sink.queue.try_send(item).is_err() {
            sink.counters.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

static EXPORTER: LazyLock<ArcSwapOption<Exporter>> = LazyLock::new(ArcSwapOption::empty);
static WANTS_REQUESTS: AtomicBool = AtomicBool::new(false);
type NamedCounters = Vec<(String, Arc<SinkCounters>)>;

static COUNTERS: LazyLock<std::sync::Mutex<NamedCounters>> =
    LazyLock::new(std::sync::Mutex::default);

/// Whether any sink takes requests, so that the request path builds nothing otherwise.
#[must_use]
pub fn wants_requests() -> bool {
    WANTS_REQUESTS.load(Ordering::Relaxed)
}

fn emit_with(event: ExportEvent, stopped: bool) {
    let guard = EXPORTER.load();
    let Some(exporter) = guard.as_ref() else {
        return;
    };
    let sample = if event.kind == ExportEventKind::Request {
        exporter.sample.fetch_add(1, Ordering::Relaxed)
    } else {
        0
    };
    exporter.dispatch(event, stopped, sample);
}

/// Sends `event` to every sink that takes it. Never waits.
pub fn emit(
    kind: ExportEventKind,
    severity: ExportSeverity,
    domain: Option<&str>,
    message: impl Into<String>,
    fields: Map<String, Value>,
) {
    if EXPORTER.load().is_none() {
        return;
    }
    emit_with(
        ExportEvent {
            at: now_ms(),
            kind,
            severity,
            node: Arc::from(""),
            domain: domain.map(str::to_owned),
            message: message.into(),
            fields,
        },
        false,
    );
}

/// A ban written by a WAF or rate-limit rule.
pub fn ban(ip: IpAddr, preset: &str, duration_secs: u64, rule: Option<&str>) {
    if EXPORTER.load().is_none() {
        return;
    }
    let mut fields = Map::new();
    fields.insert("client".into(), Value::String(ip.to_string()));
    fields.insert("preset".into(), Value::String(preset.to_owned()));
    fields.insert("duration_secs".into(), Value::from(duration_secs));
    if let Some(rule) = rule {
        fields.insert("rule".into(), Value::String(rule.to_owned()));
    }
    emit(
        ExportEventKind::Ban,
        ExportSeverity::Notice,
        None,
        format!("Banned {ip} for {duration_secs} s ({preset})"),
        fields,
    );
}

pub fn unban(ip: IpAddr) {
    if EXPORTER.load().is_none() {
        return;
    }
    let mut fields = Map::new();
    fields.insert("client".into(), Value::String(ip.to_string()));
    emit(
        ExportEventKind::Unban,
        ExportSeverity::Info,
        None,
        format!("Lifted the ban of {ip}"),
        fields,
    );
}

/// What the request path keeps of a request until its decision, only while a sink wants requests.
#[derive(Debug, Clone)]
pub struct RequestRecord {
    pub client: IpAddr,
    pub method: http::Method,
    pub host: String,
    /// Without the query, which may hold credentials.
    pub path: String,
    pub domain: Option<String>,
}

impl RequestRecord {
    #[must_use]
    pub fn capture<B>(req: &http::Request<B>, client: IpAddr, domain: Option<&str>) -> Self {
        Self {
            client,
            method: req.method().clone(),
            host: char_prefix(
                req.headers()
                    .get(http::header::HOST)
                    .and_then(|host| host.to_str().ok())
                    .or_else(|| req.uri().host())
                    .unwrap_or_default(),
                255,
            ),
            path: char_prefix(req.uri().path(), 1_024),
            domain: domain.map(str::to_owned),
        }
    }

    /// `action` is the WAF's (`pass`, `drop`, `challenge`, …); anything but `pass` is stopped.
    pub fn finish(self, status: u16, action: &str, rule: Option<&str>, elapsed_ms: u64) {
        let guard = EXPORTER.load();
        let Some(exporter) = guard.as_ref() else {
            return;
        };
        let stopped = !matches!(action, "pass" | "bypass");
        let severity = if stopped {
            ExportSeverity::Notice
        } else {
            ExportSeverity::Info
        };
        let sample = exporter.sample.fetch_add(1, Ordering::Relaxed);
        let domain = self.domain.as_deref();
        if !exporter.sinks.iter().any(|sink| {
            sink.filter
                .takes_parts(ExportEventKind::Request, severity, domain, stopped, sample)
        }) {
            return;
        }

        let mut fields = Map::new();
        fields.insert("client".into(), Value::String(self.client.to_string()));
        fields.insert(
            "method".into(),
            Value::String(self.method.as_str().to_owned()),
        );
        fields.insert("host".into(), Value::String(self.host));
        fields.insert("path".into(), Value::String(self.path.clone()));
        fields.insert("status".into(), Value::from(status));
        fields.insert("action".into(), Value::String(action.to_owned()));
        if let Some(rule) = rule {
            fields.insert("rule".into(), Value::String(rule.to_owned()));
        }
        fields.insert("duration_ms".into(), Value::from(elapsed_ms));
        exporter.dispatch(
            ExportEvent {
                at: now_ms(),
                kind: ExportEventKind::Request,
                severity,
                node: Arc::from(""),
                domain: self.domain,
                message: format!("{} {} {status} {action}", self.method, self.path),
                fields,
            },
            stopped,
            sample,
        );
    }
}

/// Byte length bounds the char count, so short values skip the char walk.
fn char_prefix(value: &str, chars: usize) -> String {
    if value.len() <= chars {
        value.to_owned()
    } else {
        value.chars().take(chars).collect()
    }
}

/// Every sink's counters, for `/metrics`.
#[must_use]
pub fn counters() -> Vec<(String, u64, u64)> {
    COUNTERS
        .lock()
        .map(|list| {
            list.iter()
                .map(|(name, counters)| {
                    (
                        name.clone(),
                        counters.sent.load(Ordering::Relaxed),
                        counters.dropped.load(Ordering::Relaxed),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn counters_for(name: &str) -> Arc<SinkCounters> {
    let Ok(mut list) = COUNTERS.lock() else {
        return Arc::default();
    };
    if let Some((_, counters)) = list.iter().find(|(known, _)| known == name) {
        return Arc::clone(counters);
    }
    let counters = Arc::new(SinkCounters::default());
    list.push((name.to_owned(), Arc::clone(&counters)));
    counters
}

/// Rebuilds the sinks whenever `event_export` changes. A replaced sink's task ends once it has
/// written what its queue holds.
pub struct ExportService {
    task: JoinHandle<()>,
}

impl ExportService {
    #[must_use]
    pub fn start(engine: ConfigEngine, layout: DirectoryLayout) -> Self {
        let task = tokio::spawn(async move {
            let mut changes = engine.subscribe();
            let mut current: Option<EventExportConfig> = None;
            let mut tasks: Vec<JoinHandle<()>> = Vec::new();
            loop {
                let config = engine.snapshot();
                if current.as_ref() != Some(&config.event_export) {
                    tasks.retain(|task| !task.is_finished());
                    tasks.extend(install(&config.event_export, &config.node_id, &layout));
                    current = Some(config.event_export.clone());
                }
                if changes.changed().await.is_err() {
                    break;
                }
            }
            EXPORTER.store(None);
            WANTS_REQUESTS.store(false, Ordering::Relaxed);
        });
        Self { task }
    }

    pub async fn shutdown(self) {
        self.task.abort();
        let _ = self.task.await;
        EXPORTER.store(None);
        WANTS_REQUESTS.store(false, Ordering::Relaxed);
    }
}

fn install(
    config: &EventExportConfig,
    node: &str,
    layout: &DirectoryLayout,
) -> Vec<JoinHandle<()>> {
    let mut sinks = Vec::new();
    let mut tasks = Vec::new();
    for sink in &config.sinks {
        let (queue, receiver) = mpsc::channel(sink.queue.max(1));
        let counters = counters_for(&sink.name);
        match sinks::spawn(sink, receiver, Arc::clone(&counters), layout) {
            Ok(task) => tasks.push(task),
            Err(err) => {
                warn!(sink = %sink.name, %err, "An event export sink could not start");
                continue;
            }
        }
        sinks.push(Sink {
            name: sink.name.clone(),
            filter: Filter::new(sink),
            queue,
            counters,
        });
    }
    let wants = sinks.iter().any(|sink| {
        sink.filter.kinds.contains(&ExportEventKind::Request)
            && sink.filter.requests != RequestExport::None
    });
    let names: Vec<&str> = sinks.iter().map(|sink| sink.name.as_str()).collect();
    if !names.is_empty() {
        tracing::info!(sinks = ?names, "Exporting events");
    }
    EXPORTER.store((!sinks.is_empty()).then(|| {
        Arc::new(Exporter {
            node: Arc::from(node),
            sinks,
            sample: AtomicU64::new(0),
        })
    }));
    WANTS_REQUESTS.store(wants, Ordering::Relaxed);
    tasks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sink(value: Value) -> ExportSinkConfig {
        serde_json::from_value(value).expect("sink")
    }

    fn event(kind: ExportEventKind, domain: Option<&str>) -> ExportEvent {
        ExportEvent {
            at: 0,
            kind,
            severity: ExportSeverity::Notice,
            node: Arc::from("n"),
            domain: domain.map(str::to_owned),
            message: String::new(),
            fields: Map::new(),
        }
    }

    #[test]
    fn a_filter_takes_kinds_domains_severity_and_a_sample_of_requests() {
        let filter = Filter::new(&sink(serde_json::json!({
            "name": "a", "target": { "type": "stdout" },
            "domains": ["Shop.Example"], "sample_one_in": 2, "min_severity": "notice",
        })));
        let request = event(ExportEventKind::Request, Some("shop.example"));
        assert!(filter.takes(&request, true, 0));
        assert!(!filter.takes(&request, true, 1), "sampled out");
        assert!(
            !filter.takes(&request, false, 0),
            "passed requests only with `all`"
        );
        assert!(!filter.takes(
            &event(ExportEventKind::Ban, Some("other.example")),
            false,
            0
        ));
        assert!(filter.takes(&event(ExportEventKind::Ban, None), false, 0));
        let mut quiet = event(ExportEventKind::Ban, None);
        quiet.severity = ExportSeverity::Info;
        assert!(!filter.takes(&quiet, false, 0));
    }
}
