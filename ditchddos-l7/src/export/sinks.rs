use super::{ExportEvent, SinkCounters};
use crate::config::{ExportSeverity, ExportSinkConfig, ExportTarget, SyslogTransport};
use crate::layout::DirectoryLayout;
use crate::notify::hooks::{Delivery, deliver};
use crate::notify::outbox::Attempt;
use crate::proxy::pool::UpstreamPool;
use base64::Engine as _;
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::warn;

const BATCH: usize = 500;
/// HTTP sinks wait this long for more events, so that a burst becomes one request. They do not wait
/// when a full batch is already queued or the queue is full: waiting would only cap throughput.
const LINGER: Duration = Duration::from_millis(500);
const HTTP_ATTEMPTS: u32 = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn spawn(
    config: &ExportSinkConfig,
    mut receiver: mpsc::Receiver<ExportEvent>,
    counters: Arc<SinkCounters>,
    layout: &DirectoryLayout,
) -> Result<JoinHandle<()>, String> {
    let mut writer = Writer::new(&config.target, layout)?;
    let name = config.name.clone();
    let linger = writer.lingers();
    Ok(tokio::spawn(async move {
        let mut warned = false;
        while let Some(batch) = next_batch(&mut receiver, linger).await {
            let count = batch.len() as u64;
            match writer.write(batch).await {
                Ok(()) => {
                    counters.sent.fetch_add(count, Ordering::Relaxed);
                    warned = false;
                }
                Err(err) => {
                    counters.dropped.fetch_add(count, Ordering::Relaxed);
                    if !warned {
                        warn!(sink = %name, %err, "Event export failed; dropping events until it recovers");
                        warned = true;
                    }
                }
            }
        }
    }))
}

async fn next_batch(
    receiver: &mut mpsc::Receiver<ExportEvent>,
    linger: bool,
) -> Option<Vec<ExportEvent>> {
    let first = receiver.recv().await?;
    let waiting = receiver.len() + 1;
    if linger && waiting < BATCH.min(receiver.max_capacity()) {
        tokio::time::sleep(LINGER).await;
    }
    let mut batch = vec![first];
    while batch.len() < BATCH
        && let Ok(event) = receiver.try_recv()
    {
        batch.push(event);
    }
    Some(batch)
}

const fn syslog_severity(severity: ExportSeverity) -> u8 {
    match severity {
        ExportSeverity::Debug => 7,
        ExportSeverity::Info => 6,
        ExportSeverity::Notice => 5,
        ExportSeverity::Warning => 4,
        ExportSeverity::Error => 3,
    }
}

const fn otlp_severity(severity: ExportSeverity) -> (u8, &'static str) {
    match severity {
        ExportSeverity::Debug => (5, "DEBUG"),
        ExportSeverity::Info => (9, "INFO"),
        ExportSeverity::Notice => (10, "INFO2"),
        ExportSeverity::Warning => (13, "WARN"),
        ExportSeverity::Error => (17, "ERROR"),
    }
}

/// RFC 3339 in UTC with milliseconds, from Unix milliseconds.
pub(super) fn rfc3339(ms: u64) -> String {
    let secs = ms / 1_000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rest = secs % 86_400;
    // Howard Hinnant's days-from-civil, inverted.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60,
        ms % 1_000
    )
}

/// `<PRI>1 TIMESTAMP HOST APP PROCID MSGID - MSG`, the message being the event as JSON.
pub(super) fn syslog_line(event: &ExportEvent, facility: u8, host: &str) -> String {
    let pri = u16::from(facility) * 8 + u16::from(syslog_severity(event.severity));
    let host: String = host
        .chars()
        .filter(|ch| ch.is_ascii_graphic())
        .take(255)
        .collect();
    format!(
        "<{pri}>1 {} {} ditchddos {} {} - {}",
        rfc3339(event.at),
        if host.is_empty() { "-" } else { &host },
        std::process::id(),
        event.kind.as_str(),
        serde_json::to_string(event).unwrap_or_default()
    )
}

/// Field order is alphabetical in every struct below: the bodies were once built from
/// `serde_json::Value`, whose maps sort their keys, and receivers keep seeing the same bytes.
#[derive(Serialize)]
struct LokiBody<'a> {
    streams: Vec<LokiStream<'a>>,
}

#[derive(Serialize)]
struct LokiStream<'a> {
    stream: BTreeMap<&'a str, &'a str>,
    values: Vec<(String, String)>,
}

pub(super) fn loki_body(events: &[ExportEvent], labels: &BTreeMap<String, String>) -> Vec<u8> {
    let mut streams: BTreeMap<(&str, &str), Vec<(String, String)>> = BTreeMap::new();
    for event in events {
        streams
            .entry((&event.node, event.kind.as_str()))
            .or_default()
            .push((
                (u128::from(event.at) * 1_000_000).to_string(),
                serde_json::to_string(event).unwrap_or_default(),
            ));
    }
    let streams = streams
        .into_iter()
        .map(|((node, kind), values)| {
            let mut stream: BTreeMap<&str, &str> = labels
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect();
            stream.insert("job", "ditchddos");
            stream.insert("node", node);
            stream.insert("kind", kind);
            LokiStream { stream, values }
        })
        .collect();
    serde_json::to_vec(&LokiBody { streams }).unwrap_or_default()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpBody<'a> {
    resource_logs: [ResourceLogs<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceLogs<'a> {
    resource: Resource<'a>,
    scope_logs: [ScopeLogs<'a>; 1],
}

#[derive(Serialize)]
struct Resource<'a> {
    attributes: [Attribute<'a>; 2],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScopeLogs<'a> {
    log_records: Vec<LogRecord<'a>>,
    scope: Scope,
}

#[derive(Serialize)]
struct Scope {
    name: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogRecord<'a> {
    attributes: Vec<Attribute<'a>>,
    body: StringValue<'a>,
    severity_number: u8,
    severity_text: &'static str,
    time_unix_nano: String,
}

#[derive(Serialize)]
struct Attribute<'a> {
    key: Cow<'a, str>,
    value: StringValue<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StringValue<'a> {
    string_value: Cow<'a, str>,
}

fn attribute<'a>(key: impl Into<Cow<'a, str>>, value: impl Into<Cow<'a, str>>) -> Attribute<'a> {
    Attribute {
        key: key.into(),
        value: StringValue {
            string_value: value.into(),
        },
    }
}

pub(super) fn otlp_body(events: &[ExportEvent]) -> Vec<u8> {
    let node = events.first().map_or("", |event| &*event.node);
    let log_records = events
        .iter()
        .map(|event| {
            let (severity_number, severity_text) = otlp_severity(event.severity);
            let mut attributes = vec![attribute("ditchddos.kind", event.kind.as_str())];
            if let Some(domain) = &event.domain {
                attributes.push(attribute("ditchddos.domain", domain.as_str()));
            }
            for (key, value) in &event.fields {
                let text = match value {
                    Value::String(text) => Cow::Borrowed(text.as_str()),
                    other => Cow::Owned(other.to_string()),
                };
                attributes.push(attribute(format!("ditchddos.{key}"), text));
            }
            LogRecord {
                attributes,
                body: StringValue {
                    string_value: Cow::Borrowed(&event.message),
                },
                severity_number,
                severity_text,
                time_unix_nano: (u128::from(event.at) * 1_000_000).to_string(),
            }
        })
        .collect();
    serde_json::to_vec(&OtlpBody {
        resource_logs: [ResourceLogs {
            resource: Resource {
                attributes: [
                    attribute("service.name", "ditchddos"),
                    attribute("host.name", node),
                ],
            },
            scope_logs: [ScopeLogs {
                log_records,
                scope: Scope { name: "ditchddos" },
            }],
        }],
    })
    .unwrap_or_default()
}

/// One line per event; an event that cannot be serialized leaves an empty line.
fn json_lines(batch: &[ExportEvent]) -> Vec<u8> {
    let mut lines = Vec::new();
    for event in batch {
        let start = lines.len();
        if serde_json::to_writer(&mut lines, event).is_err() {
            lines.truncate(start);
        }
        lines.push(b'\n');
    }
    lines
}

/// RFC 6587 octet counting: each line prefixed by its length in bytes and a space.
fn octet_frames(lines: &[String]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(lines.iter().map(|line| line.len() + 6).sum());
    for line in lines {
        let _ = write!(framed, "{} ", line.len());
        framed.extend_from_slice(line.as_bytes());
    }
    framed
}

enum Writer {
    Stdout,
    File(Option<FileSink>),
    Syslog {
        address: String,
        transport: SyslogTransport,
        facility: u8,
        stream: Option<SyslogStream>,
    },
    Http {
        pool: UpstreamPool,
        url: String,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: fn(&[ExportEvent], &BTreeMap<String, String>) -> Vec<u8>,
        labels: BTreeMap<String, String>,
        what: &'static str,
    },
}

enum SyslogStream {
    Udp(tokio::net::UdpSocket),
    Tcp(tokio::net::TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
}

struct FileSink {
    path: PathBuf,
    max_bytes: u64,
    keep: u32,
    file: Option<std::fs::File>,
    size: u64,
}

impl FileSink {
    fn rotate(&mut self) -> std::io::Result<()> {
        self.file = None;
        if self.keep == 0 {
            return std::fs::remove_file(&self.path).or(Ok(()));
        }
        let numbered = |index: u32| {
            let mut name = self.path.clone().into_os_string();
            name.push(format!(".{index}"));
            PathBuf::from(name)
        };
        for index in (1..self.keep).rev() {
            let _ = std::fs::rename(numbered(index), numbered(index + 1));
        }
        match std::fs::rename(&self.path, numbered(1)) {
            // Moved or deleted by someone else: there is nothing to keep, and a new file follows.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            done => done,
        }
    }

    fn write(&mut self, lines: &[u8]) -> std::io::Result<()> {
        if self.size > 0 && self.size + lines.len() as u64 > self.max_bytes {
            self.rotate()?;
            self.size = 0;
        }
        if self.file.is_none() {
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut options = std::fs::OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o640);
            let file = options.open(&self.path)?;
            self.size = file.metadata()?.len();
            self.file = Some(file);
        }
        let file = self.file.as_mut().expect("opened");
        file.write_all(lines)?;
        self.size += lines.len() as u64;
        Ok(())
    }
}

fn header(name: &str, value: &str) -> Result<(HeaderName, HeaderValue), String> {
    Ok((
        HeaderName::from_bytes(name.as_bytes()).map_err(|err| err.to_string())?,
        HeaderValue::from_str(value).map_err(|err| err.to_string())?,
    ))
}

fn loki_body_of(events: &[ExportEvent], labels: &BTreeMap<String, String>) -> Vec<u8> {
    loki_body(events, labels)
}

fn otlp_body_of(events: &[ExportEvent], _: &BTreeMap<String, String>) -> Vec<u8> {
    otlp_body(events)
}

impl Writer {
    fn new(target: &ExportTarget, layout: &DirectoryLayout) -> Result<Self, String> {
        Ok(match target {
            ExportTarget::Stdout => Self::Stdout,
            ExportTarget::File {
                path,
                max_bytes,
                keep,
            } => {
                let path = layout.base_dir().join(path);
                // It would append to that file and, when it is large enough, rotate it away.
                if crate::static_host::guard::holds_what_is_loaded(&path) {
                    return Err(format!(
                        "`{}` is among the files DitchDDoS itself loads",
                        path.display()
                    ));
                }
                Self::File(Some(FileSink {
                    path,
                    max_bytes: *max_bytes,
                    keep: *keep,
                    file: None,
                    size: 0,
                }))
            }
            ExportTarget::Syslog {
                address,
                transport,
                facility,
            } => Self::Syslog {
                address: address.clone(),
                transport: *transport,
                facility: *facility,
                stream: None,
            },
            ExportTarget::Loki {
                url,
                labels,
                tenant,
                username,
                password,
            } => {
                let mut headers = Vec::new();
                if let Some(tenant) = tenant {
                    headers.push(header("x-scope-orgid", tenant)?);
                }
                if let (Some(user), Some(password)) = (username, password) {
                    let encoded = base64::engine::general_purpose::STANDARD
                        .encode(format!("{user}:{password}"));
                    headers.push(header(AUTHORIZATION.as_str(), &format!("Basic {encoded}"))?);
                }
                Self::Http {
                    pool: UpstreamPool::default().with_outbound_policy(),
                    url: format!("{}/loki/api/v1/push", url.trim_end_matches('/')),
                    headers,
                    body: loki_body_of,
                    labels: labels.clone(),
                    what: "Loki",
                }
            }
            ExportTarget::Otlp { url, headers } => Self::Http {
                pool: UpstreamPool::default().with_outbound_policy(),
                url: format!("{}/v1/logs", url.trim_end_matches('/')),
                headers: headers
                    .iter()
                    .map(|(name, value)| header(name, value))
                    .collect::<Result<_, _>>()?,
                body: otlp_body_of,
                labels: BTreeMap::new(),
                what: "OTLP collector",
            },
        })
    }

    const fn lingers(&self) -> bool {
        matches!(self, Self::Http { .. })
    }

    async fn write(&mut self, batch: Vec<ExportEvent>) -> Result<(), String> {
        match self {
            Self::Stdout => {
                let lines = json_lines(&batch);
                let mut out = tokio::io::stdout();
                out.write_all(&lines).await.map_err(|err| err.to_string())?;
                out.flush().await.map_err(|err| err.to_string())
            }
            Self::File(slot) => {
                let mut lines = Vec::new();
                for event in &batch {
                    serde_json::to_writer(&mut lines, event).map_err(|err| err.to_string())?;
                    lines.push(b'\n');
                }
                let mut sink = slot.take().ok_or("the file sink is gone")?;
                let (sink, result) = tokio::task::spawn_blocking(move || {
                    let result = sink.write(&lines);
                    (sink, result)
                })
                .await
                .map_err(|err| err.to_string())?;
                *slot = Some(sink);
                result.map_err(|err| err.to_string())
            }
            Self::Syslog {
                address,
                transport,
                facility,
                stream,
            } => {
                let host = batch
                    .first()
                    .map(|event| event.node.to_string())
                    .unwrap_or_default();
                let lines: Vec<String> = batch
                    .iter()
                    .map(|event| syslog_line(event, *facility, &host))
                    .collect();
                if stream.is_none() {
                    *stream = Some(connect_syslog(address, *transport).await?);
                }
                let result = send_syslog(stream.as_mut().expect("connected"), &lines).await;
                if result.is_err() {
                    *stream = None;
                }
                result
            }
            Self::Http {
                pool,
                url,
                headers,
                body,
                labels,
                what,
            } => {
                let delivery = Delivery {
                    method: http::Method::POST,
                    url: url.clone(),
                    headers: headers.clone(),
                    body: body(&batch, labels).into(),
                    what,
                };
                let mut last = String::new();
                for attempt in 0..HTTP_ATTEMPTS {
                    match deliver(pool, &delivery).await {
                        Attempt::Sent => return Ok(()),
                        Attempt::Failed(err) => return Err(err),
                        Attempt::Retry(after, err) => {
                            last = err;
                            if attempt + 1 < HTTP_ATTEMPTS {
                                tokio::time::sleep(
                                    after
                                        .max(Duration::from_secs(1))
                                        .min(Duration::from_secs(10)),
                                )
                                .await;
                            }
                        }
                    }
                }
                Err(last)
            }
        }
    }
}

async fn connect_syslog(address: &str, transport: SyslogTransport) -> Result<SyslogStream, String> {
    let connect = async {
        match transport {
            SyslogTransport::Udp => {
                let target = tokio::net::lookup_host(address)
                    .await
                    .map_err(|err| err.to_string())?
                    .next()
                    .ok_or("the syslog address does not resolve")?;
                let local = if target.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let socket = tokio::net::UdpSocket::bind(local)
                    .await
                    .map_err(|err| err.to_string())?;
                socket
                    .connect(target)
                    .await
                    .map_err(|err| err.to_string())?;
                Ok(SyslogStream::Udp(socket))
            }
            SyslogTransport::Tcp => tokio::net::TcpStream::connect(address)
                .await
                .map(SyslogStream::Tcp)
                .map_err(|err| err.to_string()),
            SyslogTransport::Tls => {
                let host = address
                    .rsplit_once(':')
                    .map_or(address, |(host, _)| host)
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_owned();
                let tcp = tokio::net::TcpStream::connect(address)
                    .await
                    .map_err(|err| err.to_string())?;
                let config =
                    rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                        .with_safe_default_protocol_versions()
                        .map_err(|err| err.to_string())?
                        .with_root_certificates(crate::tls::system_root_store())
                        .with_no_client_auth();
                let name =
                    rustls::pki_types::ServerName::try_from(host).map_err(|err| err.to_string())?;
                tokio_rustls::TlsConnector::from(Arc::new(config))
                    .connect(name, tcp)
                    .await
                    .map(|tls| SyslogStream::Tls(Box::new(tls)))
                    .map_err(|err| err.to_string())
            }
        }
    };
    tokio::time::timeout(CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| "the syslog server did not answer in time".to_string())?
}

/// One datagram per event over UDP; octet counting (RFC 6587) over TCP and TLS.
async fn send_syslog(stream: &mut SyslogStream, lines: &[String]) -> Result<(), String> {
    tokio::time::timeout(SEND_TIMEOUT, write_syslog(stream, lines))
        .await
        .map_err(|_| "the syslog server stopped reading".to_string())?
}

async fn write_syslog(stream: &mut SyslogStream, lines: &[String]) -> Result<(), String> {
    match stream {
        SyslogStream::Udp(socket) => {
            for line in lines {
                socket
                    .send(line.as_bytes())
                    .await
                    .map_err(|err| err.to_string())?;
            }
            Ok(())
        }
        SyslogStream::Tcp(tcp) => tcp
            .write_all(&octet_frames(lines))
            .await
            .map_err(|err| err.to_string()),
        SyslogStream::Tls(tls) => {
            tls.write_all(&octet_frames(lines))
                .await
                .map_err(|err| err.to_string())?;
            tls.flush().await.map_err(|err| err.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ExportEventKind;
    use serde_json::{Map, json};

    fn event() -> ExportEvent {
        let mut fields = Map::new();
        fields.insert("status".into(), Value::from(403));
        ExportEvent {
            at: 1_762_858_800_123,
            kind: ExportEventKind::Request,
            severity: ExportSeverity::Notice,
            node: Arc::from("edge-pl"),
            domain: Some("shop.example".into()),
            message: "GET / 403 drop".into(),
            fields,
        }
    }

    #[test]
    fn syslog_lines_follow_rfc_5424() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(1_762_858_800_123), "2025-11-11T11:00:00.123Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z");
        let line = syslog_line(&event(), 16, "edge-pl");
        assert!(
            line.starts_with("<133>1 2025-11-11T11:00:00.123Z edge-pl ditchddos "),
            "{line}"
        );
        assert!(line.contains(" request - {"), "{line}");
    }

    #[test]
    fn loki_and_otlp_bodies_carry_labels_and_attributes() {
        let labels = BTreeMap::from([("env".to_string(), "prod".to_string())]);
        let loki: Value = serde_json::from_slice(&loki_body(&[event()], &labels)).unwrap();
        assert_eq!(loki["streams"][0]["stream"]["env"], "prod");
        assert_eq!(loki["streams"][0]["stream"]["kind"], "request");
        assert_eq!(loki["streams"][0]["values"][0][0], "1762858800123000000");
        let otlp: Value = serde_json::from_slice(&otlp_body(&[event()])).unwrap();
        let record = &otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        assert_eq!(record["severityNumber"], 10);
        assert_eq!(record["body"]["stringValue"], "GET / 403 drop");
        assert!(
            record["attributes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|attribute| attribute["key"] == "ditchddos.status")
        );
    }

    fn batch() -> Vec<ExportEvent> {
        let mut fields = Map::new();
        fields.insert("status".into(), Value::from(403));
        fields.insert("rule".into(), Value::String("waf \"q\" ż".into()));
        fields.insert("ok".into(), Value::Bool(true));
        fields.insert("nested".into(), json!({ "b": 1, "a": [1, "x"] }));
        let mut ban = Map::new();
        ban.insert("client".into(), Value::String("192.0.2.1".into()));
        vec![
            ExportEvent {
                at: 1_762_858_800_123,
                kind: ExportEventKind::UnderAttack,
                severity: ExportSeverity::Warning,
                node: Arc::from("edge-pl"),
                domain: Some("shop.example".into()),
                message: "on".into(),
                fields: Map::new(),
            },
            ExportEvent {
                at: 1_762_858_800_124,
                kind: ExportEventKind::Request,
                severity: ExportSeverity::Notice,
                node: Arc::from("edge-pl"),
                domain: Some("shop.example".into()),
                message: "GET / 403 drop".into(),
                fields,
            },
            ExportEvent {
                at: 5,
                kind: ExportEventKind::Ban,
                severity: ExportSeverity::Info,
                node: Arc::from("edge-de"),
                domain: None,
                message: "Banned \u{1}".into(),
                fields: ban,
            },
            ExportEvent {
                at: 7,
                kind: ExportEventKind::Activity,
                severity: ExportSeverity::Error,
                node: Arc::from("edge-pl"),
                domain: None,
                message: String::new(),
                fields: Map::new(),
            },
        ]
    }

    #[test]
    fn loki_and_otlp_bodies_are_byte_identical_to_the_recorded_ones() {
        let labels = BTreeMap::from([
            ("env".to_string(), "prod".to_string()),
            ("job".to_string(), "custom".to_string()),
            ("a b".to_string(), "\"x\"".to_string()),
        ]);
        assert_eq!(
            String::from_utf8(loki_body(&batch(), &labels)).unwrap(),
            r#"{"streams":[{"stream":{"a b":"\"x\"","env":"prod","job":"ditchddos","kind":"ban","node":"edge-de"},"values":[["5000000","{\"at\":5,\"kind\":\"ban\",\"severity\":\"info\",\"node\":\"edge-de\",\"message\":\"Banned \\u0001\",\"fields\":{\"client\":\"192.0.2.1\"}}"]]},{"stream":{"a b":"\"x\"","env":"prod","job":"ditchddos","kind":"activity","node":"edge-pl"},"values":[["7000000","{\"at\":7,\"kind\":\"activity\",\"severity\":\"error\",\"node\":\"edge-pl\",\"message\":\"\"}"]]},{"stream":{"a b":"\"x\"","env":"prod","job":"ditchddos","kind":"request","node":"edge-pl"},"values":[["1762858800124000000","{\"at\":1762858800124,\"kind\":\"request\",\"severity\":\"notice\",\"node\":\"edge-pl\",\"domain\":\"shop.example\",\"message\":\"GET / 403 drop\",\"fields\":{\"nested\":{\"a\":[1,\"x\"],\"b\":1},\"ok\":true,\"rule\":\"waf \\\"q\\\" ż\",\"status\":403}}"]]},{"stream":{"a b":"\"x\"","env":"prod","job":"ditchddos","kind":"under_attack","node":"edge-pl"},"values":[["1762858800123000000","{\"at\":1762858800123,\"kind\":\"under_attack\",\"severity\":\"warning\",\"node\":\"edge-pl\",\"domain\":\"shop.example\",\"message\":\"on\"}"]]}]}"#
        );
        assert_eq!(
            String::from_utf8(otlp_body(&batch())).unwrap(),
            r#"{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"ditchddos"}},{"key":"host.name","value":{"stringValue":"edge-pl"}}]},"scopeLogs":[{"logRecords":[{"attributes":[{"key":"ditchddos.kind","value":{"stringValue":"under_attack"}},{"key":"ditchddos.domain","value":{"stringValue":"shop.example"}}],"body":{"stringValue":"on"},"severityNumber":13,"severityText":"WARN","timeUnixNano":"1762858800123000000"},{"attributes":[{"key":"ditchddos.kind","value":{"stringValue":"request"}},{"key":"ditchddos.domain","value":{"stringValue":"shop.example"}},{"key":"ditchddos.nested","value":{"stringValue":"{\"a\":[1,\"x\"],\"b\":1}"}},{"key":"ditchddos.ok","value":{"stringValue":"true"}},{"key":"ditchddos.rule","value":{"stringValue":"waf \"q\" ż"}},{"key":"ditchddos.status","value":{"stringValue":"403"}}],"body":{"stringValue":"GET / 403 drop"},"severityNumber":10,"severityText":"INFO2","timeUnixNano":"1762858800124000000"},{"attributes":[{"key":"ditchddos.kind","value":{"stringValue":"ban"}},{"key":"ditchddos.client","value":{"stringValue":"192.0.2.1"}}],"body":{"stringValue":"Banned \u0001"},"severityNumber":9,"severityText":"INFO","timeUnixNano":"5000000"},{"attributes":[{"key":"ditchddos.kind","value":{"stringValue":"activity"}}],"body":{"stringValue":""},"severityNumber":17,"severityText":"ERROR","timeUnixNano":"7000000"}],"scope":{"name":"ditchddos"}}]}]}"#
        );
    }

    #[test]
    fn syslog_lines_are_identical_to_the_recorded_ones() {
        let expected = [
            r#"<132>1 2025-11-11T11:00:00.123Z edgepl ditchddos {pid} under_attack - {"at":1762858800123,"kind":"under_attack","severity":"warning","node":"edge-pl","domain":"shop.example","message":"on"}"#,
            r#"<133>1 2025-11-11T11:00:00.124Z edgepl ditchddos {pid} request - {"at":1762858800124,"kind":"request","severity":"notice","node":"edge-pl","domain":"shop.example","message":"GET / 403 drop","fields":{"nested":{"a":[1,"x"],"b":1},"ok":true,"rule":"waf \"q\" ż","status":403}}"#,
            r#"<134>1 1970-01-01T00:00:00.005Z edgepl ditchddos {pid} ban - {"at":5,"kind":"ban","severity":"info","node":"edge-de","message":"Banned \u0001","fields":{"client":"192.0.2.1"}}"#,
            r#"<131>1 1970-01-01T00:00:00.007Z edgepl ditchddos {pid} activity - {"at":7,"kind":"activity","severity":"error","node":"edge-pl","message":""}"#,
        ];
        for (event, line) in batch().iter().zip(expected) {
            let line = line.replace("{pid}", &std::process::id().to_string());
            assert_eq!(syslog_line(event, 16, "edge pl\u{7f}"), line);
        }
    }

    #[tokio::test]
    async fn syslog_over_tcp_is_octet_counted_in_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let mut stream = connect_syslog(&address, SyslogTransport::Tcp)
            .await
            .unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        send_syslog(&mut stream, &["<1>1 a".to_string(), "ż".to_string()])
            .await
            .unwrap();
        drop(stream);
        let mut received = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut accepted, &mut received)
            .await
            .unwrap();
        assert_eq!(received, "6 <1>1 a2 ż".as_bytes());
    }

    async fn batch_of(
        receiver: &mut mpsc::Receiver<ExportEvent>,
        linger: bool,
    ) -> (usize, Duration) {
        let started = tokio::time::Instant::now();
        let batch = next_batch(receiver, linger).await.expect("batch");
        (batch.len(), started.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn a_lingering_sink_waits_once_and_takes_what_arrived_meanwhile() {
        let (sender, mut receiver) = mpsc::channel(10_000);
        sender.try_send(event()).unwrap();
        let late = sender.clone();
        tokio::spawn(async move {
            tokio::time::sleep(LINGER / 5).await;
            for _ in 0..3 {
                late.try_send(event()).unwrap();
            }
        });
        assert_eq!(batch_of(&mut receiver, true).await, (4, LINGER));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_batch_ships_without_lingering_and_the_rest_still_lingers() {
        let (sender, mut receiver) = mpsc::channel(10_000);
        for _ in 0..BATCH * 2 + 100 {
            sender.try_send(event()).unwrap();
        }
        assert_eq!(batch_of(&mut receiver, true).await, (BATCH, Duration::ZERO));
        assert_eq!(batch_of(&mut receiver, true).await, (BATCH, Duration::ZERO));
        assert_eq!(batch_of(&mut receiver, true).await, (100, LINGER));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_queue_ships_without_lingering() {
        let (sender, mut receiver) = mpsc::channel(4);
        for _ in 0..4 {
            sender.try_send(event()).unwrap();
        }
        assert_eq!(batch_of(&mut receiver, true).await, (4, Duration::ZERO));
        for _ in 0..3 {
            sender.try_send(event()).unwrap();
        }
        assert_eq!(batch_of(&mut receiver, true).await, (3, LINGER));
    }

    #[tokio::test(start_paused = true)]
    async fn a_sink_that_does_not_linger_ships_what_is_queued_at_once() {
        let (sender, mut receiver) = mpsc::channel(10_000);
        for _ in 0..BATCH + 100 {
            sender.try_send(event()).unwrap();
        }
        assert_eq!(
            batch_of(&mut receiver, false).await,
            (BATCH, Duration::ZERO)
        );
        assert_eq!(batch_of(&mut receiver, false).await, (100, Duration::ZERO));
        drop(sender);
        assert!(next_batch(&mut receiver, false).await.is_none());
    }

    #[test]
    fn a_file_sink_rotates_by_size_and_keeps_its_count() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut sink = FileSink {
            path: dir.path().join("events.jsonl"),
            max_bytes: 10,
            keep: 2,
            file: None,
            size: 0,
        };
        for line in ["aaaaaa\n", "bbbbbb\n", "cccccc\n", "dddddd\n"] {
            sink.write(line.as_bytes()).unwrap();
        }
        let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap_or_default();
        assert_eq!(read("events.jsonl"), "dddddd\n");
        assert_eq!(read("events.jsonl.1"), "cccccc\n");
        assert_eq!(read("events.jsonl.2"), "bbbbbb\n");
        assert!(!dir.path().join("events.jsonl.3").exists());

        std::fs::remove_file(&sink.path).unwrap();
        sink.write(b"eeeeee\n").expect("a deleted file is replaced");
        assert_eq!(read("events.jsonl"), "eeeeee\n");
    }
}
