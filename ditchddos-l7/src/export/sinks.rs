use super::{ExportEvent, SinkCounters};
use crate::config::{
    ExportEventKind, ExportSeverity, ExportSinkConfig, ExportTarget, SyslogTransport,
};
use crate::layout::DirectoryLayout;
use crate::notify::hooks::{Delivery, deliver};
use crate::notify::outbox::Attempt;
use crate::proxy::pool::UpstreamPool;
use base64::Engine as _;
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;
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
/// HTTP sinks wait this long for more events, so that a burst becomes one request.
const LINGER: Duration = Duration::from_millis(500);
const HTTP_ATTEMPTS: u32 = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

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
        while let Some(first) = receiver.recv().await {
            if linger {
                tokio::time::sleep(LINGER).await;
            }
            let mut batch = vec![first];
            while batch.len() < BATCH {
                match receiver.try_recv() {
                    Ok(event) => batch.push(event),
                    Err(_) => break,
                }
            }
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

fn kind_name(kind: ExportEventKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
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
        kind_name(event.kind),
        serde_json::to_string(event).unwrap_or_default()
    )
}

pub(super) fn loki_body(events: &[ExportEvent], labels: &BTreeMap<String, String>) -> Value {
    let mut streams: BTreeMap<(String, String), Vec<Value>> = BTreeMap::new();
    for event in events {
        let key = (event.node.to_string(), kind_name(event.kind));
        streams.entry(key).or_default().push(json!([
            (u128::from(event.at) * 1_000_000).to_string(),
            serde_json::to_string(event).unwrap_or_default(),
        ]));
    }
    let streams: Vec<Value> = streams
        .into_iter()
        .map(|((node, kind), values)| {
            let mut stream: serde_json::Map<String, Value> = labels
                .iter()
                .map(|(key, value)| (key.clone(), Value::String(value.clone())))
                .collect();
            stream.insert("job".into(), Value::String("ditchddos".into()));
            stream.insert("node".into(), Value::String(node));
            stream.insert("kind".into(), Value::String(kind));
            json!({ "stream": stream, "values": values })
        })
        .collect();
    json!({ "streams": streams })
}

fn attribute(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

pub(super) fn otlp_body(events: &[ExportEvent]) -> Value {
    let node = events
        .first()
        .map(|event| event.node.to_string())
        .unwrap_or_default();
    let records: Vec<Value> = events
        .iter()
        .map(|event| {
            let (number, text) = otlp_severity(event.severity);
            let mut attributes = vec![attribute("ditchddos.kind", &kind_name(event.kind))];
            if let Some(domain) = &event.domain {
                attributes.push(attribute("ditchddos.domain", domain));
            }
            for (key, value) in &event.fields {
                let text = match value {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                attributes.push(attribute(&format!("ditchddos.{key}"), &text));
            }
            json!({
                "timeUnixNano": (u128::from(event.at) * 1_000_000).to_string(),
                "severityNumber": number,
                "severityText": text,
                "body": { "stringValue": event.message },
                "attributes": attributes,
            })
        })
        .collect();
    json!({
        "resourceLogs": [{
            "resource": { "attributes": [attribute("service.name", "ditchddos"), attribute("host.name", &node)] },
            "scopeLogs": [{ "scope": { "name": "ditchddos" }, "logRecords": records }],
        }]
    })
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
        body: fn(&[ExportEvent], &BTreeMap<String, String>) -> Value,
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
        std::fs::rename(&self.path, numbered(1))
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

fn loki_body_of(events: &[ExportEvent], labels: &BTreeMap<String, String>) -> Value {
    loki_body(events, labels)
}

fn otlp_body_of(events: &[ExportEvent], _: &BTreeMap<String, String>) -> Value {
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
            } => Self::File(Some(FileSink {
                path: if path.is_absolute() {
                    path.clone()
                } else {
                    layout.base_dir().join(path)
                },
                max_bytes: *max_bytes,
                keep: *keep,
                file: None,
                size: 0,
            })),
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
                let mut lines = String::new();
                for event in &batch {
                    let _ = writeln!(
                        lines,
                        "{}",
                        serde_json::to_string(event).unwrap_or_default()
                    );
                }
                let mut out = tokio::io::stdout();
                out.write_all(lines.as_bytes())
                    .await
                    .map_err(|err| err.to_string())?;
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
                    body: body(&batch, labels).to_string().into(),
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
                    rustls::ClientConfig::builder_with_provider(crate::tls::ring_crypto_provider())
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
        SyslogStream::Tcp(tcp) => {
            let framed: String = lines
                .iter()
                .map(|line| format!("{} {line}", line.len()))
                .collect();
            tcp.write_all(framed.as_bytes())
                .await
                .map_err(|err| err.to_string())
        }
        SyslogStream::Tls(tls) => {
            let framed: String = lines
                .iter()
                .map(|line| format!("{} {line}", line.len()))
                .collect();
            tls.write_all(framed.as_bytes())
                .await
                .map_err(|err| err.to_string())?;
            tls.flush().await.map_err(|err| err.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Map;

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
        let loki = loki_body(&[event()], &labels);
        assert_eq!(loki["streams"][0]["stream"]["env"], "prod");
        assert_eq!(loki["streams"][0]["stream"]["kind"], "request");
        assert_eq!(loki["streams"][0]["values"][0][0], "1762858800123000000");
        let otlp = otlp_body(&[event()]);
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
    }
}
