use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

pub const MAX_SINKS: usize = 16;
pub const DEFAULT_QUEUE: usize = 10_000;
pub const MAX_QUEUE: usize = 1_000_000;
const MAX_URL_BYTES: usize = 512;
const MAX_SECRET_BYTES: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportEventKind {
    Request,
    Ban,
    Unban,
    Incident,
    UnderAttack,
    /// Configuration changes and other panel activity.
    Activity,
}

impl ExportEventKind {
    pub const ALL: [Self; 6] = [
        Self::Request,
        Self::Ban,
        Self::Unban,
        Self::Incident,
        Self::UnderAttack,
        Self::Activity,
    ];

    /// The serialized name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Ban => "ban",
            Self::Unban => "unban",
            Self::Incident => "incident",
            Self::UnderAttack => "under_attack",
            Self::Activity => "activity",
        }
    }
}

/// Syslog's order: a sink takes its minimum and everything more severe.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ExportSeverity {
    Debug,
    #[default]
    Info,
    Notice,
    Warning,
    Error,
}

/// Which requests a sink gets: none, those the WAF stopped (blocked, challenged, banned), or all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestExport {
    None,
    #[default]
    Stopped,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyslogTransport {
    #[default]
    Udp,
    Tcp,
    Tls,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExportTarget {
    /// RFC 5424, one event per datagram over UDP, octet-counted over TCP and TLS.
    Syslog {
        /// `host:port`.
        address: String,
        #[serde(default)]
        transport: SyslogTransport,
        #[serde(default = "default_facility")]
        facility: u8,
    },
    /// JSON lines, renamed to `<path>.1` … `<path>.<keep>` past `max_bytes`.
    File {
        path: PathBuf,
        #[serde(default = "default_file_bytes")]
        max_bytes: u64,
        #[serde(default = "default_keep")]
        keep: u32,
    },
    /// JSON lines on standard output, for the journal.
    Stdout,
    /// Loki's push API, `<url>/loki/api/v1/push`.
    Loki {
        url: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        labels: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tenant: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    /// OpenTelemetry logs over OTLP/HTTP with JSON, `<url>/v1/logs`.
    Otlp {
        url: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
    },
}

const fn default_facility() -> u8 {
    16
}

const fn default_file_bytes() -> u64 {
    100 * 1024 * 1024
}

const fn default_keep() -> u32 {
    5
}

impl fmt::Debug for ExportTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syslog {
                address,
                transport,
                facility,
            } => f
                .debug_struct("Syslog")
                .field("address", address)
                .field("transport", transport)
                .field("facility", facility)
                .finish(),
            Self::File {
                path,
                max_bytes,
                keep,
            } => f
                .debug_struct("File")
                .field("path", path)
                .field("max_bytes", max_bytes)
                .field("keep", keep)
                .finish(),
            Self::Stdout => f.write_str("Stdout"),
            Self::Loki {
                url,
                labels,
                tenant,
                username,
                password,
            } => f
                .debug_struct("Loki")
                .field("url", url)
                .field("labels", labels)
                .field("tenant", tenant)
                .field("username", username)
                .field("password", &password.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::Otlp { url, headers } => f
                .debug_struct("Otlp")
                .field("url", url)
                .field("headers", &headers.keys().collect::<Vec<_>>())
                .finish(),
        }
    }
}

fn all_kinds() -> Vec<ExportEventKind> {
    ExportEventKind::ALL.to_vec()
}

const fn one() -> u32 {
    1
}

const fn default_queue() -> usize {
    DEFAULT_QUEUE
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportSinkConfig {
    pub name: String,
    pub target: ExportTarget,
    #[serde(default = "all_kinds")]
    pub events: Vec<ExportEventKind>,
    #[serde(default)]
    pub requests: RequestExport,
    /// One request in this many reaches the sink; other events are never sampled.
    #[serde(default = "one")]
    pub sample_one_in: u32,
    /// Empty takes every domain; events without a domain always pass.
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub min_severity: ExportSeverity,
    /// Events held while the sink is slow. Past it they are dropped and counted.
    #[serde(default = "default_queue")]
    pub queue: usize,
}

/// Node settings like the notification channels: never pushed to workers, and taken from another
/// edge only with the `alerts` scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EventExportConfig {
    pub sinks: Vec<ExportSinkConfig>,
}

impl EventExportConfig {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }
}

fn http_url(url: &str) -> bool {
    url.len() <= MAX_URL_BYTES
        && (url.starts_with("https://") || url.starts_with("http://"))
        && !url.split('/').nth(2).unwrap_or_default().contains('@')
        && url
            .parse::<http::Uri>()
            .is_ok_and(|uri| uri.host().is_some_and(|host| !host.is_empty()))
}

/// # Errors
/// A duplicate name, an unusable address, header or path, or limits out of range.
pub fn validate_export(config: &EventExportConfig) -> Result<(), String> {
    if config.sinks.len() > MAX_SINKS {
        return Err(format!(
            "event_export.sinks holds at most {MAX_SINKS} sinks"
        ));
    }
    let mut names = std::collections::BTreeSet::new();
    for sink in &config.sinks {
        let name = sink.name.trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err("event_export.sinks: a name is 1 to 64 characters".to_string());
        }
        if !names.insert(name) {
            return Err(format!("event_export.sinks: `{name}` is named twice"));
        }
        if sink.events.is_empty() {
            return Err(format!(
                "event_export `{name}`: events must name at least one kind"
            ));
        }
        if sink.sample_one_in == 0 {
            return Err(format!(
                "event_export `{name}`: sample_one_in must be at least 1"
            ));
        }
        if sink.queue == 0 || sink.queue > MAX_QUEUE {
            return Err(format!(
                "event_export `{name}`: queue must be from 1 to {MAX_QUEUE}"
            ));
        }
        match &sink.target {
            ExportTarget::Syslog {
                address, facility, ..
            } => {
                let valid = address.rsplit_once(':').is_some_and(|(host, port)| {
                    !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0)
                });
                if !valid {
                    return Err(format!(
                        "event_export `{name}`: syslog address must be host:port"
                    ));
                }
                if *facility > 23 {
                    return Err(format!("event_export `{name}`: syslog facility is 0 to 23"));
                }
            }
            ExportTarget::File {
                path,
                max_bytes,
                keep,
            } => {
                if path.as_os_str().is_empty()
                    || path
                        .components()
                        .any(|part| part == std::path::Component::ParentDir)
                {
                    return Err(format!(
                        "event_export `{name}`: file path must not be empty or hold `..`"
                    ));
                }
                if *max_bytes < 4_096 || *keep > 100 {
                    return Err(format!(
                        "event_export `{name}`: max_bytes at least 4096 and keep at most 100"
                    ));
                }
            }
            ExportTarget::Stdout => {}
            ExportTarget::Loki {
                url,
                labels,
                tenant,
                username,
                password,
            } => {
                if !http_url(url) {
                    return Err(format!(
                        "event_export `{name}`: Loki url must be http:// or https:// without credentials"
                    ));
                }
                if username.is_some() != password.is_some() {
                    return Err(format!(
                        "event_export `{name}`: username and password go together"
                    ));
                }
                let label_ok = |label: &str| {
                    !label.is_empty()
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && !label.as_bytes()[0].is_ascii_digit()
                };
                if labels.len() > 10 || !labels.keys().all(|label| label_ok(label)) {
                    return Err(format!(
                        "event_export `{name}`: at most 10 Loki labels of letters, digits and _"
                    ));
                }
                for secret in [tenant, username, password].into_iter().flatten() {
                    if secret.is_empty()
                        || secret.len() > MAX_SECRET_BYTES
                        || secret.chars().any(char::is_control)
                    {
                        return Err(format!(
                            "event_export `{name}`: tenant, username and password are 1 to {MAX_SECRET_BYTES} bytes"
                        ));
                    }
                }
            }
            ExportTarget::Otlp { url, headers } => {
                if !http_url(url) {
                    return Err(format!(
                        "event_export `{name}`: OTLP url must be http:// or https:// without credentials"
                    ));
                }
                if headers.len() > 10
                    || headers.iter().any(|(header, value)| {
                        http::HeaderName::from_bytes(header.as_bytes()).is_err()
                            || http::HeaderValue::from_str(value).is_err()
                            || matches!(
                                header.to_ascii_lowercase().as_str(),
                                "host" | "content-type" | "content-length"
                            )
                    })
                {
                    return Err(format!(
                        "event_export `{name}`: at most 10 valid OTLP headers"
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_kind_names_match_their_serialized_form() {
        for kind in ExportEventKind::ALL {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
        }
    }

    #[test]
    fn sinks_read_with_their_defaults_and_bad_ones_are_refused() {
        let config: EventExportConfig = serde_json::from_value(serde_json::json!({
            "sinks": [
                { "name": "siem", "target": { "type": "syslog", "address": "10.0.0.5:514", "transport": "tcp" } },
                { "name": "file", "target": { "type": "file", "path": "logs/events.jsonl" }, "requests": "all", "sample_one_in": 10 },
                { "name": "loki", "target": { "type": "loki", "url": "https://loki.example", "labels": { "env": "prod" } } },
            ]
        }))
        .unwrap();
        validate_export(&config).unwrap();
        assert_eq!(config.sinks[0].requests, RequestExport::Stopped);
        assert_eq!(config.sinks[0].events.len(), ExportEventKind::ALL.len());
        let ExportTarget::File {
            max_bytes, keep, ..
        } = &config.sinks[1].target
        else {
            panic!("file");
        };
        assert_eq!((*max_bytes, *keep), (100 * 1024 * 1024, 5));

        for bad in [
            serde_json::json!({ "name": "a", "target": { "type": "syslog", "address": "nohost" } }),
            serde_json::json!({ "name": "a", "target": { "type": "file", "path": "../etc/x" } }),
            serde_json::json!({ "name": "a", "target": { "type": "loki", "url": "ftp://x" } }),
            serde_json::json!({ "name": "a", "target": { "type": "stdout" }, "sample_one_in": 0 }),
            serde_json::json!({ "name": "a", "target": { "type": "otlp", "url": "https://o", "headers": { "Host": "x" } } }),
        ] {
            let config = EventExportConfig {
                sinks: vec![serde_json::from_value(bad.clone()).unwrap()],
            };
            assert!(validate_export(&config).is_err(), "{bad}");
        }
        let text = format!(
            "{:?}",
            ExportTarget::Loki {
                url: "https://l".into(),
                labels: BTreeMap::new(),
                tenant: None,
                username: Some("u".into()),
                password: Some("hunter2".into()),
            }
        );
        assert!(!text.contains("hunter2"));
    }
}
