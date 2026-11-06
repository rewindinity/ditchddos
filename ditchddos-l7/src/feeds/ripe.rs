use super::fetch::{FeedUrl, Fetched, Fetcher, Validators};
use serde::Deserialize;
use serde_json::Value;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::Instant;

pub const RIPESTAT: &str = "https://stat.ripe.net";
/// Large registrations such as the US are big.
const MAX_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;
const SOURCE_APP: &str = "ditchddos";

/// RIPEstat's fair use: one request at a time, a pause between them, and a growing wait after a
/// failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pacing {
    pub gap: Duration,
    pub backoff: [Duration; 3],
}

impl Default for Pacing {
    fn default() -> Self {
        Self {
            gap: Duration::from_millis(300),
            backoff: [2, 4, 8].map(Duration::from_secs),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CountryResources {
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub bytes: u64,
}

#[derive(Deserialize)]
struct Answer {
    status: String,
    #[serde(default)]
    messages: Vec<Value>,
    /// Read only once the status is `ok`: an error answer may carry an empty object.
    data: Option<Value>,
}

#[derive(Deserialize)]
struct Data {
    resources: Resources,
}

#[derive(Deserialize)]
struct Resources {
    #[serde(default)]
    ipv4: Vec<String>,
    #[serde(default)]
    ipv6: Vec<String>,
}

#[derive(Debug)]
pub struct RipeClient {
    fetcher: Fetcher,
    base: String,
    pacing: Pacing,
    last: Mutex<Option<Instant>>,
}

impl RipeClient {
    #[must_use]
    pub fn new(fetcher: Fetcher, base: &str, pacing: Pacing) -> Self {
        Self {
            fetcher,
            base: base.trim_end_matches('/').to_owned(),
            pacing,
            last: Mutex::new(None),
        }
    }

    #[must_use]
    pub fn country_url(&self, iso: &str) -> String {
        format!(
            "{}/data/country-resource-list/data.json?resource={iso}&sourceapp={SOURCE_APP}",
            self.base
        )
    }

    /// Retries after 2, 4 and 8 s before giving up on this country.
    pub async fn country(&self, iso: &str) -> Result<CountryResources, String> {
        let url = FeedUrl::parse(&self.country_url(iso))?;
        let mut attempt = 0;
        loop {
            match self.once(&url).await {
                Ok(resources) => return Ok(resources),
                Err(err) if attempt >= self.pacing.backoff.len() => return Err(err),
                Err(_) => {
                    tokio::time::sleep(self.pacing.backoff[attempt]).await;
                    attempt += 1;
                }
            }
        }
    }

    async fn once(&self, url: &FeedUrl) -> Result<CountryResources, String> {
        let mut last = self.last.lock().await;
        if let Some(previous) = *last {
            tokio::time::sleep_until(previous + self.pacing.gap).await;
        }
        let mut body = Vec::new();
        let fetched = self
            .fetcher
            .fetch_accepting(
                "application/json",
                url,
                !url.https,
                &Validators::default(),
                MAX_RESPONSE_BYTES,
                &mut |chunk: &[u8]| body.extend_from_slice(chunk),
            )
            .await;
        *last = Some(Instant::now());
        drop(last);
        let bytes = match fetched? {
            Fetched::Body { bytes, .. } => bytes,
            Fetched::NotModified => return Err("RIPEstat answered 304 unasked".to_string()),
        };
        let answer: Answer = serde_json::from_slice(&body)
            .map_err(|err| format!("RIPEstat sent an unreadable answer: {err}"))?;
        if answer.status != "ok" {
            return Err(format!(
                "RIPEstat answered status `{}`: {}",
                answer.status.chars().take(32).collect::<String>(),
                messages(&answer.messages)
            ));
        }
        let data: Data = answer
            .data
            .map(serde_json::from_value)
            .ok_or_else(|| "RIPEstat sent no data".to_string())?
            .map_err(|err| format!("RIPEstat sent unreadable data: {err}"))?;
        let resources = data.resources;
        Ok(CountryResources {
            ipv4: resources.ipv4,
            ipv6: resources.ipv6,
            bytes,
        })
    }
}

/// `[["error", "text"], ...]`, cut short.
fn messages(messages: &[Value]) -> String {
    let text: Vec<String> = messages
        .iter()
        .map(|message| match message {
            Value::Array(parts) => parts
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(": "),
            other => other.to_string(),
        })
        .collect();
    let joined = text.join("; ");
    if joined.is_empty() {
        "no reason given".to_string()
    } else {
        joined.chars().take(256).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_read_as_level_and_text() {
        let raw: Vec<Value> =
            serde_json::from_str(r#"[["error", "Invalid resource"], ["info", "see docs"], 5]"#)
                .expect("json");
        assert_eq!(messages(&raw), "error: Invalid resource; info: see docs; 5");
        assert_eq!(messages(&[]), "no reason given");
    }

    #[test]
    fn the_url_names_the_country_and_this_application() {
        let client = RipeClient::new(
            Fetcher::with_tls_config(std::sync::Arc::new(
                rustls::ClientConfig::builder_with_provider(crate::tls::ring_crypto_provider())
                    .with_safe_default_protocol_versions()
                    .expect("versions")
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
            )),
            "https://stat.ripe.net/",
            Pacing::default(),
        );
        assert_eq!(
            client.country_url("PL"),
            "https://stat.ripe.net/data/country-resource-list/data.json?resource=PL&sourceapp=ditchddos"
        );
    }
}
