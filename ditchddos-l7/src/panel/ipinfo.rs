use crate::cluster::files::atomic_write_private;
use crate::notify::ClientTally;
use crate::proxy::pool::{ParsedBackendTarget, UpstreamOrigin, UpstreamPool};
use crate::server::handler::empty_response_body;
use futures_util::StreamExt;
use http::header::{ACCEPT, AUTHORIZATION, HOST, USER_AGENT};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Limited};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::timeout;

const ORIGIN: &str = "https://api.ipinfo.io";
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const ALL_LOOKUPS_TIMEOUT: Duration = Duration::from_secs(15);
const PARALLEL: usize = 8;
const MAX_REPLY_BYTES: usize = 16 * 1024;
const KEPT_SECS: u64 = 30 * 86_400;
const MAX_CACHED: usize = 50_000;
const CLIENT_NAME: &str = concat!("DitchDDoS/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Place {
    at: u64,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    asn: Option<String>,
    #[serde(default)]
    as_name: Option<String>,
}

#[derive(Deserialize)]
struct Lite {
    #[serde(default)]
    country_code: Option<String>,
    #[serde(default)]
    asn: Option<String>,
    #[serde(default)]
    as_name: Option<String>,
}

/// Places addresses with ipinfo.io Lite, remembering each answer for a month in
/// `state/ipinfo-cache.json`, so a report asks about an address once.
#[derive(Clone)]
pub(super) struct IpInfo {
    pool: UpstreamPool,
    /// Tests send to a local server in place of ipinfo.io.
    origin: UpstreamOrigin,
    host: String,
    cache: Arc<Mutex<HashMap<IpAddr, Place>>>,
    path: PathBuf,
}

impl IpInfo {
    pub(super) fn new(path: PathBuf, origin: Option<&str>) -> Self {
        let origin = origin.unwrap_or(ORIGIN);
        let parsed = ParsedBackendTarget::parse(origin).expect("a valid ipinfo origin");
        let cache = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self {
            pool: UpstreamPool::default(),
            host: origin
                .split_once("://")
                .map_or(origin, |(_, host)| host)
                .to_owned(),
            origin: parsed.origin,
            cache: Arc::new(Mutex::new(cache)),
            path,
        }
    }

    async fn ask(&self, token: &str, ip: IpAddr) -> Result<Place, String> {
        let exchange = async {
            let (mut conn, _) = self
                .pool
                .checkout_or_connect(&self.origin, Some(LOOKUP_TIMEOUT))
                .await
                .map_err(|err| err.to_string())?;
            let request = Request::builder()
                .method(Method::GET)
                .uri(format!("/lite/{ip}"))
                .header(HOST, self.host.as_str())
                .header(USER_AGENT, CLIENT_NAME)
                .header(ACCEPT, "application/json")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(empty_response_body())
                .map_err(|err| err.to_string())?;
            let sender = conn.sender_mut().ok_or("no connection")?;
            let reply = sender
                .send_request(request)
                .await
                .map_err(|err| err.to_string())?;
            let (parts, body) = reply.into_parts();
            let bytes = Limited::new(body, MAX_REPLY_BYTES)
                .collect()
                .await
                .map_err(|err| err.to_string())?
                .to_bytes();
            conn.return_to_pool();
            if parts.status != StatusCode::OK {
                return Err(format!("ipinfo.io answered {}", parts.status.as_u16()));
            }
            serde_json::from_slice::<Lite>(&bytes).map_err(|err| err.to_string())
        };
        let lite = timeout(LOOKUP_TIMEOUT, exchange)
            .await
            .map_err(|_| "ipinfo.io did not answer in time".to_string())??;
        let clean = |value: Option<String>| {
            value
                .map(|value| {
                    value
                        .chars()
                        .filter(|ch| !ch.is_control())
                        .take(128)
                        .collect::<String>()
                })
                .filter(|value| !value.is_empty())
        };
        Ok(Place {
            at: crate::challenge::unix_now(),
            country: clean(lite.country_code).map(|code| code.to_ascii_uppercase()),
            asn: clean(lite.asn),
            as_name: clean(lite.as_name),
        })
    }

    /// Fills in the country and network of clients the local sets did not place. `false` when a
    /// lookup failed, so the report is asked about again the next time it is opened.
    pub(super) async fn enrich(&self, token: &str, clients: &mut [ClientTally]) -> bool {
        let now = crate::challenge::unix_now();
        let wanted: Vec<IpAddr> = clients
            .iter()
            .filter(|client| client.country.is_none() || client.asn.is_none())
            .filter_map(|client| client.ip.split('/').next()?.parse::<IpAddr>().ok())
            .filter(|ip| crate::feeds::is_global(*ip))
            .collect();
        let missing: Vec<IpAddr> = {
            let Ok(cache) = self.cache.lock() else {
                return false;
            };
            wanted
                .iter()
                .copied()
                .filter(|ip| cache.get(ip).is_none_or(|place| place.at + KEPT_SECS < now))
                .collect()
        };
        let asked = missing.len();
        let lookups = futures_util::stream::iter(missing)
            .map(|ip| async move { (ip, self.ask(token, ip).await) })
            .buffer_unordered(PARALLEL)
            .collect::<Vec<_>>();
        let answers = timeout(ALL_LOOKUPS_TIMEOUT, lookups)
            .await
            .unwrap_or_default();
        let mut complete = answers.len() == asked;
        let mut changed = false;
        let Ok(mut cache) = self.cache.lock() else {
            return false;
        };
        for (ip, answer) in answers {
            match answer {
                Ok(place) => {
                    cache.insert(ip, place);
                    changed = true;
                }
                Err(err) => {
                    complete = false;
                    tracing::debug!(%ip, %err, "ipinfo.io lookup failed");
                }
            }
        }
        if cache.len() > MAX_CACHED {
            cache.retain(|_, place| place.at + KEPT_SECS >= now);
            if cache.len() > MAX_CACHED {
                let mut ages: Vec<u64> = cache.values().map(|place| place.at).collect();
                let cutoff = *ages.select_nth_unstable(cache.len() - MAX_CACHED).1;
                cache.retain(|_, place| place.at > cutoff);
            }
        }
        for client in clients.iter_mut() {
            let Some(place) = client
                .ip
                .split('/')
                .next()
                .and_then(|ip| ip.parse::<IpAddr>().ok())
                .and_then(|ip| cache.get(&ip))
            else {
                continue;
            };
            if client.country.is_none() {
                client.country.clone_from(&place.country);
            }
            if client.asn.is_none() {
                client.asn.clone_from(&place.asn);
            }
            if client.as_name.is_none() {
                client.as_name.clone_from(&place.as_name);
            }
        }
        if changed {
            let snapshot = cache.clone();
            let path = self.path.clone();
            tokio::task::spawn_blocking(move || {
                if let Ok(bytes) = serde_json::to_vec(&snapshot)
                    && let Err(err) = atomic_write_private(&path, &bytes)
                {
                    tracing::warn!(%err, "Cannot save the ipinfo.io cache");
                }
            });
        }
        complete
    }
}
