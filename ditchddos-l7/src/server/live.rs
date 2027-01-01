//! Client connections open right now, for the panel's per-domain connection list.

use crate::server::connection::Activity;
use crate::server::metadata::{ConnectionMetadata, TransportSecurity};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::Instant;

/// Rows one node returns; the totals still count every connection.
pub const MAX_CONNECTION_LISTING: usize = 1000;
pub const MAX_ADDRESS_LISTING: usize = 100;
/// HTTP/2 and HTTP/3 may carry several of a certificate's names on one connection.
const MAX_DOMAINS_PER_CONNECTION: usize = 4;
const MAX_PATH_CHARS: usize = 200;

static REGISTRY: LazyLock<LiveConnections> = LazyLock::new(|| LiveConnections {
    open: DashMap::new(),
    next: AtomicU64::new(1),
});

pub(crate) fn registry() -> &'static LiveConnections {
    &REGISTRY
}

pub(crate) struct LiveConnections {
    open: DashMap<u64, Arc<LiveConnection>>,
    next: AtomicU64,
}

/// Where the counters a TCP connection already keeps come from; QUIC keeps its own.
pub(crate) enum Counters {
    Tcp(Arc<Activity>),
    Quic(quinn::Connection),
}

pub(crate) struct LiveConnection {
    id: u64,
    peer: SocketAddr,
    local: SocketAddr,
    proxied_client: Option<IpAddr>,
    transport: &'static str,
    tls_version: Option<&'static str>,
    sni: Option<String>,
    ja4: Option<String>,
    http2_fingerprint: Option<Arc<super::h2_fingerprint::Http2Fingerprint>>,
    post_quantum: bool,
    /// The configured domain the TLS handshake chose, before any request named one.
    handshake_domain: Option<String>,
    opened: Instant,
    counters: Counters,
    requests: AtomicU64,
    quic_in_flight: AtomicU32,
    /// Milliseconds after `opened` that the last request began, 0 before the first.
    last_request_ms: AtomicU64,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    domains: Vec<Arc<str>>,
    client: Option<IpAddr>,
    version: Option<&'static str>,
    last_request: Option<String>,
}

/// Removes the connection from the registry when the socket goes away.
pub(crate) struct LiveGuard(Arc<LiveConnection>);

impl LiveGuard {
    pub(crate) fn connection(&self) -> Arc<LiveConnection> {
        Arc::clone(&self.0)
    }
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        REGISTRY.open.remove(&self.0.id);
    }
}

/// Counts an HTTP/3 request stream for as long as it lives.
pub(crate) struct QuicRequest(Arc<LiveConnection>);

impl Drop for QuicRequest {
    fn drop(&mut self) {
        self.0.quic_in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl LiveConnections {
    pub(crate) fn open(
        &self,
        meta: &ConnectionMetadata,
        handshake_domain: Option<String>,
        counters: Counters,
    ) -> LiveGuard {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let connection = Arc::new(LiveConnection::new(id, meta, handshake_domain, counters));
        self.open.insert(id, Arc::clone(&connection));
        LiveGuard(connection)
    }

    pub(crate) fn len(&self) -> usize {
        self.open.len()
    }

    /// The listing, built away from the reactor as it visits every open connection.
    pub(crate) async fn listing_off_reactor(domain: String, filter: String) -> ConnectionListing {
        tokio::task::spawn_blocking(move || registry().listing(&domain, &filter))
            .await
            .unwrap_or_default()
    }

    /// Connections that carried a request for `domain`, or whose handshake chose it and that have
    /// sent none yet. `filter` keeps those whose client or peer address contains it.
    pub(crate) fn listing(&self, domain: &str, filter: &str) -> ConnectionListing {
        let filter = filter.trim();
        let mut rows = Vec::new();
        let mut addresses: HashMap<IpAddr, AddressCount> = HashMap::new();
        let mut total = 0;
        for entry in &self.open {
            let Some(row) = entry.value().row_for(domain) else {
                continue;
            };
            total += 1;
            let address = addresses.entry(row.client).or_insert_with(|| AddressCount {
                client: row.client,
                connections: 0,
                requests: 0,
                in_flight: 0,
            });
            address.connections += 1;
            address.requests += row.requests;
            address.in_flight += row.in_flight;
            if filter.is_empty()
                || row.client.to_string().contains(filter)
                || row.peer.to_string().contains(filter)
            {
                rows.push(row);
            }
        }
        let matching = rows.len();
        rows.sort_unstable_by(|a, b| a.client.cmp(&b.client).then(b.age_ms.cmp(&a.age_ms)));
        rows.truncate(MAX_CONNECTION_LISTING);
        let distinct = addresses.len();
        let mut by_address: Vec<AddressCount> = addresses.into_values().collect();
        by_address.sort_unstable_by(|a, b| {
            b.connections
                .cmp(&a.connections)
                .then(b.requests.cmp(&a.requests))
                .then(a.client.cmp(&b.client))
        });
        by_address.truncate(MAX_ADDRESS_LISTING);
        ConnectionListing {
            total,
            matching,
            addresses: distinct,
            node_open: self.len(),
            connections: rows,
            by_address,
        }
    }
}

impl LiveConnection {
    fn new(
        id: u64,
        meta: &ConnectionMetadata,
        handshake_domain: Option<String>,
        counters: Counters,
    ) -> Self {
        let (transport, tls_version, sni, ja4) = match &meta.security {
            TransportSecurity::Plaintext => ("http", None, None, None),
            TransportSecurity::Tls {
                version, sni, ja4, ..
            } => ("https", Some(version.as_str()), sni.clone(), ja4.as_ref()),
            TransportSecurity::Quic { sni, ja4, .. } => {
                ("quic", Some("TLS 1.3"), sni.clone(), ja4.as_ref())
            }
        };
        Self {
            id,
            peer: meta.peer_addr,
            local: meta.local_addr,
            proxied_client: meta.proxied_client.map(|client| client.ip().to_canonical()),
            transport,
            tls_version,
            sni,
            ja4: ja4.map(ToString::to_string),
            http2_fingerprint: meta.http2_fingerprint.clone(),
            post_quantum: meta.is_post_quantum(),
            handshake_domain,
            opened: Instant::now(),
            counters,
            requests: AtomicU64::new(0),
            quic_in_flight: AtomicU32::new(0),
            last_request_ms: AtomicU64::new(0),
            state: Mutex::new(State::default()),
        }
    }

    /// One outside the registry, for tests that dispatch requests without a socket.
    #[cfg(test)]
    pub(crate) fn unlisted(meta: &ConnectionMetadata) -> Arc<Self> {
        Arc::new(Self::new(
            0,
            meta,
            None,
            Counters::Tcp(Activity::new(false)),
        ))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.opened.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Called for every request that reached a configured domain.
    pub(crate) fn saw(
        &self,
        domain: &str,
        client: IpAddr,
        version: http::Version,
        method: &http::Method,
        path: &str,
    ) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.last_request_ms
            .store(self.elapsed_ms().max(1), Ordering::Relaxed);
        let cut = path
            .char_indices()
            .nth(MAX_PATH_CHARS)
            .map_or(path, |(at, _)| &path[..at]);
        let mut state = self.state();
        if !state.domains.iter().any(|seen| &**seen == domain)
            && state.domains.len() < MAX_DOMAINS_PER_CONNECTION
        {
            state.domains.push(Arc::from(domain));
        }
        state.client = Some(client);
        state.version = Some(version_label(version));
        match &mut state.last_request {
            Some(last) => {
                last.clear();
                last.push_str(method.as_str());
                last.push(' ');
                last.push_str(cut);
            }
            None => state.last_request = Some(format!("{method} {cut}")),
        }
    }

    pub(crate) fn begin_quic_request(self: &Arc<Self>) -> QuicRequest {
        self.quic_in_flight.fetch_add(1, Ordering::AcqRel);
        QuicRequest(Arc::clone(self))
    }

    fn row_for(&self, domain: &str) -> Option<ConnectionInfo> {
        let requests = self.requests.load(Ordering::Relaxed);
        let state = self.state();
        let belongs = state.domains.iter().any(|seen| &**seen == domain)
            || (state.domains.is_empty() && self.handshake_domain.as_deref() == Some(domain));
        if !belongs {
            return None;
        }
        let client = state
            .client
            .or(self.proxied_client)
            .unwrap_or_else(|| self.peer.ip().to_canonical());
        let version = state.version;
        let last_request = state.last_request.clone();
        let other_domains = state
            .domains
            .iter()
            .filter(|seen| &***seen != domain)
            .map(ToString::to_string)
            .collect();
        drop(state);

        let (in_flight, sent_bytes) = match &self.counters {
            Counters::Tcp(activity) => (activity.in_flight(), activity.written()),
            Counters::Quic(conn) => (
                self.quic_in_flight.load(Ordering::Acquire),
                conn.stats().udp_tx.bytes,
            ),
        };
        let age_ms = self.elapsed_ms();
        let last = self.last_request_ms.load(Ordering::Relaxed);
        Some(ConnectionInfo {
            client,
            peer: self.peer,
            local_port: self.local.port(),
            transport: self.transport.to_owned(),
            protocol: version.map(str::to_owned),
            tls_version: self.tls_version.map(str::to_owned),
            sni: self.sni.clone(),
            ja4: self.ja4.clone(),
            http2_fingerprint: self
                .http2_fingerprint
                .as_ref()
                .and_then(|slot| slot.get().cloned()),
            post_quantum: self.post_quantum,
            age_ms,
            idle_ms: if last == 0 {
                age_ms
            } else {
                age_ms.saturating_sub(last)
            },
            requests,
            in_flight,
            sent_bytes,
            last_request,
            other_domains,
        })
    }
}

const fn version_label(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_2 => "HTTP/2",
        http::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
}

/// One node's open connections for a domain. Every field defaults so that a node on a newer
/// release may add more.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionListing {
    /// Open connections for the domain.
    pub total: usize,
    /// Of those, the ones the filter kept, before the row cap.
    pub matching: usize,
    /// Distinct client addresses among `total`.
    pub addresses: usize,
    /// Every client connection open on the node, for any domain or none yet.
    pub node_open: usize,
    pub connections: Vec<ConnectionInfo>,
    /// The busiest client addresses, ignoring the filter.
    pub by_address: Vec<AddressCount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    /// The client as the WAF sees it: from the PROXY header or a trusted forwarding header.
    pub client: IpAddr,
    /// The TCP or UDP peer, a proxy when it differs from `client`.
    pub peer: SocketAddr,
    pub local_port: u16,
    /// `http`, `https` or `quic`.
    pub transport: String,
    /// The HTTP version of the last request, `None` before the first.
    pub protocol: Option<String>,
    pub tls_version: Option<String>,
    pub sni: Option<String>,
    pub ja4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_fingerprint: Option<String>,
    pub post_quantum: bool,
    pub age_ms: u64,
    /// Since the last request began, or since the connection opened.
    pub idle_ms: u64,
    pub requests: u64,
    pub in_flight: u32,
    pub sent_bytes: u64,
    /// Method and path of the last request, without the query.
    pub last_request: Option<String>,
    /// Other domains the same connection carried requests for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressCount {
    pub client: IpAddr,
    pub connections: usize,
    pub requests: u64,
    pub in_flight: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plaintext(peer: &str) -> ConnectionMetadata {
        ConnectionMetadata::plaintext(
            peer.parse().expect("peer"),
            "192.0.2.10:80".parse().expect("local"),
        )
    }

    fn tcp() -> Counters {
        Counters::Tcp(Activity::new(false))
    }

    #[test]
    fn lists_only_connections_of_the_domain_and_forgets_closed_ones() {
        let registry = registry();
        let a = registry.open(&plaintext("198.51.100.1:4000"), None, tcp());
        let b = registry.open(&plaintext("198.51.100.2:4000"), None, tcp());
        let idle = registry.open(
            &plaintext("198.51.100.3:4000"),
            Some("live-a.test".into()),
            tcp(),
        );
        let client: IpAddr = "203.0.113.9".parse().expect("ip");
        a.connection().saw(
            "live-a.test",
            client,
            http::Version::HTTP_11,
            &http::Method::GET,
            "/index.html",
        );
        b.connection().saw(
            "live-b.test",
            "198.51.100.2".parse().expect("ip"),
            http::Version::HTTP_2,
            &http::Method::POST,
            "/x",
        );

        let listing = registry.listing("live-a.test", "");
        assert_eq!(listing.total, 2);
        assert_eq!(listing.addresses, 2);
        let row = listing
            .connections
            .iter()
            .find(|row| row.requests == 1)
            .expect("row of a");
        assert_eq!(row.client, client);
        assert_eq!(
            row.peer,
            "198.51.100.1:4000".parse::<SocketAddr>().expect("peer")
        );
        assert_eq!(row.protocol.as_deref(), Some("HTTP/1.1"));
        assert_eq!(row.last_request.as_deref(), Some("GET /index.html"));

        assert_eq!(
            registry
                .listing("live-a.test", "203.0.113")
                .connections
                .len(),
            1
        );
        drop(idle);
        drop(a);
        assert_eq!(registry.listing("live-a.test", "").total, 0);
        assert_eq!(registry.listing("live-b.test", "").total, 1);
    }

    #[test]
    fn a_handshake_domain_gives_way_to_the_requests() {
        let registry = registry();
        let guard = registry.open(
            &plaintext("198.51.100.4:4000"),
            Some("live-c.test".into()),
            tcp(),
        );
        assert_eq!(registry.listing("live-c.test", "").total, 1);
        guard.connection().saw(
            "live-d.test",
            "198.51.100.4".parse().expect("ip"),
            http::Version::HTTP_2,
            &http::Method::GET,
            "/",
        );
        assert_eq!(registry.listing("live-c.test", "").total, 0);
        assert_eq!(registry.listing("live-d.test", "").total, 1);
    }

    #[test]
    fn long_paths_are_cut() {
        let guard = registry().open(&plaintext("198.51.100.5:4000"), None, tcp());
        let path = format!("/{}", "ä".repeat(500));
        guard.connection().saw(
            "live-e.test",
            "198.51.100.5".parse().expect("ip"),
            http::Version::HTTP_11,
            &http::Method::GET,
            &path,
        );
        let listing = registry().listing("live-e.test", "");
        let last = listing.connections[0]
            .last_request
            .as_deref()
            .expect("last");
        assert_eq!(last.chars().count(), "GET ".len() + MAX_PATH_CHARS);
    }
}
