use serde::Serialize;

/// One metric family as `/metrics` exposes it, for the panel's guide and `docs/prometheus.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Family {
    pub name: &'static str,
    pub kind: &'static str,
    pub labels: &'static [&'static str],
    pub group: &'static str,
    pub help: &'static str,
}

const L7: &str = "L7 traffic";
const CACHE: &str = "Cache";
const XDP: &str = "XDP (L3/L4)";
const TLS: &str = "Certificates";
const FEEDS: &str = "Feeds";
const CLUSTER: &str = "Cluster and node";

macro_rules! families {
    ($($ident:ident = (
        $name:literal, $kind:literal, [$($label:literal),*], $group:expr, $help:literal $(,)?
    );)*) => {
        $(
            pub(crate) const $ident: Family = Family {
                name: $name,
                kind: $kind,
                labels: &[$($label),*],
                group: $group,
                help: $help,
            };
        )*

        pub const CATALOG: &[Family] = &[$($ident),*];

        #[cfg(test)]
        const IDENTS: &[&str] = &[$(stringify!($ident)),*];
    };
}

families! {
    EXPORT_EVENTS_TOTAL = (
        "ditchddos_export_events_total",
        "counter",
        ["sink", "outcome"],
        CLUSTER,
        "Events per export sink, sent or dropped because its queue was full or it failed."
    );
    REQUESTS_TOTAL = (
        "ditchddos_requests_total",
        "counter",
        ["domain", "action", "rule"],
        L7,
        "Requests by domain, WAF action and the rule that decided them."
    );
    REQUEST_DURATION_SECONDS = (
        "ditchddos_request_duration_seconds",
        "histogram",
        ["domain"],
        L7,
        "Time from a request's arrival until its response head was ready."
    );
    BACKEND_DURATION_SECONDS = (
        "ditchddos_backend_duration_seconds",
        "histogram",
        ["domain"],
        L7,
        "Time from picking a backend until its response head arrived."
    );
    BACKEND_ERRORS_TOTAL = (
        "ditchddos_backend_errors_total",
        "counter",
        ["domain", "kind"],
        L7,
        "Failed backend attempts by kind, including those a failover recovered from."
    );
    BACKEND_REQUEST_LIMIT = (
        "ditchddos_backend_request_limit",
        "gauge",
        ["domain"],
        L7,
        "Requests an overloaded backend gets at once, or would get in observe mode; 0 while it is not limited."
    );
    HEADER_RULES_SKIPPED_TOTAL = (
        "ditchddos_header_rules_skipped_total",
        "counter",
        ["domain"],
        L7,
        "Header rules left out because a variable made their value invalid."
    );
    ACTIVE_CONNECTIONS = (
        "ditchddos_active_connections",
        "gauge",
        ["protocol"],
        L7,
        "Open client connections by protocol."
    );
    UNDER_ATTACK = (
        "ditchddos_under_attack",
        "gauge",
        ["domain", "source"],
        L7,
        "1 while Under Attack mode is on for the domain, by what turned it on."
    );
    LINK_BITS_PER_SECOND = (
        "ditchddos_link_bits_per_second",
        "gauge",
        ["interface", "direction"],
        XDP,
        "Traffic of each watched network interface, before any filter."
    );
    LINK_LOST_PACKETS_PER_SECOND = (
        "ditchddos_link_lost_packets_per_second",
        "gauge",
        ["interface"],
        XDP,
        "Packets the network card or its driver had no room for."
    );
    LINK_USED_PERCENT = (
        "ditchddos_link_used_percent",
        "gauge",
        ["interface"],
        XDP,
        "Incoming traffic as a share of the link's capacity, where that is known."
    );
    CARPET_NETWORKS = (
        "ditchddos_carpet_networks",
        "gauge",
        [],
        XDP,
        "Networks under an attack spread over many of their addresses."
    );
    ESCALATION_STEP = (
        "ditchddos_escalation_step",
        "gauge",
        ["domain"],
        CLUSTER,
        "How far the answer to an attack has gone: 0 observe, 1 limit, 2 challenge, 3 ban, 4 upstream. An empty domain is the node."
    );
    UPSTREAM_REQUESTS = (
        "ditchddos_upstream_requests",
        "gauge",
        ["method", "state"],
        CLUSTER,
        "Requests to the provider that wait for approval or are in force."
    );
    BGP_SESSION_UP = (
        "ditchddos_bgp_session_up",
        "gauge",
        ["peer"],
        CLUSTER,
        "1 while the BGP session with the peer is established."
    );
    SHARED_BANS_TOTAL = (
        "ditchddos_shared_bans_total",
        "counter",
        ["outcome"],
        CLUSTER,
        "Bans offered to the cluster, and those taken from it or refused."
    );
    CLIENT_TABLES_FULL_TOTAL = (
        "ditchddos_client_tables_full_total",
        "counter",
        ["table"],
        L7,
        "New clients a full per-client table left out, so only wider limits judged them."
    );
    WAF_OBSERVED_REQUESTS_TOTAL = (
        "ditchddos_waf_observed_requests_total",
        "counter",
        ["domain", "rule"],
        L7,
        "Requests that a rule in observe mode would have stopped."
    );
    STREAM_CONNECTIONS = (
        "ditchddos_stream_connections",
        "gauge",
        ["stream"],
        L7,
        "Open connections of a TCP or UDP stream."
    );
    STREAM_CONNECTIONS_TOTAL = (
        "ditchddos_stream_connections_total",
        "counter",
        ["stream", "result"],
        L7,
        "New connections of a TCP or UDP stream, by what became of them."
    );
    STREAM_BYTES_TOTAL = (
        "ditchddos_stream_bytes_total",
        "counter",
        ["stream", "direction"],
        L7,
        "Bytes a TCP or UDP stream passed on: in from clients, out to them."
    );
    CACHE_REQUESTS_TOTAL = (
        "ditchddos_cache_requests_total",
        "counter",
        ["domain", "result"],
        CACHE,
        "Cacheable requests by whether the response cache answered them."
    );
    CACHE_HITS_TOTAL = (
        "ditchddos_cache_hits_total",
        "counter",
        ["domain", "rule"],
        CACHE,
        "Cache hits by domain and cache rule."
    );
    CACHE_MISSES_TOTAL = (
        "ditchddos_cache_misses_total",
        "counter",
        ["domain", "rule"],
        CACHE,
        "Cache misses by domain and cache rule."
    );
    CACHE_STALE_TOTAL = (
        "ditchddos_cache_stale_total",
        "counter",
        ["domain", "rule"],
        CACHE,
        "Stale cache responses served during revalidation or backend failure."
    );
    CACHE_COLLAPSED_WAITERS_TOTAL = (
        "ditchddos_cache_collapsed_waiters_total",
        "counter",
        ["domain", "rule"],
        CACHE,
        "Concurrent cache misses that waited on an in-flight origin request."
    );
    CACHE_BYTES_SERVED_TOTAL = (
        "ditchddos_cache_bytes_served_total",
        "counter",
        ["domain", "rule"],
        CACHE,
        "Response body bytes served from the cache by domain and rule."
    );
    BANS_ACTIVE = (
        "ditchddos_bans_active",
        "gauge",
        ["preset"],
        XDP,
        "Live bans by the preset that issued them."
    );
    XDP_ENFORCED = (
        "ditchddos_xdp_enforced",
        "gauge",
        [],
        XDP,
        "1 while an attached XDP program drops banned addresses, 0 while L7 rejects them itself."
    );
    XDP_PACKETS_TOTAL = (
        "ditchddos_xdp_packets_total",
        "counter",
        ["verdict"],
        XDP,
        "Packets XDP let through, since its maps were created."
    );
    XDP_DROPPED_PACKETS_TOTAL = (
        "ditchddos_xdp_dropped_packets_total",
        "counter",
        ["preset"],
        XDP,
        "Packets XDP dropped by preset, since its maps were created."
    );
    XDP_OBSERVED_PACKETS_TOTAL = (
        "ditchddos_xdp_observed_packets_total",
        "counter",
        ["preset"],
        XDP,
        "Packets a preset that only observes would have dropped, since the maps were created."
    );
    XDP_TARGET_PACKETS_TOTAL = (
        "ditchddos_xdp_target_packets_total",
        "counter",
        ["target", "verdict"],
        XDP,
        "Packets to each protected target, passed or dropped, since the maps were created."
    );
    XDP_TARGET_BYTES_TOTAL = (
        "ditchddos_xdp_target_bytes_total",
        "counter",
        ["target", "verdict"],
        XDP,
        "Bytes to each protected target, passed or dropped, since the maps were created."
    );
    XDP_SERVICE_DROPPED_PACKETS_TOTAL = (
        "ditchddos_xdp_service_dropped_packets_total",
        "counter",
        ["service", "reason"],
        XDP,
        "Packets the service filters of XDP dropped, since the maps were created."
    );
    XDP_SYNPROXY_ACTIVE = (
        "ditchddos_xdp_synproxy_active",
        "gauge",
        [],
        XDP,
        "1 while XDP answers SYNs to protected ports with cookies."
    );
    XDP_SYNPROXY_KERNEL_SUPPORT = (
        "ditchddos_xdp_synproxy_kernel_support",
        "gauge",
        [],
        XDP,
        "1 when attach found bpf_sk_assign_tcp_reqsk and TC ingress, 0 in budget_only."
    );
    XDP_SYNPROXY_VALIDATED_SOURCES = (
        "ditchddos_xdp_synproxy_validated_sources",
        "gauge",
        [],
        XDP,
        "Sources that completed a cookie handshake and skip cookies until they expire."
    );
    XDP_SYNPROXY_EVENTS_TOTAL = (
        "ditchddos_xdp_synproxy_events_total",
        "counter",
        ["event"],
        XDP,
        "SYN proxy events by kind, since its maps were created."
    );
    XDP_QUIC_KEYED = (
        "ditchddos_xdp_quic_keyed",
        "gauge",
        [],
        XDP,
        "1 while XDP checks QUIC connection IDs against a key from this node."
    );
    CERTIFICATE_EXPIRY_TIMESTAMP_SECONDS = (
        "ditchddos_certificate_expiry_timestamp_seconds",
        "gauge",
        ["domain", "source"],
        TLS,
        "When the certificate held for the domain expires."
    );
    TLS_HANDSHAKES_TOTAL = (
        "ditchddos_tls_handshakes_total",
        "counter",
        ["transport", "key_exchange"],
        TLS,
        "Completed TLS handshakes on the public listeners by key exchange; x25519mlkem768 is post-quantum."
    );
    ACME_LAST_RENEWAL_SUCCESS = (
        "ditchddos_acme_last_renewal_success",
        "gauge",
        ["domain"],
        TLS,
        "1 if the last ACME order for the domain succeeded, 0 if it failed."
    );
    ACME_LAST_RENEWAL_TIMESTAMP_SECONDS = (
        "ditchddos_acme_last_renewal_timestamp_seconds",
        "gauge",
        ["domain"],
        TLS,
        "When the last ACME order for the domain ended."
    );
    ACME_NEXT_RENEWAL_TIMESTAMP_SECONDS = (
        "ditchddos_acme_next_renewal_timestamp_seconds",
        "gauge",
        ["domain"],
        TLS,
        "When the next ACME order for the domain is due. Absent while auto-renew is off."
    );
    ACME_RENEWAL_FAILURES = (
        "ditchddos_acme_renewal_failures",
        "gauge",
        ["domain"],
        TLS,
        "ACME orders for the domain that failed in a row."
    );
    FEED_LAST_SUCCESS_TIMESTAMP_SECONDS = (
        "ditchddos_feed_last_success_timestamp_seconds",
        "gauge",
        ["feed"],
        FEEDS,
        "When the feed last fetched a usable list, unchanged or not."
    );
    FEED_ENTRIES = (
        "ditchddos_feed_entries",
        "gauge",
        ["feed", "family"],
        FEEDS,
        "Prefixes in the feed's set after aggregation, by address family."
    );
    FEED_FAILURES_TOTAL = (
        "ditchddos_feed_failures_total",
        "counter",
        ["feed"],
        FEEDS,
        "Feed runs that failed or were rejected by a guard."
    );
    CLUSTER_NODE_IN_SYNC = (
        "ditchddos_cluster_node_in_sync",
        "gauge",
        ["node"],
        CLUSTER,
        "1 if the worker ended the last sync round in sync."
    );
    CLUSTER_NODE_LAST_SUCCESS_TIMESTAMP_SECONDS = (
        "ditchddos_cluster_node_last_success_timestamp_seconds",
        "gauge",
        ["node"],
        CLUSTER,
        "When the worker last ended a sync round fully in sync."
    );
    TELEMETRY_EVENTS_DROPPED_TOTAL = (
        "ditchddos_telemetry_events_dropped_total",
        "counter",
        [],
        CLUSTER,
        "Telemetry events dropped because the channel to the writer was full."
    );
    EMERGENCY_BYPASS = (
        "ditchddos_emergency_bypass",
        "gauge",
        [],
        CLUSTER,
        "1 while the emergency bypass is on and L7 filters nothing, 0 otherwise."
    );
    PANICS_TOTAL = (
        "ditchddos_panics_total",
        "counter",
        [],
        CLUSTER,
        "Panics since the process started; one in a critical task also restarts the node."
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const SOURCES: [&str; 2] = [include_str!("mod.rs"), include_str!("server.rs")];

    fn named_in_sources() -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        for source in SOURCES {
            let mut rest = source;
            while let Some(start) = rest.find("\"ditchddos_") {
                let tail = &rest[start + 1..];
                let end = tail.find('"').unwrap_or(tail.len());
                let name = &tail[..end];
                if name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    && !["_bucket", "_sum", "_count"]
                        .iter()
                        .any(|suffix| name.ends_with(suffix))
                {
                    names.insert(name.to_string());
                }
                rest = &tail[end..];
            }
        }
        names
    }

    #[test]
    fn the_code_names_families_only_through_the_catalog() {
        let listed: BTreeSet<&str> = CATALOG.iter().map(|family| family.name).collect();
        assert_eq!(listed.len(), CATALOG.len(), "a family is listed twice");
        assert_eq!(named_in_sources(), BTreeSet::new());
        for ident in IDENTS {
            assert!(
                SOURCES
                    .iter()
                    .any(|source| source.contains(&format!("catalog::{ident}"))),
                "{ident} is listed but never exposed"
            );
        }
    }

    #[test]
    fn the_guide_documents_every_family() {
        let guide = include_str!("../../docs/prometheus.md");
        for family in CATALOG {
            assert!(
                guide.contains(&format!("`{}`", family.name)),
                "{} is missing",
                family.name
            );
        }
    }
}
