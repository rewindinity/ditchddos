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

macro_rules! family {
    ($name:literal, $kind:literal, [$($label:literal),*], $group:expr, $help:literal) => {
        Family { name: $name, kind: $kind, labels: &[$($label),*], group: $group, help: $help }
    };
}

pub const CATALOG: &[Family] = &[
    family!(
        "ditchddos_export_events_total",
        "counter",
        ["sink", "outcome"],
        CLUSTER,
        "Events per export sink, sent or dropped because its queue was full or it failed."
    ),
    family!(
        "ditchddos_requests_total",
        "counter",
        ["domain", "action", "rule"],
        L7,
        "Requests by domain, WAF action and the rule that decided them."
    ),
    family!(
        "ditchddos_request_duration_seconds",
        "histogram",
        ["domain"],
        L7,
        "Time from a request's arrival until its response head was ready."
    ),
    family!(
        "ditchddos_backend_duration_seconds",
        "histogram",
        ["domain"],
        L7,
        "Time from picking a backend until its response head arrived."
    ),
    family!(
        "ditchddos_backend_errors_total",
        "counter",
        ["domain", "kind"],
        L7,
        "Failed backend attempts by kind, including those a failover recovered from."
    ),
    family!(
        "ditchddos_header_rules_skipped_total",
        "counter",
        ["domain"],
        L7,
        "Header rules left out because a variable made their value invalid."
    ),
    family!(
        "ditchddos_active_connections",
        "gauge",
        ["protocol"],
        L7,
        "Open client connections by protocol."
    ),
    family!(
        "ditchddos_under_attack",
        "gauge",
        ["domain", "source"],
        L7,
        "1 while Under Attack mode is on for the domain, by what turned it on."
    ),
    family!(
        "ditchddos_client_tables_full_total",
        "counter",
        ["table"],
        L7,
        "New clients a full per-client table left out, so only wider limits judged them."
    ),
    family!(
        "ditchddos_cache_requests_total",
        "counter",
        ["domain", "result"],
        CACHE,
        "Cacheable requests by whether the response cache answered them."
    ),
    family!(
        "ditchddos_cache_hits_total",
        "counter",
        ["domain", "rule"],
        CACHE,
        "Cache hits by domain and cache rule."
    ),
    family!(
        "ditchddos_cache_misses_total",
        "counter",
        ["domain", "rule"],
        CACHE,
        "Cache misses by domain and cache rule."
    ),
    family!(
        "ditchddos_cache_stale_total",
        "counter",
        ["domain", "rule"],
        CACHE,
        "Stale cache responses served during revalidation or backend failure."
    ),
    family!(
        "ditchddos_cache_collapsed_waiters_total",
        "counter",
        ["domain", "rule"],
        CACHE,
        "Concurrent cache misses that waited on an in-flight origin request."
    ),
    family!(
        "ditchddos_cache_bytes_served_total",
        "counter",
        ["domain", "rule"],
        CACHE,
        "Response body bytes served from the cache by domain and rule."
    ),
    family!(
        "ditchddos_bans_active",
        "gauge",
        ["preset"],
        XDP,
        "Live bans by the preset that issued them."
    ),
    family!(
        "ditchddos_xdp_enforced",
        "gauge",
        [],
        XDP,
        "1 while an attached XDP program drops banned addresses, 0 while L7 rejects them itself."
    ),
    family!(
        "ditchddos_xdp_packets_total",
        "counter",
        ["verdict"],
        XDP,
        "Packets XDP let through, since its maps were created."
    ),
    family!(
        "ditchddos_xdp_dropped_packets_total",
        "counter",
        ["preset"],
        XDP,
        "Packets XDP dropped by preset, since its maps were created."
    ),
    family!(
        "ditchddos_xdp_synproxy_active",
        "gauge",
        [],
        XDP,
        "1 while XDP answers SYNs to protected ports with cookies."
    ),
    family!(
        "ditchddos_xdp_synproxy_kernel_support",
        "gauge",
        [],
        XDP,
        "1 when attach found bpf_sk_assign_tcp_reqsk and TC ingress, 0 in budget_only."
    ),
    family!(
        "ditchddos_xdp_synproxy_validated_sources",
        "gauge",
        [],
        XDP,
        "Sources that completed a cookie handshake and skip cookies until they expire."
    ),
    family!(
        "ditchddos_xdp_synproxy_events_total",
        "counter",
        ["event"],
        XDP,
        "SYN proxy events by kind, since its maps were created."
    ),
    family!(
        "ditchddos_xdp_quic_keyed",
        "gauge",
        [],
        XDP,
        "1 while XDP checks QUIC connection IDs against a key from this node."
    ),
    family!(
        "ditchddos_certificate_expiry_timestamp_seconds",
        "gauge",
        ["domain", "source"],
        TLS,
        "When the certificate held for the domain expires."
    ),
    family!(
        "ditchddos_acme_last_renewal_success",
        "gauge",
        ["domain"],
        TLS,
        "1 if the last ACME order for the domain succeeded, 0 if it failed."
    ),
    family!(
        "ditchddos_acme_last_renewal_timestamp_seconds",
        "gauge",
        ["domain"],
        TLS,
        "When the last ACME order for the domain ended."
    ),
    family!(
        "ditchddos_acme_next_renewal_timestamp_seconds",
        "gauge",
        ["domain"],
        TLS,
        "When the next ACME order for the domain is due. Absent while auto-renew is off."
    ),
    family!(
        "ditchddos_acme_renewal_failures",
        "gauge",
        ["domain"],
        TLS,
        "ACME orders for the domain that failed in a row."
    ),
    family!(
        "ditchddos_feed_last_success_timestamp_seconds",
        "gauge",
        ["feed"],
        FEEDS,
        "When the feed last fetched a usable list, unchanged or not."
    ),
    family!(
        "ditchddos_feed_entries",
        "gauge",
        ["feed", "family"],
        FEEDS,
        "Prefixes in the feed's set after aggregation, by address family."
    ),
    family!(
        "ditchddos_feed_failures_total",
        "counter",
        ["feed"],
        FEEDS,
        "Feed runs that failed or were rejected by a guard."
    ),
    family!(
        "ditchddos_cluster_node_in_sync",
        "gauge",
        ["node"],
        CLUSTER,
        "1 if the worker ended the last sync round in sync."
    ),
    family!(
        "ditchddos_cluster_node_last_success_timestamp_seconds",
        "gauge",
        ["node"],
        CLUSTER,
        "When the worker last ended a sync round fully in sync."
    ),
    family!(
        "ditchddos_telemetry_events_dropped_total",
        "counter",
        [],
        CLUSTER,
        "Telemetry events dropped because the channel to the writer was full."
    ),
    family!(
        "ditchddos_emergency_bypass",
        "gauge",
        [],
        CLUSTER,
        "1 while the emergency bypass is on and L7 filters nothing, 0 otherwise."
    ),
    family!(
        "ditchddos_panics_total",
        "counter",
        [],
        CLUSTER,
        "Panics since the process started; one in a critical task also restarts the node."
    ),
];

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
    fn the_catalog_lists_exactly_the_families_the_code_exposes() {
        let listed: BTreeSet<String> = CATALOG
            .iter()
            .map(|family| family.name.to_string())
            .collect();
        assert_eq!(listed.len(), CATALOG.len(), "a family is listed twice");
        assert_eq!(listed, named_in_sources());
        for family in CATALOG {
            assert!(
                SOURCES
                    .iter()
                    .any(|source| source.contains(&format!("\"{}\"", family.help))),
                "{}: the help text differs from the code",
                family.name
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
