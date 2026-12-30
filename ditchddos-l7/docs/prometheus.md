# Prometheus and Grafana

Every DitchDDoS node serves its own metrics at `/metrics`. Prometheus scrapes each node, so a
cluster is one scrape job with one target per node; the panel does not aggregate metrics.

## 1. Turn the endpoint on

Under **Settings → Metrics and logs**, or in `config.json` on each node:

```json
"metrics": {
  "enabled": true,
  "bind": "127.0.0.1:9100",
  "bearer_token": "a-random-secret-of-16-or-more-characters",
  "tls": { "cert_path": "metrics.crt", "key_path": "metrics.key" }
}
```

- `enabled` is on by default, on `127.0.0.1:9100`. A port that is already taken, by node_exporter
  for example, is logged and the node keeps running; pick another `bind`.
- A `bind` outside loopback needs `tls`, or the node refuses to start, because the metrics name your
  domains and rules. Relative certificate paths resolve against the base directory.
- `bearer_token` is optional and must be at least 16 characters. Without it anyone who reaches the
  port can read the metrics. Generate one with `openssl rand -hex 24`.
- `metrics` stays on its node: a cluster push never carries the token. Changing `bind` or `tls`
  needs a restart of that node.

Check it from the node itself:

```sh
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9100/metrics | head
```

## 2. Scrape it

A single node, scraped from the same host:

```yaml
scrape_configs:
  - job_name: ditchddos
    scrape_interval: 15s
    static_configs:
      - targets: ["127.0.0.1:9100"]
```

A cluster, scraped over the network with TLS and the token:

```yaml
scrape_configs:
  - job_name: ditchddos
    scrape_interval: 15s
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/ditchddos.token
    tls_config:
      # The CA that signed the nodes' metrics certificates; for self-signed ones, each certificate.
      ca_file: /etc/prometheus/ditchddos-ca.crt
    static_configs:
      - targets: ["edge-1.example.net:9100", "edge-2.example.net:9100"]
        labels:
          cluster: production
```

Put the token alone in the `credentials_file` (mode `0600`, owned by the Prometheus user). Every
node of a job needs the same token, or a job per token. Reload Prometheus and check that each target
is `UP` under **Status → Targets**.

## 3. Connect Grafana

1. **Connections → Data sources → Add data source → Prometheus.**
2. Set **Prometheus server URL** to your Prometheus, for example `http://prometheus:9090`, and
   **Save & test**. Grafana talks to Prometheus, never to the nodes.
3. **Dashboards → New → New dashboard → Add visualization**, pick the data source, and paste a
   query from below. Use **Time series** for rates, **Stat** for current values, and **Bar gauge**
   for top lists.
4. Add a dashboard variable `domain` with the query `label_values(ditchddos_requests_total, domain)`
   and use `{domain=~"$domain"}` in the queries to switch between domains.

Useful queries:

| Panel | PromQL |
| --- | --- |
| Requests per second by action | `sum by (action) (rate(ditchddos_requests_total[1m]))` |
| Share of requests stopped | `sum(rate(ditchddos_requests_total{action!="pass"}[5m])) / sum(rate(ditchddos_requests_total[5m]))` |
| Challenges per second | `sum by (domain) (rate(ditchddos_requests_total{action="challenge"}[1m]))` |
| Top rules that stopped requests | `topk(10, sum by (rule) (rate(ditchddos_requests_total{action!="pass"}[5m])))` |
| XDP drops per second by preset | `sum by (preset) (rate(ditchddos_xdp_dropped_packets_total[1m]))` |
| Live bans | `sum by (preset) (ditchddos_bans_active)` |
| Response time, 95th percentile | `histogram_quantile(0.95, sum by (le, domain) (rate(ditchddos_request_duration_seconds_bucket[5m])))` |
| Backend errors per second | `sum by (domain, kind) (rate(ditchddos_backend_errors_total[5m]))` |
| Cache hit ratio | `sum(rate(ditchddos_cache_requests_total{result="hit"}[5m])) / sum(rate(ditchddos_cache_requests_total[5m]))` |
| Days until a certificate expires | `(ditchddos_certificate_expiry_timestamp_seconds - time()) / 86400` |
| Share of post-quantum handshakes | `sum(rate(ditchddos_tls_handshakes_total{key_exchange="x25519mlkem768"}[1h])) / sum(rate(ditchddos_tls_handshakes_total[1h]))` |
| Nodes out of sync | `count(ditchddos_cluster_node_in_sync == 0)` |

`action` is one of `pass`, `drop`, `full-drop` (drop and ban) and `challenge`.

Ready-made dashboards are in [`grafana/`](grafana/): `ditchddos-prometheus.json` charts these
metrics, and `ditchddos-loki.json` the events an `event_export` sink of type `loki` sends (stopped
requests, bans, incidents, Under Attack switches and panel activity). Import them under
**Dashboards → New → Import** and pick the Prometheus or Loki data source.

## 4. Alert on it

```yaml
groups:
  - name: ditchddos
    rules:
      - alert: DitchDDoSXdpNotEnforced
        expr: ditchddos_xdp_enforced == 0
        for: 2m
        annotations:
          summary: "XDP is not dropping banned addresses on {{ $labels.instance }}"
      - alert: DitchDDoSEmergencyBypass
        expr: ditchddos_emergency_bypass == 1
        for: 30m
        annotations:
          summary: "{{ $labels.instance }} has filtered nothing for 30 minutes (ditchddos-emergency off)"
      - alert: DitchDDoSCertificateExpiring
        expr: (ditchddos_certificate_expiry_timestamp_seconds - time()) < 7 * 86400
        annotations:
          summary: "The certificate of {{ $labels.domain }} expires within a week"
      - alert: DitchDDoSFeedFailing
        expr: time() - ditchddos_feed_last_success_timestamp_seconds > 3 * 86400
        annotations:
          summary: "Feed {{ $labels.feed }} has not updated for three days"
      - alert: DitchDDoSNodeOutOfSync
        expr: ditchddos_cluster_node_in_sync == 0
        for: 10m
        annotations:
          summary: "Worker {{ $labels.node }} does not run the panel's configuration"
```

DitchDDoS detects attacks itself and reports them under **DDoS reports** and through the
notification channels; these rules cover what it cannot tell you about itself.

## 5. Every metric

Counters count since the node started, or since the XDP maps were created for the `xdp` ones, so
always take a `rate()` of them. A family appears once it has a value: the XDP families only on a node
with XDP, the ACME ones only for ACME domains.

### L7 traffic

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `ditchddos_requests_total` | counter | `domain`, `action`, `rule` | Requests by domain, WAF action and the rule that decided them. |
| `ditchddos_request_duration_seconds` | histogram | `domain` | Time from a request's arrival until its response head was ready. |
| `ditchddos_backend_duration_seconds` | histogram | `domain` | Time from picking a backend until its response head arrived. |
| `ditchddos_backend_errors_total` | counter | `domain`, `kind` | Failed backend attempts by kind, including those a failover recovered from. `saturated` is a backend at `max_requests_per_backend` for the whole wait, `client_limit` a client at `max_requests_per_client`. |
| `ditchddos_backend_request_limit` | gauge | `domain` | Requests an overloaded backend gets at once, or would get in observe mode; 0 while it is not limited. |
| `ditchddos_header_rules_skipped_total` | counter | `domain` | Header rules left out because a variable made their value invalid. |
| `ditchddos_active_connections` | gauge | `protocol` | Open client connections by protocol. |
| `ditchddos_under_attack` | gauge | `domain`, `source` | 1 while Under Attack mode is on for the domain, by what turned it on. |
| `ditchddos_client_tables_full_total` | counter | `table` | New clients a full per-client table left out, so only wider limits judged them. Tables: `rate_limit`, `rate_limit_network`, `scan`, `trust`, `pow_salts` (spent proof-of-work salts, which then go unrecorded), `upstream_clients` (clients counted for `max_requests_per_client`). |
| `ditchddos_waf_observed_requests_total` | counter | `domain`, `rule` | Requests that a rule in observe mode would have stopped. |
| `ditchddos_stream_connections` | gauge | `stream` | Open connections of a TCP or UDP stream. |
| `ditchddos_stream_connections_total` | counter | `stream`, `result` | New connections of a TCP or UDP stream, by what became of them. |
| `ditchddos_stream_bytes_total` | counter | `stream`, `direction` | Bytes a TCP or UDP stream passed on: in from clients, out to them. |

### Cache

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `ditchddos_cache_requests_total` | counter | `domain`, `result` | Cacheable requests by whether the response cache answered them. |
| `ditchddos_cache_hits_total` | counter | `domain`, `rule` | Cache hits by domain and cache rule. |
| `ditchddos_cache_misses_total` | counter | `domain`, `rule` | Cache misses by domain and cache rule. |
| `ditchddos_cache_stale_total` | counter | `domain`, `rule` | Stale cache responses served during revalidation or backend failure. |
| `ditchddos_cache_collapsed_waiters_total` | counter | `domain`, `rule` | Concurrent cache misses that waited on an in-flight origin request. |
| `ditchddos_cache_bytes_served_total` | counter | `domain`, `rule` | Response body bytes served from the cache by domain and rule. |

### XDP (L3/L4)

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `ditchddos_bans_active` | gauge | `preset` | Live bans by the preset that issued them. |
| `ditchddos_xdp_enforced` | gauge | — | 1 while XDP drops banned addresses on any interface, 0 while it runs on none and L7 rejects them itself. |
| `ditchddos_xdp_packets_total` | counter | `verdict` | Packets XDP let through, since its maps were created. |
| `ditchddos_xdp_dropped_packets_total` | counter | `preset` | Packets XDP dropped by preset, since its maps were created. |
| `ditchddos_link_bits_per_second` | gauge | `interface`, `direction` | Traffic of each watched network interface, before any filter. |
| `ditchddos_link_lost_packets_per_second` | gauge | `interface` | Packets the network card or its driver had no room for. |
| `ditchddos_link_used_percent` | gauge | `interface` | Incoming traffic as a share of the link's capacity, where that is known. |
| `ditchddos_carpet_networks` | gauge | — | Networks under an attack spread over many of their addresses. |
| `ditchddos_xdp_observed_packets_total` | counter | `preset` | Packets a preset that only observes would have dropped, since the maps were created. |
| `ditchddos_xdp_target_packets_total` | counter | `target`, `verdict` | Packets to each protected target, passed or dropped, since the maps were created. |
| `ditchddos_xdp_target_bytes_total` | counter | `target`, `verdict` | Bytes to each protected target, passed or dropped, since the maps were created. |
| `ditchddos_xdp_service_dropped_packets_total` | counter | `service`, `reason` | Packets the service filters of XDP dropped, since the maps were created. |
| `ditchddos_xdp_synproxy_active` | gauge | — | 1 while XDP answers SYNs to protected ports with cookies. |
| `ditchddos_xdp_synproxy_kernel_support` | gauge | — | 1 when attach found bpf_sk_assign_tcp_reqsk and TC ingress, 0 in budget_only. |
| `ditchddos_xdp_synproxy_validated_sources` | gauge | — | Sources that completed a cookie handshake and skip cookies until they expire. |
| `ditchddos_xdp_synproxy_events_total` | counter | `event` | SYN proxy events by kind, since its maps were created. |
| `ditchddos_xdp_quic_keyed` | gauge | — | 1 while XDP checks QUIC connection IDs against a key from this node. |

### Certificates

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `ditchddos_certificate_expiry_timestamp_seconds` | gauge | `domain`, `source` | When the certificate held for the domain expires. |
| `ditchddos_tls_handshakes_total` | counter | `transport`, `key_exchange` | Completed TLS handshakes on the public listeners by key exchange; x25519mlkem768 is post-quantum. |
| `ditchddos_acme_last_renewal_success` | gauge | `domain` | 1 if the last ACME order for the domain succeeded, 0 if it failed. |
| `ditchddos_acme_last_renewal_timestamp_seconds` | gauge | `domain` | When the last ACME order for the domain ended. |
| `ditchddos_acme_next_renewal_timestamp_seconds` | gauge | `domain` | When the next ACME order for the domain is due. Absent while auto-renew is off. |
| `ditchddos_acme_renewal_failures` | gauge | `domain` | ACME orders for the domain that failed in a row. |

### Feeds

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `ditchddos_feed_last_success_timestamp_seconds` | gauge | `feed` | When the feed last fetched a usable list, unchanged or not. |
| `ditchddos_feed_entries` | gauge | `feed`, `family` | Prefixes in the feed's set after aggregation, by address family. |
| `ditchddos_feed_failures_total` | counter | `feed` | Feed runs that failed or were rejected by a guard. |

### Cluster and node

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `ditchddos_cluster_node_in_sync` | gauge | `node` | 1 if the worker ended the last sync round in sync. |
| `ditchddos_cluster_node_last_success_timestamp_seconds` | gauge | `node` | When the worker last ended a sync round fully in sync. |
| `ditchddos_escalation_step` | gauge | `domain` | How far the answer to an attack has gone: 0 observe, 1 limit, 2 challenge, 3 ban, 4 upstream. An empty domain is the node. |
| `ditchddos_upstream_requests` | gauge | `method`, `state` | Requests to the provider that wait for approval (`suggested`) or are in force (`active`). |
| `ditchddos_bgp_session_up` | gauge | `peer` | 1 while the BGP session with the peer is established. |
| `ditchddos_shared_bans_total` | counter | `outcome` | Bans offered to the cluster (`offered`), and those taken from it (`accepted`) or refused (`refused_protected`, `refused_over_limit`). |
| `ditchddos_telemetry_events_dropped_total` | counter | — | Telemetry events dropped because the channel to the writer was full. |
| `ditchddos_panics_total` | counter | — | Panics since the process started; one in a critical task also restarts the node. |
| `ditchddos_emergency_bypass` | gauge | — | 1 while the emergency bypass is on and L7 filters nothing, 0 otherwise. |
| `ditchddos_export_events_total` | counter | `sink`, `outcome` | Events per export sink, sent or dropped because its queue was full or it failed. |
