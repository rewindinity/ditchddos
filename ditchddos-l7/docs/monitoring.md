# Monitoring and event export

The Prometheus endpoint, what it exports, queries and alerting rules, and sending events to syslog, files, Loki or OpenTelemetry. A step-by-step guide is in [prometheus.md](prometheus.md).

Back to the [ditchddos-l7 README](../README.md).

## Built-in statistics

With a PostgreSQL database under **Settings → Statistics**, the panel shows traffic without any
other tool:

- **Overview**: requests, verdicts, bandwidth and the post-quantum share for 1 hour to 30 days.
- **Analytics & logs**: 1 hour to 1 year, each figure against the range before it, requests over
  time, the encryption mix (plaintext, classic TLS, post-quantum TLS) over time, every domain with
  its stopped share, bandwidth and post-quantum share, every node of the cluster, and with `full`
  recording the top countries, networks, clients, paths, rules, status codes and TLS key exchanges.
- **A domain's overview**: the same for one domain, from its last 15 minutes to a year.

Post-quantum TLS is the hybrid X25519MLKEM768 key exchange (`listeners.post_quantum`, on by
default); a request counts as post-quantum when its connection used it, over TCP or QUIC.

Ranges up to `telemetry.overall_retention_hours` come from the 10-second totals; longer ones from
hourly totals per domain and node, kept for `telemetry.history_retention_days` (400 days by
default). One node at a time adds the finished hours, every five minutes, so nodes sharing a
database never count the same requests twice.

## Monitoring with Prometheus

Every node, whatever its role, serves its own metrics in the Prometheus text format at
`GET /metrics`. Prometheus scrapes each node directly: a cluster is one scrape job with one target
per node, and the panel does not aggregate them. A step-by-step guide with Grafana dashboards is in
[`prometheus.md`](prometheus.md); the panel shows the same guide under
**Settings → Metrics and logs**.

### Enabling the endpoint

```json
"metrics": {
  "enabled": true,
  "bind": "127.0.0.1:9100",
  "bearer_token": "output-of-openssl-rand-hex-24",
  "tls": { "cert_path": "certs/custom/metrics.crt", "key_path": "certs/custom/metrics.key" }
}
```

| Field          | Default          | Meaning                                                                                                                                                                   |
| -------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`      | `true`           | Serve the endpoint at all.                                                                                                                                                |
| `bind`         | `127.0.0.1:9100` | Listening address. Anything outside loopback requires `tls`, or the node refuses to start, because the metrics name your domains and rules.                               |
| `bearer_token` | none             | When set, every scrape must send `Authorization: Bearer <token>`; others get `401`. At least 16 characters. Without it, anyone who reaches the port can read the metrics. |
| `tls`          | none             | `cert_path` and `key_path` of the certificate the endpoint serves; relative paths resolve against the base directory.                                                     |

- `metrics` is node-local: a panel never pushes it, so each node keeps its own token and
  certificate. Changing `bind` or `tls` needs a restart; the token is read on every scrape.
- A port already in use (node_exporter also defaults to `9100`) is logged and the node keeps
  filtering without metrics. Pick another `bind` in that case.
- The endpoint takes at most 16 connections, answers only `GET /metrics`, and serves one scrape at a
  time, since reading the ban maps costs a system call per entry. A scrape interval of 15 to 60
  seconds is plenty.
- `ditchddos check-config` reports an unusable `metrics` section before the node starts.

Check it on the node:

```sh
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9100/metrics | grep '^ditchddos_' | head
```

### Scrape configuration

A Prometheus on the same host as a single node:

```yaml
scrape_configs:
 - job_name: ditchddos
   scrape_interval: 15s
   authorization:
    type: Bearer
    credentials_file: /etc/prometheus/ditchddos.token
   static_configs:
    - targets: ["127.0.0.1:9100"]
```

A cluster scraped over the network, with every node's `metrics.bind` on `0.0.0.0:9100`, a
certificate in `metrics.tls` and the same token:

```yaml
scrape_configs:
 - job_name: ditchddos
   scrape_interval: 15s
   scheme: https
   authorization:
    type: Bearer
    credentials_file: /etc/prometheus/ditchddos.token # the token alone, mode 0600
   tls_config:
    ca_file: /etc/prometheus/ditchddos-ca.crt # the CA, or each self-signed certificate
   static_configs:
    - targets: ["panel.example.net:9100", "edge-1.example.net:9100", "edge-2.example.net:9100"]
      labels:
       cluster: production
```

Nodes with different tokens need a job each. Restrict port `9100` to the Prometheus server's address
in your firewall as well; the endpoint is not behind the WAF. The metrics carry no node label of
their own: Prometheus's `instance` label tells the nodes apart.

### What is exported

Counters count since the node started (the XDP ones since the pinned maps were created), so always
take a `rate()` or `increase()`. A family appears once it has a value: the XDP families only on a
node with the filter attached, ACME ones only for ACME domains, cluster ones only on a panel.

| Metric                                                        | Type      | Labels                     | Meaning                                                                                                                                                                                                                                             |
| ------------------------------------------------------------- | --------- | -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ditchddos_requests_total`                                    | counter   | `domain`, `action`, `rule` | Requests by WAF verdict (`pass`, `drop`, `full-drop`, `challenge`) and the rule that decided them (`none` when no rule did).                                                                                                                        |
| `ditchddos_request_duration_seconds`                          | histogram | `domain`                   | Time from a request's arrival until the response head was ready.                                                                                                                                                                                    |
| `ditchddos_backend_duration_seconds`                          | histogram | `domain`                   | Time from picking a backend until its response head arrived.                                                                                                                                                                                        |
| `ditchddos_backend_errors_total`                              | counter   | `domain`, `kind`           | Failed backend attempts: `connect_timeout`, `connect`, `write_timeout`, `read_timeout`, `protocol`, `config`, `unavailable`, `server_error`, `saturated` (at `max_requests_per_backend`), `client_limit` (at `max_requests_per_client`).            |
| `ditchddos_backend_request_limit`                             | gauge     | `domain`                   | Requests an overloaded backend gets at once, or would get in observe mode; 0 while it is not limited.                                                                                                                                                                             |
| `ditchddos_header_rules_skipped_total`                        | counter   | `domain`                   | Header rules left out because a variable made their value invalid.                                                                                                                                                                                  |
| `ditchddos_active_connections`                                | gauge     | `protocol`                 | Open client connections: `http1`, `http2`, `http3`.                                                                                                                                                                                                 |
| `ditchddos_under_attack`                                      | gauge     | `domain`, `source`         | 1 while Under Attack mode is on, by `manual` or `auto`.                                                                                                                                                                                             |
| `ditchddos_client_tables_full_total`                          | counter   | `table`                    | New clients a full per-client table left out: `rate_limit`, `rate_limit_network`, `scan`, `trust`, `pow_salts`, `upstream_clients`.                                                                                                                 |
| `ditchddos_waf_observed_requests_total` | counter | `domain`, `rule` | Requests that a rule in observe mode would have stopped. |
| `ditchddos_stream_connections` | gauge | `stream` | Open connections of a TCP or UDP stream. |
| `ditchddos_stream_connections_total` | counter | `stream`, `result` | New connections of a TCP or UDP stream, by what became of them. |
| `ditchddos_stream_bytes_total` | counter | `stream`, `direction` | Bytes a TCP or UDP stream passed on: in from clients, out to them. |
| `ditchddos_cache_requests_total`                              | counter   | `domain`, `result`         | Cacheable requests, `hit` or `miss`.                                                                                                                                                                                                                |
| `ditchddos_cache_hits_total`, `_misses_total`, `_stale_total` | counter   | `domain`, `rule`           | Hits, misses and stale answers by cache rule.                                                                                                                                                                                                       |
| `ditchddos_cache_collapsed_waiters_total`                     | counter   | `domain`, `rule`           | Misses that waited on an origin request already in flight.                                                                                                                                                                                          |
| `ditchddos_cache_bytes_served_total`                          | counter   | `domain`, `rule`           | Body bytes served from the cache.                                                                                                                                                                                                                   |
| `ditchddos_bans_active`                                       | gauge     | `preset`                   | Live bans by the preset that issued them.                                                                                                                                                                                                           |
| `ditchddos_xdp_enforced`                                      | gauge     |                            | 1 while XDP drops banned addresses on any interface, 0 while L7 refuses them itself.                                                                                                                                                                |
| `ditchddos_xdp_packets_total`                                 | counter   | `verdict`                  | Packets XDP let through: `passed`, `whitelisted`, `non_ip`.                                                                                                                                                                                         |
| `ditchddos_xdp_dropped_packets_total`                         | counter   | `preset`                   | Packets XDP dropped, by preset (`malformed`, `ditchddos`, `ratelimit`, `manual`, `geoblock`, `malicious`, `anti_amp`, `tls_anomaly`, `quic_anomaly`, `synflood`, `icmp`, `fragment`, `l4_anomaly`, `byte_rate`, `manual_block`, `asn`, `synproxy`). |
| `ditchddos_xdp_observed_packets_total` | counter | `preset` | Packets a preset that only observes would have dropped, since the maps were created. |
| `ditchddos_xdp_target_packets_total` | counter | `target`, `verdict` | Packets to each protected target, passed or dropped, since the maps were created. |
| `ditchddos_xdp_target_bytes_total` | counter | `target`, `verdict` | Bytes to each protected target, passed or dropped, since the maps were created. |
| `ditchddos_xdp_service_dropped_packets_total` | counter | `service`, `reason` | Packets the service filters of XDP dropped, since the maps were created. |
| `ditchddos_xdp_synproxy_active`                               | gauge     |                            | 1 while the SYN proxy answers SYNs with cookies.                                                                                                                                                                                                    |
| `ditchddos_xdp_synproxy_kernel_support`                       | gauge     |                            | 1 with full cookie completion, 0 in `budget_only`.                                                                                                                                                                                                  |
| `ditchddos_xdp_synproxy_validated_sources`                    | gauge     |                            | Sources that completed a cookie handshake and skip cookies.                                                                                                                                                                                         |
| `ditchddos_xdp_synproxy_events_total`                         | counter   | `event`                    | `syn`, `synack_sent`, `budget_drop`, `egress_drop`, `cookie_ok`, `cookie_bad`, `validated_pass`, `validated_capped`, `assign_failed`, `shape_drop`.                                                                                                 |
| `ditchddos_xdp_quic_keyed`                                    | gauge     |                            | 1 while XDP checks QUIC connection IDs against this node's key.                                                                                                                                                                                     |
| `ditchddos_certificate_expiry_timestamp_seconds`              | gauge     | `domain`, `source`         | When the domain's certificate expires (Unix time).                                                                                                                                                                                                  |
| `ditchddos_tls_handshakes_total`                              | counter   | `transport`, `key_exchange` | Completed handshakes on the public listeners: `tcp` or `quic`, and `x25519mlkem768` (post-quantum), `x25519`, `secp256r1`, `secp384r1` or `other`. |
| `ditchddos_acme_last_renewal_success`                         | gauge     | `domain`                   | 1 if the last ACME order succeeded.                                                                                                                                                                                                                 |
| `ditchddos_acme_last_renewal_timestamp_seconds`               | gauge     | `domain`                   | When the last ACME order ended.                                                                                                                                                                                                                     |
| `ditchddos_acme_next_renewal_timestamp_seconds`               | gauge     | `domain`                   | When the next order is due; absent while auto-renew is off.                                                                                                                                                                                         |
| `ditchddos_acme_renewal_failures`                             | gauge     | `domain`                   | ACME orders that failed in a row.                                                                                                                                                                                                                   |
| `ditchddos_feed_last_success_timestamp_seconds`               | gauge     | `feed`                     | When the feed last fetched a usable list.                                                                                                                                                                                                           |
| `ditchddos_feed_entries`                                      | gauge     | `feed`, `family`           | Prefixes in the feed's set after aggregation, per address family.                                                                                                                                                                                   |
| `ditchddos_feed_failures_total`                               | counter   | `feed`                     | Feed runs that failed or a guard rejected.                                                                                                                                                                                                          |
| `ditchddos_cluster_node_in_sync`                              | gauge     | `node`                     | On a panel: 1 if the worker ended the last sync round in sync.                                                                                                                                                                                      |
| `ditchddos_cluster_node_last_success_timestamp_seconds`       | gauge     | `node`                     | On a panel: when the worker was last fully in sync.                                                                                                                                                                                                 |
| `ditchddos_telemetry_events_dropped_total`                    | counter   |                            | Telemetry events dropped because the writer fell behind.                                                                                                                                                                                            |
| `ditchddos_panics_total`                                      | counter   |                            | Panics since the process started; one in a critical task also restarts the node.                                                                                                                                                                    |

Both histograms use the buckets 1, 5, 10, 25, 50, 100, 250, 500 ms and 1, 2.5, 5, 10 s, and expose
the usual `_bucket`, `_sum` and `_count` series. Only configured domains appear in `domain`, so a
flood of random `Host` headers adds no series.

### Queries

| Question                         | PromQL                                                                                                        |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Requests per second by verdict   | `sum by (action) (rate(ditchddos_requests_total[1m]))`                                                        |
| Share of requests stopped        | `sum(rate(ditchddos_requests_total{action!="pass"}[5m])) / sum(rate(ditchddos_requests_total[5m]))`           |
| Top rules that stopped requests  | `topk(10, sum by (rule) (rate(ditchddos_requests_total{action!="pass"}[5m])))`                                |
| 95th percentile response time    | `histogram_quantile(0.95, sum by (le, domain) (rate(ditchddos_request_duration_seconds_bucket[5m])))`         |
| Backend errors per second        | `sum by (domain, kind) (rate(ditchddos_backend_errors_total[5m]))`                                            |
| Cache hit ratio                  | `sum(rate(ditchddos_cache_requests_total{result="hit"}[5m])) / sum(rate(ditchddos_cache_requests_total[5m]))` |
| XDP drops per second by preset   | `sum by (instance, preset) (rate(ditchddos_xdp_dropped_packets_total[1m]))`                                   |
| SYN-ACKs held back by the budget | `rate(ditchddos_xdp_synproxy_events_total{event="budget_drop"}[1m])`                                          |
| Live bans                        | `sum by (instance, preset) (ditchddos_bans_active)`                                                           |
| Days until a certificate expires | `(ditchddos_certificate_expiry_timestamp_seconds - time()) / 86400`                                           |

### Alerting rules

```yaml
groups:
 - name: ditchddos
   rules:
    - alert: DitchDDoSDown
      expr: up{job="ditchddos"} == 0
      for: 2m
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
    - alert: DitchDDoSAcmeFailing
      expr: ditchddos_acme_renewal_failures >= 3
      annotations:
       summary: "ACME renewal of {{ $labels.domain }} failed {{ $value }} times in a row"
    - alert: DitchDDoSFeedStale
      expr: time() - ditchddos_feed_last_success_timestamp_seconds > 3 * 86400
      annotations:
       summary: "Feed {{ $labels.feed }} has not updated for three days"
    - alert: DitchDDoSNodeOutOfSync
      expr: ditchddos_cluster_node_in_sync == 0
      for: 10m
      annotations:
       summary: "Worker {{ $labels.node }} does not run the panel's configuration"
    - alert: DitchDDoSUnderAttack
      expr: max by (instance, domain) (ditchddos_under_attack) == 1
      annotations:
       summary: "{{ $labels.domain }} is in Under Attack mode on {{ $labels.instance }}"
    - alert: DitchDDoSPanicked
      expr: increase(ditchddos_panics_total[15m]) > 0
      annotations:
       summary: "DitchDDoS panicked on {{ $labels.instance }}; the journal names the place"
```

Attack detection itself is built in, with DDoS reports in the panel and the notification channels;
these rules cover what a node cannot report about itself, such as being down.

## Event export

`event_export.sinks` sends events beyond the panel: requests (every one, or only those the WAF
stopped, optionally one in `sample_one_in`), bans and unbans, incidents, Under Attack switches, and
configuration changes and other panel activity. Each sink names its `events`, `domains`,
`min_severity` (`debug` … `error`) and a `queue`; emitting never waits on a sink, and what does not
fit is dropped and counted in `ditchddos_export_events_total{outcome="dropped"}`. Loki and OTLP
sinks send up to 500 events per request and wait 500 ms for a batch to fill, except when 500 events
or a full `queue` are already waiting: those ship at once.

| `target.type` | Sends |
| --- | --- |
| `syslog` | RFC 5424 to `address` over `udp` (one event per datagram), `tcp` or `tls` (octet counted), `facility` 16 by default |
| `file` | JSON lines to `path` (relative to the base directory), renamed to `.1` … `.keep` past `max_bytes`. A file DitchDDoS keeps for itself (the configuration, certificates, `emergency-off`, its own files in `state/`) is refused, and that sink stays off |
| `stdout` | JSON lines, for the journal |
| `loki` | Loki's push API with `labels`, an optional `tenant` and Basic auth |
| `otlp` | OpenTelemetry logs over OTLP/HTTP (JSON) with optional `headers` |

```json
"event_export": { "sinks": [
  { "name": "siem", "target": { "type": "syslog", "address": "10.0.0.5:6514", "transport": "tls" },
    "events": ["ban", "incident", "under_attack", "activity"] },
  { "name": "loki", "target": { "type": "loki", "url": "https://loki.example", "labels": { "env": "prod" } },
    "requests": "stopped", "sample_one_in": 10 }
] }
```

Request paths are exported without their query. Like the notification channels, sinks are node
settings that a cluster push never carries, except to an edge that takes the `alerts` scope. Grafana
dashboards for both the metrics and the Loki events are in `grafana/`.
