# Operating modes and clusters

The three roles a node can run, its ports, and how edges sync configuration with each other.

Back to the [ditchddos-l7 README](../README.md).

| Mode           | Runs                                                  | Typical host                |
| -------------- | ----------------------------------------------------- | --------------------------- |
| `--all`        | WAF and proxy, XDP integration, panel                 | a single node               |
| `--waf-only`   | WAF and proxy, XDP integration, cluster API on `9443` | a worker managed by a panel |
| `--panel-only` | panel, cluster manager pushing to workers; never XDP  | a control node              |

`--no-xdp` runs the WAF without the pinned maps, for a host without the L3 filter or one behind a load
balancer, where XDP would only see the balancer. Bans are then enforced by L7 itself. A flag on the
command line wins; otherwise `role` in `config.json` decides (`{ "mode": "waf-only", "xdp": true }`),
and without either the node runs `--all` with XDP.

| Port | Protocol | What                                                         |
| ---- | -------- | ------------------------------------------------------------ |
| 80   | TCP      | HTTP, ACME HTTP-01                                           |
| 443  | TCP, UDP | HTTPS, HTTP/3                                                |
| 8998 | TCP      | panel (and the setup until it has finished)                  |
| 9443 | TCP      | cluster API on workers; loopback unless `cluster.tls` is set |
| 9100 | TCP      | Prometheus metrics; loopback unless `metrics.tls` is set     |

## Edges that sync each other

Two `--all` edges, such as a primary and a standby that both send clean traffic to the same homelab
over WireGuard, can share domains, WAF settings and certificates while each keeps its own backend
addresses. The pushing edge lists the other in `cluster.worker_nodes` and names what it sends in
`cluster.peer_scopes`; the receiving edge sets `cluster.accept` (which starts its cluster API, with
the same mutual TLS a worker uses) and may keep any path with `cluster.local_paths`:

```json
"cluster": { "worker_nodes": ["https://de.edge:9443"],
             "peer_scopes": { "https://de.edge:9443": ["domains", "waf", "certificates", "alerts"] } }
```

```json
"cluster": { "api_bind": "0.0.0.0:9443", "tls": { "…": "…" },
             "accept": ["domains", "waf", "under_attack", "certificates", "sets_custom", "alerts"],
             "local_paths": ["domains.*.mode.backends", "domains[\"homelab.example\"].limits"] }
```

| Scope | What it carries |
| --- | --- |
| `domains` | the domain list and everything about each domain no other scope claims, error page templates, the cookie secret |
| `domain_backends` | backends, their TLS and health settings, static roots, uptime monitors |
| `waf` | each domain's `waf` block, scan protection, User-Agent sets, the JA4 tool list, `ipv6` |
| `under_attack` | Under Attack settings, never the current switches |
| `certificates` | custom and ACME certificates and keys (over TLS only), `acme`; the receiver runs no ACME for those domains |
| `sets_custom`, `sets_feeds`, `sets_geo_asn` | own lists, feed definitions, country and ASN selections and files |
| `bans`, `alerts`, `xdp`, `telemetry` | manual bans and threat reporting; notification channels and reports; XDP settings; the statistics database |

The node's own settings (`node_id`, listeners, panel, cluster, metrics) are never synced. Domains are
merged by name: one that exists only on the receiver stays, and one the source deletes is deleted
on the receiver only if it came from that source (`state/cluster-sync.json` records the origin). A
scope edited on the receiver since its last push is held, not overwritten; the panel's Settings page
shows the held push with a diff per scope to take or discard. While a scope is taken from a source,
the receiver's panel refuses edits to it. When the source is gone, promote the receiver in the panel
or with `ditchddos cluster promote`: everything becomes editable, ACME runs there again, and pushes
from the old source wait for review when it comes back. A worker that predates scopes still receives
the whole configuration, as before. With `cluster.tls` used both ways, the certificate needs both
the server and the client usage.
