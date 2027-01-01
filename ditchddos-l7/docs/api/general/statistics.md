# Statistics

Traffic figures come from the telemetry database (PostgreSQL, see `telemetry` in
[settings.md](settings.md)). Without one, the routes still answer: the database part is empty and
`store.state` says why. XDP figures come from the nodes themselves and need no database.

Permission: **`stats: read`** for every route on this page.

Ranges up to `overall_retention_hours` are read from the 10-second windows (`stats_overall`); longer
ones from the hourly totals (`stats_hourly`), kept for `history_retention_days` (400 by default).
`source` says which: `windows` or `hourly`.

`tls` counts requests over TLS or QUIC and `pq` those of them whose key exchange was post-quantum
(X25519MLKEM768); plaintext requests are `total - tls`. Rows from nodes older than v0.0.5 count as
neither.

`store` / `telemetry.store` is always one of:

| `state` | Meaning |
|---|---|
| `connected` | The figures are current |
| `none` | No database is configured |
| `unreachable` | The database failed; `error` says how |

## `GET /api/overview`

The dashboard: request totals, a time series, ban counts and node health.

| Query | Default | Meaning |
|---|---|---|
| `hours` | `24` | Window, 1 to 9600 (400 days) |
| `domain` | every domain | Limits `summary` and `series` to one domain |
| `limit` | `1000` | Ban rows read from each node to count bans |

Domain-limited tokens cannot use this route, since `xdp` and `nodes` describe the whole node; use
`/api/analytics?domain=` instead.

```json
{
  "hours": 24,
  "bucket_secs": 300,
  "telemetry": { "mode": "overall", "database_configured": true, "store": { "state": "connected" } },
  "summary": { "total": 182311, "pass": 171002, "drop": 9100, "fulldrop": 1209, "challenge": 1000, "bytes": 9183311021, "tls": 170100, "pq": 98012 },
  "source": "windows",
  "series": [ { "t": 1763290800, "allowed": 610.0, "blocked": 32.0 } ],
  "tls_handshakes": { "post_quantum_active": true, "post_quantum": 51022, "total": 80211 },
  "xdp": {
    "enforced": true,
    "active": true,
    "interfaces": ["eth0"],
    "uncovered": [],
    "stale_maps": false,
    "banned": 42,
    "dropped_packets": 1830021,
    "drops": { "…": "see GET /api/xdp/drops" }
  },
  "nodes": [
    {
      "url": "https://10.0.0.12:9443",
      "node_id": "edge-2",
      "in_sync": true,
      "xdp_active": true,
      "last_attempt_unix_secs": 1763294800,
      "last_success_unix_secs": 1763294800,
      "error": null,
      "warnings": []
    }
  ],
  "local_node": "edge-1",
  "blocked_share": { "hours": 24, "threshold_percent": 50, "percent": 6, "blocked": 10309, "total": 182311, "exceeded": false }
}
```

- `blocked_share` is the share of requests blocked on every domain over
  `notifications.blocked_share.hours`, whatever `hours` is; challenges do not count as blocked.
  `exceeded` needs at least 100 requests. `null` without a database, when the notice is off, or in
  replies limited to one `domain`.
- `summary` is `null` without a database. `series` points are requests per second in each bucket.
- `xdp.enforced` is `true` while XDP runs on any interface, and `false` when bans exist only in
  memory and L7 enforces them itself; `active` is
  `null` on a panel-only node.
- `local_node` is `null` when the panel node does not filter traffic.
- `tls_handshakes` counts this node's completed public handshakes since it started, with or
  without a database; `post_quantum_active` is `false` when `listeners.post_quantum` is off.
- `series` always covers the last 15 minutes, whatever `hours` is.

## `GET /api/analytics`

Breakdowns for the analytics page.

| Query | Default | Meaning |
|---|---|---|
| `hours` | `24` | Window, 1 to 9600 (400 days) |
| `domain` | every domain | Required for domain-limited tokens |

```json
{
  "hours": 24,
  "domain": "shop.example",
  "telemetry": { "mode": "full", "store": { "state": "connected" } },
  "analytics": {
    "bucket_secs": 600,
    "source": "windows",
    "series": [ { "t": 1763290800, "allowed": 3010, "blocked": 120, "challenged": 40, "bytes": 912003, "tls": 3100, "pq": 2011 } ],
    "summary": { "total": 90211, "pass": 86378, "drop": 2900, "fulldrop": 111, "challenge": 822, "bytes": 1029311, "tls": 88000, "pq": 61002 },
    "previous": { "total": 81022, "…": "the same fields for the range of equal length before" },
    "domains": [ { "domain": "shop.example", "total": 90211, "blocked": 3011, "challenged": 822, "bytes": 1029311, "tls": 88000, "pq": 61002 } ],
    "nodes": [ { "node_id": "edge-1", "total": 60100, "…": "the fields of summary" } ],
    "top": {
      "countries": [ { "key": "DE", "count": 21000, "stopped": 120 } ],
      "asns": [], "clients": [], "paths": [], "rules": [], "statuses": [], "actions": [],
      "key_exchanges": [ { "key": "x25519mlkem768", "count": 61002, "stopped": 12 } ]
    },
    "unlocated": { "count": 5100, "stopped": 940 }
  },
  "drops": { "…": "see GET /api/xdp/drops" }
}
```

- `analytics` is `null` without a database. `series` counts are requests per bucket: from a minute
  for an hour up to a day for ranges over 90 days, and at least an hour when `source` is `hourly`.
- `previous` covers the range of the same length that ended where this one starts, for comparison.
- `domains` lists up to 200 domains, busiest first; `nodes` up to 100 nodes.
- `top` holds the 10 entries with the most stopped requests per dimension, and up to 250 for
  `countries`: `countries`, `asns`,
  `clients`, `paths`, `rules`, `statuses`, `actions`, `key_exchanges` (TLS requests only: `x25519mlkem768`,
  `x25519`, `secp256r1`, `secp384r1`, `other`). `stopped` counts requests that were not passed.
  `top` is read from the request log, so it is empty unless telemetry mode is `full`.
- `unlocated` counts the logged requests whose address was in no country set when they were recorded,
  which `countries` leaves out.
- `drops` is `null` for domain-limited tokens.

## `GET /api/logs`

Individual requests, newest first. Needs telemetry mode `full`.

| Query | Meaning |
|---|---|
| `domain` | Exact domain. Required for domain-limited tokens |
| `ip` | An address or a subnet such as `192.0.2.0/24` |
| `path` | Path substring |
| `country` | ISO code, any case |
| `asn` | `AS13335` or `13335` |
| `action` | `pass`, `drop`, `full-drop`, `challenge`, or `stopped` for everything but `pass` |
| `rule` | Matched rule ID |
| `hours` | Only the last hours, 1 to 8760. Without it every kept row is searched |
| `before` | Row `id`; returns older rows, for paging |
| `limit` | Rows, 1 to 200, default 100 |

```json
{
  "rows": [
    {
      "id": 9182211,
      "timestamp": 1763294811,
      "node_id": "edge-1",
      "domain": "shop.example",
      "client_ip": "198.51.100.7",
      "country_code": "NL",
      "asn": "AS64500",
      "method": "GET",
      "url_path": "/wp-login.php",
      "user_agent": "curl/8.10",
      "ja4_hash": "t13d1516h2_8daaf6152771_e5627efa2ab1",
      "action_taken": "full-drop",
      "matched_rule_id": "builtin:wordpress",
      "status_code": 403,
      "proxy_ip": null,
      "key_exchange": "x25519mlkem768"
    }
  ]
}
```

To page, pass the last `id` you received as `before`. Errors: `409` no database configured; `422`
`ip` is not an address or subnet; `502` the database failed.

## `GET /api/traffic/domains`

A short requests-per-second series for every domain, for sparklines.

```json
{
  "bucket_secs": 300,
  "store": { "state": "connected" },
  "domains": [ { "domain": "shop.example", "series": [ { "t": 1763290800, "allowed": 12.5, "blocked": 0.4 } ] } ]
}
```

## `GET /api/metrics/guide`

What a Prometheus scrape of this node needs, and every metric family with its help text. See
`docs/prometheus.md` for the metrics themselves.

```json
{
  "families": [ { "name": "ditchddos_requests_total", "kind": "counter", "labels": ["domain", "action"], "group": "L7 traffic", "help": "…" } ],
  "node_id": "edge-1",
  "enabled": true,
  "bind": "127.0.0.1:9100",
  "tls": false,
  "token_set": true,
  "workers": ["https://10.0.0.12:9443"]
}
```

## XDP drops

`GET /api/xdp/drops` needs `xdp: read`; it is described in [xdp.md](xdp.md#get-apixdpdrops).
