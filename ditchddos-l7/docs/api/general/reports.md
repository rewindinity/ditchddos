# DDoS reports

The attack detector ([notifications.md](notifications.md#attack-detection)) opens an incident when
traffic to a domain (L7) or packets to a node (L3) cross its thresholds. Each incident becomes a
report: a per-second timeline, the busiest clients, and totals. Reports are kept for
`reports.retention_days` days.

| Route | Permission |
|---|---|
| `GET /api/reports` | `reports: read` |
| `GET /api/reports/{id}` | `reports: read` |
| `PUT /api/reports/settings` | `reports: write` |
| `DELETE /api/reports/{id}` | `reports: write` |

## `GET /api/reports`

Every stored report, newest first, without timelines.

```json
{
  "reports": [
    {
      "id": "1763290000-3fa91c0b",
      "kind": "l7",
      "domain": "shop.example",
      "layer": "L7",
      "nodes": ["edge-1", "edge-2"],
      "started_at": 1763290000,
      "ended_at": 1763290960,
      "peak": { "rps": 41000, "blocked_rps": 39800, "challenged_rps": 900, "bans_per_min": 310, "pps": 0 },
      "totals": { "requests": 9120331, "blocked": 8820110, "challenged": 120022, "bans": 2210, "dropped_packets": 0 },
      "interrupted": false
    }
  ],
  "retention_days": 90,
  "ipinfo_token_set": false
}
```

- `kind` is `l7` (one domain) or `l3` (one node, `domain` is `null`).
- `ended_at` is `null` while the attack goes on. An open attack's report is saved every 30 seconds.
- `interrupted` is `true` when the node restarted during the attack, so the report ends early.

## `GET /api/reports/{id}`

One report in full. While the attack is still going on, `live` is `true` and the figures are current
to the request.

```json
{
  "report": {
    "id": "1763290000-3fa91c0b",
    "incident": { "id": 7, "kind": "l7", "domain": "shop.example", "nodes": ["edge-1"], "layer": "L7",
                  "started_at": 1763290000, "ended_at": 1763290960, "threshold": 2000,
                  "current": { "…": "Rates" }, "peak": { "…": "Rates" }, "totals": { "…": "Totals" }, "top": { "…": "…" } },
    "resolution_secs": 1,
    "timeline": [ { "at": 1763290000, "passed": 120, "blocked": 38000, "challenged": 400, "dropped": 0 } ],
    "clients": [
      { "ip": "198.51.100.7", "requests": 91000, "passed": 0, "blocked": 91000, "challenged": 0,
        "dropped_packets": 0, "country": "NL", "asn": "AS64500", "as_name": "Example Hosting", "state": "banned_xdp" }
    ],
    "enriched": true,
    "interrupted": false
  },
  "live": false,
  "countries": [ { "key": "NL", "label": null, "count": 91000, "stopped": 91000 } ],
  "networks": [ { "key": "AS64500", "label": "Example Hosting", "count": 91000, "stopped": 91000 } ]
}
```

- `timeline` has one entry per `resolution_secs` seconds.
- `clients[].state` is how the client ended up: `banned_xdp`, `banned_l7`, `blocked`, `challenged`
  or `passed`.
- `enriched` says whether country and network names were looked up (with an ipinfo.io Lite token).
- `countries` and `networks` group `clients`; `stopped` counts what was not passed.

Errors: `404` no such report.

## `PUT /api/reports/settings`

| Field | Type | Meaning |
|---|---|---|
| `retention_days` | integer | 1 to 3650. Older reports are deleted |
| `ipinfo_token` | string | Optional. An ipinfo.io Lite token for country and network names. Left out keeps the stored one; `""` removes it |

```json
{ "retention_days": 30, "ipinfo_token": "" }
```

Reply: the same body as `GET /api/reports`. Errors: `422` retention out of range.

## `DELETE /api/reports/{id}`

Reply `200`: `{}`. Errors: `404` no such report; `409` the attack is still going on.
