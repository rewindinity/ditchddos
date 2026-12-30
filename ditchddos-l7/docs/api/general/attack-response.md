# Attack response

The state and settings of [attack response](../../attack-response.md): the link, attacked networks,
escalation, requests to the provider and shared bans.

| Action | Route | Permission |
|---|---|---|
| State of every node, and the settings | `GET /api/defense` | `xdp: read` |
| Ask the provider, approve, reject or withdraw | `POST /api/defense/upstream` | `xdp: write` |
| Save the settings | `PUT /api/defense/settings` | `system: write` |

## GET /api/defense

```json
{
  "now": 1798000000,
  "filters_here": true,
  "settings": { "link": {}, "carpet": {}, "escalation": {}, "upstream": {}, "shared_bans": {} },
  "nodes": [{ "node": "edge-1", "url": null, "seen_at": 1798000000, "report": {} }]
}
```

`url` is `null` for the node the panel runs on. A `report` holds:

- `links`: `interface`, `capacity_mbps`, `rx_bps`, `tx_bps`, `rx_pps`, `tx_pps`, `rx_lost_pps`,
  `percent` (`null` without a known capacity), `state` (`ok`, `alarm`, `saturated`), `since`,
  `peak_rx_bps` and `history`, the last two minutes of `rx_bps`.
- `counts_destinations`, `targets` (the busiest addresses) and `floods` (attacked networks): `network`,
  `bps`, `pps`, `classes`, `amp_port`; floods also `addresses`, `since`, `peak_bps`, `peak_pps`.
- `escalation` (the mode), `steps` (`domain`, `null` for the node, `step`, `since`, `reason`) and
  `changes`, newest first (`at`, `domain`, `from`, `to`, `reason`, `enforced`).
- `upstream` (the mode), `peers` (BGP sessions) and `mitigations`, newest first: `id`, `method`, `via`,
  `target`, `rule`, `state` (`suggested`, `starting`, `active`, `stopping`, `ended`, `failed`,
  `rejected`), `automatic`, `by`, `created_at`, `expires_at`, `error`.
- `shared_bans`: `mode`, `offered`, `accepted`, `refused_protected`, `refused_over_limit`, `recent`.

BGP passwords and header values in `settings` read `<redacted>`.

## POST /api/defense/upstream

`node` is a worker's URL, left out for the panel's own node.

```json
{ "node": null, "request": { "action": "start", "method": "blackhole", "target": "203.0.113.10", "ttl_secs": 600 } }
```

| `action` | Fields |
|---|---|
| `start` | `method` (`flowspec`, `blackhole`, `http`), `target`, `ttl_secs`, `note`; for `http` `via`, the name in the settings; for `flowspec` `rate_mbps` (`0` drops) and `matches`: `{"kind": "udp_from", "port": 53}` or `udp`, `tcp`, `tcp_syn`, `icmp`, `fragment`, `any` |
| `approve` | `id` of a suggestion |
| `withdraw` | `id`; rejects a suggestion, ends a request |

Answers with the request. 422 says why it is not allowed, such as a target outside `own_networks`.
Each call is written to the activity log.

## PUT /api/defense/settings

Takes the whole `settings` object and answers as `GET`. `<redacted>` keeps a password for the same peer
address and port, and a header for the same host. `link` and `upstream` apply to the panel's node only.
