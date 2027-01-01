# Bans

Two kinds of ban exist:

- **XDP bans** are entries in the kernel ban maps of each node. The WAF writes them on a `full-drop`
  verdict and on rate-limit or scan bans; XDP writes its own for floods; `ditchddos-xdp ban` writes
  them from the shell. They expire on their own.
- **Manual bans** are a list kept on the panel (`state/bans.json`) and pushed to every node, which
  turns each into an XDP ban under the `manual` preset. A manual ban can name a subnet, carry a note,
  apply to some nodes only, and outlive restarts.

| Route | Permission |
|---|---|
| `GET /api/bans` | `bans: read` |
| `GET /api/bans/manual` | `bans: read` |
| `POST /api/bans` | `bans: write` |
| `PATCH /api/bans/{target}` | `bans: write` |
| `DELETE /api/bans/{target}` | `bans: write` |
| `DELETE /api/presets/{preset}` | `bans: write` |

`{target}` is an address (`203.0.113.7`, `2001:db8::1`) or a subnet (`203.0.113.0/24`, with the
slash plain or as `%2F`).

## `GET /api/bans`

The XDP ban maps of every node.

| Query | Default | Meaning |
|---|---|---|
| `limit` | `1000` | Most bans listed per node; `total` still counts every one |

```json
[
  {
    "node": "edge-1",
    "list": {
      "total": 3,
      "dropped_total": 1830021,
      "enforced": true,
      "interfaces": ["eth0"],
      "uncovered": [],
      "stale_maps": false,
      "bans": [
        { "ip": "198.51.100.7", "preset": "ratelimit", "remaining_secs": 3410, "dropped_packets": 9102,
          "creator": { "kind": "rule", "rule": "rate-limit" } },
        { "ip": "2001:db8:1:2::", "preset": "ditchddos", "remaining_secs": 600, "dropped_packets": 0,
          "creator": { "kind": "xdp", "cause": "synflood" }, "prefix_len": 64 },
        { "ip": "203.0.113.9", "preset": "manual", "remaining_secs": null, "dropped_packets": 12,
          "creator": { "kind": "panel" } }
      ]
    },
    "error": null
  }
]
```

| Field | Meaning |
|---|---|
| `enforced` | `true` while XDP drops these bans on any interface; `false` when they live only in memory (no XDP on the node) and L7 refuses their requests itself |
| `interfaces` | Where XDP is attached and drops these bans. Absent from older nodes |
| `uncovered` | Interfaces with an address and no XDP, apart from `xdp.internal_interfaces`; L7 refuses banned clients itself there |
| `stale_maps` | `ditchddos-xdp` was reloaded after L7 started, so L7 writes into maps the filter no longer reads; restart `ditchddos` |
| `dropped_total` | Every packet XDP dropped on the node, including presets that keep no ban |
| `preset` | `ditchddos` (WAF `full-drop`), `ratelimit` (rate and connection limits), `manual` |
| `remaining_secs` | `null` is permanent |
| `creator.kind` | `panel`, `cli`, `l7`, `rule` (with `rule`), `xdp` (with `cause`, the XDP preset that was exceeded) |
| `prefix_len` | Set when the ban covers an IPv6 client prefix of that length |

## `GET /api/bans/manual`

```json
{
  "now": 1763294811,
  "bans": [
    {
      "target": "203.0.113.0/24",
      "expires_at": 1763381211,
      "note": "credential stuffing, ticket 4411",
      "scope": "all",
      "created_at": 1763294811,
      "created_by": "admin",
      "remaining_secs": 86400
    }
  ],
  "nodes": ["edge-1", "edge-2"]
}
```

`scope` is `"all"` or a list of node IDs; `nodes` lists the IDs a scope can name. `created_by` is the
administrator's name, `user <name>`, `API token <name>`, or `cli`.

## `POST /api/bans`

Adds a manual ban.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `target` | string | required | Address or subnet; at least `/8` for IPv4 and `/12` for IPv6 |
| `duration_secs` | integer | permanent | `0` or left out is permanent |
| `note` | string | `""` | Up to 512 characters |
| `scope` | `"all"` or string[] | `"all"` | Node IDs that enforce the ban |
| `force` | boolean | `false` | Ban even a protected address |

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"198.51.100.7","duration_secs":3600,"note":"discord: !ban by ops"}' \
  "$PANEL/api/bans"
```

Reply: the new entry, as in `GET /api/bans/manual`.

A ban may not cover, without `force: true`: loopback and unspecified addresses, the addresses and
listeners of the panel node, cluster nodes, trusted proxies, trusted administrator networks
(`xdp.trusted_networks`), address space whitelisted at L3, and the address the request comes from.
The refusal is a `422` that names the reason, so a bot cannot lock out its own panel by accident.

Errors: `400` not an address or subnet; `409` already banned (change it instead); `422` too broad,
protected, or a note over 512 characters.

## `PATCH /api/bans/{target}`

Changes a manual ban. Every field is optional.

| Field | Meaning |
|---|---|
| `duration_secs` | Counted from now; `0` makes it permanent |
| `note` | Replaces the note |
| `scope` | Replaces the scope |

Reply: the changed entry. Errors: `404` not banned by hand.

## `DELETE /api/bans/{target}`

Lifts a ban. For an address this removes the manual ban, if any, and the address's XDP ban on every
node, whatever preset wrote it. For a subnet it removes the manual ban.

```json
{ "removed": true, "listed": true, "nodes": [ { "node": "https://10.0.0.12:9443", "error": null } ] }
```

`listed` says whether a manual ban was removed. Errors: `404` a subnet that is not banned by hand.

## `DELETE /api/presets/{preset}`

Empties one preset's bans on every node.

| `{preset}` | Effect |
|---|---|
| `ditchddos` | Lifts every WAF `full-drop` ban |
| `ratelimit` | Lifts every rate and connection limit ban |
| `manual` | Empties the manual list too, and lifts the bans written with `ditchddos-xdp ban` |

```json
{ "removed": 120, "nodes": [ { "node": "https://10.0.0.12:9443", "error": null } ] }
```

For `manual`, `listed` also gives the number of list entries removed. Errors: `404` unknown preset.
