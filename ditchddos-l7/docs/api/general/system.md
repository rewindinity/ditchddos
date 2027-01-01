# Panel access and cluster

The settings that decide who can reach the panel, what this node is called and how the panel talks
to its workers. The `PUT` and `POST` routes need **`system: write`**. There is no `system` read route: the values are part of
`GET /api/settings/node` ([settings.md](settings.md#get-apisettingsnode)), which needs
`settings: read`.

A wrong value here can lock everyone out of the panel or cut workers off, so keep this area to the
tokens that really need it.

| Route | Permission |
|---|---|
| `PUT /api/settings/panel` | `system: write` |
| `PUT /api/settings/cluster` | `system: write` |
| `PUT /api/settings/identity` | `system: write` |
| `POST /api/settings/cluster/rotate-key` | `system: write` |
| `GET /api/cluster/sync` | `system: read` |
| `POST /api/cluster/sync/promote`, `POST /api/cluster/sync/demote` | `system: write` |
| `POST /api/cluster/sync/held`, `DELETE /api/cluster/sync/held` | `system: write` |
| `GET /api/cluster/preview?node=URL` | `system: read` |
| `GET /api/cluster` | `system: read` |
| `POST /api/cluster/nodes`, `PUT /api/cluster/nodes`, `DELETE /api/cluster/nodes?node=URL` | `system: write` |
| `POST /api/cluster/sync-now` | `system: write` |
| `POST /api/cluster/nodes/check?node=URL`, `POST /api/cluster/nodes/rotate-key?node=URL` | `system: write` |
| `POST /api/cluster/rotate-ca` | `system: write` |
| `PUT /api/cluster/local-domains` | `system: write` |

The `PUT` routes reply with the body of `GET /api/settings/node`.

## `PUT /api/settings/panel`

| Field | Type | Meaning |
|---|---|---|
| `panel_bind` | string | Address of the panel listener. Restart needed |
| `host` | string or `null` | The host name the panel is reached at; passkeys and the self-signed certificate use it |
| `tls` | object or `null` | See below |
| `session_ttl_secs` | integer | At least 60. Browser sessions only; tokens do not expire with it |
| `allowed_networks` | string[] | Addresses and CIDRs allowed to reach the panel at all. Empty allows any. Loopback is always allowed |
| `http3` | boolean, optional | HTTP/3 over UDP on the panel's port, for a TLS panel. Left as it is when absent. Restart needed |

`tls` is one of:

```json
{ "mode": "self_signed" }
{ "mode": "acme", "domain": "panel.example.com" }
{ "mode": "custom", "cert_path": "panel.crt", "key_path": "panel.key" }
```

`null` sets no TLS mode; `GET /api/tls` shows in `panel.mode` what the panel actually serves.

Errors: `422` a session under 60 seconds, an entry in `allowed_networks` that is not an address or
CIDR, or an allow list that leaves out the address the request comes from. Add your own address
first, so that the change cannot lock you out.

## `PUT /api/settings/identity`

Renames this node: `{ "node_id": "edge-pl-1" }`, 1 to 64 letters, digits, `-`, `_` or `.`. Telemetry
already stored keeps the old name, and a node configured from PostgreSQL gets a `ditch_configs` row
under the new one. `restart_required` lists `node_id` until the node restarts.

Errors: `422` a name outside those rules; `409` a name one of this panel's workers already reports.

## `PUT /api/settings/cluster`

| Field | Type | Meaning |
|---|---|---|
| `worker_nodes` | string[] | Worker URLs, such as `https://10.0.0.12:9443` |
| `api_bind` | string | Where this node listens for a panel, when it is a worker |
| `sync_interval_secs` | integer | How often the panel pushes configuration and reads worker state |
| `tls` | object or `null` | `{ "cert_path": …, "key_path": …, "ca_path": … }` for the cluster connections; any field may be `null` |
| `peer_scopes` | object | Optional. Worker URL → scopes pushed to that edge; a worker not named gets everything |
| `accept` | string[] or `null` | Optional. Scopes this node takes from another edge; `null` takes none on `--all` and everything on `--waf-only` |
| `local_paths` | string[] | Optional. Config paths this node always keeps, such as `domains.*.mode.backends` |

Scopes: `domains`, `domain_backends`, `waf`, `under_attack`, `certificates`, `sets_custom`,
`sets_feeds`, `sets_geo_asn`, `bans`, `alerts`, `xdp`, `telemetry` (see [edges that sync each
other](../../cluster.md#edges-that-sync-each-other)). The cluster API key is not set here; see below. Errors: `422` a worker URL that does not parse.

A worker's API keeps half of its 32 connections for known peers: loopback, addresses that presented
the cluster key within the last hour, and `cluster.allowed_networks` or `xdp.trusted_networks`.
Other addresses may hold 8 connections each. `cluster.allowed_networks` is set in the worker's own
`config.json`; when it is not empty, the worker refuses every other address at accept.

## `POST /api/settings/cluster/rotate-key`

Generates a new cluster API key and hands it to every worker. No body.

- Without a key yet, one is generated and stored: `{ "switched": true, "nodes": [] }`.
- With workers, each one is given the new key first; the panel switches only when every worker took
  it, and otherwise rolls the workers that took it back.

```json
{
  "switched": true,
  "nodes": [ { "node": "https://10.0.0.12:9443", "error": null } ]
}
```

`switched: false` means the old key is still in force; `nodes` says which worker failed.

## `GET /api/cluster/sync`

This node as the receiver of another edge's pushes.

```json
{
  "receiving": true,
  "source": "edge-pl",
  "last_push_unix": 1763290800,
  "silent_secs": 42,
  "promoted": false,
  "accept": ["domains", "waf", "certificates"],
  "local_paths": ["domains.*.mode.backends"],
  "peer_scopes": {},
  "scopes": [ { "scope": "domains", "state": "managed" }, { "scope": "waf", "state": "held" } ],
  "held": {
    "received_unix": 1763290800, "source": "edge-pl", "scopes": ["waf"],
    "diff": [ { "scope": "waf", "changes": [ { "path": "domains.shop.example.waf.full_drop_ban_secs", "before": 99, "after": 1000 } ] } ]
  },
  "origins": 4
}
```

A scope's `state` is `managed` (taken from the source), `changed_here` (edited here since, so the
next push of it is held), `held`, `waiting` (accepted, never pushed) or `local`. Secrets in the diff
read `(redacted)`. While a node takes a scope from its source, panel edits that change it are
refused with `409` until the node is promoted.

## `POST /api/cluster/sync/promote` and `/demote`

Promotion makes the synced settings editable here, runs ACME here again for the domains whose
certificates came from the source, and holds every later push for review. No body. Reply: the body
of `GET /api/cluster/sync`.

## `POST /api/cluster/sync/held`

```json
{ "scopes": ["waf"] }
```

Applies the chosen scopes of the held push (all of them without `scopes`); the rest stay held.
`DELETE` discards the push. Errors: `404` when nothing is held.

## `GET /api/cluster/preview?node=URL`

What this node would push to the edge at `URL`, per scope, secrets redacted, with that edge's last
known state of each scope (`in_sync`, `differs`, `held`, `excluded`). Errors: `404` for a worker that
takes the whole configuration.

## `GET /api/cluster`

What the Clusters page shows: this node's cluster settings (`node_id`, `mode`, `api_key_set`,
`api_bind`, `sync_interval_secs`, `tls`, `managed_tls`, `allowed_networks`), `domains` (its domain
names), `receiver` (the body of `GET /api/cluster/sync`), `own_domains` (on a receiver, the domains
its source did not send) and `nodes`:

```json
{ "url": "https://10.0.0.2:9443", "name": "backup-de",
  "scopes": ["domains", "waf", "certificates"], "domains": null,
  "domain_scopes": { "panel.example.com": ["waf", "certificates"] },
  "status": { "reachable": true, "in_sync": false, "tls_expires_unix": 1795000000, "fetches_feeds": true, "refused": ["bitwire_inbound.cidr: …"],
              "version": "0.0.5", "node_id": "edge-de", "last_success_unix_secs": 1763290800,
              "error": "bitwire_inbound.cidr: …", "warnings": [], "scopes": [] } }
```

`scopes: null` is a node that gets the whole configuration; `domains: null` gets every domain.
`status` is `null` before the first round.

## `POST /api/cluster/nodes`

```json
{ "address": "10.0.0.2", "port": 9443, "name": "backup-de" }
```

Adds the node (with every scope) or keeps an existing one, and issues a join command for it:
`{ "url", "command", "restart", "port", "expires_unix" }`. The command holds the cluster key and the
node's private key; the panel keeps neither the key nor the command. `address` may also be a whole
`https://` URL. Errors: `422` an address that does not parse, `409` when this node uses cluster
certificates of its own; send `"replace_certificates": true` to let the panel make and use its own
CA instead.

## `PUT /api/cluster/nodes`

```json
{ "url": "https://10.0.0.2:9443", "name": "backup-de", "scopes": ["domains", "waf"],
  "domains": ["shop.example"], "domain_scopes": { "shop.example": ["waf"] } }
```

`scopes: null` sends the whole configuration (and drops `domains` and `domain_scopes`); `domains:
null` sends every domain. Domain scopes take only `domains`, `domain_backends`, `waf`,
`under_attack` and `certificates`. Reply: the body of `GET /api/cluster`. Errors: `404` a node that
is not in the cluster, `422` an empty `scopes` list or another scope for a domain.

## `DELETE /api/cluster/nodes?node=URL[&disconnect=keep|remove]`

Stops pushing to the node. Without `disconnect` the node keeps what it has and still takes pushes
until `ditchddos cluster leave` runs there. With `disconnect`, the panel first asks the node to leave
(`keep`: the domains it got become its own; `remove`: those that arrived from here are removed), and
forgets it only when the node did. Reply: the body of `GET /api/cluster`. Errors: `404` a node that is
not in the cluster, `502` the node did not leave (unreachable, or older than v0.0.5).

## `POST /api/cluster/rotate-ca[?force=1]`

Moves the cluster to a new CA (see `docs/cluster.md`). Reply:

```json
{ "switched": true, "nodes": [ { "url": "https://10.0.0.2:9443", "result": { "Ok": null } } ],
  "skipped": [], "error": null }
```

Without `force`, nodes that cannot take part are listed in `skipped` and nothing changes; with it,
the move goes on without them.

## `POST /api/cluster/nodes/check?node=URL`

Reaches the node step by step and stops at the first step that fails:

```json
{ "url": "https://10.0.0.2:9443", "steps": [
  { "step": "address", "state": "ok", "detail": "10.0.0.2" },
  { "step": "connect", "state": "ok", "detail": "port 9443 answers" },
  { "step": "tls", "state": "failed", "detail": "the node's certificate was made for another address than 10.0.0.2: …" } ] }
```

Steps: `address`, `connect`, `tls`, `api`, `version`, `receiving`; states `ok`, `warning`, `failed`,
`skipped`. Errors: `404` a node that is not in the cluster.

## `POST /api/cluster/nodes/rotate-key?node=URL`

Gives that node a new key of its own; the others keep theirs. Reply as for
`POST /api/settings/cluster/rotate-key`, which now gives every node a new key of its own.

## `POST /api/cluster/sync-now`

Starts a round against every node at once. Reply: the body of `GET /api/cluster`, with the states
from before the round.

With `?node=<url>` it runs a round against that node alone and answers once the round is over, so
the reply holds where the node ended up. `404` when the URL is no node of this cluster.

Each node's `status` carries `synced_domains`: the domains its push held when it was last fully in
sync, lower-cased, or `null` before that. Against what the node is set to get, it tells a domain the
node has from one it gets only at its next round.

## `PUT /api/cluster/local-domains`

Keeps one domain on this node only, or lets the cluster nodes get it again. It works for a domain
that does not exist yet, so the add form can keep it local before the first sync round.

| Field | Type | Meaning |
|---|---|---|
| `domain` | string | The domain name (normalised; 1 to 253 characters) |
| `local` | boolean | `true`: no node gets it, and nodes that took it remove it. `false`: it syncs again |

Errors: `422` an empty or too long name.
