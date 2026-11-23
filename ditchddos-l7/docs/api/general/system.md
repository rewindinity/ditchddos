# Panel access and cluster

The settings that decide who can reach the panel and how the panel talks to its workers. All three
routes need **`system: write`**. There is no `system` read route: the values are part of
`GET /api/settings/node` ([settings.md](settings.md#get-apisettingsnode)), which needs
`settings: read`.

A wrong value here can lock everyone out of the panel or cut workers off, so keep this area to the
tokens that really need it.

| Route | Permission |
|---|---|
| `PUT /api/settings/panel` | `system: write` |
| `PUT /api/settings/cluster` | `system: write` |
| `POST /api/settings/cluster/rotate-key` | `system: write` |

Both `PUT` routes reply with the body of `GET /api/settings/node`.

## `PUT /api/settings/panel`

| Field | Type | Meaning |
|---|---|---|
| `panel_bind` | string | Address of the panel listener. Restart needed |
| `host` | string or `null` | The host name the panel is reached at; passkeys and the self-signed certificate use it |
| `tls` | object or `null` | See below |
| `session_ttl_secs` | integer | At least 60. Browser sessions only; tokens do not expire with it |
| `allowed_networks` | string[] | Addresses and CIDRs allowed to reach the panel at all. Empty allows any. Loopback is always allowed |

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

## `PUT /api/settings/cluster`

| Field | Type | Meaning |
|---|---|---|
| `worker_nodes` | string[] | Worker URLs, such as `https://10.0.0.12:9443` |
| `api_bind` | string | Where this node listens for a panel, when it is a worker |
| `sync_interval_secs` | integer | How often the panel pushes configuration and reads worker state |
| `tls` | object or `null` | `{ "cert_path": …, "key_path": …, "ca_path": … }` for the cluster connections; any field may be `null` |

The cluster API key is not set here; see below. Errors: `422` a worker URL that does not parse.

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
