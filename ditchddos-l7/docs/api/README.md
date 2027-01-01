# DitchDDoS panel API

The panel API is the HTTP API the DitchDDoS panel itself uses. Anything the panel can show or
change, your own software can too: a custom dashboard, a Discord or Telegram bot, a deploy script,
a monitoring check. Requests are authenticated with **API tokens** whose permissions you choose
per area, so a bot that only reports statistics can hold a token that can do nothing else.

## Contents

| Document | What it covers |
|---|---|
| [openapi.yaml](openapi.yaml) | The full OpenAPI 3.1 description of every route (panel, cluster workers, setup), generated from the code and these pages |
| [authentication.md](authentication.md) | Creating, sending, limiting, editing and revoking API tokens |
| [account.md](account.md) | Sign-in, password, two-factor, passkeys and sessions (browser session only) |
| [permissions.md](permissions.md) | The 15 permission areas and every route each one opens |
| [users.md](users.md) | Panel users: other people who sign in with their own password and limited permissions |
| [examples.md](examples.md) | curl, Python and a Discord bot, end to end |
| [cluster.md](cluster.md) | The worker API (`/cluster/v1/`) the panel uses to drive its nodes |
| [setup.md](setup.md) | The first-run setup API (`/api/setup/`) |
| **General** | |
| [general/statistics.md](general/statistics.md) | Overview, analytics, request logs, traffic per domain, metrics guide |
| [general/reports.md](general/reports.md) | DDoS attack reports and their retention |
| [general/activity.md](general/activity.md) | The activity log of every change |
| [general/settings.md](general/settings.md) | Telemetry, JA4, scan protection, page language, node settings, templates |
| [general/system.md](general/system.md) | Panel access, cluster settings, cluster key rotation |
| [general/datasets.md](general/datasets.md) | Feeds, country and ASN sets, IP sets, User-Agent sets |
| [general/bans.md](general/bans.md) | XDP ban lists, manual bans, flushing presets |
| [general/threats.md](general/threats.md) | Recorded offenders, promotion to a block list, reporting |
| [general/xdp.md](general/xdp.md) | XDP presets, limits, SYN proxy, QUIC, trusted networks, drops |
| [general/streams.md](general/streams.md) | TCP and UDP services passed on to a backend |
| [general/under-attack.md](general/under-attack.md) | Under Attack mode for every domain and its global settings |
| [general/attack-response.md](general/attack-response.md) | The link, escalation, requests to the provider, shared bans |
| [general/notifications.md](general/notifications.md) | Discord, ntfy and email channels, attack detection |
| [general/certificates.md](general/certificates.md) | Certificate and TLS overviews across nodes |
| [general/backup.md](general/backup.md) | Exports, restore points, imports and the backup schedule |
| [general/rule-test.md](general/rule-test.md) | What the rules would do with a request you describe |
| **Domains** | |
| [domain/domains.md](domain/domains.md) | Listing, reading, creating, changing and deleting domains; proxy, limits, protocols |
| [domain/WAF.md](domain/WAF.md) | The WAF of one domain: IP, country, ASN, bot, path, injection and rate rules |
| [domain/challenge.md](domain/challenge.md) | Challenge types, tiers, proof of work, Turnstile |
| [domain/access.md](domain/access.md) | Letting only known people in: OpenID Connect or client certificates |
| [domain/api-protection.md](domain/api-protection.md) | API paths, OpenAPI contract, API keys, JWT and limits per caller |
| [domain/cache.md](domain/cache.md) | Cache rules, compression, cache listing, rule tests and purges |
| [domain/connections.md](domain/connections.md) | Client connections open right now for one domain, per node |
| [domain/certificate.md](domain/certificate.md) | The TLS certificate of one domain: ACME, upload, renewal, policy |
| [domain/edge.md](domain/edge.md) | CORS, header rules and checking them |
| [domain/error-pages.md](domain/error-pages.md) | Error page modes and previews |
| [domain/under-attack.md](domain/under-attack.md) | Under Attack mode for one domain and its overrides |

## Conventions

### Base URL

Every route lives under `/api/` on the panel listener (`listeners.panel_bind`, `0.0.0.0:8998` by
default). In this documentation `$PANEL` stands for that origin, for example
`https://panel.example.com:8998`.

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$PANEL/api/token"
```

The panel's allow list (`panel.allowed_networks`, see [system.md](general/system.md)) applies to
API clients as it does to browsers. A token can narrow that further with its own `networks`.

### Requests

- JSON bodies are sent with `Content-Type: application/json` and are at most 2 MiB. Uploads of set
  files, templates and backups take the raw file as the body, with their own limits given on each
  route.
- Most request bodies refuse fields they do not know (`deny_unknown_fields`), so a typo is an error
  rather than a silently ignored setting.
- Path segments are percent-decoded. A subnet in a path may be written encoded (`203.0.113.0%2F24`)
  or with a plain slash (`203.0.113.0/24`).
- `PUT` replaces the whole object it names. To change one field of a domain, read the domain, change
  the field and send the whole domain back (see [domains.md](domain/domains.md#changing-one-setting)).
- A request with a token needs neither cookies nor an `Origin` header. The cross-site check applies
  only to browser sessions.

### Responses

- Bodies are JSON with `Content-Type: application/json`, except downloads (backups, restore points)
  and error page previews, which say so on their route.
- Every response carries `Cache-Control: no-store`.
- Times are Unix seconds (UTC) unless a field name says otherwise (`*_ms`, `*_ns`). Durations end in
  `_secs`, sizes in `_bytes`.
- Secrets are never returned. Where a secret exists, a boolean such as `url_set`, `token_set` or
  `password_set` says whether it is stored.

### Cluster replies

A panel can manage worker nodes. Routes that act on every node answer with one entry per node, the
panel's own node first when it filters traffic itself:

```json
[
  { "node": "edge-1", "error": null },
  { "node": "https://10.0.0.12:9443", "error": "connection refused" }
]
```

`node` is the node ID for the local node and the worker URL for workers. A worker that could not be
reached has `error` set and the rest of its entry `null`; the request as a whole still succeeds.

### Errors

Every refusal has a status code and a JSON body with one English sentence that says what to do:

```json
{ "error": "this token lacks write access to `domains`" }
```

| Status | Meaning |
|---|---|
| `400 Bad Request` | The body is not valid JSON, has an unknown field, or a value of the wrong type |
| `401 Unauthorized` | No credentials, or the token is unknown, revoked or expired |
| `403 Forbidden` | The token lacks the permission, the domain or the source address this request needs |
| `404 Not Found` | Unknown route, or the domain, set, report or ban named does not exist |
| `409 Conflict` | The object changed since you read it, already exists, or is owned by a feed |
| `413 Payload Too Large` | The body exceeds the route's limit |
| `422 Unprocessable Entity` | The request is well formed but a value is not allowed; the message names it |
| `502 Bad Gateway` | A database or upstream service the route depends on failed |

### Stability

Routes and fields documented here are what the panel uses. New fields may appear in responses at
any time, so ignore fields you do not know. A field is not removed or renamed without a note in the
release that does it.
