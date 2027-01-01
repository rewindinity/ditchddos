# Permissions

A token's `permissions` object names areas and grants each `"read"` or `"write"`. `write` includes
`read`. An area that is not named is not granted.

```json
{ "stats": "read", "domains": "write", "cache": "write" }
```

As a rule, `read` opens the `GET` routes of an area and the `POST` routes that only compute an
answer (rule tests, previews), and `write` opens everything that changes state. The table below is
the complete list. The server checks it in one place (`requirement` in `src/panel/tokens.rs`), and
a route missing there is closed to every token.

## Areas

| Area | Panel label | What it covers |
|---|---|---|
| `stats` | Statistics | Overview, analytics, request logs, traffic per domain, metrics guide |
| `reports` | DDoS reports | Attack reports and their retention |
| `activity` | Activity | The activity log |
| `domains` | Domains | Domain configuration: proxy, WAF, challenges, limits, CORS, headers, error pages |
| `cache` | Cache | Cache listing, cache rule tests, purges |
| `certificates` | Certificates | Certificate overviews, uploads, renewals, TLS policies |
| `under_attack` | Under Attack mode | Switching the mode, globally or per domain, and its settings |
| `bans` | Bans | XDP ban lists, manual bans, flushing presets |
| `threats` | Threats | Recorded offenders, promotion, reporting settings |
| `xdp` | XDP firewall | Presets, limits, SYN proxy, QUIC, trusted networks, drop counters |
| `datasets` | Data sets | Feeds, country and ASN sets, IP sets, User-Agent sets |
| `notifications` | Notifications | Alert channels, attack detection, test messages |
| `settings` | Settings | Telemetry, JA4, scan protection, page language, node settings, templates, TCP and UDP streams |
| `system` | Panel access and cluster | Panel host, TLS and allow list; cluster settings; cluster key rotation. **Write only**: `read` grants nothing more, since these settings are read through `settings` |
| `backup` | Backup | Exports, restore points, imports, the backup schedule |
| `captures` | Packet captures | Starting, listing, downloading and deleting packet captures, which hold the first 128 bytes of other people's packets |

### Areas that amount to full control

- **`backup: write`** can apply a whole configuration, including one that adds API tokens, and can
  download unredacted exports and restore points, which hold every secret of the node. Grant it
  only where you would grant everything.
- **`system: write`** can change the panel's allow list and TLS, and the cluster's workers and key.
  A wrong value can cut the panel off; the panel refuses an allow list that leaves out the address
  the change comes from.
- **`domains: write`** can delete domains and replace their whole configuration, WAF included.

## Presets

The panel offers three presets, which you can also send yourself:

| Preset | `permissions` |
|---|---|
| Read everything | every area `read` except `system` |
| Full access | every area `write` |
| Clear | `{}` (refused on its own: a token needs at least one area) |

## Routes by area

`{name}` is a domain name. Routes marked *domain* are open to domain-limited tokens for the token's
own domains ([authentication.md](authentication.md#domains)).

### `stats`

| Method | Route | Access | Domain |
|---|---|---|---|
| GET | `/api/overview` | read | |
| GET | `/api/analytics` | read | with `?domain=` |
| GET | `/api/logs` | read | with `?domain=` |
| GET | `/api/traffic/domains` | read | |
| GET | `/api/metrics/guide` | read | |
| GET | `/api/domains/{name}/connections` | read | domain |

### `reports`

| Method | Route | Access |
|---|---|---|
| GET | `/api/reports` | read |
| GET | `/api/reports/{id}` | read |
| PUT | `/api/reports/settings` | write |
| DELETE | `/api/reports/{id}` | write |

### `activity`

| Method | Route | Access |
|---|---|---|
| GET | `/api/activity` | read |

### `domains`

| Method | Route | Access | Domain |
|---|---|---|---|
| GET | `/api/domains` | read | filtered |
| GET | `/api/domains/{name}` | read | domain |
| GET | `/api/domains/{name}/error-pages/{status}` | read | domain |
| POST | `/api/domains/{name}/preview` | read; examples with `stats: read` | domain |
| POST | `/api/rules/test` | read | domain |
| GET | `/api/rules/tests` | read | filtered |
| PUT | `/api/rules/tests/{domain}` | write | domain |
| GET | `/api/rules/sample` | read | |
| PUT | `/api/rules/sample` | `settings: write` | |
| GET | `/api/upstreams` | read | |
| POST | `/api/edge/check` | read | |
| POST | `/api/domains` | write | own names only |
| PUT | `/api/domains/{name}` | write | domain |
| DELETE | `/api/domains/{name}` | write | domain |
| GET | `/api/domains/{name}/export` | read; `backup: write` with `?redact=false` | domain |
| POST | `/api/domains/{name}/restore/preview`, `/api/domains/{name}/restore/apply` | write; `backup: write` with `?point=` | domain |

### `cache`

| Method | Route | Access | Domain |
|---|---|---|---|
| GET | `/api/domains/{name}/cache` | read | domain |
| POST | `/api/domains/{name}/cache/test` | read | domain |
| POST | `/api/domains/{name}/purge` | write | domain |

### `certificates`

| Method | Route | Access | Domain |
|---|---|---|---|
| GET | `/api/certificates` | read | |
| GET | `/api/tls` | read | |
| GET | `/api/domains/{name}/certificate` | read | domain |
| PUT | `/api/domains/{name}/certificate` | write | domain |
| POST | `/api/domains/{name}/certificate/renew` | write | domain |
| PUT | `/api/domains/{name}/tls` | write | domain |

### `under_attack`

| Method | Route | Access | Domain |
|---|---|---|---|
| GET | `/api/under-attack` | read | |
| POST | `/api/under-attack` | write | |
| PUT | `/api/under-attack/settings` | write | |
| POST | `/api/domains/{name}/under-attack` | write | domain |

### `bans`

| Method | Route | Access |
|---|---|---|
| GET | `/api/bans` | read |
| GET | `/api/bans/manual` | read |
| POST | `/api/bans` | write |
| PATCH | `/api/bans/{target}` | write |
| DELETE | `/api/bans/{target}` | write |
| DELETE | `/api/presets/{preset}` | write |

### `threats`

| Method | Route | Access |
|---|---|---|
| GET | `/api/threats` | read |
| POST | `/api/threats/promote` | write |
| POST | `/api/threats/forget` | write |
| PUT | `/api/settings/threats` | write |

### `xdp`

| Method | Route | Access |
|---|---|---|
| GET | `/api/xdp` | read |
| GET | `/api/xdp/drops` | read |
| GET | `/api/defense` | read |
| POST | `/api/defense/upstream` | write |
| PUT | `/api/settings/xdp` | write |
| PUT | `/api/xdp/limits` | write |
| PUT | `/api/xdp/node-limits` | write |
| PUT | `/api/xdp/synproxy` | write |
| PUT | `/api/xdp/quic` | write |
| PUT | `/api/xdp/trusted` | write |
| GET | `/api/xdp/firewall` | read |
| PUT | `/api/xdp/firewall`, `/api/xdp/protocols` | write |
| GET | `/api/xdp/shield` | read |
| PUT | `/api/xdp/shield` | write |
| POST | `/api/xdp/signatures/{id}/drop`, `/api/xdp/signatures/{id}/observe` | write |
| DELETE | `/api/xdp/signatures/{id}` | write |
| POST | `/api/xdp/firewall/confirm` | write |

### `datasets`

| Method | Route | Access |
|---|---|---|
| GET | `/api/feeds` | read |
| GET | `/api/feeds/{name}/history` | read |
| POST | `/api/feeds/schedule-preview` | read |
| GET | `/api/countries` | read |
| GET | `/api/countries/{iso}/history` | read |
| GET | `/api/asns` | read |
| GET | `/api/asns/lookup` | read |
| GET | `/api/asns/{name}/history` | read |
| GET | `/api/ipsets` | read |
| GET | `/api/agents` | read |
| POST | `/api/agents/test` | read |
| PUT | `/api/feeds` | write |
| POST | `/api/feeds/{name}/update` | write |
| POST | `/api/feeds/{name}/apply-held` | write |
| PUT | `/api/countries` | write |
| POST | `/api/countries/update` | write |
| POST | `/api/countries/import` | write |
| POST | `/api/countries/{iso}/apply-held` | write |
| PUT | `/api/asns` | write |
| POST | `/api/asns` | write |
| POST | `/api/asns/update` | write |
| POST | `/api/asns/{name}/apply-held` | write |
| PUT | `/api/ipsets/{category}/{file}` | write |
| DELETE | `/api/ipsets/{category}/{file}` | write |
| PUT | `/api/ipsets/{category}/{file}/xdp` | write |
| PUT | `/api/agents/sources` | write |
| PUT | `/api/agents/{category}/{file}` | write |
| DELETE | `/api/agents/{category}/{file}` | write |

### `notifications`

| Method | Route | Access |
|---|---|---|
| GET | `/api/notifications` | read |
| PUT | `/api/notifications` | write |
| POST | `/api/notifications/test` | write |

### `settings`

| Method | Route | Access |
|---|---|---|
| GET | `/api/settings` | read |
| GET | `/api/settings/node` | read |
| GET | `/api/streams` | read |
| GET | `/api/templates/{path}` | read |
| PUT | `/api/settings/telemetry` | write; a new `postgres_url` also needs `system: write` |
| PUT | `/api/settings/ja4` | write |
| PUT | `/api/settings/scan` | write |
| PUT | `/api/settings/adaptive` | write |
| PUT | `/api/settings/pages` | write |
| PUT | `/api/settings/listeners` | write |
| PUT | `/api/settings/acme` | write |
| PUT | `/api/settings/cache` | write |
| PUT | `/api/settings/observability` | write |
| PUT | `/api/settings/ipv6` | write |
| PUT | `/api/streams` | write |
| PUT | `/api/templates/{path}` | write |

### `system`

| Method | Route | Access |
|---|---|---|
| PUT | `/api/settings/panel` | write |
| PUT | `/api/settings/cluster` | write |
| PUT | `/api/settings/identity` | write |
| PUT | `/api/defense/settings` | write |
| POST | `/api/settings/cluster/rotate-key` | write |
| GET | `/api/cluster` | read |
| POST, PUT, DELETE | `/api/cluster/nodes` | write |
| POST | `/api/cluster/sync-now` | write |
| POST | `/api/cluster/nodes/check`, `/api/cluster/nodes/rotate-key` | write |
| POST | `/api/cluster/rotate-ca` | write |

### `backup`

| Method | Route | Access |
|---|---|---|
| GET | `/api/backup/config` | read; **write** with `?redact=false` |
| GET | `/api/backup/archive` | read; **write** with `?redact=false` |
| GET | `/api/backup/points` | read |
| GET | `/api/backup/points/{name}` | write (unredacted) |
| POST | `/api/backup/points` | write |
| DELETE | `/api/backup/points/{name}` | write |
| POST | `/api/backup/points/{name}/preview` | write |
| POST | `/api/backup/points/{name}/apply` | write |
| POST | `/api/backup/preview` | write |
| POST | `/api/backup/apply` | write |
| PUT | `/api/backup/schedule` | write |

### Any token

| Method | Route |
|---|---|
| GET | `/api/token` |

### No token

Session only: `/api/login*`, `/api/logout`, `/api/session`, `/api/password`, `/api/account` and
everything under `/api/account/`, token management included.

### `captures`

| Method | Route | Access |
|---|---|---|
| GET | `/api/xdp/captures` | read |
| GET | `/api/xdp/captures/{name}` | read |
| POST | `/api/xdp/captures` | write |
| DELETE | `/api/xdp/captures/{name}` | write |
