# Settings

Two groups of settings live here:

- **Shared settings** (`/api/settings`, `/api/settings/{telemetry,ja4,scan,pages}`) go to every node
  of a cluster.
- **Node settings** (`/api/settings/node` and the sections below it) belong to the panel's own node.
  A cluster push never carries them.

XDP presets (`PUT /api/settings/xdp`) are in [xdp.md](xdp.md), threat reporting
(`PUT /api/settings/threats`) in [threats.md](threats.md), and the `panel` and `cluster` node
sections in [system.md](system.md).

| Route | Permission |
|---|---|
| `GET /api/settings` | `settings: read` |
| `GET /api/settings/node` | `settings: read` |
| `GET /api/templates/{path}` | `settings: read` |
| `PUT /api/settings/telemetry` | `settings: write`; a new `postgres_url` also needs `system: write` |
| `PUT /api/settings/ja4` | `settings: write` |
| `PUT /api/settings/scan` | `settings: write` |
| `PUT /api/settings/adaptive` | `settings: write` |
| `PUT /api/settings/pages` | `settings: write` |
| `PUT /api/settings/listeners` | `settings: write` |
| `PUT /api/settings/acme` | `settings: write` |
| `PUT /api/settings/cache` | `settings: write` |
| `PUT /api/settings/observability` | `settings: write` |
| `PUT /api/settings/ipv6` | `settings: write` |
| `PUT /api/templates/{path}` | `settings: write` |

## `GET /api/settings`

```json
{
  "telemetry": { "mode": "full", "overall_retention_hours": 720, "full_retention_hours": 72, "history_retention_days": 400, "database_configured": true },
  "xdp": { "preset_ditchddos": true, "preset_ratelimit": true, "…": "see xdp.md" },
  "trusted_proxies": false,
  "ja4_tool_fingerprints": ["t13d1516h2_8daaf6152771_e5627efa2ab1"],
  "threats": { "report_enabled": false, "report_threshold": 5, "report_cooldown_secs": 86400, "abuseipdb_key_set": false, "sniffcat_key_set": false },
  "scan_protection": { "enabled": true, "threshold": 50, "window_secs": 60, "ban_secs": 3600 },
  "adaptive": { "mode": "observe", "protect_backend": true, "client_backend_secs": 30, "behaviour_score": 100 },
  "repeat_bans": { "enabled": false, "factor": 4, "memory_secs": 86400, "max_ban_secs": 604800 },
  "pentest_guard": { "mode": "observe", "score": 100, "window_secs": 1800, "ban_secs": 3600 },
  "pages": { "language": "en" }
}
```

`trusted_proxies` says whether `listeners.trusted_proxies` names any proxy. The database address is
never returned; `database_configured` says whether one is set.

## `PUT /api/settings/telemetry`

| Field | Type | Meaning |
|---|---|---|
| `mode` | string | `off`; `overall` (per-domain totals every window); `full` (also every request, for `/api/logs` and analytics breakdowns) |
| `overall_retention_hours` | integer | Up to 87600 |
| `full_retention_hours` | integer | Up to 87600 |
| `history_retention_days` | integer, optional | Hourly totals for long ranges, up to 3650; `0` keeps them. Left out, it stays as it is |
| `postgres_url` | string | Optional. A new database address; left out or empty keeps the stored one |

Reply: the body of `GET /api/settings`. Errors: `422` a mode other than `off` without a database
address, or retention over ten years.

## `PUT /api/settings/ja4`

Global JA4 fingerprints of known tools, added to the built-in list and to each domain's
`waf.anti_bot.ja4_tool_fingerprints`. A request whose TLS fingerprint is a tool's while its
User-Agent claims a browser gets the domain's `ja4_mismatch_action`.

```json
{ "fingerprints": ["t13d1516h2_8daaf6152771_e5627efa2ab1", "8daaf6152771_e5627efa2ab1"] }
```

Each entry is a full JA4 or only its `b_c` part. Reply: the body of `GET /api/settings`.

## `PUT /api/settings/scan`

Bans a client that collects too many `404 Not Found` answers, as path scanners do. Domains can
override each field in `waf.scan_protection` ([WAF.md](../domain/WAF.md#scan-protection)).

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `threshold` | `50` | `404` answers within the window |
| `window_secs` | `60` | |
| `ban_secs` | `3600` | |

Reply: the new object. Errors: `422` a zero value while enabled.

## `PUT /api/settings/adaptive`

Limits that follow what requests cost and how a client behaves
([waf.md](../../waf.md#adaptive-protection)). Domains can override each field of `adaptive` in
`waf.adaptive` ([WAF.md](../domain/WAF.md#adaptive-protection)). `adaptive` and `repeat_bans` are required, and a
field left out of one takes its default. `pentest_guard` ([waf.md](../../waf.md#pentest-guard),
overrides in `waf.pentest_guard`) is optional: without it the stored settings stay.

```json
{
  "adaptive": { "mode": "enforce", "protect_backend": true, "client_backend_secs": 30, "behaviour_score": 100 },
  "repeat_bans": { "enabled": true, "factor": 4, "memory_secs": 86400, "max_ban_secs": 604800 },
  "pentest_guard": { "mode": "enforce", "score": 100, "window_secs": 1800, "ban_secs": 3600 }
}
```

| Field | Default | Meaning |
|---|---|---|
| `adaptive.mode` | `observe` | `off`, `observe` (only counts) or `enforce` |
| `adaptive.protect_backend` | `true` | Fewer requests at once for a strained backend |
| `adaptive.client_backend_secs` | `30` | Backend seconds a client may use per minute, up to `3600`; `0` is off |
| `adaptive.behaviour_score` | `100` | Points within a minute that get a client challenged, up to `1000`; `0` is off |
| `repeat_bans.enabled` | `false` | Each further ban of a client lasts longer |
| `repeat_bans.factor` | `4` | How many times longer, `2` to `100` |
| `repeat_bans.memory_secs` | `86400` | How long after a ban the next one counts as a repeat, up to 30 days |
| `repeat_bans.max_ban_secs` | `604800` | Longest ban this leads to, up to 30 days |
| `pentest_guard.mode` | `observe` | `off`, `observe` (only counts) or `enforce` |
| `pentest_guard.score` | `100` | Points of evidence that get a client banned, `1` to `1000` |
| `pentest_guard.window_secs` | `1800` | How long evidence counts, up to a day |
| `pentest_guard.ban_secs` | `3600` | Ban, up to 30 days; `0` refuses until the window ends |

Reply: the new object. Errors: `422` a value out of range.

## `PUT /api/settings/pages`

The default language of challenge and error pages. A domain can set its own in
`challenge.page_language`.

```json
{ "language": "de" }
```

`auto` follows each visitor's `Accept-Language`; otherwise one of `en cs da de es fr it nl pl ru sk
sv`. Reply: the new object.

## `GET /api/settings/node`

```json
{
  "node_id": "edge-1",
  "mode": "All",
  "cluster": {
    "api_key_set": true,
    "api_bind": "0.0.0.0:9443",
    "worker_nodes": ["https://10.0.0.12:9443"],
    "sync_interval_secs": 30,
    "tls": { "cert_path": "cluster.crt", "key_path": "cluster.key", "ca_path": "cluster-ca.pem" },
    "statuses": [ { "url": "https://10.0.0.12:9443", "node_id": "edge-2", "in_sync": true, "…": "…" } ]
  },
  "listeners": { "…": "see below" },
  "max_connections_effective": 8192,
  "ipv6": { "client_prefix": 64, "network_prefix": 48, "network_factor": 16, "prefer": false },
  "panel": { "panel_bind": "0.0.0.0:8998", "host": "panel.example.com", "tls": { "mode": "acme", "domain": "panel.example.com" }, "session_ttl_secs": 43200, "allowed_networks": [] },
  "acme": { "contact_email": "ops@example.com", "staging": false, "auto_renew": true, "renew_before_days": 7 },
  "cache": { "global_cache_max_bytes": 1073741824, "domains": [ { "domain": "shop.example", "gzip_min_bytes": 1024 } ] },
  "observability": { "metrics_enabled": true, "metrics_bind": "127.0.0.1:9100", "metrics_tls": null, "metrics_token_set": true, "logging": { "format": "text" } },
  "restart_required": ["listeners.https_bind"]
}
```

- `mode` is how the node was started: `All`, `WafOnly` or `PanelOnly`.
- `restart_required` names settings changed since the node started that take effect only after a
  restart.

Every `PUT /api/settings/{section}` below replies with this whole object.

## `PUT /api/settings/listeners`

The `listeners` object as `GET /api/settings/node` returns it. `panel_bind`, `acme_contact_email` and
`acme_staging` in the body are ignored; they belong to the `panel` and `acme` sections.

| Field | Default | Meaning |
|---|---|---|
| `http_bind` | `0.0.0.0:80` | Restart needed |
| `https_bind` | `0.0.0.0:443` | TCP and QUIC. Restart needed |
| `max_connections` | `null` | Across both TCP listeners, and as many again for HTTP/3; `null` derives it from the open-file limit and memory, and the reply's `max_connections_effective` shows the number in force |
| `max_connections_per_ip` | `256` | Per address or IPv6 client prefix; `0` unlimited |
| `connection_flood_ban` | `{ "factor": 0, "ban_secs": 600 }` | Bans an address under the `ratelimit` preset once its refused connections reach `factor` times `max_connections_per_ip`; `factor: 0` is off |
| `http1` | | `header_read_timeout_secs`, `keep_alive_timeout_secs`, `max_requests_per_connection` |
| `http2` | | `max_concurrent_streams`, `max_pending_accept_reset_streams`, `max_local_error_reset_streams`, `max_header_list_size`, `idle_timeout_secs`, `max_settings_per_sec`, `max_pings_per_sec`, `max_resets_per_sec` |
| `quic` | | `max_concurrent_bidi_streams`, `max_concurrent_uni_streams`, `idle_timeout_secs`, `retry_above_handshakes` |
| `trusted_proxies` | `[]` | CIDRs or names of sets in `ipsets/proxies/`. Only these peers may name the client |
| `client_ip_header` | `x-forwarded-for` | `x-forwarded-for`, `forwarded` or `none` |
| `proxy_protocol` | | `{ "http": "off", "https": "off" }`; each `off`, `v1`, `v2` or `any` |

Fields left out take their defaults, so send the whole object you read.

## `PUT /api/settings/acme`

| Field | Type | Meaning |
|---|---|---|
| `contact_email` | string or `null` | Let's Encrypt account address |
| `staging` | boolean | Use the Let's Encrypt staging CA |
| `auto_renew` | boolean | Default for domains that do not set their own |
| `renew_before_days` | integer | Default renewal window; a window the CA suggests through ARI wins |

Errors: `422` not an email address.

## `PUT /api/settings/cache`

| Field | Type | Meaning |
|---|---|---|
| `global_cache_max_bytes` | integer | Memory for the response cache of this node |
| `gzip_min_bytes` | integer | Optional. Sets every domain's `optimization.gzip_min_bytes` at once |

## `PUT /api/settings/observability`

| Field | Type | Meaning |
|---|---|---|
| `metrics_enabled` | boolean | Serve `/metrics` |
| `metrics_bind` | string | A bind outside loopback needs `metrics_tls` |
| `metrics_tls` | object or `null` | `{ "cert_path": …, "key_path": … }` |
| `metrics_bearer_token` | string | Optional. Left out keeps the stored token; `""` removes it; a new one needs at least 16 characters |
| `logging` | object | `{ "format": "text" }` or `{ "format": "json" }` |

See `docs/prometheus.md` for scraping.

## `PUT /api/settings/ipv6`

| Field | Default | Meaning |
|---|---|---|
| `client_prefix` | `64` | 32 to 128. An IPv6 prefix this long counts as one client for limits and bans |
| `network_prefix` | `48` | 32 to 128. Rate limits also count this wider prefix, `network_factor` times higher |
| `network_factor` | `16` | 0 to 1048576; `0` turns the wider count off |
| `prefer` | `false` | Node only: dual-stack panel, metrics and cluster listeners; dial IPv6 first. Restart needed |

## Templates

Custom HTML for error pages lives in `templates/errors/` on the panel node and is synced to workers.
A domain uses one through `error_pages` ([error-pages.md](../domain/error-pages.md)).

### `GET /api/templates/{path}`

`{path}` is a file name in `templates/errors/`, for example `shop-502.html`.

```json
{ "html": "<!doctype html>…" }
```

Errors: `404` no such template.

### `PUT /api/templates/{path}`

The raw HTML as the body, at most 1 MiB. Placeholders: `{{status}}`, `{{reason}}`,
`{{description}}`, `{{ray_id}}`, `{{client_ip}}`.

```sh
curl -s -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @shop-502.html \
  "$PANEL/api/templates/shop-502.html"
```

Reply `200`: `{}`. Errors: `400` a name with `..` or other unsafe parts; `413` too large.
