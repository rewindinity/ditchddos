# Domains

A domain is one site DitchDDoS serves: a reverse proxy to your backends or a static directory, with
its own TLS certificate, WAF, challenges, cache, limits, CORS, headers and error pages. All of it is
one JSON object, the **domain object**. This page covers the routes and the general fields; the
other files in this folder cover each section:

| Section of the domain object | Document |
|---|---|
| `waf` | [WAF.md](WAF.md) |
| `challenge` | [challenge.md](challenge.md) |
| `optimization` | [cache.md](cache.md) |
| `tls` | [certificate.md](certificate.md) |
| `cors`, `headers` | [edge.md](edge.md) |
| `error_pages` | [error-pages.md](error-pages.md) |
| `waf.under_attack` | [under-attack.md](under-attack.md) |

| Route | Permission | Domain-limited token |
|---|---|---|
| `GET /api/domains` | `domains: read` | lists its own domains |
| `GET /api/domains/{name}` | `domains: read` | own domains |
| `POST /api/domains` | `domains: write` | own names only |
| `PUT /api/domains/{name}` | `domains: write` | own domains, no rename outside them |
| `DELETE /api/domains/{name}` | `domains: write` | own domains |
| `GET /api/upstreams` | `domains: read` | refused |

`{name}` matches without case and without a trailing dot.

## The domain view

`GET` routes, `POST` and `PUT` answer with a **domain view**:

```json
{
  "domain": { "domain": "shop.example", "mode": { "type": "proxy", "backend_url": "http://10.0.1.5:8080" }, "…": "the domain object" },
  "revision": "4f1c…",
  "turnstile_secret_set": false,
  "oidc_secret_set": false,
  "observed": { "expr:office only": 12 },
  "cache_stats": [ { "rule": "static", "hits": 91022, "misses": 1203, "stale": 12, "collapsed": 88, "bytes_served": 9182733 } ],
  "lfi_counts": { "…": "LFI filter hits by target kind" }
}
```

| Field | Meaning |
|---|---|
| `domain` | The domain object, with every default filled in. `challenge.turnstile_secret_key` is always `null` here |
| `revision` | SHA-256 of the stored object. Send it back with a `PUT` to refuse the write if someone changed the domain in between |
| `turnstile_secret_set` | Whether a Turnstile secret is stored |
| `oidc_secret_set` | Whether an OpenID Connect client secret is stored ([access.md](access.md)) |
| `observed` | Requests each rule in observe mode would have stopped, by rule ID |
| `cache_stats` | Per cache rule, summed over every node that reported |
| `lfi_counts` | LFI filter hits, summed the same way |

## `GET /api/domains`

An array of domain views. A domain-limited token sees only its domains.

## `GET /api/domains/{name}`

One domain view. Errors: `404` no domain with that name.

## `POST /api/domains`

```json
{
  "domain": {
    "domain": "shop.example",
    "mode": { "type": "proxy", "backend_url": "http://10.0.1.5:8080" }
  }
}
```

Only `domain` and `mode` are required; every other section takes its defaults. The new domain gets a
Let's Encrypt certificate unless `tls` says otherwise. Reply: the domain view.

`tls` is taken only from a session or a token with `certificates: write`; from any other token the
stored setting stays (the default for a new domain). A custom pair the request changes must name
files directly in `certs/custom/`, uploaded through the certificate routes. `{ "mode": "none" }`
adds the domain without a certificate: it answers over plain HTTP until one is uploaded or ACME is
switched on.

To add a domain with its own certificate in one step, send the PEM pair next to it:

```json
{
  "domain": { "domain": "shop.example", "mode": { "type": "proxy", "backend_url": "http://10.0.1.5:8080" } },
  "certificate": { "certificate_pem": "-----BEGIN CERTIFICATE-----…", "private_key_pem": "-----BEGIN PRIVATE KEY-----…" }
}
```

The pair is parsed, its key checked against the certificate, and stored as with
`PUT /api/domains/{name}/certificate` before the domain is saved, which then uses it in `custom`
mode; a pair that fails adds nothing. It needs a session or `certificates: write`. `PUT /api/domains/{name}` refuses
`certificate` with `422`: an existing domain takes a new pair through the certificate route.

Errors: `409` the name is already configured; `403` a `certificate` from a token without
`certificates: write`; `422` not a valid domain name, an invalid backend, no HTTP or TLS version
enabled, a certificate that does not parse or whose key does not match, or another check the message names.

## `PUT /api/domains/{name}`

Replaces the whole domain object.

```json
{ "domain": { "…": "the full domain object" }, "revision": "4f1c…" }
```

- `revision` is optional. With it, a domain changed since you read it answers `409` instead of being
  overwritten.
- `domain.domain` may differ from `{name}`, which renames the domain.
- `challenge.turnstile_secret_key`: left out or `null` keeps the stored secret, `""` removes it, any
  other value replaces it.
- `ignore_rule_tests` (`false`): saves although a test in `domain.rule_tests` that holds now would fail.

Reply: the new domain view. Errors: `404` no such domain; `409` the revision does not match, or the
new name is taken; `412` the change breaks a saved rule test, and `error` names it; `422` as for `POST`.

## `POST /api/domains/{name}/preview`

What a change would do, without saving it. The body is that of `PUT`. The reply holds:

- `tests`: the domain's [rule tests](../general/rule-test.md#saved-tests) with the changed settings: `name`,
  `expect`, `got`, `rule`, `error`, `holds`, and `broken` when it holds now and would not.
- `traffic`: the [sample](../general/rule-test.md#the-traffic-sample) of every node run through both settings: `enabled`, `since`,
  `requests` (an estimate), `checked`, and `shifts`, one for each pair of different answers (`from`, `to`:
  `pass`, `challenge` or `block`) with `requests`, `signed_in`, `clients`, `rules` and up to 8 `examples`.
  Examples name visitors, so a token gets them only with `stats: read`.
- `nodes`: nodes that could not answer, with the `error`.

### Changing one setting

There is no partial update: read, change, write back. This keeps every write checked as a whole and
lets `revision` catch concurrent edits.

```sh
view=$(curl -s -H "Authorization: Bearer $TOKEN" "$PANEL/api/domains/shop.example")
echo "$view" | jq '{domain: (.domain | .waf.rate_limit.soft_limit_requests = 60), revision}' \
  | curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      --data-binary @- "$PANEL/api/domains/shop.example"
```

On `409`, read the domain again and repeat.

## `DELETE /api/domains/{name}`

Removes the domain from every node. Reply: `{}`.

## General fields of the domain object

```json
{
  "domain": "shop.example",
  "mode": {
    "type": "proxy",
    "backends": [
      { "url": "http://10.0.1.5:8080", "weight": 2 },
      { "url": "http://10.0.1.6:8080" },
      { "url": "http://10.0.9.9:8080", "backup": true }
    ],
    "balancing": "least_connections",
    "health_path": "/healthz"
  },
  "protocols": { "http1": true, "http2": true, "http3": true, "tls12": true, "tls13": true },
  "limits": { "max_request_body_size": 10485760 },
  "uptime_monitor": { "enabled": true, "verify_mode": "ip_only", "healthcheck_path": "/healthz", "cache_ttl_secs": 5 }
}
```

### `mode`

`{ "type": "static", "root_dir": "/srv/www/shop" }` serves files from an absolute directory.
Setting or changing `root_dir` takes access to every domain: a user or token limited to some domains
gets `403`. A directory that is, holds or lies in DitchDDoS' own files, `/proc`, `/sys` or `/dev` is
refused with `422`. A directory set before stays as it is.
`{ "type": "proxy", … }` forwards to backends:

| Field | Default | Meaning |
|---|---|---|
| `backend_url` | | One primary backend of weight 1; `backends` may add more |
| `backends` | `[]` | `{ "url", "weight": 1, "backup": false }`. A backup is used only while every primary is down |
| `balancing` | `round_robin` | `round_robin` (weighted), `least_connections`, or `ip_hash` (a client, or IPv6 `/64`, keeps its backend while it is up) |
| `max_fails` | `3` | Consecutive connect errors, timeouts or `5xx` that take a backend out; `0` off |
| `fail_cooldown_secs` | `10` | How long it stays out |
| `health_path` | `null` | A periodic `GET` that takes a backend out while it fails; off without a path |
| `health_interval_secs` | `10` | |
| `verify_tls` | `true` | Verify HTTPS backends |
| `ca_path` | `null` | PEM roots that replace the system store for HTTPS backends |
| `sni` | `null` | Server name sent to HTTPS backends instead of their host |
| `http2` | `true` | Speak HTTP/2 to HTTPS backends that offer it |
| `keepalive_connections` | built-in | Idle HTTP/1.1 connections kept per backend; `0` closes each after its request |
| `pass_client_headers` | `[]` | Proxy headers such as `X-Forwarded-Port` that still reach the backend from untrusted clients; the rest are removed |
| `max_requests_per_backend` | `0` | Requests in flight to one backend; more wait up to `connect_timeout_ms`, then get `503`; `0` unlimited |
| `max_requests_per_client` | `256` | Requests in flight from one client to this domain's backends; more get `503`; `0` unlimited |
| `routes` | `[]` | Paths with their own backends, below; at most 64 |

#### Paths with their own backends

Like nginx `location` blocks, `routes` send some paths elsewhere, for example `/` to one service and
`/api/` to another:

```json
"mode": {
  "type": "proxy",
  "backend_url": "http://127.0.0.1:8080",
  "routes": [
    { "path": "/api/", "backend_url": "http://127.0.0.1:8081", "strip_prefix": true },
    { "path": "/health", "match_type": "exact", "backends": [{ "url": "http://127.0.0.1:9000" }] },
    { "path": "^/media/.*\\.(png|jpg)$", "match_type": "regex", "backend_url": "http://10.0.0.7:8080",
      "balancing": "ip_hash", "health_path": "" }
  ]
}
```

An `exact` route wins, then the first `regex` in order, then the longest `prefix` (the default). A
prefix matches whole segments: `/api` takes `/api` and `/api/x`, not `/apix`. Paths are compared after
the WAF's normalization (percent-decoding, `.` and `..` segments), case-sensitive; a regex may start
with `(?i)`. Every other path goes to the domain's own backends.

| Field | Default | Meaning |
|---|---|---|
| `path` | | Starts with `/`, except for a regex; each path once |
| `match_type` | `prefix` | `prefix`, `exact` or `regex` |
| `backend_url`, `backends` | | As for the domain; at least one |
| `balancing` | the domain's | |
| `health_path` | the domain's | `""` turns the periodic check off for this route |
| `strip_prefix` | `false` | A prefix route passes `/api/users` on as `/users` |

Everything else (timeouts, `max_fails`, TLS to the backend, connection limits, headers) comes from the
domain. Each route is a pool of its own with its own health: `GET /api/upstreams` lists it under
`"domain": "shop.example /api/"`.

### `protocols`

`http1`, `http2`, `http3`, `tls12`, `tls13`, all `true` by default. At least one HTTP and one TLS
version must stay on, and HTTP/3 needs TLS 1.3.

### `limits`

| Field | Default | Meaning |
|---|---|---|
| `max_request_body_size` | `2097152` | Bytes |
| `connect_timeout_ms` | `5000` | To a backend |
| `read_timeout_ms` | `30000` | Waiting for a backend |
| `write_timeout_ms` | `30000` | Waiting for the client to take the next part of a response; `0` unlimited |
| `max_response_secs` | `0` | Longest a response may take to send; `0` unlimited |
| `body_min_rate_bytes` | `512` | Average bytes a second a request body must keep after `body_grace_secs`, or 408 and the connection closes; `0` unlimited |
| `body_grace_secs` | `10` | Seconds a request body may take before `body_min_rate_bytes` applies |
| `send_min_rate_bytes` | `1024` | Average bytes a second a client must take of a response, over each 30 s spent waiting on it after `body_grace_secs`, or its connection is reset; waiting on the backend does not count; `0` unlimited |
| `max_ws_connections_per_ip` | `15` | WebSocket connections per client |
| `max_ws_frames_per_sec` | `60` | |
| `max_ws_frame_size` | `65536` | Bytes |
| `max_concurrent_streams` | `null` | Overrides the listener's HTTP/2 and QUIC stream limits for this SNI |

### `uptime_monitor`

Answers uptime monitors before the WAF, so that challenges and rate limits never fail them. A
verified monitor's `GET` or `HEAD` gets a minimal answer that only says whether the backend at
`healthcheck_path` is healthy.

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `false` | |
| `verify_mode` | `ip_only` | How a monitor is recognised: `ip_only` (its address is in an `uptime` IP set), `ua_only` (a known monitor User-Agent) or `ip_and_ua` |
| `healthcheck_path` | `/` | |
| `cache_ttl_secs` | `5` | The backend is probed at most once in this long |

A monitor checked by address (`ip_only` or `ip_and_ua`) on any domain lets every `uptime` set pass
XDP on the whole node, so an API token needs `xdp: write` to switch one on where none was.

### `redirects`

Answered after the WAF and the challenge pages, before the waiting room, the cache and the backend,
in order; the first match answers with an empty body and `Location`. At most 256.

```json
"redirects": [
  { "from": "/old-shop", "to": "/shop", "status": 308 },
  { "from": "/", "to": "https://new.example{request_uri}", "keep_query": false },
  { "from": "^/item/([0-9]+)$", "match_type": "regex", "to": "/products/$1", "status": 302 }
]
```

| Field | Default | Meaning |
|---|---|---|
| `from` | | A path, or a regex with `match_type` `regex` |
| `match_type` | `prefix` | `prefix` (whole segments), `exact` or `regex` |
| `to` | | A path or an absolute URL. A prefix rule appends the rest of the path: `/old` to `/new` sends `/old/a` to `/new/a`. A regex fills `$0` to `$9` from its groups. Any rule fills `{host}`, `{path}`, `{query}` and `{request_uri}` (path and query) |
| `status` | `301` | `301`, `302`, `303`, `307` or `308` |
| `keep_query` | `true` | Appends the request's query unless `to` already has one |

### `waiting_room`

During a rush, lets `max_active` visitors in at once and queues the rest, first come, first served,
on a page that reloads itself. A visitor holds their place by a signed cookie (`__ditch_room`), so
the queue survives a reload but not a cleared cookie jar. Bans, the WAF, challenges and redirects
come first; admins of the panel and requests a WAF rule lets through without checks (`pass`) never
wait.

One client (an IPv4 address or an IPv6 `/64`) always gets up to a quarter of the places, and more
only while over half of the room is free, so that nobody keeps the others out by asking without the
cookie. Its other visitors wait, and those behind them in line go in first. A network that sends
more visitors than that through one address, such as an office the site is made for, needs a WAF
rule that lets it `pass`.

```json
"waiting_room": { "enabled": true, "max_active": 500, "session_secs": 300, "refresh_secs": 15,
                  "exempt_paths": ["/api/", "/webhooks/"] }
```

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `false` | |
| `max_active` | `500` | Visitors inside at once, on each node |
| `session_secs` | `300` | A visitor's place inside is freed this long after their last request (10 to 86400) |
| `refresh_secs` | `15` | How often the queue page checks again (5 to 300), also sent as `Retry-After` |
| `exempt_paths` | `[]` | Prefixes that never wait, such as an API or health checks. They are matched against the path as the WAF normalizes it, so `/api/../checkout` waits |

A request that does not accept HTML gets `503` with `Retry-After` and a line of text instead of the
page. Each node counts its own visitors and keeps its queue in memory: behind several nodes the
limit applies per node, and a restart lets everyone in again.

The cookie works only from the network it was given to (the same IPv4 /16 or IPv6 /32), so one
visitor's place cannot be handed to clients elsewhere. A ticket lets its holder in once: shown
again after that, it gets a new place at the back of the queue.

## `GET /api/domains/{name}/export`

The domain's settings as a file, with secrets (`turnstile_secret_key`, a JWT `hs256_secret`)
replaced by `<redacted>`. `?redact=false` keeps them and needs `backup` write access.

```json
{ "ditchddos_domain": 1, "exported": 1765190000, "domain": { "domain": "shop.example", … } }
```

## `POST /api/domains/{name}/restore/preview` and `…/restore/apply`

Puts back the domain's settings from a backup. The body is such an export, a `config.json` (the
domain of that name is taken from it), a bare domain object, or a backup archive (`.tar.gz`); with
`?point=NAME` the restore point of that name is read instead and the body is ignored (needs `backup`
write access). A file that holds another domain copies its settings onto this one. If the domain does
not exist yet, it is added.

Redacted secrets keep the values in force, and a custom certificate whose files are not on this node
leaves the domain's current certificate setting in place. Preview changes nothing; apply saves and
syncs. Both answer:

```json
{ "domain": "shop.example", "copied_from": null, "created": false,
  "changes": [{ "path": "domains[0].mode.backend_url", "before": "…", "after": "…" }],
  "warnings": [] }
```

## `GET /api/upstreams`

Backend health as each node sees it.

```json
[
  {
    "node": "edge-1",
    "domains": [
      {
        "domain": "shop.example",
        "backends": [
          { "url": "http://10.0.1.5:8080", "weight": 2, "backup": false, "up": true, "active_requests": 3,
            "cooling_down_secs": null, "probe_healthy": true, "probed_secs_ago": 4 }
        ]
      }
    ],
    "error": null
  }
]
```

`cooling_down_secs` is set while passive checks hold a backend out; `probe_healthy` is `null` without
a `health_path`.
