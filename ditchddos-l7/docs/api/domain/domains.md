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
  "cache_stats": [ { "rule": "static", "hits": 91022, "misses": 1203, "stale": 12, "collapsed": 88, "bytes_served": 9182733 } ],
  "lfi_counts": { "…": "LFI filter hits by target kind" }
}
```

| Field | Meaning |
|---|---|
| `domain` | The domain object, with every default filled in. `challenge.turnstile_secret_key` is always `null` here |
| `revision` | SHA-256 of the stored object. Send it back with a `PUT` to refuse the write if someone changed the domain in between |
| `turnstile_secret_set` | Whether a Turnstile secret is stored |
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

Reply: the new domain view. Errors: `404` no such domain; `409` the revision does not match, or the
new name is taken; `422` as for `POST`.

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
