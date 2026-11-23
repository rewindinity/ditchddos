# Cache and compression of a domain

Each node keeps a response cache in memory, optionally with a disk tier. What a domain caches, for
how long, and how it compresses is the `optimization` section of the domain object. Listing, testing
and purging the cache have routes of their own.

| Route | Permission | Domain-limited token |
|---|---|---|
| `GET /api/domains/{name}` → `.domain.optimization` | `domains: read` | own domains |
| `PUT /api/domains/{name}` with the whole domain object | `domains: write` | own domains |
| `GET /api/domains/{name}/cache` | `cache: read` | own domains |
| `POST /api/domains/{name}/cache/test` | `cache: read` | own domains |
| `POST /api/domains/{name}/purge` | `cache: write` | own domains |

A deploy script that only purges needs nothing but `cache: write`, limited to its domains.

## `POST /api/domains/{name}/purge`

Purges this node's cache and every worker's. With no body, or `{}`, everything of the domain goes.

| Field | Meaning |
|---|---|
| `urls` | Full URLs or paths, such as `https://shop.example/app.js` or `/app.js` |
| `prefixes` | Path prefixes, such as `/static/` |
| `tags` | Values of the backend's `Cache-Tag` response header |
| `hosts` | Host names, for a domain that serves several |

Fields combine: an entry that matches any of them goes. A URL without `?` also purges every query
variant of its path.

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"prefixes":["/static/"],"tags":["product-42"]}' \
  "$PANEL/api/domains/shop.example/purge"
```

```json
[ { "node": "edge-1", "error": null }, { "node": "https://10.0.0.12:9443", "error": null } ]
```

## `GET /api/domains/{name}/cache`

What each node holds for the domain, up to 500 entries per node.

| Query | Meaning |
|---|---|
| `search` | Substring of the path and query, without case |

```json
{
  "domain": "shop.example",
  "nodes": [
    {
      "node": "edge-1",
      "listing": {
        "matching": 1203,
        "bytes": 81927731,
        "entries": [
          { "host": "shop.example", "uri": "/static/app.js", "variant": "br", "tier": "memory", "status": 200,
            "bytes": 48211, "age_secs": 311, "ttl_left_secs": 3289, "tags": ["build-918"], "rule_id": "static" }
        ]
      }
    },
    { "node": "https://10.0.0.12:9443", "error": "connection refused" }
  ]
}
```

`variant` is `identity`, `gzip`, `br` or `zstd`; `tier` is `memory` or `disk`. `status` and
`age_secs` are `null` for a disk entry not read since the node started. `matching` counts every
match, beyond the 500 listed.

## `POST /api/domains/{name}/cache/test`

Which cache rule a request would meet, and what it would do. Nothing is fetched.

```json
{
  "url": "https://shop.example/static/app.js?v=3",
  "method": "GET",
  "headers": { "accept-encoding": "br" },
  "cookies": { "session": "x" }
}
```

```json
{
  "matched_rule": "static",
  "action": "cache",
  "bypassed_by_cookie": false,
  "cache_key": "shop.example/static/app.js?v=3",
  "edge_ttl": { "mode": "override", "secs": 86400 },
  "browser_ttl": { "mode": "respect" }
}
```

`matched_rule` is `null` when no rule matches, and nothing is cached.

## The `optimization` section

| Field | Default | Meaning |
|---|---|---|
| `cache_enabled` | `true` | Off, nothing of the domain is cached |
| `gzip_enabled` | `true` | Switches all response compression |
| `gzip_min_bytes` | `1024` | Smaller responses are not compressed |
| `brotli_enabled` | `true` | Keep cached responses in Brotli too, for clients that accept it |
| `zstd_enabled` | `true` | Likewise for zstd |
| `cache_ttl_secs` | `3600` | Legacy rule, see below |
| `override_cache_control` | `false` | Legacy rule |
| `cached_extensions` | `.css .js .png .jpg .webp .woff2 .svg .ico` | Legacy rule |
| `cache` | | Rules and cache behaviour, below |

Without `cache.rules`, the three legacy fields act as one rule named `legacy`: cache these
extensions for `cache_ttl_secs`, and with `override_cache_control` ignore the backend's
`Cache-Control`.

### `cache`

| Field | Default | Meaning |
|---|---|---|
| `rules` | none | Up to 128 rules, tried in order; the first match decides |
| `serve_stale` | `{ "while_revalidate_secs": 0, "if_error_secs": 0 }` | Serve an expired entry while one request refreshes it, or while the backend fails |
| `collapse_misses` | `true` | Concurrent misses for one key wait for a single backend request |
| `collapse_max_bytes` | `8388608` | Larger responses are not shared that way |
| `collapse_wait_ms` | `5000` | Up to 60000 |
| `max_object_bytes` | `67108864` | Larger responses are not cached; at most 1 GiB |

### Cache rules

```json
{
  "cache": {
    "rules": [
      { "id": "no-admin", "when": { "match_type": "prefix", "pattern": "/admin" }, "action": "bypass" },
      {
        "id": "static",
        "when": { "extensions": [".css", ".js", ".woff2"] },
        "action": "cache",
        "edge_ttl": { "mode": "override", "secs": 86400 },
        "browser_ttl": { "mode": "override", "secs": 3600 },
        "key": { "query": { "only": ["v"] } }
      },
      {
        "id": "pages",
        "when": { "methods": ["GET"], "query": "absent" },
        "action": "cache",
        "edge_ttl": { "mode": "respect_origin", "default_secs": 60 },
        "status_ttl": { "404": 30, "5xx": 0 },
        "bypass_on_cookies": ["session", "wp_logged_in_*"]
      }
    ],
    "serve_stale": { "while_revalidate_secs": 30, "if_error_secs": 3600 }
  }
}
```

| Rule field | Meaning |
|---|---|
| `id` | Up to 64 characters; shown in `cache_stats`, listings and tests |
| `when` | Conditions, all of which must hold; empty matches everything |
| `action` | `cache` or `bypass` |
| `edge_ttl` | `{ "mode": "respect_origin", "default_secs": n }` (honour `Cache-Control`, else `n`) or `{ "mode": "override", "secs": n }` |
| `browser_ttl` | `{ "mode": "respect" }` or `{ "mode": "override", "secs": n }`, which rewrites `Cache-Control` towards the client |
| `status_ttl` | Status code or class (`5xx`) → seconds; overrides `edge_ttl`; `0` never stores. `206`, `304`, `412` and `416` answer the client's own `Range` or precondition headers and are never stored |
| `key` | `query`: `"include"` (sorted), `"ignore"`, `{ "only": [ … ] }` or `{ "except": [ … ] }`; `headers` and `cookies` to add to the key |
| `bypass_on_cookies` | Requests with one of these cookies go to the backend; a trailing `*` matches a prefix |
| `strip_set_cookie` | Store a response that sets cookies, without them |
| `ignore_vary` | Store a response whose `Vary` names headers outside the key |
| `cache_private` | Store `Cache-Control: private` responses under an `override` edge TTL |

| `when` field | Meaning |
|---|---|
| `match_type`, `pattern` | `exact`, `prefix` or `regex` on the path |
| `extensions` | Such as `.js` |
| `methods` | Default `GET` and `HEAD` |
| `hosts` | |
| `query` | `present` or `absent` |
| `headers` | `{ "name": …, "equals": … }`; without `equals`, present |
| `cookies` | Cookies that must be present |

While Under Attack mode is on, `serve_stale` widens to at least 60 and 86400 seconds, and the mode's
`cache_anonymous_html_secs` can cache HTML for visitors without cookies.

Node-wide cache memory and the disk tier are node settings ([settings.md](../general/settings.md#put-apisettingscache)).
