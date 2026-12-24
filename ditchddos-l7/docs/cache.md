# Cache rules

Ordered cache rules, keys and TTLs, what is never stored, purging and the disk tier.

Back to the [ditchddos-l7 README](../README.md).

`optimization.cache.rules` are tried in order, and the first match decides. Without them, the legacy
`cache_enabled`, `cache_ttl_secs`, `override_cache_control` and `cached_extensions` act as one rule
named `legacy`.

```json
"cache": {
  "rules": [
    { "id": "api", "when": { "match_type": "prefix", "pattern": "/api/" }, "action": "bypass" },
    { "id": "static", "when": { "extensions": [".css", ".js", ".woff2", ".mp4"] }, "action": "cache",
      "edge_ttl": { "mode": "override", "secs": 86400 },
      "browser_ttl": { "mode": "override", "secs": 3600 }, "key": { "query": "ignore" } }
  ],
  "serve_stale": { "while_revalidate_secs": 60, "if_error_secs": 86400 },
  "collapse_misses": true,
  "max_object_bytes": 67108864,
  "collapse_max_bytes": 8388608,
  "collapse_wait_ms": 5000
}
```

- **Conditions** (`when`): `match_type` and `pattern` (exact, prefix or regex), `extensions`,
  `methods` (GET and HEAD when empty), `hosts`, `query` (`present` or `absent`), `headers`
  (`{ "name", "equals" }`) and `cookies`.
- **TTLs.** `edge_ttl` is `respect_origin` (Cache-Control and Expires, else `default_secs`) or
  `override`; `status_ttl` sets one per status or class (`"404": 60`, `"5xx": 0`); `browser_ttl` is
  `respect` or `override`.
- **Key.** Domain, host, path and encoding always count. `key.query` is `include` (sorted by name; a repeated name keeps its order),
  `ignore`, `{ "only": [...] }` or `{ "except": [...] }`; `key.headers` and `key.cookies` add more.
  All values of a repeated cookie count, and a header the client names in `Connection` counts as
  absent, since the backend does not get it. A `Vary` on anything else is not stored unless the rule has `ignore_vary`.
- **Never stored:** answers that set cookies (unless `strip_set_cookie`, and never DitchDDoS's own),
  answers to requests with `Authorization` or with the key header of the domain's API guard (unless
  `key.headers` lists that header), answers to requests with a body (these skip the cache with
  `X-Cache: BYPASS`), `no-store` under `respect_origin`, `private` unless an
  `override` rule sets `cache_private`, answers to a rule with `extensions` whose `Content-Type`
  does not fit the requested one (a page or JSON under `.css`, `.js`, an image or a font), and
  challenge and error pages. The same holds for a `304`: one that turned `private` or `no-store`
  removes the entry.
- **Headers outside the key** still reach the backend. For cacheable requests, those known to
  change links, routing or the method are removed unless `key.headers` lists them:
  the client's `X-Forwarded-Host`, `X-Forwarded-Server`, `X-Forwarded-Scheme`,
  `X-Forwarded-Prefix`, `X-Forwarded-Path`, `X-Host`, `X-Original-Host`, `X-Original-URL`,
  `X-Rewrite-URL`, `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`. If your
  backend builds its answer from another header, add that header to `key.headers` or send `Vary`.
- **Encodings.** The backend is asked for `gzip` when the client takes it and for an unencoded
  answer otherwise, never for br or zstd: these are derived from the stored unencoded copy.
- **Ambiguous paths** never meet a rule: `;` parameters, backslashes, empty or dot segments,
  encoded `/`, `\`, `;`, `.`, `%`, `?`, `#` or controls, and trailing dots or spaces. Other escapes
  are decoded for matching; the key keeps the path as sent.
- **Serving.** HEAD from the GET entry, ranges as `206`, conditionals as `304`, `Age`, and `X-Cache`
  (`HIT`, `MISS`, `EXPIRED`, `STALE`, `UPDATING`, `REVALIDATED` or `BYPASS`). An expired entry with a
  validator is revalidated; `serve_stale` serves it during one background refresh, or while the
  backend fails, but not once the backend has answered with a `404`, `401`, `403` or another page that
  is not stored. On a miss, or for an expired entry, only one request per key reaches the origin; the
  others wait for it.
- **Memory.** `global_cache_max_bytes` counts about 1.5 KiB per entry and 100 bytes per header on
  top of the text, so many tiny objects fill it with fewer entries than their sizes suggest.
- **Purge.** `POST /api/domains/{name}/purge` with `{ "urls": [], "prefixes": [], "tags": [] }` on
  every node. A URL's query may be in any order, and also matches the entry of a rule whose key leaves
  some of its parameters out; without a query the URL covers every query of the path. What was being
  fetched while the purge ran is not stored. Tags come from the origin's `Cache-Tag`, which clients never see.

The node's top-level `cache.disk` keeps objects larger than `ram_max_object_bytes` (1 MiB) in files,
least recently used out first, across restarts:

```json
"cache": { "disk": { "path": "/var/cache/ditchddos", "max_bytes": 10737418240 } }
```

Other files in that directory are left alone. The unit's `CacheDirectory=ditchddos` makes `/var/cache/ditchddos` writable for the service. A
directory that cannot be used leaves the tier off and says so in the journal.
