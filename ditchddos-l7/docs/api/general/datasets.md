# Data sets

Data sets are the lists the WAF and XDP match against:

- **IP sets**: files of addresses and CIDRs in `ipsets/<category>/`, uploaded by hand or written by
  feeds.
- **Feeds**: URLs fetched on a schedule into IP sets.
- **Country sets**: one IP set per country, from RIPEstat, an upload, or a CSV feed.
- **ASN sets**: one IP set per autonomous system (`AS<n>`) or group of them, from RIPEstat.
- **User-Agent sets**: pattern files in `agents/<category>/`, which give the anti-bot rules their
  categories.

Every change is pushed to all workers. Domains refer to sets by name in their WAF rules
([WAF.md](../domain/WAF.md)); XDP refers to them through the XDP lists below.

| Route | Permission |
|---|---|
| `GET` routes, `POST /api/feeds/schedule-preview`, `POST /api/agents/test` | `datasets: read` |
| every other route on this page | `datasets: write` |

## Schedules

Feeds and the RIPEstat jobs take a `schedule`:

| Form | Meaning |
|---|---|
| `"manual"` | Only when asked through the API or the panel |
| `{ "every": "12h" }` | A whole number of `m`, `h` or `d`; at least 15 minutes for a feed, longer for the RIPEstat jobs |
| `{ "cron": "15 */6 * * *" }` | Five-field cron in UTC |
| `{ "cron": "15 3 * * *", "timezone": "local" }` | Cron in the node's local time |

### `POST /api/feeds/schedule-preview`

Checks a schedule and says when it would run next.

```json
{ "schedule": { "cron": "0 4 * * 1" }, "of": "feed" }
```

`of` is `feed` (default) or `ripestat`, which have different minimum intervals. Errors: `422` with
the reason, such as `the minimum is 15 minutes` or `never runs`.

## IP sets

Categories: `geoip`, `malicious`, `uptime`, `proxies`, `asn`, `bots`.

| Category | Used by |
|---|---|
| `malicious` | `waf.malicious_ipset_action` and `waf.malicious_rules`; XDP preset `malicious` |
| `geoip` | `waf.geoip_rules`; XDP preset `geoblock` |
| `asn` | `waf.asn_rules`; XDP preset `asn` |
| `uptime` | Uptime monitors allowed past the WAF (`uptime_monitor`) |
| `proxies` | `listeners.trusted_proxies` by name |
| `bots` | Verified crawler ranges for `waf.anti_bot.unverified_crawler_action` |

### `GET /api/ipsets`

```json
[
  {
    "category": "malicious",
    "name": "spamhaus-drop",
    "file": "spamhaus-drop.cidr",
    "ipv4_prefixes": 1021,
    "ipv6_prefixes": 88,
    "invalid_lines": 0,
    "xdp": true,
    "xdp_pass": false,
    "preset_enabled": true,
    "feed": "spamhaus-drop",
    "in_l7": false,
    "feed_state": { "entries": 1109, "removed": { "…": "…" }, "last_change": 1763290000, "last_change_entries": 3, "last_success": 1763294000, "xdp_only": true }
  }
]
```

- `xdp` is whether the set is in the XDP drop list of its category, `xdp_pass` in the pass list;
  both are `null` for categories XDP never reads.
- `preset_enabled` is whether that XDP preset is on.
- `feed` names the feed that writes the set; such a set cannot be uploaded or deleted by hand.
- `in_l7` is `false` for a feed with `layers: ["xdp"]`, which XDP enforces alone.

### `PUT /api/ipsets/{category}/{file}`

Uploads a set. The body is the raw list, at most 64 MiB (256 MiB for `malicious`).

| Query | Meaning |
|---|---|
| `format` | `cidr` (one entry per line), `txt`, `csv`, `tsv`, `json`, `list` or `auto` (from the file extension). Anything but `cidr` is converted, and the file saved as `<stem>.cidr` |
| `xdp` | `true` also adds the set to its category's XDP drop list |

```sh
curl -s -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @blocklist.txt \
  "$PANEL/api/ipsets/malicious/blocklist.txt?format=txt&xdp=true"
```

A name is letters, digits, dots, dashes and underscores, such as `PL.cidr` or `AS13335.cidr`. Reply:
the body of `GET /api/ipsets`. Errors: `404` unknown category; `409` the name exists in another case,
or a feed writes this file; `413` too large; `422` a bad name, or no address in the list.

### `DELETE /api/ipsets/{category}/{file}`

Removes the file on every node and takes it out of the XDP lists. Reply: the body of
`GET /api/ipsets`. Errors: `404` no such set; `409` a feed writes it.

### `PUT /api/ipsets/{category}/{file}/xdp`

Sets what XDP does with the set. Only `geoip`, `malicious` and `asn` sets go to XDP.

```json
{ "action": "drop" }
```

| `action` | Meaning |
|---|---|
| `drop` | XDP drops packets from the set, while its preset is on |
| `pass` | XDP lets the set through the preset's other lists, as an exception |
| `continue` | XDP ignores the set; the WAF still uses it |

Reply: the body of `GET /api/ipsets`. Errors: `422` an unknown action or a category XDP never reads.

## Feeds

### `GET /api/feeds`

```json
{
  "fetch_on": "panel",
  "sources": [
    { "name": "spamhaus-drop", "preset": "spamhaus-drop", "category": "malicious", "schedule": { "every": "12h" }, "layers": ["xdp"] }
  ],
  "presets": [ { "name": "spamhaus-drop", "url": "https://…", "category": "malicious", "format": "plain", "every": "12h", "min_entries": 100 } ],
  "nodes": [ { "node": "edge-1", "local": true, "report": { "…": "state of each feed" }, "error": null } ]
}
```

`fetch_on` is `panel` (the panel fetches and pushes the files) or `each_node` (every node fetches).

### `PUT /api/feeds`

Replaces the feed list. `fetch_on` is optional.

| Source field | Meaning |
|---|---|
| `name` | Unique; also the set's file name |
| `preset` | A preset from `presets`, which fills in `url`, `category`, `format` and `schedule` |
| `category` | `uptime`, `malicious`, `geoip`, `proxies` or `bots` |
| `url` | `https://`; `http://` needs `allow_insecure: true`. Loopback, private, CGNAT, link-local and ULA addresses are refused after DNS resolution and on every redirect, unless the node's own `config.json` sets `"allow_private_outbound": true`; the API cannot change it. |
| `format` | `plain`, `columns`, `json`, `csv` or `archive` |
| `schedule` | See [Schedules](#schedules) |
| `max_bytes` | Download limit |
| `min_prefix_v4`, `min_prefix_v6` | Entries broader than this are dropped |
| `min_entries`, `max_shrink_ratio` | Guards: a result under `min_entries`, or shrinking by more than the ratio, is held back instead of applied |
| `layers` | `["l7", "xdp"]` (default), or `["xdp"]` to keep a large drop list out of L7 memory |
| `csv` | For `csv` country databases: `layout` (`dbip_country_lite`, `maxmind_geolite2`, `custom`), column numbers `network`, `start`, `end`, `country`, and `header` |

Reply: the body of `GET /api/feeds`. Errors: `422` with the source and field at fault.

### `POST /api/feeds/{name}/update`

Fetches the feed now on each node that fetches it. Reply: one entry per node with the runs:
`[ { "node": "edge-1", "result": [ … ], "error": null } ]`.

### `POST /api/feeds/{name}/apply-held`

Applies a result the guards held back. Reply: one entry per node.

### `GET /api/feeds/{name}/history`

Past runs: when, how many entries, and the outcome. `?node=` picks a worker by URL; default is the
node that fetches.

## Countries

### `GET /api/countries`

```json
{
  "settings": { "provider": "ripe", "codes": ["CN", "RU"], "overrides": { "US": "upload" }, "schedule": { "every": "1d" } },
  "nodes": [ { "node": "edge-1", "local": true, "report": { "…": "state per country" }, "error": null } ],
  "used": { "CN": { "rules": true, "xdp": false } }
}
```

`used` says which countries a domain rule or the XDP geoblock list refers to.

### `PUT /api/countries`

The `feeds.countries` object, or `null` to stop managing country sets.

| Field | Meaning |
|---|---|
| `provider` | Who fills the sets: `ripe` (RIPEstat), `upload`, or the name of a `csv` or `archive` feed |
| `codes` | ISO 3166 alpha-2 codes to keep |
| `overrides` | Per-country provider, such as `{ "US": "upload" }` |
| `schedule` | For RIPEstat |
| `min_entries`, `max_shrink_ratio` | Guards, as for feeds |

Reply: the body of `GET /api/countries`.

### `POST /api/countries/update`

Fetches from RIPEstat now. Optional body `{ "codes": ["DE", "PL"] }` limits it to some countries.

### `POST /api/countries/import`

Imports a country database. The body is the raw file.

| Query | Meaning |
|---|---|
| `format` | `csv` (default) or `archive` |
| `layout` | `dbip_country_lite` (default), `maxmind_geolite2` or `custom` |
| `network`, `start`, `end`, `country` | Column numbers for `custom` |
| `header` | `true` when the first line is a header |
| `only` | Comma-separated ISO codes to import |
| `dry_run` | `true` reports what would change without writing |

Errors: `409` this node keeps no country sets; `422` the file does not parse.

### `POST /api/countries/{iso}/apply-held` and `GET /api/countries/{iso}/history`

As for feeds, for one country.

## ASNs

### `GET /api/asns`

```json
{
  "settings": { "provider": "ripe", "numbers": ["AS13335"], "groups": { "hosting": ["AS16509", "AS14061"] }, "schedule": { "every": "1d" } },
  "nodes": [ { "node": "edge-1", "local": true, "report": { "…": "…" }, "error": null } ],
  "used": { "AS13335": { "rules": true, "xdp": false, "xdp_pass": false } }
}
```

Sets are named `AS<n>` and `group:<name>` (file `group-<name>.cidr`).

### `PUT /api/asns`

The `feeds.asns` object (`provider`, `numbers`, `groups`, `schedule`, `min_entries`,
`max_shrink_ratio`), or `null`. Reply: the body of `GET /api/asns`.

### `POST /api/asns`

Adds one AS, optionally to a group, and fetches it.

```json
{ "number": "AS64500", "group": "hosting" }
```

Errors: `422` not an AS number or a bad group name.

### `POST /api/asns/update`

Fetches now. Optional body `{ "numbers": ["AS64500"] }`.

### `GET /api/asns/lookup?ip=203.0.113.9`

Which AS announces an address, from RIPEstat. Errors: `409` this node keeps no ASN sets; `422` not
an address; `502` RIPEstat failed.

### `POST /api/asns/{name}/apply-held` and `GET /api/asns/{name}/history`

As for feeds, for one ASN set.

## User-Agent sets

Each category (`search_crawler`, `seo`, `ai_crawler`, `malicious`, `tool`, `uptime_monitor`,
`other_bot`, or a custom name) is a folder of pattern files. The WAF's anti-bot rules act per
category ([WAF.md](../domain/WAF.md#anti-bot)).

### `GET /api/agents`

```json
{
  "categories": [
    {
      "name": "ai_crawler",
      "builtin": true,
      "own_field": true,
      "patterns": 212,
      "sets": [ { "name": "builtin", "file": "builtin.txt", "builtin": true, "patterns": 212, "invalid": 0, "browser_matches": 0, "source": null } ],
      "used_by": ["shop.example"]
    }
  ],
  "settings": { "sources": [] },
  "sources": [],
  "presets": [ { "name": "…", "url": "https://…", "category": "ai_crawler", "format": "txt", "every": "1d" } ],
  "fetches_here": true
}
```

`own_field` is `true` for the five categories with their own WAF action field; the others are acted
on through `waf.anti_bot.agent_rules`. `browser_matches` counts patterns that would also match
ordinary browsers.

### `POST /api/agents/test`

Which categories a User-Agent falls in, and why.

```json
{ "user_agent": "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)" }
```

Reply: `{ "categories": [ … ] }`.

### `PUT /api/agents/sources`

Replaces the User-Agent feed list (`agents.sources`). Each source has `name`, and either `preset` or
`url` with `category`, `format` (`txt`, `csv`, `json`), `syntax` (`auto`, `glob`, `regex`,
`contains`, `exact`), `column`, `keep` and a `schedule`, plus the same guards as IP feeds. Reply: the
body of `GET /api/agents`.

### `PUT /api/agents/{category}/{file}`

Uploads a pattern file (at most 16 MiB). The body is the raw file.

| Query | Meaning |
|---|---|
| `format` | `txt`, `csv`, `json` or `auto` |
| `syntax` | `auto`, `glob`, `regex`, `contains` or `exact` |
| `column` | For `csv` and `json`: which column or key holds the pattern |
| `keep_column`, `keep_values` | Together: keep only rows whose `keep_column` holds one of the comma-separated `keep_values` |
| `dry_run` | `true` returns what the file would become, with a sample, and writes nothing |

Errors: `409` a source writes this file; `422` the file does not parse.

### `DELETE /api/agents/{category}/{file}`

Removes a pattern file on every node. Reply: the body of `GET /api/agents`. Errors: `404` no such
file; `409` a source writes it.
