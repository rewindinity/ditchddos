# WAF of a domain

Each domain has its own WAF, the `waf` section of the domain object. It is read and written with
the domain ([domains.md](domains.md)):

| Action | Route | Permission |
|---|---|---|
| Read | `GET /api/domains/{name}` → `.domain.waf` | `domains: read` |
| Change | `PUT /api/domains/{name}` with the whole domain object | `domains: write` |

```sh
# Turn the SQL injection filter on for shop.example.
view=$(curl -s -H "Authorization: Bearer $TOKEN" "$PANEL/api/domains/shop.example")
echo "$view" | jq '{domain: (.domain | .waf.path_filter.sqli.enabled = true), revision}' \
  | curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      --data-binary @- "$PANEL/api/domains/shop.example"
```

## Order of evaluation

A request passes through the layers in this order. The first layer that reaches a verdict other
than "no opinion" decides.

1. **Expression rules**, in `advanced` mode only.
2. **Network**: `ip_whitelist` (skips the WAF), `ip_blacklist`, malicious sets, ASN rules, GeoIP rules.
   In `advanced` mode the expression rules replace this layer.
3. **Anti-bot**: User-Agent categories, custom User-Agent rules, JA4 checks. Also replaced in
   `advanced` mode.
4. **Path filter**: built-in paths, custom path rules, LFI, SQL injection, XSS.
5. **Rate limit**: per-path rules, then the domain-wide limits.

Scan protection and Under Attack mode run after these, on requests the layers let through.

## Actions

Most rules take an **action**, written in one of three forms:

```json
"full-drop"
{ "action": "full-drop", "ban_secs": 86400 }
{ "action": "challenge", "challenge": "turnstile" }
```

| `action` | Effect |
|---|---|
| `pass` | No opinion; the next rule decides |
| `drop` | `403` for this request |
| `full-drop` | `403`, and the client is banned for `ban_secs` (default: `full_drop_ban_secs`), in XDP where it runs |
| `challenge` | A challenge page; `challenge` picks the type, default the domain's `challenge.active_type` ([challenge.md](challenge.md)) |

`challenge` may only be set with the `challenge` action.

## Top-level fields

| Field | Default | Meaning |
|---|---|---|
| `mode` | `basic` | `basic` runs the network and anti-bot layers below; `advanced` runs `expression_rules` instead |
| `expression_rules` | `[]` | See [Expression rules](#expression-rules) |
| `paused` | `false` | Forwards everything without WAF rules, challenges or Under Attack; bans still apply |
| `full_drop_ban_secs` | `3600` | Ban length of a `full-drop` that names none |
| `ip_whitelist` | `[]` | Addresses, CIDRs or `set:<name>`; matching requests skip the WAF |
| `ip_blacklist` | `[]` | As above; matching requests get `403` |
| `malicious_ipset_action` | `full-drop` | For every malicious set `malicious_rules` does not name |
| `malicious_rules` | `{}` | Malicious set name → action |
| `asn_rules` | `{}` | `AS<n>` or `group:<name>` → action |
| `geoip_rules` | `{}` | ISO country code → action |
| `geoip_default_action` | `pass` | For countries `geoip_rules` does not name |
| `anti_bot` | | See [Anti-bot](#anti-bot) |
| `path_filter` | | See [Path filter](#path-filter) |
| `rate_limit` | | See [Rate limit](#rate-limit) |
| `scan_protection` | `{}` | See [Scan protection](#scan-protection) |
| `adaptive` | `{}` | See [Adaptive protection](#adaptive-protection) |
| `pentest_guard` | `{}` | See [Pentest guard](#pentest-guard) |
| `decoys` | `{}` | See [Decoys](#decoys) |
| `under_attack` | `{}` | Overrides of the global Under Attack settings ([under-attack.md](under-attack.md)) |

Set names refer to IP sets ([datasets.md](../general/datasets.md#ip-sets)). A name that is not
loaded matches nobody.

### Network examples

```json
{
  "ip_whitelist": ["198.51.100.0/24", "set:office"],
  "ip_blacklist": ["203.0.113.66"],
  "malicious_ipset_action": "full-drop",
  "malicious_rules": { "tor-exits": "challenge", "local-blocklist": { "action": "full-drop", "ban_secs": 604800 } },
  "asn_rules": { "AS64500": "challenge", "group:hosting": { "action": "challenge", "challenge": "js_pow" } },
  "geoip_rules": { "KP": "drop", "RU": "challenge" },
  "geoip_default_action": "pass"
}
```

Setting `malicious_ipset_action` to `pass` limits the domain to the sets `malicious_rules` names.
ASN rules are checked after the malicious sets and before GeoIP; a group rule follows the AS that
announces the longest matching prefix.

## Anti-bot

User-Agents are sorted into categories by the User-Agent sets
([datasets.md](../general/datasets.md#user-agent-sets)). Each category gets an action.

| Field | Category | Default |
|---|---|---|
| `crawlers_action` | `search_crawler` | `pass` |
| `scanners_action` | `malicious` | `full-drop` |
| `seo_action` | `seo` | `drop` |
| `ai_scrapers_action` | `ai_crawler` | `drop` |
| `cli_tools_action` | `tool` | `challenge` |
| `agent_rules` | any other category, such as `uptime_monitor`, `other_bot` or a custom one | `{}`; a category without an entry passes |
| `unverified_crawler_action` | A User-Agent naming a search crawler from outside every `bots` IP set | `pass` |
| `ja4_mismatch_action` | A TLS fingerprint of a known tool under a browser User-Agent | `drop` |
| `ja4_tool_fingerprints` | Extra tool fingerprints for this domain, full JA4 or `b_c` | `[]` |
| `custom_user_agents` | Rules checked before the categories; the first match decides | `[]` |

`unverified_crawler_action` applies only once at least one `bots` set is loaded, so no crawler is
refused for want of a list.

```json
{
  "anti_bot": {
    "ai_scrapers_action": { "action": "full-drop", "ban_secs": 86400 },
    "cli_tools_action": "pass",
    "agent_rules": { "other_bot": "challenge", "partner_bots": "pass" },
    "custom_user_agents": [
      { "id": "old-app", "pattern": "ShopApp/1.", "match_type": "contains", "action": "pass" },
      { "id": "bad-lib", "pattern": "^python-requests/2\\.(1|2)\\d\\.", "match_type": "regex", "action": "drop" }
    ]
  }
}
```

`match_type` is `contains` (default, without case), `exact` or `regex` (without case).

## Path filter

| Field | Default | Meaning |
|---|---|---|
| `builtin_security_filters` | `true` | Path traversal, paths encoded deeper than any client needs, and sensitive files (`.env`, `.git`, `.htaccess`, `.htpasswd`, `wp-config.php`, `backup.sql`) |
| `builtin_action` | `full-drop` | |
| `custom_rules` | `[]` | See below |
| `lfi` | on | Path traversal and local file inclusion |
| `sqli` | off | SQL injection |
| `xss` | off | Cross-site scripting |

### Custom path rules

```json
{
  "id": "admin",
  "match_type": "prefix",
  "pattern": "/admin",
  "allowed_sources": ["198.51.100.0/24", "office", "AS64500"],
  "action": "drop"
}
```

`match_type` is `exact`, `prefix` or `regex`. `allowed_sources` lists addresses, CIDRs and set names
that the rule leaves alone; everyone else gets `action`. An entry that is neither a network nor a
loaded set matches nobody.

An edit can bring each list of path rules of a domain (these, `rate_limit.path_rules`, `cors.paths`
and the conditions of header rules) to 256 entries, a regex to 1 MiB of memory once compiled and all
of them together to 32 MiB. More is answered with 422; what a configuration already holds keeps
working.

### LFI

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `action` | `full-drop` | |
| `inspect_query` | `true` | |
| `inspect_cookies` | `false` | |
| `inspect_form_body_bytes` | `0` | Up to 1 MiB of a form body held back and checked; `0` leaves bodies alone |
| `extra_targets` | `[]` | More file names to protect, such as `/srv/app/.env.prod` or `C:\app\secrets.ini` |

### SQL injection and XSS

`sqli` and `xss` have the same fields. They are off by default, since their patterns can appear in
honest input.

| Field | Default |
|---|---|
| `enabled` | `false` |
| `action` | `drop` |
| `inspect_path` | `true` |
| `inspect_query` | `true` |
| `inspect_cookies` | `false` |
| `inspect_form_body_bytes` | `0` |

## OWASP CRS subset

`waf.crs` scores a request against rules in the OWASP CRS `SecRule` format, as CRS's anomaly mode
does: each rule that matches adds its severity (critical 5, error 4, warning 3, notice 2), and a
request whose score reaches `inbound_threshold` is refused with 403 (`crs:<first rule id>` in the
logs). A form, multipart or JSON body is read up to `body_bytes` and scored with the request line and
headers. Files in a multipart form are not scored. A body that says it is JSON and is not adds 5
points as rule `200002`, which `exclusions` can name. In `enforce` mode a compressed body answers 415
(`body:encoded`) and one that stops arriving 408 (`body:slow`); `log` mode only records both.

| Field | Default | Meaning |
|---|---|---|
| `mode` | `off` | `off`, `log` (records requests over the threshold and passes them) or `enforce` |
| `paranoia` | 1 | 1 or 2; rules tagged `paranoia-level/2` run only at 2 |
| `inbound_threshold` | 5 | The score that refuses |
| `exclusions` | `[]` | `{"rules": "942100"}` or `{"rules": "941000-941999", "path": "/editor/"}`; `path` must match the path as sent and as normalized |
| `body_bytes` | 131072 | How much of a form, multipart or JSON body is read; at most 1 MiB |

The bundled rules cover scanners (913), protocol (920, 921), LFI (930), RFI (931), command
execution (932), PHP (933), Node.js, prototype pollution and template injection (934), XSS (941),
SQLi (942) and Java and Log4Shell (944). `crs_feed` (`url`, `refresh_hours` 24, `allow_insecure`)
at the top of the configuration fetches newer rules in the same format, for example a CRS release's
`rules/*.conf` joined into one file; they replace the bundled set only when at least one rule
compiles, and are kept in the state directory across restarts.

The engine takes the operators `@rx`, `@pm`, `@streq`, `@beginsWith`, `@endsWith`, `@contains`,
`@within`, `@detectSQLi` and `@detectXSS` (the SQLi and XSS filters of this WAF), the variables
`ARGS`, `ARGS_NAMES`, `REQUEST_HEADERS`, `REQUEST_URI`, `REQUEST_FILENAME` and `REQUEST_BODY`
(with `:name` and `!…:name`), the transformations `lowercase`, `urlDecode`, `urlDecodeUni`,
`htmlEntityDecode`, `compressWhitespace`, `removeWhitespace`, `removeNulls`, `replaceComments`,
`normalizePath`, `cmdLine` and `trim`, and `chain`. A rule that uses anything else, including a
regex the Rust engine cannot run (look-around, back-references), is left out whole, never
half-applied. `ctl`, macros, Lua and counting variables are not supported.

## Rate limit

Counts requests per client (an IPv4 address or an IPv6 client prefix) over a sliding window of
`window_secs`.

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `window_secs` | `10` | |
| `soft_limit_requests` | `100` | Over this, `soft_limit_action` |
| `soft_limit_action` | `challenge` | |
| `hard_limit_requests` | `300` | Over this, a ban of `hard_limit_ban_secs` under the `ratelimit` preset |
| `hard_limit_ban_secs` | `3600` | |
| `path_rules` | `[]` | Limits for some paths, checked first |

```json
{
  "path_rules": [
    { "id": "login", "match_type": "exact", "pattern": "/login", "window_secs": 60,
      "soft_limit_requests": 10, "soft_limit_action": "challenge",
      "hard_limit_requests": 30, "hard_limit_ban_secs": 3600 }
  ]
}
```

While Under Attack mode is on, the limits are multiplied by its `rate_limit_factor`.

A path rule counts by `key`: `client_ip` (default), `network` (the /24 or /48), `asn`, `ja4`,
`http2_fingerprint`, `cookie:NAME` or `header:NAME`. Over the hard limit of any key but `client_ip`
the request is refused with `429` and nobody is banned, since one value may stand for many people. A
cookie or header sent with several values counts for each, and with more than four under one shared
counter. A request without the value, such as one without the cookie, is held to the limits by address alone.

## Sign-in protection

`waf.login` counts failed sign-ins:

```json
"login": {
  "mode": "on", "window_secs": 900,
  "account_failures": 10, "account_action": "challenge",
  "client_failures": 20, "client_action": "drop",
  "endpoints": [
    { "path": "/api/login", "match_type": "exact", "method": "POST",
      "account_from": "body", "account_field": "user.email",
      "failure_statuses": [401, 403], "failure_location": "" }
  ]
}
```

| Field | Default | Meaning |
|---|---|---|
| `mode` | `off` | `off`, `observe` or `on` |
| `window_secs` | `900` | 1 to 86400 |
| `account_failures`, `account_action` | `10`, `challenge` | Failures of one account from any address; `0` off |
| `client_failures`, `client_action` | `20`, `drop` | Failures of one client on any account; `0` off |
| `endpoints` | `[]` | At most 16. `account_from` is `body` (form or JSON field `account_field`, dots go into objects) or `basic` |
| `failure_statuses`, `failure_location` | `[401, 403]`, empty | Backend answers that mean a failure: a status, or a redirect whose `Location` contains the text |

A `drop` answers `429`. The rule IDs are `login:account` and `login:client`.

The account is looked for in every format the body could be read as, without regard to case. A
sign-in that names several accounts counts for the first four; one that names more, or cannot be read,
counts as well under one counter shared by all such sign-ins of the domain.

## Scan protection

Overrides of the global scan protection ([settings.md](../general/settings.md#put-apisettingsscan)),
field by field. A field left out follows the global value.

```json
{ "scan_protection": { "threshold": 20, "ban_secs": 86400 } }
```

## Adaptive protection

Overrides of the global adaptive protection
([settings.md](../general/settings.md#put-apisettingsadaptive)), field by field: `mode`,
`protect_backend`, `client_backend_secs` and `behaviour_score`. A field left out follows the global
value. The rules it names are `adaptive:backend`, `adaptive:cost`, `adaptive:cost:hard` and
`adaptive:behaviour`.

```json
{ "adaptive": { "mode": "enforce", "client_backend_secs": 60 } }
```

## Pentest guard

Overrides of the global pentest guard ([waf.md](../../waf.md#pentest-guard)), field by field: `mode`,
`score` (1 to 1000), `window_secs` (up to a day) and `ban_secs` (up to 30 days, `0` for no ban). A
field left out follows the global value. The rules it names are `pentest:agent`,
`pentest:bait-secret` and `pentest:behaviour`. The bait secrets need `decoys.bait_files`.

```json
{ "pentest_guard": { "mode": "enforce", "ban_secs": 86400 }, "decoys": { "bait_files": true } }
```

## Decoys

Made-up answers in place of refusals, both off by default ([waf.md](../../waf.md#decoys)).

```json
{ "decoys": { "bait_files": true, "ai_labyrinth": true } }
```

| Field | Meaning |
|---|---|
| `bait_files` | Probes for `.env`, `.git`, `.htpasswd`, `.htaccess`, `wp-config.php`, `*.sql` dumps, `.aws/`, `.npmrc`, `.git-credentials` and SSH private keys get a generated file with fake credentials (`200`, rule `decoy:bait`) |
| `ai_labyrinth` | A request the `ai_scrapers_action` stops, or an expression rule stops for a User-Agent in `ai_crawler`, gets a generated HTML page linking to more of them (`200`, rule `decoy:labyrinth`) |
| `tarpit_secs` | `0` (off), up to `300`: both kinds of answer are spread over that many seconds, in pieces sent twice a second; at most 512 at once per node, the rest whole |

## Expression rules

In `advanced` mode the WAF runs `expression_rules` in order instead of the network and anti-bot
layers. The path filter, rate limits and Under Attack still run for every request that no rule
passes. `pass` is a whitelist that skips them too, so keep it for clients you fully trust (a rule that
reads `uri_path` does not pass a path with `..` or one encoded too many times); `allow`
only ends the rules. Up to 100 rules.

```json
{
  "mode": "advanced",
  "expression_rules": [
    {
      "name": "office passes",
      "when": { "type": "match", "field": "ip_set", "op": "eq", "value": "office" },
      "then": "pass"
    },
    {
      "name": "hosting networks on the login page",
      "when": {
        "type": "all",
        "of": [
          { "type": "match", "field": "asn", "op": "in", "values": ["AS16509", "AS14061"] },
          { "type": "match", "field": "uri_path", "op": "starts_with", "value": "/login" }
        ]
      },
      "then": "challenge"
    },
    {
      "name": "only EU and US",
      "when": { "type": "match", "field": "country", "op": "not_in", "values": ["DE", "PL", "FR", "US"] },
      "then": "block",
      "else": "allow"
    }
  ]
}
```

| Rule field | Meaning |
|---|---|
| `name` | Up to 64 characters; shown as the matched rule in logs |
| `enabled` | Default `true` |
| `when` | A condition |
| `then` | `allow` (stops every later rule; the path filter, rate limits and Under Attack still run), `pass` (whitelist: stops every later rule and skips the path filter, rate limits and Under Attack), `block` or `challenge` |
| `else` | Optional: what happens when the condition does not hold; without it, the next rule decides |
| `observe` | Default `false`. Counts what the rule would stop and leaves the request to the next rule |

A condition is `{ "type": "all", "of": [ … ] }`, `{ "type": "any", "of": [ … ] }`,
`{ "type": "not", "of": { … } }` or a match. A rule holds at most 64 nodes, nested at most 6 deep.

| `field` | Value |
|---|---|
| `client_ip` | An address or CIDR |
| `ip_set` | A loaded IP set of any category |
| `asn` | `AS<n>` |
| `country` | ISO code |
| `source` | `bad_network`, `uptime_monitor`, `verified_bot`, `known_bot`, `seo_bot`, `search_crawler`, `ai_scraper`, `scanner`, `cli_tool`, `other_bot` |
| `agent_set` | A User-Agent category, built-in or custom |
| `user_agent` | The User-Agent text |
| `uri_path` | The normalized path |
| `referer` | The whole `Referer` header; empty without one |
| `referer_host` | The host of `Origin`, or of `Referer` where `Origin` is missing or `null`: lowercase, without port, credentials or a trailing dot; empty without either header or for a URL without `scheme://` |
| `suspect` | `any`, `suspect_path`, `lfi`, `sqli`, `xss` |
| `method` | The request method |
| `host` | The requested host, lowercase and without the port |
| `http_version` | `1.0`, `1.1`, `2` or `3` |
| `header` | The header named in `name` |
| `cookie` | The cookie named in `name` |
| `query` | The query parameter named in `name`, decoded; the whole raw query without a `name` |
| `ja4` | The JA4 TLS fingerprint; empty without TLS |
| `http2_fingerprint` | `settings\|window_update\|priority\|pseudo_headers`; empty outside HTTP/2 |

| `op` | Takes |
|---|---|
| `eq`, `ne` | `value` |
| `in`, `not_in` | `values` |
| `contains`, `starts_with`, `ends_with` | `value` |
| `matches` | `value`, a regular expression |

`user_agent`, `uri_path`, `referer` and `referer_host` take every operator, compared without regard
to case; the other fields take `eq`, `ne`, `in` and `not_in`. Text fields need a version that knows
them on every worker: an older worker refuses a domain whose rules name `referer` or `referer_host`.

## Rule IDs in logs

`GET /api/logs` and analytics report which rule decided as `matched_rule_id`, which `?rule=` filters
on: `ip-whitelist`, `ip-blacklist`, `malicious:<set>`, `geoip:<code>`, `bot:crawler`, `bot:scanner`,
`bot:ai-scraper`, `bot:cli-tool`, `ua:<id>` for custom User-Agent rules, `path:traversal`,
`path:over-encoded`, `path:sensitive-file`, and the `id` or `name` of path, rate and expression
rules.
