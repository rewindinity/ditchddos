# WAF filters

The request filters beyond IP and rate rules: adaptive protection, the pentest guard, LFI, SQL injection and XSS, User-Agent sets, expression rules, API protection, the OWASP CRS subset and the protection check.

Back to the [ditchddos-l7 README](../README.md).

## Adaptive protection

Rate limits count requests. A flood of a few expensive requests, or one spread over thousands of
addresses, stays under them and still takes the backend down. `adaptive` looks at what requests
cost and how a client behaves instead. `mode` is `observe` (the default: it only counts what it
would have stopped, in `ditchddos_waf_observed_requests_total` and in the panel), `enforce` or
`off`; the first-run setup of a new server chooses `enforce`. A domain departs from the global block
field by field in `waf.adaptive`, and the security level **High** sets it to `enforce`.

**Backend protection** (`protect_backend`, rule `adaptive:backend`). The node learns how long each
domain's backend normally takes to answer and how many requests it normally has at once. The
backend counts as strained when it has more at once than twice the usual (and more than 8) and it
is three times as slow as usual (at least 200 ms more), fails 30 % of its requests or stops
answering. The node then lowers how many requests the domain gets at once by a quarter every second,
never below that floor, and raises it by a tenth every second once the backend recovers; after 30
calm seconds the limit is gone. While it lasts, a request over it gets `503` with `Retry-After`.
Clients nobody knows may use 70 % of the places. The rest is kept for those with a clearance, those
seen before the attack, whitelisted addresses, verified crawlers and the bypass sets of Under Attack
mode. Cached answers are not limited, as they do not reach the backend. In `enforce`, a strained
domain with at least 5 requests a second and 1.5 times its usual traffic also counts as attacked, which opens an
incident and, with `under_attack.auto`, turns Under Attack mode on, however few requests there are.

**Backend time per client** (`client_backend_secs`, 30 by default). One client may keep the backend
busy for that many seconds a minute. Over it, the client is challenged (`adaptive:cost`); at four
times as much it gets `429` (`adaptive:cost:hard`), and only that applies to API paths. A single
request counts for at most 2 s, so long polling is fine, and a client that hangs up still pays.

**Behaviour** (`behaviour_score`, 100 points by default, rule `adaptive:behaviour`). Within a minute
a client collects points, and at that many it is challenged. No single habit is enough:

| Habit | Points |
|---|---|
| 120 or more different query strings on one path (cache busting) | 60 |
| 60 or more requests, 95 % of them for one path | 40 |
| 8 or more User-Agents, and 4 or more per TLS stack | 60 |
| 30 or more pages while loading almost none of what they contain | 40 |
| 30 or more `4xx` answers that make up 70 % of its requests | 40 |

Verified crawlers, admins, trusted proxies and the Under Attack bypass sets are left alone, and a
client with a clearance passes. One that ignores the challenges is banned, as in Under Attack mode.
`0` turns either of the two client limits off.

**Repeat offenders** (`repeat_bans`, off by default, on for new servers). A client banned again
within `memory_secs` of its last ban gets `factor` times as long, up to `max_ban_secs`. This covers
bans the WAF makes; those the XDP program sets by itself keep their length.

What was learnt about backends survives a restart. The rest is kept in memory, by each node for
itself.

## Pentest guard

Autonomous penetration testing agents (ARTEX, HexStrike and the like) map a site, try one kind of
attack after another and reuse what they find. Their User-Agent and address can change at will, and
at a few requests a minute they stay under every rate limit. `pentest_guard` therefore looks at what
one client combines. Like adaptive protection it has a `mode`: `off`, `observe` (the default: counts
and logs, stops nothing) or `enforce` (set by the first-run setup and by the security level
**High**). In the panel it is under **Settings → Security**, and a domain overrides it field by
field under **Security rules → Attack protection** (`waf.pentest_guard`).

Two things are proof enough, and the client is stopped at once:

- `pentest:agent`: the User-Agent is one these tools send, such as `artex-enrich/1.0`, `norma/0.4` or
  `spa-api-recon`.
- `pentest:bait-secret`: the request carries a secret that only a [bait file](#decoys) ever held, as
  a password (Basic, form or JSON body up to 8 KiB), a bearer token, an API key header, a query value
  or the admin address named in the file. In an address that a browser opened as a page it counts as
  *secret files* below instead, since anyone could have sent that link. It works from any address, on every domain and node that
  shares the `server_secret_key`, and after a restart. It needs `waf.decoys.bait_files`.

Otherwise a client collects points per domain for `window_secs` (30 minutes), each kind once, and at
`score` (100) it is stopped by `pentest:behaviour`:

| Evidence | Points |
|---|---|
| Asked for secret files (`.env`, `.git`, keys, dumps) | 40 |
| Path traversal or file inclusion | 40 |
| Code execution probe (template, shell, JNDI, XXE) | 40 |
| Callback service (`oast.pro`, `webhook.site`, …) or cloud metadata address in a parameter | 35 |
| SQL injection | 35 |
| About 25 or more different paths answered `4xx` or `500` | 30 |
| XSS | 30 |
| Three of: source maps, API documentation, runtime status pages, admin consoles | 25 |
| Evidence under 5 or more User-Agents | 25 |
| Unknown endpoint, method or body for a protected API | 20 |

What the LFI, SQL injection, XSS, CRS and API filters stop counts, and a client with some evidence is
searched for SQL injection and XSS in the query even where those filters are off. No two kinds reach
100, so a forum post about SQL or a site with broken links does not. One request adds one kind at most,
so a single link never gets whoever opens it banned.

A client that is stopped gets `403` and a ban of `ban_secs` (an hour), which XDP enforces where it
is attached; `0` refuses it until its window ends instead. A solved challenge does not help, as such
agents drive a real browser. Admins, whitelisted addresses, trusted proxies, verified crawlers and
the Under Attack bypass sets are left alone, and so are requests another page made a browser send.

Before a penetration test you did order, put the testers' addresses on the domain's IP whitelist, or
they are banned. An agent that spreads its work over many addresses, or uses stolen but real
credentials, is not recognized by this alone. Points are kept in memory, by each node for itself.

## File inclusion (LFI)

`waf.path_filter.lfi` catches traversal, absolute paths to well-known files, stream wrappers and NUL
bytes in the path, the query (`inspect_query`), cookies (`inspect_cookies`) and the first
`inspect_form_body_bytes` of form bodies, after `%u`, full-width and repeated percent decoding.
`extra_targets` adds files of your own to the built-in list. Each finding has its own rule ID
(`lfi-traversal`, `lfi-target`, `lfi-wrapper`, `lfi-nul`) in logs and metrics.

With body inspection on, here or in the SQL injection and XSS filters below, a form body that cannot
be inspected is refused: a compressed one with `415` (`body:encoded`), and one that stops before the
filters have seen their share with `408` (`body:slow`). The client has `limits.read_timeout_ms` (30
seconds if that is `0`) and a second more for every 4 KiB that arrive.

## SQL injection, XSS and User-Agent rules

`waf.path_filter.sqli` and `waf.path_filter.xss` are off by default, since their patterns can appear
in honest input. Each takes `enabled`, `action` (`drop` by default), `inspect_path`,
`inspect_query`, `inspect_cookies` and `inspect_form_body_bytes`, and decodes values as the LFI
filter does, plus numeric HTML entities for XSS. Rule IDs name what matched: `sqli-tautology`,
`sqli-union`, `sqli-stacked`, `sqli-time`, `sqli-comment`, `sqli-function`, `sqli-schema`,
`xss-script`, `xss-handler`, `xss-uri`, `xss-tag`, `xss-dom` and `xss-attribute`. When several
filters read form bodies, the largest limit is buffered and each filter reads up to its own.

`waf.anti_bot.custom_user_agents` is checked before the built-in bot categories, in order:
`{ "id", "pattern", "match_type": "contains" | "exact" | "regex", "action" }`, with rule ID `ua:<id>`;
`pass` exempts a client from the categories. `unverified_crawler_action` (`pass` by default) applies
to a crawler User-Agent from outside every `ipsets/bots/` set, as `bot:unverified-crawler`, and only
once at least one such set is loaded.

## User-Agent sets

The bot categories are User-Agent sets. Seven are built in, generated by `tools/agent_sets.py` from
[Crawler-Detect](https://github.com/JayBizzle/Crawler-Detect),
[ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt),
[awesome-lists](https://github.com/mthcht/awesome-lists),
[well-known-bots](https://github.com/arcjet/well-known-bots),
[nginx-ultimate-bad-bot-blocker](https://github.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker)
(all MIT) and [isbot](https://github.com/omrilotan/isbot) (Unlicense); see
`src/agents/builtin/NOTICE.md`. Since the strictest category an agent falls into decides, a pattern
from these databases that would put a search engine, SEO or AI crawler or uptime monitor into
`malicious`, `tool` or `other_bot` is left out, judged by the sample agents well-known-bots lists.
These are lists kept by others: none is complete or free of mistakes, and a User-Agent is whatever
the client says, so the sets sort honest clients rather than prove who sent a request.

| Category         | Action field                   | Rule ID             | Holds                                                   |
|------------------|--------------------------------|---------------------|---------------------------------------------------------|
| `search_crawler` | `crawlers_action`              | `bot:crawler`       | Search engines and link previews                        |
| `seo`            | `seo_action`                   | `bot:seo`           | SEO and backlink crawlers                               |
| `ai_crawler`     | `ai_scrapers_action`           | `bot:ai-scraper`    | AI crawlers, assistants and data scrapers               |
| `malicious`      | `scanners_action`              | `bot:scanner`       | Scanners, exploit tools and malware                     |
| `tool`           | `cli_tools_action`             | `bot:cli-tool`      | HTTP libraries and command line tools                   |
| `uptime_monitor` | `agent_rules.uptime_monitor`   | `agents:<category>` | Uptime and health check services                        |
| `other_bot`      | `agent_rules.other_bot`        | `agents:<category>` | Every other crawler Crawler-Detect knows                |

`agents/<category>/<name>.txt` adds a set: to a built-in category under its name, or to a category of
your own (lowercase letters, digits, `-` and `_`, 64 categories at most). A line is a glob matched
against the whole User-Agent without regard to case, where `*` stands for any run of characters
(`*GPTBot*` contains, `curl/*` starts with, a line without `*` is the exact User-Agent), or `re:` and
a regular expression that may match anywhere. A pattern that matches an ordinary browser is left out
and counted, whatever set it is in. The sets load and reload with the IP sets, and are synced to
workers as files of the `agents` kind, so update every node together.

`waf.anti_bot.agent_rules` gives an action to `uptime_monitor`, `other_bot` and custom categories
(`{ "partners": "pass", "other_bot": "challenge" }`); a category without an entry passes. In
advanced mode, the `agent_set` field takes category names, and `source` gains `other_bot`.

The panel (IP sets, User-Agent sets) uploads text, CSV or JSON, or pasted lines, and normalizes them
into this grammar: `PUT /api/agents/{category}/{name}?format=txt|csv|json&syntax=auto|glob|regex|contains|exact&column=&keep_column=&keep_values=`
(`dry_run=true` previews). `auto` reads `re:` and `/…/` as regexes, a `*` as a glob and anything
else as contained; CSV finds the column by a header such as `user_agent` or `http_user_agent`, and
JSON takes an array of strings or objects, an object under `patterns` or `agents`, or the keys of an
object as in ai.robots.txt. `POST /api/agents/test` (`{ "user_agent" }`) names the categories an
agent falls into and the pattern that put it there.

`agents.sources` downloads such lists on a schedule, on the nodes that fetch feeds, with the same
options plus `min_entries` and `max_shrink_ratio`; they share names, state, history and
`POST /api/feeds/{name}/update` with the IP feeds. Presets: `crawler_detect` (`other_bot`),
`ai_robots_txt` (`ai_crawler`) and `awesome_suspicious_agents` (`malicious`, the rows graded `none`
or `low` for false positives):

```json
"agents": {
  "sources": [
    { "name": "ai_robots_txt", "preset": "ai_robots_txt" },
    { "name": "partners", "category": "partners", "url": "https://example.com/bots.csv",
      "format": "csv", "column": "agent", "syntax": "contains" }
  ]
}
```

## Expression rules

In `advanced` mode a domain's `expression_rules` run in order. Negated tests of one field joined by
OR mean "is none of these": `client_ip is not A OR client_ip is not B` blocks only clients outside
both A and B, as `client_ip not_in [A, B]` would, where read literally it would hold for everyone.

`referer_host` lets an API answer only its own frontend. For `panel-api.example.com` serving
`panel.example.com`:

```
# Frontend only
IF referer_host not in ["panel.example.com"] THEN block
```

Browsers send `Origin` with cross-site and non-GET requests and `Referer` with most others, so the
frontend's calls pass, while a request typed into a terminal or another site's page is refused. It
keeps casual direct calls and other sites' pages out; it is no authentication, since any script can
send the header it likes. A page served with `Referrer-Policy: no-referrer` sends neither header on
same-site GET requests, and such requests are refused too. Narrow the rule with
`uri_path starts_with "/api"`, or answer with `challenge` while you try it.

### Observing a rule

A rule with `observe` counts the requests it would have blocked or challenged and leaves them to the
next rule. The count is shown under the rule and in `ditchddos_waf_observed_requests_total`.

### Fingerprints

`ja4` is the TLS fingerprint. `http2_fingerprint` is made of what a client sends first on an HTTP/2
connection, in the published Akamai format `settings|window_update|priority|pseudo_headers`, such as
`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`. The connections page of a domain lists both for
real clients. Fingerprints change with browser versions, so match those of a tool you want to stop,
not the ones of browsers you expect.

### Copying rules as text

The panel writes each rule in a text form that is the same in every language, shown under the rule
and copied by its copy button ("Copy all rules" takes every rule of the domain). "Paste rules"
reads that form, or the JSON of `config.json` (one rule, a list, or a `waf` object with
`expression_rules`), and adds the rules below the existing ones; saving the domain applies them.

```
# Office and monitors
IF client_ip in ["203.0.113.10", "198.51.100.0/24"] OR source == "uptime_monitor" THEN allow

# Scanners outside Poland
IF country not in ["PL"] AND (agent_set in ["malicious"] OR suspect == "any") THEN block ELSE challenge
```

A `# name` line names the rule after it; a rule may run over several lines until a blank line or
the next name. Fields and actions are those of the JSON form, operators are `==`, `!=`, `in`,
`not in`, `contains`, `starts_with`, `ends_with` and `matches`, values are JSON strings (a plain
word such as `PL` may go without quotes), and `AND`, `OR`, `NOT` and parentheses group conditions.

## Decoys

`waf.decoys` on a domain answers some requests with made-up content instead of a refusal, to waste
the time of whoever sent them. Both parts are off by default. The content is generated from the
host, the path and a key drawn when the node starts, so asking again returns the same "file" while
nothing in it is real. Passwords and keys carry a hidden signature, by which the
[pentest guard](#pentest-guard) knows them when someone uses them. Answers are `200` with `Cache-Control: no-store`, and
logs and Analytics show them under `decoy:bait` and `decoy:labyrinth`.

- `bait_files`: requests for `.env` and its variants, anything under `.git/`, `.git-credentials`,
  `.htpasswd`, `.htaccess`, `wp-config.php` and its backups, a path ending in `.sql` (also `.sql.gz`,
  `.sql.bak`, `.sql.zip`), anything under `.aws/`, `.npmrc` and SSH private keys (`id_rsa` and the
  like, not `.pub`) get a believable file of that kind: a Laravel style `.env` with database, mail,
  AWS and Stripe keys, a Git config with a token in the remote URL, a WordPress config, a MySQL dump
  of users with bcrypt hashes, and so on. `.git` objects are random bytes behind a zlib header. Bait
  replaces the answer of the path filter, the bot categories and custom User-Agent rules, and also
  answers such a path when no rule stopped it. Bans, IP lists, country and AS rules, rate limits and
  Under Attack keep their own answer, so bait never opens a way around them, and a whitelisted
  client still reaches the backend. Since nothing is refused, scan protection does not count these
  requests as 404 answers.
- `ai_labyrinth`: a request that `anti_bot.ai_scrapers_action` blocks or challenges (in advanced mode,
  an expression rule that stops a User-Agent in the `ai_crawler` set) gets a generated page of
  plausible nonsense with 8 to 12 links to further pages under the same host. The crawler meets the
  same rule on each of them, so the maze has no end. Pages carry `noindex, nofollow` in a meta tag
  and in `X-Robots-Tag`. A crawler with an allowed User-Agent never sees it, and a person only does
  when they send an AI crawler's User-Agent.

- `tarpit_secs` (`0`, off; at most `300`): bait and labyrinth answers trickle out in small pieces,
  two a second, so the whole answer takes that many seconds and the client that waits for it is
  held as long. The length is announced in full, so a client that gives up gets nothing it can use.
  A node slows at most 512 answers at once; past that they are sent whole, so a flood of probes
  cannot tie up the node's own connections. The HTTP/2 and HTTP/3 limits of the listener still
  apply, and `limits.max_response_secs` cuts an answer that would take longer.

The bait is fake but looks real: keys have the shape of AWS, Stripe, GitHub and npm tokens, so a
secret scanner that reads your logs or a copy of the answer may flag them. None of them works
anywhere.

## API protection

`waf.api` on a domain names its API paths, which Under Attack mode never challenges, and can hold
a contract imported from an OpenAPI 3 JSON document (unknown endpoints 404, wrong methods 405,
bodies that break the schema 400), API keys or JWT authentication (HS256, or RS256 and ES256 from a
JWKS URL) and a limit per key or token subject. `mode` `log`, the default, only records what
`enforce` would refuse. See `api/domain/api-protection.md`.

## GraphQL

One GraphQL query can ask for a whole database, so rate limits alone do not protect such an API.
`waf.graphql` on a domain (**API protection** in the panel) reads each query and refuses the ones that ask for too much:

```json
"graphql": { "mode": "log", "paths": ["/graphql"], "max_depth": 12, "max_cost": 5000 }
```

| Key | Default | Meaning |
|---|---|---|
| `mode` | `off` | `log` records what `enforce` would refuse and lets it through. Start with `log` |
| `paths` | `[]` | Path prefixes, at most 32 |
| `max_depth` | 12 | Fields inside fields |
| `max_cost` | 5000 | Fields the answer may hold. Lists multiply what is in them by `first`, `last`, `limit`, `take`, `size` or `per_page`, also inside `page`, `paging` or `pagination` |
| `max_aliases` | 30 | The same field asked for under several names, a way around rate limits |
| `max_batch` | 10 | Operations in one request |
| `allow_introspection` | `false` | Whether anyone may read the schema |
| `max_query_bytes`, `max_body_bytes` | 32 KiB, 1 MiB | The query alone, and the request with its variables |

A refused request gets a GraphQL error with status 400, 403 for introspection, 413 for its size or 415 for
a body that is not JSON, a form or `application/graphql`. The rules are `graphql:depth`, `graphql:cost` and so on. What to know:

- **The cost is an estimate.** DitchDDoS does not know your schema: a list without an argument counts
  as one entry, and an expensive field like a cheap one. Keep limits in the backend too.
- Turning introspection off breaks GraphiQL, code generators and some clients on that address. It hides
  the schema, it does not protect it.
- File uploads (`multipart/form-data`) are refused on these paths. In `log` mode they pass.
- Persisted queries sent as a hash are not judged, since the text is not in the request. With automatic
  persisted queries a client can store a query with small variables and call it with large ones, so
  cap list sizes in the backend.
- Subscriptions over WebSocket are not read after the connection opens.

## gRPC

```json
"grpc": { "enabled": true, "methods": ["shop.v1.Orders", "shop.v1.Users/Get"] }
```

`grpc` on a proxy domain passes gRPC calls on over HTTP/2, with streams in both directions and trailers.
Without it such calls are treated as ordinary HTTP. The backend has to speak HTTP/2: without TLS for
`http://` (h2c), with it for `https://`. Clients need HTTP/2 to this node, which means HTTPS for most.

| Key | Default | Meaning |
|---|---|---|
| `methods` | `[]` | Services, or single methods, that may be called; empty allows all. Others get `UNIMPLEMENTED` |
| `max_message_bytes` | 4 MiB | The largest message a client may send |
| `idle_timeout_secs` | 300 | Ends a call in which neither side sent anything for that long |
| `max_calls_per_client` | 100 | Calls one address may have open |

Refusals are gRPC errors, so clients understand them: a blocked client gets `PERMISSION_DENIED`, one over a
limit `RESOURCE_EXHAUSTED`. What to know:

- A gRPC client cannot solve a challenge. In Under Attack mode only calls to methods listed in `methods`
  are let through without one, so list them.
- Client libraries send a User-Agent such as `grpc-go/1.70.0`. If anti-bot rules stop them, add a `pass` rule for it.
- Messages are not read: attack patterns inside protobuf are not found.
- Do not put gRPC paths under `waf.api.paths`. The contract check waits for whole bodies, which a stream never has.
- Path routes choose the backend only; they do not change the path of a call.
- `methods` also holds for requests that only carry a gRPC content type, such as one over HTTP/1.1.
- Open calls are checked again every few seconds, as WebSocket tunnels are: they end once the client is
  banned, the domain is paused or its backends or access gate change.
- gRPC-Web is ordinary HTTP and needs none of this. gRPC over HTTP/3 is not supported.
- `idle_timeout_secs` cuts quiet streams. Let the application send something more often, or raise it.

## OWASP CRS subset

`waf.crs` on a domain runs rules in OWASP CRS format with anomaly scoring at paranoia level 1 or
2, per-domain thresholds and exclusions by rule id or range and path, in `log` or `enforce` mode.
A rule set covering the main CRS attack families is bundled; `crs_feed.url` fetches newer rules.
Rules are compiled into regex and phrase sets per transformation chain (`cargo bench --bench
crs_rules`: about 10 µs for a typical request at PL1). See `api/domain/WAF.md`.

## Testing the rules

**Rule test** in the panel answers what the saved settings would do with a request: enter an address,
a URL and a client, for example 1.2.3.4 opening `https://api.example.com/admin` in Firefox, and it
shows whether the request gets through, is challenged, redirected, blocked or banned, which rule
decided, and what the later checks would have said. Under **More about the request** are the method,
headers, a body and a number of requests in a row, which shows when a rate limit steps in. Two
switches ask what happens in Under Attack mode, and to a client that has solved its challenge.

The request goes through the same code as real traffic, but on counters of its own: nothing is sent
to the backend, logged, counted or banned. Where XDP is attached, one crafted SYN from the address
also runs through the live program with `BPF_PROG_TEST_RUN`; that one counts as a packet in the drop
counters and in the per-source limits. The test knows nothing of what a client did before, so adaptive
protection, scan protection, the limits of API keys and how full a waiting room is are left out. It
runs on the panel's own node. See `api/general/rule-test.md`.

### Tests that run by themselves

**Keep as a test** saves the request and the answer you expect, such as "Googlebot gets through" or
"the office may open /admin", in the domain's `rule_tests` (at most 100). Whenever that domain's page is
saved, its tests run against the new settings. A change that breaks a test that held before is refused with the
name of the test, and goes through once you confirm it. Over the API that is status 412 and
`ignore_rule_tests`.

The tests of a domain run only when that domain is saved. Changes elsewhere are not stopped: `config.json`
edited by hand, a list or feed that updates itself, global settings, restore points. The **Rule test** page
shows how each test ends now.

### Checking a change on recent traffic

**Check on recent traffic**, next to **Save changes** on a domain's pages, runs requests of the last day through the
saved and the changed settings, and shows whose answer would change: how many requests, from how many
addresses, how many of them signed in, and examples.

It needs `traffic_sample.enabled`, which new installations have on. Existing ones turn it on on the
**Rule test** page. Each node then keeps a sample in its memory, never on disk: at most a day, 32 MiB, and 40
requests of each kind (signed in, passed, stopped) per domain and quarter of an hour.

- **It keeps personal data**: addresses, paths with their query, User-Agents and other headers. Values
  of cookies, `Authorization` and similar headers, and query parameters named like a token, key,
  password or code, are replaced. A secret in the path itself stays. Name it in your privacy notice if you have to have
  one, or leave it off. Panel users see examples only with `stats: read`.
- **The numbers are estimates** scaled up from the sample. A small group of clients can be missing from it.
  "Nothing changes" means nothing in the sample changes.
- **"Signed in" is a guess**: a request with a session cookie or `Authorization` header that the backend answered without an error.
- Not judged: request bodies, and so GraphQL queries; rate limits; bans; adaptive, scan and pentest protection; XDP.
- The sample starts empty with every start of the node.
- It covers the settings of that domain, not global ones.
