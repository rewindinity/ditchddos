# Rule test

What the saved settings would do with a request that nobody sent. It runs on the panel's node, one
at a time (429 while another runs). Nothing is logged, counted or banned.

| Action | Route | Permission |
|---|---|---|
| Test a request | `POST /api/rules/test` | `domains: read` |
| Saved tests and how they end now | `GET /api/rules/tests` | `domains: read` |
| Replace the tests of a domain | `PUT /api/rules/tests/{domain}` | `domains: write` |
| The traffic sample | `GET /api/rules/sample` | `domains: read` |
| Keep a sample or not | `PUT /api/rules/sample` | `settings: write` |

A token or panel user limited to some domains can test only those, and does not see the `packet` and
`ban` steps, which belong to the node. Others see them with `bans: read`.

## Request

```json
{ "client_ip": "1.2.3.4", "url": "https://api.example.com/admin",
  "headers": [["user-agent", "Mozilla/5.0 …"], ["accept-language", "en"]] }
```

| Field | Default | Meaning |
|---|---|---|
| `client_ip` | required | The address the connection comes from |
| `url` | required | With `https://` or `http://` and the host name |
| `method` | `GET` | |
| `headers` | none | Pairs of name and value, at most 64. No `User-Agent` is added for you |
| `body` | empty | At most 64 KiB |
| `http_version` | `"2"` | `"1.1"`, `"2"` or `"3"`; `http://` takes only `"1.1"` |
| `ja4` | none | The TLS fingerprint |
| `requests` | 1 | How many times the client sends it in a row, at most 5000 |
| `under_attack` | `false` | As if Under Attack mode were on. Otherwise as it is now |
| `solved` | `false` | The client has solved the challenge it was given |

## Answer

- `domain`: the configured name that takes the request, or `null`.
- `client_ip`, `country`, `asn`, `agent` (User-Agent categories), `under_attack`.
- `paused`: the WAF is off for the domain, or the emergency switch is on.
- `outcome`: the step that decided what the last request got.
- `steps`: every check in order, each with `layer`, `action` (`pass`, `allow`, `challenge`, `drop`,
  `ban`, `redirect`, `sign_in`, `queue`) and, where they apply, `rule`, `status`, `ban_secs`,
  `challenge`, `detail`, `solved`, `skipped` (an earlier step had settled it) and `decided`.
- `observed`: rules in observe mode that would have stopped it.
- `changes`: with several requests, from which `request` on the answer was another `step`.

A `packet` step with `challenge` means that the SYN proxy answers with a cookie, which every real
client returns.

## Saved tests

`GET /api/rules/tests` lists each domain that has tests, as `{ "domain", "tests", "results" }`; a result
is `{ "name", "expect", "got", "rule", "error", "holds" }`. A domain-limited token sees only its own.

`PUT /api/rules/tests/{domain}` takes the whole list, at most 100, and answers like `GET`:

```json
[{ "name": "The office", "expect": "pass", "client_ip": "192.0.2.9", "path": "/admin",
   "method": "GET", "headers": [["user-agent", "Mozilla/5.0 …"]], "body": "" }]
```

`expect` is `pass`, `challenge` or `block`. A test that does not hold can be saved. Once it holds, a
change of the domain that breaks it needs `ignore_rule_tests`
([domains.md](../domain/domains.md#put-apidomainsname)).

## The traffic sample

`{ "settings": { "enabled": true }, "held": { … } }`; `held` says how much this node keeps, and is `null` on a
panel that filters nothing itself. `PUT` takes `{ "enabled": true }`. What is kept, and for how long, is in
[waf.md](../../waf.md#checking-a-change-on-recent-traffic). It is used by
[`POST /api/domains/{name}/preview`](../domain/domains.md#post-apidomainsnamepreview).
