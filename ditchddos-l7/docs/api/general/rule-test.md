# Rule test

What the saved settings would do with a request that nobody sent. It runs on the panel's node, one
at a time (429 while another runs). Nothing is logged, counted or banned.

| Action | Route | Permission |
|---|---|---|
| Test a request | `POST /api/rules/test` | `domains: read` |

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
