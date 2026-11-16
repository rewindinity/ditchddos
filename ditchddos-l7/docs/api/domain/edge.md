# CORS and headers of a domain

The `cors` and `headers` sections of the domain object let DitchDDoS answer CORS itself and add,
change or remove request and response headers at the edge.

| Route | Permission |
|---|---|
| `GET /api/domains/{name}` → `.domain.cors`, `.domain.headers` | `domains: read` |
| `PUT /api/domains/{name}` with the whole domain object ([domains.md](domains.md#changing-one-setting)) | `domains: write` |
| `POST /api/edge/check` | `domains: read` |

## `cors`

| Field | Default | Meaning |
|---|---|---|
| `mode` | `off` | `off`: the backend's headers pass untouched. `edge`: DitchDDoS answers preflights and writes every `Access-Control-*` header itself |
| `allowed_origins` | `[]` | `https://app.example.com`, `https://*.example.com`, `null`, or `*` (not with credentials) |
| `allowed_methods` | `["GET", "HEAD", "POST"]` | |
| `allowed_headers` | `[]` | Request headers a script may send |
| `expose_headers` | `[]` | Response headers a script may read |
| `allow_credentials` | `false` | |
| `max_age_secs` | `600` | How long a browser caches a preflight |
| `allow_private_network` | `false` | Answer Private Network Access preflights |
| `rejected_origin` | `omit_headers` | `omit_headers` (the browser blocks the response) or `forbid` (`403` at the edge, before the backend) |
| `cors_on_errors` | `true` | DitchDDoS's own rejections and challenge pages carry the CORS headers too, so a script reads their status |
| `paths` | `[]` | Per-path rules; the first match replaces the fields it sets |

```json
{
  "cors": {
    "mode": "edge",
    "allowed_origins": ["https://app.example.com"],
    "allowed_methods": ["GET", "POST", "DELETE"],
    "allowed_headers": ["content-type", "authorization"],
    "allow_credentials": true,
    "paths": [
      { "match_type": "prefix", "pattern": "/public/", "allowed_origins": ["*"], "allow_credentials": false }
    ]
  }
}
```

A path rule has `match_type` (`exact`, `prefix`, `regex`) and `pattern`, and any of
`allowed_origins`, `allowed_methods`, `allowed_headers`, `expose_headers`, `allow_credentials`,
`max_age_secs`, `allow_private_network`.

A cross-origin `fetch` cannot solve a challenge page. Paths a script calls should not depend on
`challenge` actions; list them in Under Attack's `bypass_paths`.

## `headers`

| Field | Default | Meaning |
|---|---|---|
| `security_preset` | `off` | `basic`: `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`. `strict`: also HSTS over TLS and `Cross-Origin-Opener-Policy`. Added only where the backend sent none and no rule names them |
| `apply_to_errors` | `false` | Also apply response rules and the preset to DitchDDoS's own error responses (never to challenge pages) |
| `request` | `[]` | Rules on the request to the backend, applied after `X-Forwarded-*` and `X-Real-IP` |
| `response` | `[]` | Rules on the response to the client, applied when it is served, so never cached |

A rule:

| Field | Meaning |
|---|---|
| `op` | `set`, `append`, `set_if_absent` or `remove` |
| `name` | Header name; for `remove`, a prefix ending in `*` works too |
| `value` | Not for `remove`. May hold `{client_ip}`, `{country}`, `{ray_id}`, `{ja4}`, `{scheme}`, `{host}`, `{domain}` |
| `when` | Optional: `match_type` and `pattern` on the path, `methods`, and for response rules `status` (`"404"`, `"5xx"`, `"500-504"`) |

```json
{
  "headers": {
    "security_preset": "strict",
    "request": [
      { "op": "set", "name": "X-Client-Country", "value": "{country}" }
    ],
    "response": [
      { "op": "remove", "name": "X-Powered-*" },
      { "op": "set", "name": "Cache-Control", "value": "no-store", "when": { "match_type": "prefix", "pattern": "/account" } }
    ]
  }
}
```

Some headers cannot be set by rules, such as `Host`, `Content-Length` and the hop-by-hop and
forwarding headers; a `PUT` that names one answers `422`.

## `POST /api/edge/check`

Checks a domain's `cors` and `headers` without saving, and optionally shows how a preflight would be
answered. Nothing is stored and nothing is sent to the backend.

```json
{
  "domain": { "…": "the full domain object, as you would PUT it" },
  "preview": {
    "origin": "https://app.example.com",
    "method": "DELETE",
    "path": "/api/items/4",
    "request_headers": "content-type, authorization",
    "private_network": false
  }
}
```

`preview` is optional; its `method` defaults to `GET` and `path` to `/`.

```json
{
  "errors": [],
  "preview": {
    "outcome": "allowed",
    "status": 204,
    "headers": [ ["access-control-allow-origin", "https://app.example.com"], ["access-control-allow-methods", "GET, POST, DELETE"] ]
  }
}
```

`errors` lists every problem a `PUT` would refuse. `outcome` is `backend` (CORS is off, so the
backend answers), `same_origin`, `allowed`, `refused` (answered without CORS headers) or `forbidden`
(`403`).
