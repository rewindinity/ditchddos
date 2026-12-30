# API protection of a domain

`waf.api` describes the API of a domain: which paths belong to it, the contract they follow, who
may call them and how often each caller may. It runs in the WAF before any other layer that could
challenge a client, because an API client cannot solve a challenge page.

| Action | Route | Permission |
|---|---|---|
| Read | `GET /api/domains/{name}` → `.domain.waf.api` | `domains: read` |
| Change | `PUT /api/domains/{name}` with the whole domain object ([domains.md](domains.md#changing-one-setting)) | `domains: write` |
| Import an OpenAPI 3 document | `POST /api/domains/{name}/api/openapi` | `domains: write` |
| Create an API key | `POST /api/domains/{name}/api/keys` | `domains: write` |

## Fields

| Field | Default | Meaning |
|---|---|---|
| `mode` | `log` | `off`, `log` (records what `enforce` would refuse and passes it) or `enforce` |
| `paths` | `[]` | Path prefixes such as `/api/`; at most 32. They ignore case, cover `/api` as well, and are compared with the path as sent and as normalized, so `/%61pi/` and `//api/` belong to the API too. Under Attack mode never challenges them |
| `endpoints` | `[]` | The contract; empty accepts every path and method under `paths` |
| `auth` | none | `api_key` or `jwt`, below |
| `limit` | none | `requests` per `window_secs` for each API key, JWT subject or, without `auth`, client address (an IPv6 client is its network prefix, as in the rate limits); `max_subjects` (100000) callers of this domain are counted apart, and new callers past it share one window until old windows end |
| `max_body_bytes` | 1048576 | The largest JSON body read for a schema check |

An endpoint holds `path` (`/orders/{id}`: a `{name}` segment matches one segment), `methods`,
`required_query` and an optional `body` schema with `type`, `required`, `properties`,
`additional_properties`, `items`, `enum`, `min_length`, `max_length`, `minimum`, `maximum` and
`max_items`.

A path that names one endpoint as sent and another once normalized must satisfy both. An encoded
slash inside a `{name}` segment is accepted. A whitelisted client and a paused WAF skip these checks.

In `enforce` mode an unknown path answers 404, a known path with another method 405, a missing
query parameter or a body that is not JSON or breaks the schema 400, a missing or wrong key or token
401, as does a key or `Authorization` header sent twice, and a caller over its limit 429. A body larger than `max_body_bytes`, or one that takes longer
than 10 seconds, is refused in both modes, because it has been read and cannot be passed on.
Each refusal, enforced or not, is an `request` export event with `rule` `api-…`.

## Authentication

```json
{ "type": "api_key", "header": "x-api-key", "keys": [{ "name": "mobile", "sha256": "<64 hex digits>" }] }
{ "type": "jwt", "jwks_url": "https://id.example/.well-known/jwks.json", "issuer": "https://id.example", "audience": "shop", "leeway_secs": 60 }
```

Keys are stored as the SHA-256 of their value. `POST …/api/keys` with `{"name": "mobile"}` makes
a random key, stores its digest and answers `{"name", "key"}`; the key is not shown again.

A JWT comes as `Authorization: Bearer`. `HS256` needs `hs256_secret` (at least 32 bytes, never
returned by the API: send it empty to remove it, leave it out to keep it); `RS256` and `ES256` (P-256)
need `jwks_url`. The key set is fetched through the outbound guard, kept for ten minutes, and fetched
again when a token names a key it does not hold, at most every 30 seconds, so a rotation needs no
restart. A set that could not be fetched again for 24 hours is no longer trusted. A token without
`kid` is checked against up to 16 keys that fit its algorithm. `exp` and `nbf` are checked with `leeway_secs`, `iss` and `aud` when set. A token without
`exp` is refused unless `require_exp` is `false`. The limit counts `sub`.

## OpenAPI import

`POST …/api/openapi` takes an OpenAPI 3 document as JSON (convert YAML first) and replaces
`endpoints`, answering `{"endpoints": count}`. The path of the first server URL prefixes every
path; required query parameters, local `$ref`s and the `application/json` request body schema are
read. Other parts of the document are ignored.

## GraphQL and gRPC

`.domain.waf.graphql` and `.domain.grpc` are changed with the same route. Fields, defaults and what they
cannot see are in [waf.md](../../waf.md#graphql).
