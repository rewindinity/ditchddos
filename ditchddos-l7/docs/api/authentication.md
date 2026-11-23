# Authentication and API tokens

API tokens let software outside a browser call the panel API. Each token carries:

- **permissions**: read or write access, chosen separately for each of 15 areas
  ([permissions.md](permissions.md));
- optionally **domains**: limits the token to some domains;
- optionally **networks**: the addresses it is accepted from;
- optionally an **expiry**.

## Sending a token

```http
GET /api/overview HTTP/1.1
Authorization: Bearer ddp_3f9a1c0b7d2e.6b1e…
```

A token looks like `ddp_<id>.<secret>`: a 12-digit hex id and a 64-digit hex secret. The panel stores
only a SHA-256 digest of the secret, so a token is shown once, when it is created. Use the scheme
`Bearer`, in any case.

A request with a token needs no cookie, no `Origin` and no CSRF header.

## Create a token

Tokens are created in the panel under **Account → API tokens → Create token**, or through the API
from a signed-in browser session. **No token can create, change or revoke tokens**, and no token
reaches any account route (`/api/account/*`, `/api/password`, `/api/login`, `/api/logout`,
`/api/session`). A stolen token therefore cannot mint more tokens, change the password, or lock the
owner out.

### `POST /api/account/tokens`

Session only. Your password confirms the request.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `name` | string | yes | 1 to 64 characters, shown in the token list and the activity log |
| `permissions` | object | yes | Area → `"read"` or `"write"`; at least one area. See [permissions.md](permissions.md) |
| `domains` | string[] | no | Limits the token to these domains. Empty or left out: every domain |
| `networks` | string[] | no | Addresses or CIDR subnets the token is accepted from. Empty or left out: any address the panel admits |
| `expires_in_days` | integer or `null` | no | 1 to 3650. `null` or left out: never expires |
| `password` | string | yes | The account password |

```json
{
  "name": "discord bot",
  "permissions": { "stats": "read", "under_attack": "write", "bans": "write" },
  "domains": [],
  "networks": ["203.0.113.40"],
  "expires_in_days": 365,
  "password": "…"
}
```

Reply `200`: the token, which is never shown again, and the full token list.

```json
{
  "token": "ddp_3f9a1c0b7d2e.6b1e0f…",
  "tokens": [ { "id": "3f9a1c0b7d2e", "name": "discord bot", "…": "…" } ]
}
```

Errors: `403` wrong password; `409` there are already 32 tokens; `422` an empty name, no permission,
a bad domain or network, or an expiry out of range.

## Token fields

`GET /api/account/tokens` (session) lists every token, and `GET /api/token` (token) describes the
token the request carries. Both use this shape:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | 12 hex digits, the part between `ddp_` and the dot |
| `name` | string | |
| `permissions` | object | Area → `"read"` or `"write"`. An area that is not listed is not granted |
| `domains` | string[] | Empty: every domain |
| `networks` | string[] | Empty: any address |
| `created` | integer | Unix seconds |
| `expires` | integer or `null` | Unix seconds, `null` never |
| `expired` | boolean | |
| `last_used` | integer or `null` | Unix seconds, since the panel process started; uses are not written to disk |

### `GET /api/token`

Any valid token. Returns the token's own entry, so an integration can check at start-up what it may
do and fail with a clear message instead of on its first refused call.

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$PANEL/api/token"
```

```json
{
  "id": "3f9a1c0b7d2e",
  "name": "discord bot",
  "permissions": { "bans": "write", "stats": "read", "under_attack": "write" },
  "domains": [],
  "networks": ["203.0.113.40"],
  "created": 1763251200,
  "expires": 1794787200,
  "expired": false,
  "last_used": 1763294811
}
```

From a browser session the route answers `404`, as there is no token to describe.

## Change a token

### `PUT /api/account/tokens/{id}`

Session only. Replaces the name, permissions, domains and networks of a token. The secret and the
expiry stay, so nothing that uses the token needs a new one.

| Field | Type | Required |
|---|---|---|
| `name` | string | yes |
| `permissions` | object | yes |
| `domains` | string[] | no, left out clears the limit |
| `networks` | string[] | no, left out clears the limit |
| `password` | string | yes |

Reply `200`: `{ "tokens": [ … ] }`. Errors as for creation, and `404` for an unknown id.

## Revoke a token

### `DELETE /api/account/tokens/{id}`

Session only. Requests with the token are refused with `401` from then on. Reply `200`:
`{ "tokens": [ … ] }`.

A password reset from the server console (`ditchddos admin reset-password`) revokes every token
and removes every passkey. A password change in the panel (`POST /api/password` with `current` and
`new`) removes them when the body also sets `end_passkeys` or `end_tokens` to `true`.

## Limits

### Domains

A token with `domains` reaches only routes that are about one of those domains:

| Route | Domain-limited token |
|---|---|
| `GET /api/token` | allowed |
| `GET /api/domains` | allowed; lists only the token's domains |
| `POST /api/domains` | allowed when the new domain is one of the token's |
| `GET`, `PUT`, `DELETE /api/domains/{name}` and every `/api/domains/{name}/…` | allowed when `{name}` is one of the token's; a `PUT` cannot rename the domain to one outside the list |
| `GET /api/analytics?domain=…`, `GET /api/logs?domain=…` | allowed when `domain` is given and is one of the token's; `drops` in analytics is `null`, as XDP counts the whole node |
| every other route | `403`, because it spans every domain |

The permissions still apply: a token limited to `shop.example` with only `cache: write` can purge
that domain's cache and do nothing else.

Domain names are compared after lowercasing and dropping a trailing dot. Wildcard domains
(`*.cdn.example`) are matched as written, not expanded.

### Networks

A token with `networks` is refused with `403` from any other source address, before its permissions
are looked at. Entries are IPv4 or IPv6 addresses or CIDR subnets; an IPv4-mapped IPv6 address
(`::ffff:203.0.113.40`) matches its IPv4 form. Loopback is not exempt: a bot on the panel's own host
needs `127.0.0.1` or `::1` in the list.

The address is the TCP peer of the panel connection. Behind a reverse proxy that is the proxy, so
list the proxy's address or put the token's clients in the panel allow list instead.

### Expiry

`expires_in_days` counts from creation. An expired token answers `401` like a revoked one and stays
in the list, marked `expired`, until it is revoked.

## Responses to a refused token

| Situation | Status | `error` |
|---|---|---|
| No `Authorization` header and no session | `401` | `sign in first` |
| Unknown, revoked or expired token | `401` | `the API token is unknown, revoked or expired` |
| Address outside `networks` | `403` | `this API token is not accepted from your address` |
| Account route | `403` | `API tokens cannot use account routes; sign in to the panel instead` |
| Missing permission | `403` | ``this token lacks write access to `domains` `` |
| Domain outside `domains` | `403` | `this token does not cover other.example` |
| Route not tied to one domain, from a domain-limited token | `403` | `this token is limited to some domains, and this route is not tied to one` |
| Route that does not exist | `404` | `unknown route` |

## Audit trail

Every change made with a token is recorded in the activity log ([activity.md](general/activity.md))
with the source address and the token's name appended to the summary, for example
`Created domain shop.example (API token deploy script)`.

## Stored form

Tokens live in `config.json` under `panel.api_tokens`:

```json
{
  "id": "3f9a1c0b7d2e",
  "name": "discord bot",
  "digest": "9c1d…",
  "permissions": { "stats": "read", "under_attack": "write" },
  "networks": ["203.0.113.40"],
  "created": 1763251200,
  "expires": 1794787200
}
```

Tokens saved by releases before per-area permissions carry `"scope": "read"` or `"scope": "write"`
instead of `permissions`. They load as read or write access to every area and are written back in
the new form on the next save. `ditchddos check-config` refuses malformed domains or networks.
