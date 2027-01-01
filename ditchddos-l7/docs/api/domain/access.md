# Access gate

The `access` object of a [domain](domains.md) decides who reaches it at all. It is read and written
with the domain; there is no route of its own.

```json
"access": {
  "mode": "oidc",
  "public_paths": ["/webhooks/github"],
  "user_header": "X-Access-User",
  "oidc": { "issuer": "https://id.example.com", "client_id": "shop", "client_secret": "…",
            "allowed_emails": ["@example.com"], "allowed_groups": ["ops"] }
}
```

| Field | Default | Meaning |
|---|---|---|
| `mode` | `off` | `off`, `oidc` or `client_certificate` |
| `public_paths` | `[]` | Path prefixes anyone may reach, ending at a `/`. Only a plain path matches: an encoded one needs a sign-in |
| `user_header` | `X-Access-User` | Names the visitor to the backend; the client's own is removed. `check-config` warns about a name the proxy sets or removes itself, such as `X-Forwarded-For` |
| `oidc.issuer` | — | `https://`; its settings are read from `/.well-known/openid-configuration` |
| `oidc.client_id`, `oidc.client_secret` | — | Without a secret, only PKCE is used |
| `oidc.scopes` | `openid email profile` | Has to hold `openid` |
| `oidc.allowed_emails` | `[]` | Addresses, or `@example.com` for a whole domain |
| `oidc.allowed_groups`, `oidc.groups_claim` | `[]`, `groups` | |
| `oidc.allow_any_account` | `false` | Needed when both lists are empty |
| `oidc.session_secs` | `28800` | 300 to 2592000 |
| `client_certificate.ca_pem` | — | The authorities, in PEM |
| `client_certificate.allowed` | `[]` | Common names, e-mail addresses or SHA-256 fingerprints; empty takes every certificate they signed |

`client_secret` is always `null` in the domain view, and `oidc_secret_set` says whether one is stored.
A `PUT` without it keeps the stored one, unless `issuer` changed: then it has to be sent again, so
that a new issuer never receives the old one's secret (`400`).

The gate answers `/_ditch/access/callback` (register it as the redirect URL), `/_ditch/access/login`
and `/_ditch/access/logout`. The rule IDs in the logs are `access:oidc` and `access:certificate`.
