# Sign-in and account

The routes of the signed-in person's own account. **They take a browser session only**: no API
token reaches them, so a stolen token cannot sign in, change the password, add a second factor or
mint tokens ([authentication.md](authentication.md#create-a-token)). They are listed here for
completeness and for people building their own panel front end.

A browser session is the `ditch_panel` cookie (HttpOnly, SameSite=Strict). Requests that change
something also send the `X-Ditch-Panel` header (any value) from the panel's own origin; the panel
refuses cross-site requests.

Panel users (other people with their own password, [users.md](users.md)) reach only
`POST /api/logout`, `POST /api/password` and `GET /api/account`; the other routes answer
`403 only the panel's admin may do this`.

| Route | What it does |
|---|---|
| `POST /api/login` | Sign in with password, and a second factor when one is on |
| `POST /api/login/passkey/options` | WebAuthn request options for signing in with a passkey |
| `POST /api/login/passkey` | Sign in with a passkey assertion |
| `GET /api/session` | Who is signed in (also works signed out) |
| `POST /api/logout` | End this session |
| `POST /api/password` | Change the password |
| `GET /api/account` | Username, two-factor state, appearance, passkeys |
| `PUT /api/account/username` | Change the admin's username |
| `PUT /api/account/appearance` | Theme, accent and language of the panel |
| `POST /api/account/totp/setup`, `…/enable`, `…/disable`, `…/recovery-codes` | Two-factor sign-in with an authenticator app |
| `POST /api/account/passkeys/options`, `POST /api/account/passkeys`, `POST /api/account/passkeys/{id}/remove` | Passkeys |
| `GET /api/account/sessions`, `DELETE /api/account/sessions/{id}`, `POST /api/account/sessions/end-all` | Signed-in browsers |
| `GET`, `POST /api/account/tokens`, `PUT`, `DELETE /api/account/tokens/{id}` | API tokens: [authentication.md](authentication.md) |

## `POST /api/login`

```json
{ "username": "admin", "password": "…", "code": "123456" }
```

`code` is a 6-digit authenticator code or a recovery code; instead of it, `passkey` may carry a
WebAuthn assertion (as `POST /api/login/passkey`). On success: `200` with the `ditch_panel` cookie.
A wrong password: `401 {"error": "wrong username or password"}`. When a second factor is on and
none was sent, `401` with:

```json
{ "error": "…", "totp_required": true, "totp": true, "passkey": false }
```

`totp` and `passkey` say which second factors exist, so a front end can offer the right ones.
Repeated failures from one address: `429` for a minute.

## `POST /api/login/passkey/options` and `POST /api/login/passkey`

The first returns `PublicKeyCredentialRequestOptions` for `navigator.credentials.get()`; the second
takes the resulting assertion and signs in like `POST /api/login`. Passkeys are bound to the host
name the panel is opened with.

## `GET /api/session`

```json
{ "signed_in": true, "node_id": "edge-1", "mode": "all", "username": "admin", "user": null }
```

`user` is present for a panel user: `{"permissions": {…}, "domains": […]}`, so the panel shows only
what they may use.

## `POST /api/logout`

Ends the session and clears the cookie. Answer: `{}`.

## `POST /api/password`

```json
{ "current": "…", "new": "at least 12 characters", "end_passkeys": false, "end_tokens": false }
```

Every session ends, this one included, so sign in again. `end_passkeys` also removes every passkey (someone who knew the old
password may have registered one), `end_tokens` revokes every API token. Errors: `403` wrong
current password, `422` a new password under 12 characters.

## `GET /api/account`

```json
{
  "username": "admin",
  "totp_enabled": true,
  "recovery_codes_left": 8,
  "appearance": { "theme": "dark", "accent": "blue", "language": "en" },
  "passkeys": [ { "id": "…", "name": "laptop", "rp_id": "panel.example.com", "user_verified": true,
                  "created": 1767225600, "last_used": 1767229200 } ]
}
```

## `PUT /api/account/username`

`{"username": "new-name", "password": "…"}`. The password confirms the change.

## `PUT /api/account/appearance`

`{"theme": "…", "accent": "…", "language": "pl"}`; leave `language` out to let each browser use its
own.

## Two-factor sign-in (TOTP)

| Route | Body | Answer |
|---|---|---|
| `POST /api/account/totp/setup` | `{"password": "…"}` | `{"secret", "uri", "qr_size", "qr_path"}`: a pending secret to scan |
| `POST /api/account/totp/enable` | `{"code": "123456"}` from the pending secret | `{"issuer", "recovery_codes": […]}`, shown once |
| `POST /api/account/totp/recovery-codes` | `{"password", "code"}` | New `recovery_codes`; the old ones stop working |
| `POST /api/account/totp/disable` | `{"password", "code"}` | `{}`; recovery codes are removed too |

`403 the code is wrong` for a wrong code. A recovery code works once.

## Passkeys

| Route | Body | Answer |
|---|---|---|
| `POST /api/account/passkeys/options` | `{"password": "…"}` | `PublicKeyCredentialCreationOptions` for `navigator.credentials.create()` |
| `POST /api/account/passkeys` | `{"name", "client_data", "attestation_object"}` from the browser's attestation (base64url) | The stored passkey |
| `POST /api/account/passkeys/{id}/remove` | `{"password": "…"}` | `{}` |

## Sessions

`GET /api/account/sessions` lists signed-in browsers:

```json
{ "sessions": [ { "id": "…", "created_at": 1767225600, "last_seen": 1767229200, "expires_in_secs": 39600,
                  "address": "203.0.113.7", "user_agent": "Mozilla/5.0 …", "current": true } ] }
```

`DELETE /api/account/sessions/{id}` ends one (`404` if unknown); `POST /api/account/sessions/end-all`
ends every session, the current one included. Answers: `{}`.
