# Panel users

Besides its one administrator, the panel can hold up to 50 other users. Each one signs in on the
normal sign-in page with their own name and password and gets the same kind of grant as an
[API token](authentication.md): a set of [permission areas](permissions.md), optionally limited to
some domains and to some client networks. The panel shows a user only the pages their areas reach.

A user cannot:

- manage the administrator's account, its two-factor sign-in, passkeys or sessions;
- create, see or change API tokens or other users;
- use two-factor sign-in or passkeys of their own (they sign in with the password alone);
- save the panel's appearance (their theme and language stay in their browser).

A user limited to some domains reaches only routes tied to one of those domains and is refused
every route that spans all domains, the same as a limited token ([authentication.md](authentication.md#domains)).
Their changes appear in the activity log as `(user NAME)`.

All routes below need the administrator's session (API tokens are refused). Users are stored in
`panel.users` in `config.json` with a password hash, never the password; exports hide the hash, and a
restore keeps the hash of a user with the same id or leaves the user out.

## List users

### `GET /api/account/users`

```json
[
  {
    "id": "a366eeb92bce",
    "username": "alice",
    "permissions": { "stats": "read", "domains": "write" },
    "domains": ["shop.example"],
    "networks": [],
    "disabled": false,
    "created": 1796748740
  }
]
```

## Add a user

### `POST /api/account/users`

| Field | Type | Required | Meaning |
|---|---|---|---|
| `username` | string | yes | 1 to 64 letters, digits or `. _ - @`; unique without regard to case, also against the administrator's name |
| `password` | string | yes | At least 12 characters |
| `permissions` | object | yes | Area → `"read"` or `"write"`, as for tokens |
| `domains` | array | no | Domains the user is limited to; empty means every domain |
| `networks` | array | no | Addresses or subnets the user may sign in and work from; empty means any |
| `admin_password` | string | yes | The administrator's current password |

The answer is the new user as in the list. A taken name answers `409`, a bad name or a short password
`422`.

## Change a user

### `PUT /api/account/users/{id}`

The same fields as above plus `disabled` (boolean). `password` is optional: send it, together with
`admin_password`, only to set a new one. A new password, a new name or `disabled: true` ends the
user's sessions; a disabled user cannot sign in.

## Remove a user

### `DELETE /api/account/users/{id}`

Ends the user's sessions and removes them.

## A user's own account

Signed in as a user, `GET /api/account` answers their name, `"user": true`, their permissions,
domains and networks. `POST /api/password` with `{ "current": "…", "new": "…" }` changes their own
password and signs them out everywhere; `GET /api/session` returns `user` with their permissions and
domains, which the panel uses to draw its menu.

A user holds at most 8 sessions; the next sign-in ends their oldest. More than 10 sign-ins, or 5 wrong
`current` passwords, within a minute answer `429`.

## Console recovery

`ditchddos admin` password resets disable every panel user, as they revoke every API token. Turn the
users back on under Account once the panel is in safe hands again.
