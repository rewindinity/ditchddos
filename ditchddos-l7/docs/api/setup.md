# First-run setup API

The API behind the setup page a new node shows until it is configured (`ditchddos setup`, see
[../setup.md](../setup.md)). It exists only while setup runs and answers `410 setup is finished`
afterwards. It is documented for completeness; the setup page is its only client.

## Authentication

1. The console and the `setup-token` file in the base directory hold a one-time setup link, valid
   for an hour. Opening it exchanges the token for the `ditch_setup` cookie
   (`POST /api/setup/session`).
2. Every other request needs that cookie, and requests that change something come from the page's
   own origin with the `X-Ditch-Setup` header. Otherwise: `401` or `403 cross-site request refused`.

Bodies are JSON, at most 64 KiB; errors are `{"error": "…"}`.

## Routes

| What it does | Route |
|---|---|
| Exchange the setup token for a session | `POST /api/setup/session` |
| Current answers and what the node detected (interfaces, addresses, mode) | `GET /api/setup/state` |
| Check a panel host name: does it resolve, and to this node's address | `POST /api/setup/check-host` |
| Test a PostgreSQL URL | `POST /api/setup/test-postgres` |
| Send a test message to a Discord webhook | `POST /api/setup/test-discord` |
| Create the admin's authenticator secret | `POST /api/setup/totp` |
| Write the configuration and start the node | `POST /api/setup/apply` |
