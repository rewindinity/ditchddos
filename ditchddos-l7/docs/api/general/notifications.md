# Notifications

The panel sends alerts to Discord webhooks, Slack, Matrix rooms, ntfy topics, email and generic
JSON webhooks. The channels stay on the panel
node, so a cluster push never carries a webhook URL, token or SMTP password. `attack_detection` is
shared with every node, since each WAF node detects attacks for itself.

| Route | Permission |
|---|---|
| `GET /api/notifications` | `notifications: read` |
| `PUT /api/notifications` | `notifications: write` |
| `POST /api/notifications/test` | `notifications: write` |

## Events

| Event | When |
|---|---|
| `attack_l7` | An L7 attack on a domain starts, changes and ends |
| `attack_l3` | An L3 attack on a node starts, changes and ends |
| `under_attack_on`, `under_attack_off` | Under Attack mode turns on or off |
| `cert_renewal_failed` | An ACME renewal failed |
| `cert_expiring` | A certificate is close to expiry |
| `node_down` | A worker stopped answering |
| `cluster_sync` | A push waits for review on a node, a node runs another release, or its cluster certificate ends soon and cannot be renewed |
| `xdp_not_enforced` | A node's XDP program runs on no interface |
| `telemetry_down` | The statistics database is unreachable |
| `feed_update_failed` | A feed or RIPEstat job failed |
| `feed_held` | A guard held a feed result back |
| `blocked_share` | More requests than `blocked_share.percent` were blocked, and once when it is over. Sent only with `blocked_share.mode` `notify` |
| `link_saturated` | The network link is filling up or full, and once when it has room again |
| `upstream_mitigation` | A request to the provider was suggested, started, ended or failed |
| `escalation` | An attack still gets through on the last steps of `defense.escalation` |
| `ha_changed` | An address of `ha.vrrp` moved to another node, or none or several nodes hold it |

## `GET /api/notifications`

```json
{
  "webhooks": [
    { "name": "ops", "events": ["attack_l7", "under_attack_on"], "domains": [], "mentions": ["<@&112233>"], "url_set": true, "language": null }
  ],
  "ntfy": [
    { "name": "phone", "server_url": "https://ntfy.sh", "topic": "ditch-alerts", "auth": "token", "username": null,
      "token_set": true, "password_set": false, "priority": "high", "tags": ["warning"], "events": ["attack_l3"], "domains": [], "language": "de" }
  ],
  "email": [
    { "name": "noc", "smtp_host": "smtp.example.com", "smtp_port": 587, "tls": "starttls", "username": "alerts", "password_set": true,
      "from": "ditchddos@example.com", "to": ["noc@example.com"], "events": ["node_down"], "domains": [], "language": null }
  ],
  "attack_detection": { "mode": "baseline", "min_rps": 200, "…": "see below" },
  "blocked_share": { "mode": "panel", "percent": 50, "hours": 24 },
  "language": "en",
  "incidents": [ { "…": "open incidents across the cluster" } ]
}
```

`domains` limits a channel's domain events to those domains; empty means every domain. `language` is
the channel's alert language, `null` for the global `language`.

## `PUT /api/notifications`

Replaces the channel lists and, optionally, the detection settings and alert language.

| Field | Type | Meaning |
|---|---|---|
| `webhooks` | array | Required; the Discord webhooks |
| `ntfy` | array | Optional; left out keeps the stored list |
| `email` | array | Optional; left out keeps the stored list |
| `slack` | array | Optional; left out keeps the stored list |
| `matrix` | array | Optional; left out keeps the stored list |
| `generic_webhooks` | array | Optional; left out keeps the stored list |
| `attack_detection` | object | Optional |
| `blocked_share` | object | Optional; left out keeps the stored one |
| `language` | string | Optional; default alert language |

Secrets are never read back, so each channel keeps its stored secret when the field is left out or
empty. To rename a channel and keep its secret, send the old name as `previous_name`. A stored
secret is kept only while its destination is unchanged: a new ntfy `server_url` or Basic `username`,
or a new SMTP host, port, `tls` or `username`, needs the secret again and is refused with 422
without it.

### Discord webhook

| Field | Meaning |
|---|---|
| `name` | Unique among webhooks |
| `webhook_url` | `https://discord.com/api/webhooks/…`; left out keeps the stored one |
| `previous_name` | The name it had, when renaming |
| `events` | Event names |
| `domains` | Optional |
| `mentions` | Optional; `<@&ROLE_ID>` or `<@USER_ID>`, pinged on attack alerts |
| `language` | Optional |

### ntfy

| Field | Meaning |
|---|---|
| `name`, `previous_name`, `events`, `domains`, `language` | As for Discord |
| `server_url` | Such as `https://ntfy.sh`. Loopback, private, CGNAT, link-local and ULA addresses are refused after DNS resolution and on every redirect, unless the node's own `config.json` sets `"allow_private_outbound": true`; the API cannot change it. |
| `topic` | |
| `auth` | `none`, `token` (with `access_token`) or `basic` (with `username`, `password`) |
| `priority` | `min`, `low`, `default`, `high`, `urgent` |
| `tags` | ntfy tags or emoji short codes |

### Email

| Field | Meaning |
|---|---|
| `name`, `previous_name`, `events`, `domains`, `language` | As for Discord |
| `smtp_host`, `smtp_port` | A relay on this host or the LAN needs `allow_private_outbound` too, as for ntfy |
| `tls` | `tls`, `starttls` or `none` |
| `username`, `password` | `username` empty or left out signs in with nothing |
| `from` | Sender address |
| `to` | Recipients |

### Slack

| Field | Meaning |
|---|---|
| `name`, `previous_name`, `events`, `domains`, `language` | As for Discord |
| `webhook_url` | `https://hooks.slack.com/services/…`, write-only (`url_set` in the reply) |
| `mentions` | `<@U…>`, `<!subteam^S…>`, `<!here>` or `<!channel>`, pinged with attacks and alerts |

Messages use Block Kit: a header, the text, the fields and the mentions.

### Matrix

| Field | Meaning |
|---|---|
| `name`, `previous_name`, `events`, `domains`, `language` | As for Discord |
| `homeserver_url` | Such as `https://matrix.org`; private addresses as for ntfy |
| `access_token` | Of an account that joined the room; write-only (`token_set`), kept only for the same homeserver |
| `room_id` | `!opaque:server` |
| `mentions` | User ids such as `@admin:example.org`, sent in `m.mentions` |

Each message is a `m.room.message` with a plain `body` and an HTML `formatted_body`. Its
transaction id is fixed when the message is queued, so a retry never posts it twice.

### Generic webhook

| Field | Meaning |
|---|---|
| `name`, `previous_name`, `events`, `domains`, `language` | As for Discord |
| `url` | Any `http://` or `https://` address without credentials; write-only (`url_set`) |
| `method` | `POST` (default) or `PUT` |
| `headers` | Extra headers, such as `Authorization`; values are write-only (`header_names` in the reply), and an empty value keeps the stored one |
| `secret` | Signs each request; `clear_secret: true` removes it |

The body is JSON:

```json
{
  "version": 1,
  "event": "attack_l7",
  "domain": "shop.example",
  "node": "edge-pl",
  "severity": "alert",
  "title": "Attack on shop.example",
  "text": "Started 2025-11-11 11:00 UTC.\nRequests/s: 1 200",
  "fields": [ { "name": "Requests/s", "value": "1 200" } ],
  "sent_at": 1762858800
}
```

`event` and `domain` are `null` for a test message; `severity` is `alert`, `warning`, `resolved` or
`info`. With a `secret`, every request carries `X-Ditch-Timestamp` (Unix seconds) and
`X-Ditch-Signature: sha256=<hex>`, the HMAC-SHA256 under the secret of the timestamp, a dot and the
raw body. A receiver recomputes it and rejects a timestamp older than a few minutes against replay:

```python
expected = "sha256=" + hmac.new(secret, f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
```

Reply: the body of `GET /api/notifications`. Errors: `422` a channel without its URL or secret, a
duplicate name, or an unknown event.

## Attack detection

| Field | Default | Meaning |
|---|---|---|
| `mode` | `baseline` | `baseline`: a moving average of normal traffic times `baseline_multiplier`, never below `min_rps`; `fixed`: `min_rps` and `xdp_min_pps` alone |
| `min_rps` | `200` | Requests per second to one domain |
| `baseline_multiplier` | `4.0` | |
| `blocked_ratio` | `0.5` | Share of dropped or challenged requests that makes `min_rps` an attack even below the baseline |
| `xdp_min_pps` | `50000` | Packets per second XDP passed or dropped on a node, for L3 incidents |
| `start_after_secs` | `10` | How long the threshold must hold before an incident opens |
| `end_after_secs` | `300` | Quiet time before it closes |
| `update_every_secs` | `60` | How often an open incident's alert is updated |
| `overrides` | `{}` | Per domain: `mode`, `min_rps`, `baseline_multiplier`, `blocked_ratio` |

## Many blocked requests

| Field | Default | Meaning |
|---|---|---|
| `mode` | `panel` | `off`, `panel` (a notice on the overview) or `notify` (also the event `blocked_share` to channels) |
| `percent` | `50` | Share of blocked requests above which the notice shows, 1 to 99 |
| `hours` | `24` | Window it is measured over: `1`, `6` or `24` |

Counted over every domain, without challenges, from the statistics database.

## `POST /api/notifications/test`

Sends a test message. With no body, to every channel.

| Field | Meaning |
|---|---|
| `channel` | Optional: `discord`, `ntfy`, `email`, `slack`, `matrix` or `webhook` |
| `name` | Optional: one channel by name |

```json
[ { "channel": "discord", "name": "ops", "error": null } ]
```

Errors: `404` no channel with that name; `422` no channel is configured.
