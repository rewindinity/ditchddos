# Under Attack mode of a domain

Under Attack mode can be switched for one domain, and each domain can depart from the global Under
Attack settings field by field. The global switch, the settings and the state of every domain are in
[general/under-attack.md](../general/under-attack.md).

| Route | Permission | Domain-limited token |
|---|---|---|
| `POST /api/domains/{name}/under-attack` | `under_attack: write` | own domains |
| `GET /api/domains/{name}` → `.domain.waf.under_attack` | `domains: read` | own domains |
| `PUT /api/domains/{name}` with the whole domain object | `domains: write` | own domains |

`GET /api/under-attack`, which shows whether the mode is on, needs `under_attack: read` and is closed
to domain-limited tokens.

## `POST /api/domains/{name}/under-attack`

| Field | Type | Meaning |
|---|---|---|
| `mode` | string | `on`, `off`, or `auto` (drops the manual setting so that the attack detector decides again) |
| `for_secs` | integer | Optional, 1 to 2592000. How long `on` lasts, or how long `off` keeps `auto` from turning it on. Left out: until changed. Ignored with `auto` |

```sh
# A Discord command such as "/shield on shop.example 1h" comes down to:
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"mode":"on","for_secs":3600}' "$PANEL/api/domains/shop.example/under-attack"
```

The switch reaches every node at the next sync. It takes precedence over the global switch for this
domain. The activity log records it as `Under Attack mode for shop.example: on for 1 h`.

Reply: the body of `GET /api/under-attack`. A caller limited to some domains gets only `now` and
`domains` with this domain's entry, without `active_on`. Errors: `404` no such domain; `422` `for_secs` out of
range.

## Per-domain overrides

`waf.under_attack` holds any of the fields of the global `settings`
([general/under-attack.md](../general/under-attack.md#put-apiunder-attacksettings)). A field that is
set replaces the global value for this domain; a field left out follows it.

```json
{
  "waf": {
    "under_attack": {
      "auto": false,
      "challenge": "turnstile",
      "bypass_paths": [ { "match_type": "prefix", "pattern": "/webhooks/" } ],
      "new_client_policy": "drop"
    }
  }
}
```

The settings in force for each domain are listed in `GET /api/under-attack` (`auto`, `auto_on_l3`,
`cluster_wide`, `challenge`).

## What the mode changes

While the mode is on for a domain:

- Clients without a clearance get the mode's `challenge`, or `403` with `new_client_policy: drop`.
  Clients seen without a violation in the `trusted_window_secs` before the mode turned on, in a
  clean run that began at least `trusted_min_age_secs` before it, and addresses in `bypass_sets`,
  are left alone; `bypass_paths` get `api_paths_action`.
- With `require_fresh`, clearances from before the mode turned on are refused.
- The proof of work needs `pow_extra_zeros` more zero digits.
- Rate limits are multiplied by `rate_limit_factor`.
- A client served `unsolved_challenges` challenges within `unsolved_window_secs` without solving one
  is banned for `unsolved_ban_secs`. Only challenges it could have solved count: HTTPS top-level
  navigations not sent from another site. A client that showed a clearance is not counted for the
  next `unsolved_window_secs`.
- The cache serves stale entries for longer, and with `cache_anonymous_html_secs` caches HTML for
  visitors without cookies.
- With the global `xdp.synproxy: on`, the node's XDP SYN proxy is forced on, and `xdp.limits`
  overrides apply.
