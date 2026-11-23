# Under Attack mode

While Under Attack mode is on for a domain, every client without a valid clearance gets a challenge
(or is dropped, by `new_client_policy`), rate limits tighten, and caching widens. The attack detector
can turn it on by itself (`auto`), or you can switch it from the panel or the API, which is the usual
job of a chat bot.

This page covers the global switch and the settings. Switching one domain and its per-domain
overrides are in [domain/under-attack.md](../domain/under-attack.md).

| Route | Permission |
|---|---|
| `GET /api/under-attack` | `under_attack: read` |
| `POST /api/under-attack` | `under_attack: write` |
| `PUT /api/under-attack/settings` | `under_attack: write` |

## `GET /api/under-attack`

```json
{
  "now": 1763294811,
  "domains": [
    {
      "domain": "shop.example",
      "active": { "source": "manual", "since": 1763294000, "until": 1763297600, "incident": null, "all_domains": false },
      "auto_suppressed": null,
      "active_on": ["edge-2"],
      "auto": true,
      "auto_on_l3": false,
      "cluster_wide": false,
      "challenge": "js_pow"
    }
  ],
  "global": { "domain": "*", "mode": "on", "source": "manual", "since": 1763294000, "until": null, "by": "panel" },
  "settings": { "auto": true, "…": "see below" },
  "xdp": { "synproxy": "on", "limits": null },
  "history": [ { "…": "recent switches, newest first" } ]
}
```

- `domains[].active` is `null` while the mode is off for the domain on this node. `source` is
  `manual` or `auto`; `until` is `null` for until changed; `incident` names the incident that turned
  it on; `all_domains` is `true` when the global switch did.
- `auto_suppressed` is `{ "until": … }` while a manual `off` holds `auto` back, otherwise `null`.
- `active_on` lists the other nodes where the mode is on.
- `auto`, `auto_on_l3`, `cluster_wide` and `challenge` are the settings in force for the domain,
  after its overrides.
- `global` is the switch for every domain at once, or `null` when there is none.

## `POST /api/under-attack`

Switches the mode for **every** domain.

| Field | Type | Meaning |
|---|---|---|
| `mode` | string | `on`, `off`, or `auto` (drops the manual setting so that the detector decides again) |
| `for_secs` | integer | Optional, 1 to 2592000 (30 days). How long `on` lasts, or how long `off` holds `auto` back. Left out: until changed. Ignored with `auto` |

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"mode":"on","for_secs":3600}' "$PANEL/api/under-attack"
```

Reply: the body of `GET /api/under-attack`. Errors: `422` `for_secs` out of range.

A domain switch overrides the global one for that domain.

## `PUT /api/under-attack/settings`

```json
{
  "settings": {
    "auto": true,
    "auto_on_l3": false,
    "cluster_wide": false,
    "min_active_secs": 900,
    "auto_off_after_secs": 600,
    "challenge": "js_pow",
    "pow_extra_zeros": 1,
    "require_fresh": false,
    "clearance_ttl_secs": 0,
    "rate_limit_factor": 0.5,
    "cache_anonymous_html_secs": 0,
    "bypass_paths": [ { "match_type": "prefix", "pattern": "/api/" } ],
    "bypass_sets": ["office"],
    "api_paths_action": "pass",
    "trusted_window_secs": 300,
    "trusted_min_age_secs": 600,
    "new_client_policy": "challenge",
    "unsolved_challenges": 40,
    "unsolved_window_secs": 60,
    "unsolved_ban_secs": 600
  },
  "xdp": { "synproxy": "on", "limits": { "syn_pps": 50, "pps": 20000 } }
}
```

| `settings` field | Default | Meaning |
|---|---|---|
| `auto` | `true` | Turn on when the detector opens an L7 incident for the domain |
| `auto_on_l3` | `false` | Also when it opens an L3 incident on the node |
| `cluster_wide` | `false` | Turn on for every node when any node reports the incident |
| `min_active_secs` | `900` | An automatic activation lasts at least this long |
| `auto_off_after_secs` | `600` | Quiet time before an automatic activation ends |
| `challenge` | `js_pow` | The challenge served while on ([challenge.md](../domain/challenge.md)) |
| `pow_extra_zeros` | `1` | Added to the domain's proof-of-work difficulty, 0 to 4 |
| `require_fresh` | `false` | Refuse clearances issued before the mode turned on |
| `clearance_ttl_secs` | `0` | Lifetime of clearances issued while on; `0` keeps the domain's |
| `rate_limit_factor` | `0.5` | Multiplies the domain's rate limits |
| `cache_anonymous_html_secs` | `0` | Cache HTML for requests without cookies this long; `0` off |
| `bypass_paths` | `[]` | `{ "match_type": "exact" \| "prefix" \| "regex", "pattern": … }`; never challenged, since a `fetch` call cannot solve a challenge page |
| `api_paths_action` | `pass` | What `bypass_paths` get: `pass` (rate limits only) or `drop` |
| `bypass_sets` | `[]` | IP, ASN or country sets that are never challenged |
| `trusted_window_secs` | `300` | Clients seen without a violation this long before the mode turned on are not challenged; `0` off |
| `trusted_min_age_secs` | `600` | Such a client must also have been seen clean, with no gap longer than `trusted_window_secs`, since at least this long before the mode turned on. An automatic activation follows the attack it reacts to, so clients first seen shortly before it are challenged |
| `new_client_policy` | `challenge` | `challenge` or `drop` for clients without a clearance |
| `unsolved_challenges` | `40` | Ban a client served this many challenges in the window without solving one; `0` off |
| `unsolved_window_secs` | `60` | |
| `unsolved_ban_secs` | `600` | |

| `xdp` field | Default | Meaning |
|---|---|---|
| `synproxy` | `on` | `on` forces the XDP SYN proxy on while any domain on the node is under attack; `off` leaves it to `xdp.synproxy` |
| `limits` | `null` | XDP limit overrides applied while under attack, field by field as in [xdp.md](xdp.md#put-apixdplimits) |

Every field of `settings` is optional and falls back to its default. Reply: the body of
`GET /api/under-attack`. Errors: `400` an unknown field; `422` a value out of range.
