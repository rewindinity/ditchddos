# Challenges of a domain

A `challenge` action, or Under Attack mode, serves a challenge page. A client that solves it gets a
clearance cookie for the domain and is not challenged again until the cookie expires. The
`challenge` section of the domain object sets how.

| Action | Route | Permission |
|---|---|---|
| Read | `GET /api/domains/{name}` → `.domain.challenge` | `domains: read` |
| Change | `PUT /api/domains/{name}` with the whole domain object ([domains.md](domains.md#changing-one-setting)) | `domains: write` |

## Types

| Type | What the visitor does |
|---|---|
| `js_pow` | Nothing: the browser solves a proof of work in JavaScript |
| `total_basic` | Confirms with one click; the form fills only once the page script has seen a visitor |
| `math` | Solves a small sum |
| `color` | Clicks the button of the colour named |
| `balloons` | Clicks moving balloons within 15 seconds |
| `turnstile` | Cloudflare Turnstile; needs `turnstile_site_key` and `turnstile_secret_key` |

## Fields

| Field | Default | Meaning |
|---|---|---|
| `active_type` | `js_pow` | Served by every `challenge` action that names no type |
| `tiers` | see below | Levels from easiest to hardest |
| `pow_first_tier` | `false` | Ask for a proof of work before a Captcha page; ignored for `js_pow` |
| `pow_difficulty_zeros` | `4` | Leading zero hex digits the proof of work needs; Under Attack adds `pow_extra_zeros` |
| `min_solve_time_ms` | `400` | An answer faster than this is refused |
| `clearance_cookie_ttl_secs` | `1800` | Lifetime of a clearance |
| `clearance_strict_transport` | `false` | Refuse a clearance on a transport it was not earned on (HTTP/1.1–2 versus HTTP/3) |
| `turnstile_site_key` | `null` | |
| `turnstile_secret_key` | `null` | Write only: always `null` when read; `turnstile_secret_set` in the domain view says whether one is stored |
| `page_language` | global | Language of this domain's challenge and error pages: `auto` or a language code; left out follows the global setting ([settings.md](../general/settings.md#put-apisettingspages)) |

### Tiers

A clearance earned on one level satisfies a demand for that level or any lower one. Types on the same
level clear each other.

```json
"tiers": [["js_pow"], ["total_basic"], ["math", "color"], ["balloons", "turnstile"]]
```

Every type must appear exactly once, and no level may be empty.

## Example

```json
{
  "challenge": {
    "active_type": "turnstile",
    "pow_first_tier": true,
    "clearance_cookie_ttl_secs": 3600,
    "turnstile_site_key": "0x4AAAAAAA…",
    "turnstile_secret_key": "0x4AAAAAAA…"
  }
}
```

In a later `PUT`, leave `turnstile_secret_key` out (or `null`) to keep the stored secret, or send
`""` to remove it.

Errors on `PUT`: `400` a type missing from `tiers` or listed twice; `422` Turnstile demanded by
`active_type`, a rule or Under Attack without both keys.
