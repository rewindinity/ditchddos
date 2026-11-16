# Threats

Every address that gets banned is recorded as a threat, with how often and why. From the list you
can promote offenders to a permanent block list, forget them, and report them to AbuseIPDB or
SniffCat.

| Route | Permission |
|---|---|
| `GET /api/threats` | `threats: read` |
| `POST /api/threats/promote` | `threats: write` |
| `POST /api/threats/forget` | `threats: write` |
| `PUT /api/settings/threats` | `threats: write` |

The current reporting settings are part of `GET /api/settings` ([settings.md](settings.md)).

## `GET /api/threats`

Most violations first.

| Query | Default | Meaning |
|---|---|---|
| `limit` | `1000` | 1 to 200000 |

```json
{
  "records": [
    {
      "ip": "198.51.100.7",
      "violations": 41,
      "first_seen": 1763200000,
      "last_seen": 1763294811,
      "reasons": { "ratelimit": 30, "lfi": 11 },
      "reports": { "abuseipdb": { "…": "when it was last reported" } },
      "promoted": true
    }
  ],
  "total": 913,
  "promoted": 12,
  "violations": 18220,
  "blocklist": "local-blocklist"
}
```

`reasons` counts violations by the rule or preset that banned the address. `total`, `promoted` and
`violations` cover every record, not only those listed.

## Selections

`promote` and `forget` take the same body:

| Field | Type | Meaning |
|---|---|---|
| `ips` | string[] | These addresses |
| `min_violations` | integer | Every address with at least this many violations, when `ips` is empty |
| `all` | boolean | Every record (`forget` only, with neither of the above) |
| `xdp` | boolean | `promote` only: also add the block list to XDP |

## `POST /api/threats/promote`

Adds the selected addresses to the malicious IP set `local-blocklist`, which every node loads and
which survives restarts. A domain blocks it through `waf.malicious_ipset_action` or
`waf.malicious_rules`; with `xdp: true` XDP drops it too.

```json
{ "min_violations": 20, "xdp": true }
```

```json
{ "added": 9, "already_listed": 3, "set": "local-blocklist" }
```

Errors: `422` no recorded address matches, or an entry in `ips` is not an address.

## `POST /api/threats/forget`

Removes records. The block list is left as it is; remove an address from it by editing the set
([datasets.md](datasets.md#ip-sets)).

```json
{ "ips": ["198.51.100.7"] }
```

Reply: `{ "removed": 1, "at": 1763294811 }`.

## `PUT /api/settings/threats`

| Field | Type | Meaning |
|---|---|---|
| `report_enabled` | boolean | Report addresses to the services whose keys are set |
| `report_threshold` | integer | Violations before an address is reported |
| `report_cooldown_secs` | integer | Least time between two reports of one address |
| `abuseipdb_api_key` | string | Optional. Left out keeps the stored key; `""` removes it |
| `sniffcat_api_key` | string | Optional. As above |

Reply: the reporting settings, as `threats` in `GET /api/settings`. Errors: `422` reporting on
without any key, a cooldown under the minimum, or a key that is not printable ASCII.
