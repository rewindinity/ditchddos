# Certificates and TLS

Overviews of every certificate the cluster holds. To upload, renew or set the policy of one domain's
certificate, see [domain/certificate.md](../domain/certificate.md).

| Route | Permission |
|---|---|
| `GET /api/tls` | `certificates: read` |
| `GET /api/certificates` | `certificates: read` |

Domain-limited tokens use `GET /api/domains/{name}/certificate` instead.

## Renewal status

ACME renewal state, used by several routes:

| Field | Meaning |
|---|---|
| `domain` | |
| `auto_renew`, `renew_before_days` | The policy in force for the domain |
| `expires_at` | Unix seconds, `null` without a certificate |
| `last_attempt`, `last_error` | The last order, and why it failed |
| `next_attempt` | When the next order is due; `null` while auto-renew is off and a certificate is held |
| `consecutive_failures` | Failed orders in a row; retries back off |
| `suggested_window` | The renewal window the CA suggested through ARI, which replaces `renew_before_days` |

## `GET /api/tls`

Every domain's certificate on this node, the panel's own, and what each worker holds.

```json
{
  "acme": { "auto_renew": true, "renew_before_days": 7 },
  "domains": [
    {
      "domain": "shop.example",
      "source": "acme",
      "auto_renew": null,
      "renew_before_days": null,
      "sync_to_workers": false,
      "syncable": false,
      "held": { "subject": "shop.example", "issuer": "R11", "not_before": 1760000000, "expires_at": 1767776000, "self_signed": false },
      "renewal": { "domain": "shop.example", "auto_renew": true, "renew_before_days": 7, "expires_at": 1767776000, "…": "…" }
    }
  ],
  "panel": { "mode": "acme", "domain": "panel.example.com", "held": { "…": "…" }, "renewal": { "…": "…" } },
  "workers": [ { "node": "https://10.0.0.12:9443", "certificates": [ { "…": "renewal status" } ], "error": null } ],
  "local_node": "edge-1"
}
```

- `source` is `acme` or `custom`. `auto_renew` and `renew_before_days` are the domain's own
  settings; `null` follows `acme`.
- `syncable` is `true` for a custom certificate whose files sit directly in `certs/custom/`, which
  is what `sync_to_workers` needs.
- `held` is the certificate this node serves, `null` if none.
- `panel.mode` is `plaintext`, `self_signed`, `acme` or `custom`.

## `GET /api/certificates`

The ACME renewal status on each node: this node first, where certificates are ordered, then every
worker.

```json
[
  { "node": "edge-1", "certificates": [ { "domain": "shop.example", "expires_at": 1767776000, "…": "…" } ], "error": null },
  { "node": "https://10.0.0.12:9443", "certificates": null, "error": "connection refused" }
]
```
