# Certificate of a domain

A domain gets its TLS certificate from Let's Encrypt through ACME (the default), or uses one you
upload. The `tls` section of the domain object says which.

| Route | Permission | Domain-limited token |
|---|---|---|
| `GET /api/domains/{name}/certificate` | `certificates: read` | own domains |
| `PUT /api/domains/{name}/certificate` | `certificates: write` | own domains |
| `POST /api/domains/{name}/certificate/renew` | `certificates: write` | own domains |
| `PUT /api/domains/{name}/tls` | `certificates: write` | own domains |

Overviews across every domain and node are in [general/certificates.md](../general/certificates.md).

## The `tls` section

```json
{ "mode": "acme" }
{ "mode": "acme", "auto_renew": false, "renew_before_days": 20 }
{ "mode": "custom", "cert_path": "shop.example.pem", "key_path": "shop.example.key", "sync_to_workers": true }
{ "mode": "none" }
```

| Field | Meaning |
|---|---|
| `mode` | `acme`, `custom`, or `none`: no certificate yet. The domain answers over plain HTTP, a TLS handshake for it fails, and a client a rule would challenge is refused instead of being sent to HTTPS. Uploading a certificate switches it to `custom` |
| `auto_renew`, `renew_before_days` | `acme` only; left out follows the global `acme` settings ([settings.md](../general/settings.md#put-apisettingsacme)) |
| `cert_path`, `key_path` | `custom` only; PEM files, relative paths resolve against `certs/custom/` |
| `sync_to_workers` | `custom` only; sends both files to workers, over TLS cluster connections only. Needs the files directly in `certs/custom/` |

ACME answers HTTP-01 challenges on `listeners.http_bind`, so port 80 of a node that orders
certificates must be reachable for domains in `acme` mode.

## `GET /api/domains/{name}/certificate`

What this node serves for the domain and the ACME state.

```json
{
  "domain": "shop.example",
  "source": "acme",
  "auto_renew": null,
  "renew_before_days": null,
  "sync_to_workers": false,
  "syncable": false,
  "held": { "subject": "shop.example", "issuer": "R11", "not_before": 1760000000, "expires_at": 1767776000, "self_signed": false },
  "renewal": {
    "domain": "shop.example",
    "auto_renew": true,
    "renew_before_days": 7,
    "expires_at": 1767776000,
    "last_attempt": 1763200000,
    "last_error": null,
    "next_attempt": 1767171200,
    "consecutive_failures": 0,
    "suggested_window": null
  }
}
```

- `auto_renew` and `renew_before_days` are the domain's own settings; `null` follows the global
  ones. `renewal` shows the values in force.
- `held` is `null` while no certificate is loaded; `renewal` is `null` for a `custom` certificate or
  on a node that does not order certificates.

Errors: `404` no such domain.

## `PUT /api/domains/{name}/certificate`

Uploads a certificate and its key, and switches the domain to `custom` mode with them. The files are
written to `certs/custom/` as `<domain>.pem` and `<domain>.key` (`_wildcard_.` for a leading `*.`),
readable by the service only. An upload whose files another domain's `custom` configuration already
uses is refused with `409`.

```json
{
  "certificate_pem": "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n",
  "private_key_pem": "-----BEGIN PRIVATE KEY-----\n…\n-----END PRIVATE KEY-----\n"
}
```

`certificate_pem` may hold the chain after the leaf. A domain that had `sync_to_workers` keeps it.

Reply: the domain view ([domains.md](domains.md#the-domain-view)). Errors: `404` no such domain;
`422` the PEM does not parse, holds no certificate or no private key, or the key does not match the
certificate. The certificate's names are not checked against the domain.

```sh
jq -n --rawfile c fullchain.pem --rawfile k privkey.pem \
  '{certificate_pem: $c, private_key_pem: $k}' \
  | curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      --data-binary @- "$PANEL/api/domains/shop.example/certificate"
```

## `POST /api/domains/{name}/certificate/renew`

Orders a new certificate now, on the node that orders and on every worker that holds the domain.

```json
[
  { "node": "edge-1", "status": { "domain": "shop.example", "expires_at": 1771500000, "…": "renewal status" }, "error": null }
]
```

Let's Encrypt rate limits apply; a failed order shows in `error` and in `last_error`. Errors: `404`
no such domain; `409` an order of this domain asked for here is still running; `422` the domain uses a
custom certificate.

## `PUT /api/domains/{name}/tls`

Changes the renewal policy or worker sync of a domain without sending the whole domain object.

- For an `acme` domain, `auto_renew` and `renew_before_days` are set as sent: a field left out or
  `null` follows the global setting.
- For a `custom` domain, only `sync_to_workers` applies; left out keeps it.

| Field | Mode | Meaning |
|---|---|---|
| `auto_renew` | `acme` | `true` or `false`; `null` or left out follows the global setting |
| `renew_before_days` | `acme` | 1 to 365; `null` or left out follows the global setting |
| `sync_to_workers` | `custom` | |

```json
{ "auto_renew": true, "renew_before_days": 14 }
```

Reply: the body of `GET /api/tls`; a caller limited to some domains gets only `domains` with this
domain's entry. Errors: `422` a renewal setting on a custom certificate,
`sync_to_workers` on an ACME one or on files outside `certs/custom/`, or days out of range.
