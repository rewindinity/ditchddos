# Error pages of a domain

When DitchDDoS itself answers with an error (a WAF `drop`, a `502` from a dead backend, a `503` from
a full queue), the `error_pages` section of the domain object decides what the body looks like.
Errors from your backend pass through unchanged.

| Route | Permission | Domain-limited token |
|---|---|---|
| `GET /api/domains/{name}` → `.domain.error_pages` | `domains: read` | own domains |
| `PUT /api/domains/{name}` with the whole domain object ([domains.md](domains.md#changing-one-setting)) | `domains: write` | own domains |
| `GET /api/domains/{name}/error-pages/{status}` | `domains: read` | own domains |
| `GET`, `PUT /api/templates/{path}` | `settings: read`, `settings: write` | refused |

## The `error_pages` section

One of three modes:

```json
{ "mode": "default_template", "show_client_ip": false }
{ "mode": "empty_body" }
{ "mode": "custom_html", "templates": { "403": "shop-403.html", "502": "shop-5xx.html", "503": "shop-5xx.html" } }
```

| Mode | Body |
|---|---|
| `default_template` | DitchDDoS's page in the domain's page language; `show_client_ip` prints the visitor's address on it. The default |
| `empty_body` | Nothing, only the status |
| `custom_html` | A template per status code; statuses without one get the default page |

Template paths are relative to `templates/errors/` and must stay inside it: absolute paths, `..`,
dot-files and names without a `.html` or `.htm` suffix are refused with `422`. Upload templates with `PUT /api/templates/{path}`
([settings.md](../general/settings.md#templates)). Placeholders: `{{status}}`, `{{reason}}`,
`{{description}}`, `{{ray_id}}`, `{{client_ip}}`.

## `GET /api/domains/{name}/error-pages/{status}`

Renders the page the domain would send for a `4xx` or `5xx` status, with sample values in the
placeholders. The reply is `text/html; charset=utf-8`, not JSON, with a strict
`Content-Security-Policy` and `X-Frame-Options: SAMEORIGIN` so the panel can frame it.

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$PANEL/api/domains/shop.example/error-pages/502" > preview.html
```

Errors (JSON): `404` no such domain, or a status that is not an error.
