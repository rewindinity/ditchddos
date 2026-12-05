# Upgrade notes

Every release upgrades in place from any earlier release of the same major version. Downgrades are not
supported once a newer binary has written new keys, so take a restore point (Backup → Restore points in
the panel) before updating.

## Upgrade notes

- To v0.0.4: eight panel API request bodies now refuse fields they do not know with `400 Bad Request`
  ("unknown field"), like the rest of the API already did: `POST /api/password`,
  `PUT /api/domains/{name}/certificate`, `PUT /api/settings/telemetry`, `PUT /api/settings/xdp`,
  `PUT /api/ipsets/{category}/{file}/xdp`, `POST /api/countries/update`, `POST /api/asns/update` and
  `POST /api/asns`. The panel itself is unaffected. Check scripts that use API tokens: a misspelt field
  used to be ignored, so `"end_token": true` on a password change left every API token valid.
