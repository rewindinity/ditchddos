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
- To v0.0.4: the cache key keeps the order of a query parameter that appears more than once
  (`?a=2&a=1` no longer shares an entry with `?a=1&a=2`, since an origin may read either the first
  or the last). Cached copies of such URLs are fetched again once; nothing needs doing.
- To v0.0.4: an API protection `limit.max_subjects` now counts only the callers of its own domain.
  Before, every domain's callers counted against it, so a flood on one domain could put new callers
  of another into its shared window. Across all domains the table still stops at about a million
  callers.
- To v0.0.4: includes the v0.0.3 fix for nodes with more IPv6 prefixes in XDP than one batch read
  returns (the walk restarted for ever: memory and CPU climbed until the node was restarted).
