# Upgrade notes

Every release upgrades in place from any earlier release of the same major version. Downgrades are not
supported once a newer binary has written new keys, so take a restore point (Backup → Restore points in
the panel) before updating.

## Upgrade notes

- To v0.0.4: a domain's WAF takes `decoys` (`bait_files`, `ai_labyrinth`), both off by default, which
  answer probes for `.env`, `.git` and similar files with fake credentials and AI crawlers with
  generated pages. A worker on an older release ignores the key with a warning and keeps refusing
  those requests as before.
- To v0.0.4: a domain's `tls` takes `{ "mode": "none" }`, a domain without a certificate that answers
  over plain HTTP, and the panel adds domains that way ("None (HTTP only)") or with a certificate
  uploaded in the same step (`certificate` next to `domain` in `POST /api/domains`). Before, a
  domain without Let's Encrypt could not be added from the panel at all. Expression rules take two
  new fields, `referer` and `referer_host`. A worker on an older release refuses a domain that uses
  any of these, so update the workers before you use them; existing configs are unaffected.
- To v0.0.4: the built-in User-Agent sets also draw on well-known-bots, nginx-ultimate-bad-bot-blocker
  and isbot, and patterns that would put a search engine, SEO or AI crawler or uptime monitor into
  `malicious`, `tool` or `other_bot` are left out (AhrefsBot, for one, was also in `other_bot`
  before). Agents that a domain's bot actions block or challenge may change: check Analytics for
  `bot:scanner` and `agents:other_bot` after the update. New feed presets `x4b_vpn_v4`,
  `x4b_vpn_v6` and `x4b_datacenter_v4` and the bundled `bad_asn` AS list are only used once added.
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
- To v0.0.4: L7 limits glibc to one memory arena per CPU core it may use, so memory a flood left
  behind goes back to the system; a node a minute after the stress run's floods holds about a
  quarter less. Nothing needs doing. To choose another limit, set `MALLOC_ARENA_MAX` (or the
  `glibc.malloc.arena_max` tunable) in a drop-in for `ditchddos.service`; L7 then leaves it alone.
- To v0.0.4: a static file of up to 64 KiB is gzip-compressed once while it stays in memory instead
  of for every response, at gzip level 6 instead of 4, so responses are a little smaller. Headers
  (`Content-Encoding`, `Vary`, the weak `ETag`) are as before.
