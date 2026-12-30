# Upgrade notes

Every release upgrades in place from any earlier release of the same major version. Downgrades are not
supported once a newer binary has written new keys, so take a restore point (Backup → Restore points in
the panel) before updating.

## Upgrade notes

- To v0.0.6: `defense` is new ([attack-response.md](attack-response.md)). Without settings it measures the
  link and notes escalation steps, and changes nothing. Turning on `defense.carpet` or `defense.upstream`
  needs `ditchddos-xdp@*` reloaded. Update every node before you set `defense` keys on a panel that
  pushes to it, since older releases refuse a configuration with them.
- To v0.0.6: before you let `defense.upstream` ask your provider or change DNS, read
  [what it can break](attack-response.md#before-you-turn-it-on). It stays off until you set it.
- To v0.0.6: `ha`, `traffic_sample`, and `grpc`, `rule_tests` and `waf.graphql` on a domain are new and off.
  Older releases refuse a configuration with them, so update every node before you set them on a panel.
  With `traffic_sample.enabled` a node keeps addresses, paths and headers of some visitors in memory for up to a
  day ([waf.md](waf.md#checking-a-change-on-recent-traffic)); a new installation has it on, an updated one does not.
- To v0.0.6: reload `ditchddos-xdp@*` for the filter fixes below, which the installer does; L7 alone does
  not bring them.
- To v0.0.6: countries, networks and ASNs you let through, uptime monitors, `listeners.trusted_proxies`
  and resolvers no longer pass the host firewall, the service filters or a target's `allow_only`; they
  stay exempt from lists and bans. If one of them needs a closed port, add it to
  `xdp.firewall.admin_networks` or to the `sources` of a rule **before** the update.
- To v0.0.6: `ditchddos-xdp attach` fully trusts only the private networks of the interfaces it filters.
  Those of other interfaces, such as container bridges, are exempt from lists and bans only.
- To v0.0.6: a target on a narrower network also gets the rules of the wider targets around it, for the
  ports it does not name.
- To v0.0.6: a preset in observe mode no longer hides the enforced ones, so a node that observes may
  start to drop what its other presets are set to drop.
- To v0.0.6: `ditchddos-xdp cidr add` refuses `/0`, and `cidr load` skips it.
- To v0.0.6: a node with `database_config_url` starts with its own `config.json` when the database does
  not answer or its row is not valid, where it did not start before. Look for
  `Starting with the local config.json` in the log if a node seems to ignore the table.
- To v0.0.6: the waiting room gives one address (an IPv6 /64) at most a quarter of the places once half
  of the room is taken. If many of your visitors share one address, let it through with a `pass` rule.
- To v0.0.6: nodes that receive certificates from another one serve a renewed ACME certificate at once.
  Until now they went on with the old one until a restart, so restart nodes you do not update yet.
- To v0.0.6: `ditchddos` started by hand as root, on a terminal, refuses a base directory that belongs
  to the service account; use `systemctl start ditchddos`. `install.sh update` no longer takes a node
  back from a newer pre-release to the latest stable one; name it with `--version` for that.
- To v0.0.6: **Check protection**, the self-test that attacked the node, is gone with its routes
  (`/api/simulation`, `/cluster/v1/simulation`). **Rule test** takes its place: it shows what the rules
  would do with a request you describe ([waf.md](waf.md#testing-the-rules)). Tokens and users that hold
  the `simulation` permission keep working; it no longer grants anything.
- To v0.0.6: **API protection** now also covers other spellings of a protected path (`/%61pi`, `//api`,
  `/API`) and `/api` for `/api/`. In enforce mode a repeated API key or `Authorization` header, a token
  whose `exp` or `nbf` is not a number, and a JSON body that names a member twice are refused.
- To v0.0.6: where a domain inspects form bodies or enforces the CRS, a compressed request body is
  answered with 415 and one that stalls with 408 (rule `body:slow`). The CRS also scores the text
  fields of multipart forms, and gives five points to a body that claims to be JSON and is not. If
  uploads or API clients are refused after the update, look for these rules in the log.
- To v0.0.6: `X-Forwarded-Prefix` from a client reaches the backend only through a trusted proxy or
  with `pass_client_headers`, and forwarding headers spelled with underscores never do. Requests a
  cache rule covers also lose `X-Forwarded-Path` and the method override headers; list
  `X-Forwarded-Prefix` in the rule's `key.headers` if your application needs it there.
- To v0.0.6: `max_requests_per_backend`, `max_requests_per_client` and adaptive protection count
  WebSocket handshakes. Open WebSockets no longer use up `max_requests_per_backend`.
- To v0.0.6: `listeners.max_connections` also caps HTTP/3 connections, counted apart from the TCP ones.
  An HTTP/3 connection without a request closes after `listeners.http2.idle_timeout_secs`, and holds
  at most 4 MiB its client has not acknowledged.
- To v0.0.6: the cache counts what small entries really cost, about 1.5 KiB plus 100 bytes per header,
  so a cache of many tiny objects holds fewer of them. Raise `global_cache_max_bytes` if the hit rate
  drops. Answers to requests with an API protection key are shared only if the rule lists that header
  in `key.headers`, and on cached paths a backend is asked for gzip or no compression.
- To v0.0.6: a node that joined a cluster with a command from an earlier release still uses the key in
  that command. Give each such node a new one once, with **New key for this node** on the Clusters
  page. New joins do it by themselves.
- To v0.0.6: a push to a node that takes only some scopes carries only those, so the first round after
  the update may push again to nodes that were in sync. Such a node also refuses feed updates and
  certificate renewals asked by its source unless it takes `sets_feeds`, `sets_geo_asn` or
  `certificates`, and a promoted node refuses files until it is given back.
- To v0.0.6: an event export file may not take the place of a file the node keeps for itself, such as
  `emergency-off` or `state/bans.json`; such a sink is skipped with an error in the log.
- To v0.0.6: a panel user has at most 8 sessions and 10 sign-ins a minute, so scripts should keep their
  session or use an API token. Users and tokens limited to some domains get only their own domain back
  when they switch Under Attack mode or change its TLS. `created_by` of a ban and `by` of an Under
  Attack switch name the user or token that did it.
- To v0.0.6: User-Agent sets of more than 64 categories no longer stop the node; the surplus ones are
  left out with a warning in the log.
- To v0.0.6: a token or user with `datasets: write` could replace ACME certificates. If you gave that
  permission to someone you would not trust with them, look for files you did not expect in
  `certs/acme/` before you restart, and replace those certificates.
- To v0.0.6: a static site never serves DitchDDoS' own files: those directly in the base directory
  (`/etc/ditchddos` by default) and everything in its `certs`, `state`, `ipsets`, `agents` and
  `templates`. A directory of yours beside them, such as `/etc/ditchddos/www`, is served as before.
  Users and tokens limited to some domains can no longer choose or change a site's files directory;
  someone with access to every domain has to. If you gave such access to people you do not fully
  trust, look at the files directories of their domains, and if one held the base directory, change
  the passwords and keys in `config.json`.
- To v0.0.6: an event export file may not lie over `config.json` or in the certificate, set, agent or
  template directories; such a sink is skipped with an error in the log.
- To v0.0.6: reinstall `ditchddos-off` and `ditchddos-on` with the installer (`update` does it): the
  earlier ones trusted files that the service account could replace.
- To v0.0.6: **adaptive protection** limits requests by what they cost the backend and by how a client
  behaves ([waf.md](waf.md#adaptive-protection)). An updated server only observes: nothing is stopped,
  and each domain shows how many requests would have been. After a few days without surprises, set it
  to **Enforce** under **Settings → Security**, and turn on longer bans for repeat offenders there. New servers start
  with both on. Update every worker before you change these
  settings, as an older one refuses a configuration that contains them.
- To v0.0.6: the **pentest guard** recognizes autonomous penetration testing agents such as ARTEX
  ([waf.md](waf.md#pentest-guard)). An updated server only observes. Look for `pentest:` rules and
  the log line "behaves like an automated penetration test", then set it to
  **Enforce** under **Settings → Security**; new servers start with it on, and so do domains set to the security level **High** from
  now on. Turn on `waf.decoys.bait_files` as well, so that a stolen fake password gives its user
  away. Put testers you hired on the IP whitelist first. Update every worker before you change
  these settings.
- To v0.0.6: XDP counts as working on a node once it is attached to **any** interface. A node that
  filters on `eth0` and not on `wg0` no longer raises an alert or shows as partly covered;
  `enforced` in the API and `ditchddos_xdp_enforced` are true for it. L7 still checks bans itself for
  the interfaces without XDP, and Network firewall → Interfaces lists them. An alert rule that relied
  on the metric being 0 for partial coverage has to watch the attached interfaces instead.
- To v0.0.6: the overview says when more than half of all requests of the last 24 hours were
  blocked. Change the share, the window (1, 6 or 24 hours) or turn it off under **Notifications →
  Many blocked requests**. It is sent to channels only when you choose so there; existing channels do
  not receive the new event `blocked_share` until then. Update a node before you push or restore a
  `config.json` with `notifications.blocked_share` to it.
- To v0.0.6: the panel starts in a **Simple** view that folds rarely used settings and lists fewer
  pages; **Expert**, at the bottom of the menu, shows everything as before. No setting was removed or
  changed, and old page addresses still work. WAF rules is now called **Security rules**, and the
  server-wide bans are **Blocked addresses**. `ditchddos-xdp` without a command prints the everyday
  commands; `ditchddos-xdp help all` prints every one. Nothing needs doing.
- To v0.0.6: protected targets, service filters, the TCP state filter, packet signatures and observe
  mode need the ditchddos-l3 object of this release: reload `ditchddos-xdp@*`, which the installer does.
  Everything is off until configured. The TCP state filter has to see both directions of forwarded
  connections; run it as `observe` first ([services.md](../../ditchddos-l3/docs/services.md)).
- To v0.0.6: update every worker before you use the new settings of a domain. An older worker refuses
  a domain whose rules use the new expression fields (`method`, `host`, `http_version`, `header`,
  `cookie`, `query`, `ja4`, `http2_fingerprint`) or `observe`, and one that knows no rate limit `key`
  or `login` either refuses it or applies the limit per address, bans included. A domain with an
  access gate is never sent to a worker without the gate: the panel leaves it out and warns.
- To v0.0.6: nodes that read their configuration from a shared PostgreSQL row do not go through that
  check. Update all of them before switching on an access gate, or an older one serves the domain
  to everyone.
- To v0.0.5: a telemetry database URL that reaches only the sending machine (`localhost`, a
  loopback address or a Unix socket) is no longer pushed to nodes, which could not reach it: a node
  that takes `telemetry` gets no `telemetry.postgres_url` from such a source. A node with a
  statistics database of its own keeps it by listing `telemetry.postgres_url` in its
  `cluster.local_paths` (**This node receives** → Always kept on this node).
- To v0.0.5: a cluster node can fetch from its source instead of being reached by it (**Add a
  node** → "It fetches from this node"); it then needs no open port. Only nodes on v0.0.5 or later
  can join this way: an older one reads the join command as damaged. The source listens on
  `cluster.pull_listener` (port `9443` by default) once such a node is added; open that port in any
  firewall in front of it. `cluster.local_domains` keeps domains off every node. Nothing changes for
  nodes joined before. A node that joins with the same `node_id` as its source (both `default`
  after a plain setup) now takes the fetch name or `node-<address>`, so their statistics stay
  apart; a node joined earlier with a shared id keeps it until you rename it in Settings.
- To v0.0.5: firewall rules (`xdp.firewall.rules`) take an optional `action` (`pass` or `drop`)
  and `enabled`. Existing rules keep their meaning and are written back unchanged until edited. The
  panel's firewall page now writes an action on every rule it saves, and a node on an older release
  refuses a `config.json` with those keys, so update a node before editing its firewall from a newer
  panel or restore point. The datapath is unchanged: the ditchddos-l3 object needs no reload.
- To v0.0.5: the panel is reorganized. The sidebar groups pages under Security, Analytics and System
  (globally) and Security, Traffic and Analytics (per domain); Account moved to the user icon in the
  top bar. Pages renamed: XDP filtering → **Network firewall**, Endpoint → **Origin**, Cache & uptime →
  **Caching**, Captcha & PoW → **Challenges**. Long pages (WAF rules, Origin, Network firewall,
  Settings) are split into tabs, and each tab has its own address (such as `#/d/example.com/waf/bots`
  or `#/settings/node`); old addresses still open the first tab. WAF rules start with a **Security
  level** (Low, Medium, High) that sets the bot actions and the per-client rate limit; it only
  writes the existing fields, so `config.json` does not change shape, and a domain whose rules match
  no level shows as Custom. Nothing needs doing on update.
- To v0.0.5: a domain's **Connections** page lists the client connections each node holds for it now
  (`GET /api/domains/{name}/connections`, `stats: read`; workers answer `GET /cluster/v1/connections/{domain}`).
  A worker on an older release shows as not answering on that page until it is updated; nothing
  else changes.
- To v0.0.5: cluster settings moved from Settings to **System → Clusters**, which adds nodes
  with one join command (`ditchddos cluster join`), and chooses per node its scopes, its domains and
  scopes for single domains (`cluster.peers`, absent until used; `cluster.peer_scopes` keeps its
  meaning). Existing workers and receivers keep syncing as before. Scopes for single domains need
  the receiving node on v0.0.5: an older one is shown as refusing the configuration until it is
  updated, so update receivers first. New panel routes `GET /api/cluster`,
  `POST|PUT|DELETE /api/cluster/nodes` and `POST /api/cluster/sync-now` need `system` access.
- To v0.0.5: a receiver manages only the domains its source sent. Domains added on it are its own,
  and its panel no longer refuses them as managed by the source. `state/cluster-sync.json` takes new
  keys (`version`, `pushed_domains`, `offered`, `domain_scopes`); until the first push after the
  update the node holds nothing back as changed locally, and that push rewrites its marks. ACME is
  handed to the source only for domains whose certificates it actually sends; a receiver whose
  source does not offer `certificates` runs ACME for its domains again.
- To v0.0.5: with `certificates`, a scoped push now carries the custom (uploaded) certificate of every
  domain it sends, not only those with `sync_to_workers`, and only the ACME certificates of the
  domains it sends. A worker that takes the whole configuration still gets custom certificates
  only with `sync_to_workers`.
- To v0.0.5: every node gets a cluster API key of its own (`cluster.peers.<url>.api_key`). Nodes
  joined before keep the shared `cluster.api_key` until **New keys for every node** on the Clusters
  page gives each its own. Backups redact these keys like the shared one.
- To v0.0.5: cluster certificates the panel issues are valid for a year (825 days before) and are
  renewed by the panel 60 days before they end, without a restart; nodes need v0.0.5 for that.
  Certificates issued before keep their dates and are renewed the same way once they near the end.
- To v0.0.5: nodes on v0.0.5 fetch their feeds themselves; the source switches each one over on the
  first round and stops sending it feed files. Let the nodes reach the feed sources (the same URLs
  the main node fetches). `feeds.fetch_on` still applies to nodes before v0.0.5.
- To v0.0.5: the notification event `cluster_sync` is new. Webhooks with an explicit `events` list do
  not get it until it is ticked in Notifications.
- To v0.0.5: `ditchddos cluster leave [--remove-domains]` turns a receiving node back into one of its
  own. New panel routes `POST /api/cluster/nodes/check` and `POST /api/cluster/nodes/rotate-key`
  need `system: write`.
- To v0.0.5: statistics count requests over TLS and over post-quantum TLS (X25519MLKEM768) per
  domain, and the panel reads ranges up to a year from a new hourly table, `stats_hourly`, kept for
  `telemetry.history_retention_days` (400 by default; `0` keeps it). The tables gain columns and
  `stats_hourly` is filled from the 10-second totals still in the database, so history starts with
  what `overall_retention_hours` kept before the update. Nodes on an older release keep writing; their
  requests count as neither TLS nor post-quantum. A database user needs `CREATE` on its schema, as
  before.
- To v0.0.5: removing a node in the panel can disconnect it as well (`DELETE /api/cluster/nodes`
  with `disconnect`), and **Move to a new CA** (`POST /api/cluster/rotate-ca`, `system: write`)
  replaces the cluster CA without a restart. Both need the node on v0.0.5; older nodes are skipped
  or reported. Leaving with `--remove-domains` removes only domains that arrived from the source,
  counted from the first push after the update. Until that push it removes every domain the source
  sent, as before; after it, domains that arrived before the update count as the node's own and stay.
- To v0.0.5: a node that gets the whole configuration (no `peer_scopes` entry) is marked outdated on
  the Clusters page; it keeps working, and a later major release may drop it.
- To v0.0.5: a node takes a pushed IP set file of up to 6 million networks, as many as a feed may
  hold, so large feeds such as bitwire's no longer fail with "has no valid entries" and leave the
  node "Not syncing". The worker has to run v0.0.5 for this.

- To v0.0.4: a domain's proxy settings take `routes` (paths with their own backends, like nginx
  `location`), and a domain takes `redirects` and `waiting_room`. All are empty or off by default.
  A worker on an older release ignores these keys with a warning: it would send every path to the
  domain's main backends, answer no redirect and queue nobody. Update every worker before you use
  them. Decoys take `tarpit_secs` (off by default), which an older worker ignores the same way.
- To v0.0.4: a domain saved or restored through the panel may name only its own uploaded
  certificate pair (`certs/custom/<domain>.pem` and `.key`), no longer another domain's. A domain
  that already points at other files keeps working as long as its certificate setting is left as
  it is; upload its own pair before you change it.
- To v0.0.4: every TLS connection of the node offers the post-quantum hybrid key exchange
  X25519MLKEM768 first (`listeners.post_quantum`, on by default; turn it off under Settings,
  Listeners and restart). Clients and workers without it get X25519 as before. Browsers that use it
  send a ClientHello of about 1.8 KB, which spans two TCP segments or two QUIC Initial packets; JA4,
  the XDP TLS and QUIC checks and the default QUIC Initial rate (100 pps, burst 200) already allow
  that, but a custom `xdp.quic.initial_pps` below about 20 may now limit real browsers sooner. The
  binary also links aws-lc (for ML-KEM), so building from source needs a C compiler.
- To v0.0.4: the panel holds other users (`panel.users`, managed under Account, routes under
  `/api/account/users`), who sign in with their own password and see only the areas and domains given
  to them. The key is absent until the first user is added. An older binary ignores it with a
  warning, so after a downgrade those users can no longer sign in. A password reset with
  `ditchddos admin` disables every user.
- To v0.0.4: new panel routes `GET /api/domains/{name}/export` and
  `POST /api/domains/{name}/restore/{preview,apply}`. The domain's Settings page now downloads its
  export from the server (secrets hidden as before) and can restore it from a file or a restore
  point. Existing token permissions are unchanged; the new
  routes need `domains` access, and `backup` write access for an unredacted export or a restore point.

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
