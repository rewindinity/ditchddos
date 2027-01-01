# Configuration reference

The sections of `config.json`, the listener, IPv6, notification and panel settings, and every field of a domain.

Back to the [ditchddos-l7 README](../README.md).

Everything lives in `/etc/ditchddos/config.json` (`0600`, owned by the service account). Every field
has a default, so a file needs only what differs; the panel edits all of it. A node that has
`database_config_url` keeps its configuration in PostgreSQL's `ditch_configs` and follows changes.
As with a cluster push, a row never replaces the node's own settings, such as `node_id`, `role`,
`database_config_url`, `panel` (credentials and API tokens), `cluster`, `metrics`, `cache`, `reports`,
the bind addresses and the notification channels stay as config.json has them. At the start a row
that is not valid, or a database that does not answer, leaves the node on its config.json with a
warning; it follows the table as soon as it can.

No duration (`*_ms`, `*_secs`, `*_minutes`, `*_hours`, `*_days`) can be over 100 years. A longer one
that is already in the file counts as 100 years, with a warning in the log.

| Section                  | What it holds                                                                                                                                                                       |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `setup_completed`        | `false` runs the setup at the next start. Hand-written files leave it out.                                                                                                          |
| `role`                   | `mode` (`all`, `waf-only`, `panel-only`) and `xdp`, used when no mode flag is given.                                                                                                |
| `node_id`                | Unique per node: telemetry rows and `ditch_configs` rows are keyed by it.                                                                                                           |
| `server_secret_key`      | Signs clearance cookies and challenge tokens. Generated when missing or weak; shared across a cluster.                                                                              |
| `listeners`              | Bind addresses, ACME contact, connection limits, HTTP/1.1, HTTP/2 and QUIC limits, trusted proxies and PROXY protocol.                                                              |
| `ipv6`                   | `client_prefix` (64), the IPv6 prefix counted and banned as one client, `network_prefix` (48) and `network_factor` (16) for the wider count, and the node's `prefer` switch, below. |
| `panel`                  | Admin username, password hash, TOTP, session lifetime, `host`, `tls`, `allowed_networks`, `appearance`, `api_tokens` and `backups`, below.                                          |
| `cluster`                | `api_key`, `worker_nodes` (panel), `api_bind` (worker), `tls` with `cert_path`, `key_path`, `ca_path` for mTLS; `peer_scopes` and `peers` choose what each node gets ([cluster.md](cluster.md)). |
| `acme`                   | `auto_renew` (on) and `renew_before_days` (7), which a domain may override.                                                                                                         |
| `xdp`                    | `bpf_pin_dir`, `preset_*` switches, `.cidr` sets to mirror into the tries, `trusted_networks`, `limits` and the node's `node_limits`.                                               |
| `telemetry`              | `mode` (`off`, `overall`, `full`), `postgres_url`, retention (`overall_retention_hours`, `full_retention_hours`, `history_retention_days` for the hourly totals, 400 by default). While a domain is under attack, `full` logs a sample of the refused requests; the counters stay exact.                |
| `metrics`                | `enabled` (on), `bind` (`127.0.0.1:9100`), `bearer_token`, `tls`; see [Monitoring with Prometheus](monitoring.md#monitoring-with-prometheus).                                                    |
| `logging`                | `format`: `text` or `json`.                                                                                                                                                         |
| `notifications`          | `discord`, `ntfy` and `email` channels and their `language` (kept on the panel node), and the attack detection thresholds every WAF node uses.                                      |
| `feeds`                  | Lists that update themselves into `ipsets/`, and the country sets, below.                                                                                                           |
| `under_attack`           | How Under Attack mode challenges and tightens, and when it turns on by itself, below.                                                                                               |
| `defense`                | How full the link is, attacks on whole networks, escalation, requests to the provider and bans shared in a cluster: [attack-response.md](attack-response.md). |
| `ha`                     | Addresses shared with other nodes and networks announced over BGP. Never pushed by a panel: [high-availability.md](high-availability.md). |
| `traffic_sample`         | `enabled` (off; on after a first setup): keeps a sample of the last day's requests in memory, to check changes on it: [waf.md](waf.md#checking-a-change-on-recent-traffic). |
| `adaptive`               | `mode` (`off`, `observe` by default, `enforce`), `protect_backend`, `client_backend_secs` (30), `behaviour_score` (100); see [waf.md](waf.md#adaptive-protection).                  |
| `pentest_guard`          | `mode` (`off`, `observe` by default, `enforce`), `score` (100), `window_secs` (1800), `ban_secs` (3600); see [waf.md](waf.md#pentest-guard).                                        |
| `repeat_bans`            | `enabled` (off), `factor` (4), `memory_secs` (a day), `max_ban_secs` (7 days): longer bans for clients that are banned again.                                                       |
| `cache`                  | This node's `disk` tier for large cached objects, below. Never pushed by a panel.                                                                                                   |
| `ja4_tool_fingerprints`  | JA4 fingerprints of tools, added to the built-in list for every domain.                                                                                                             |
| `page_language`          | Of challenge and error pages: `auto` (default) follows the visitor's `Accept-Language`, or a language code, below.                                                                  |
| `global_cache_max_bytes` | Memory for the response cache across domains (1 GiB), held to a quarter of the RAM or of the service's cgroup limit.                                                                |
| `domains`                | One entry per protected domain or `*.wildcard`, below.                                                                                                                              |

`listeners` defaults: `http_bind` `0.0.0.0:80`, `https_bind` `0.0.0.0:443`, `panel_bind`
`0.0.0.0:8998`, `max_connections_per_ip` 256, `http1` header timeout 10 s, keep-alive 30 s and
1000 requests per connection, `http2` 128 streams, `quic` 128 streams and a `Retry` above 256
handshakes in progress.

`max_connections` left out is derived at start: half of what `RLIMIT_NOFILE` leaves after 256
reserved descriptors (the unit raises the limit to 1048576), since a proxied connection also holds a
backend socket, and no more than half of the memory (the cgroup's `memory.max` where one is set) at
64 KiB a connection. An idle TLS connection measured about 50 KiB over HTTP/1.1 and 37 KiB over
HTTP/2, so a 1 GB VPS gets about 8000. `check-config` and the panel show the number in force. Past
three quarters of it, the HTTP/1.1 header and keep-alive timeouts and the HTTP/2 idle timeout are
halved, as nginx does under load, until open connections fall under seven tenths.

HTTP/3 has a budget of its own of the same size, so a flood over QUIC cannot take the places of TCP
visitors or the other way round; a QUIC connection past it is refused before its handshake. An HTTP/3
connection with no request in flight is closed after `http2.idle_timeout_secs` (60 s, `0` is off),
whatever keep-alive packets the client sends. After a response the close can come up to a quarter of
that later, because a client that is still receiving the end of it is not cut off. One HTTP/3
connection holds at most 2 MiB the client sent that nothing has read yet, and 4 MiB sent to the
client and not acknowledged.

L7 allocates with mimalloc, built into the binary, which hands memory a flood left free back to the
system on its own. The C libraries it links keep the system allocator, with one glibc arena per CPU
core (`MALLOC_ARENA_MAX` in the unit's environment overrides that) and a trim every 30 seconds.
Measured locally with 2 000 connections sending as fast as they could, plain and over TLS, RSS peaked
near 245 MB and was 220 MB half a minute later, against 60 MB idle. On a host with 1 or 2 GB,
give the unit a drop-in with `MemoryHigh=` at about 70 % of the RAM, so that the kernel reclaims
from L7 first.
Never set `MemoryMax=`, which kills the node in the middle of the attack it is filtering.

A listener on `[::]` always takes IPv4 too, whatever `net.ipv6.bindv6only` says, and IPv4 clients
show as plain IPv4 everywhere. The public HTTP, HTTPS and QUIC listeners on `0.0.0.0` always become
`[::]` that way, unless the kernel has no IPv6, so a domain with an AAAA record is reached over IPv6
by every client that has it. With `ipv6.prefer` (a node setting, read at start) the panel, metrics
and cluster listeners do the same, and backends, feeds, cluster nodes and notification servers are
dialled IPv6 first. Every outbound connection tries the next
address after 250 ms (RFC 8305), so a broken route of one family costs a moment, not the timeout.
`ipv6.client_prefix` (32 to 128) is what rate limits, per-address connection caps, the path scanner
and the pre-attack trust list count as one client. An automatic ban of an IPv6 address covers that
prefix too, and XDP drops the whole network, unless the prefix would reach this node, a cluster node
or a trusted proxy, in which case only the address is banned.
Rate limits and the path scanner also count each `ipv6.network_prefix` network as a whole, against
limits `ipv6.network_factor` times higher (`0` turns that off), so a host that rotates through the
client prefixes of its allocation still reaches them. Every request or `404` over the network's
limit is judged as the client's own would be, under rule ids ending in `:network:soft` or
`:network:hard`. Per-client tables are bounded; a full one leaves new clients to the network count
and counts them in `ditchddos_client_tables_full_total`.

Each notification channel names its `events` and, optionally, the `domains` it is for:

- `discord`: `webhook_url` and `mentions`, roles as `<@&ID>` and users as `<@ID>`, pinged when an
  attack starts or an alert fires. A single `mention_role_id` from older files is still read.
- `ntfy`: `server_url` (`https://ntfy.sh`), `topic`, `access_token` or `username` and `password`,
  `priority` (`high`) for attacks and alerts, other messages at most `default`, and `tags`.
- `email`: `smtp_host`, `smtp_port` (587), `tls` (`starttls`, `tls` or `none`), `username` and
  `password`, `from` and `to`. `none` signs in only to a relay on this host.

Discord messages of an attack are edited in place while it lasts; ntfy and email get its start and
its summary. Secrets are write-only in the panel and redacted in exports. Messages are written in
`notifications.language` (`en`), or in the `language` a channel names.

`notifications.blocked_share` tells you when a large share of all requests was blocked: `mode` (`off`,
`panel` for a notice on the overview, the default, or `notify` to also send the event `blocked_share`
to channels that list it), `percent` (50) above which it shows, and `hours` (24), the window: 1, 6
or 24. It needs the statistics database and at least 100 requests; challenges do not count as blocked.
It stays on the panel node.

`listeners.post_quantum` (`true`) offers the hybrid X25519MLKEM768 key exchange (X25519 with
ML-KEM-768, FIPS 203) first on every TLS connection of the node: the public HTTPS and HTTP/3
listeners, the panel, the cluster API and outgoing connections such as PostgreSQL, SMTP, feeds and
ACME. Traffic recorded today then stays unreadable to a future quantum computer. A peer without
it, such as an older browser, curl built against an older library or a worker on an older release,
gets X25519 as before, so nothing breaks when it is on. The setting is read at start; the panel
shows it under Settings, Listeners with the share of this node's handshakes that used it, and
`ditchddos_tls_handshakes_total` counts them by key exchange. Certificates stay ECDSA or RSA, since
no public CA issues post-quantum ones yet; signatures only matter to an attacker who acts during
the handshake, while the key exchange protects what was recorded.

`trusted_proxies` lists CIDRs or sets in `ipsets/proxies/`; only those may name the client, through
`client_ip_header` (`x-forwarded-for`, `forwarded` or `none`) or `proxy_protocol` (`off`, `v1`, `v2`,
`any`, or per listener as `{ "http": …, "https": … }`).

Backends get `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto` and `X-Forwarded-Host` written by
DitchDDoS, never a client's `Forwarded`. `X-Forwarded-Prefix`, `X-Forwarded-Port`,
`X-Forwarded-Scheme`, `X-Forwarded-Ssl`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`,
`X-Cluster-Client-IP` and `Fastly-Client-IP` pass only from a trusted proxy, and `X-Original-URL`,
`X-Rewrite-URL` and `X-Original-Host` never, since proxies relay them as the client wrote them. A
proxy domain's `pass_client_headers` lets named ones through from anyone. Spellings with
underscores, such as `X_Real_IP`, are dropped too, since some backends read them as the same header.
A request with a body that a reused backend connection drops is sent again on a new connection only
for idempotent methods, or when none of it was written. The panel on `0.0.0.0` does the same, and
`panel.allowed_networks` covers both families; `ipv6.prefer` only decides it for the metrics and
cluster listeners.

`panel.tls` is `{ "mode": "self_signed" }`, `{ "mode": "acme", "domain": … }` or
`{ "mode": "custom", "cert_path": …, "key_path": … }`. A panel on an IP address takes `self_signed` or
`custom`; a non-loopback panel without `tls` gets `self_signed`. A TLS panel offers HTTP/2 and
HTTP/1.1 through ALPN. `panel.http3` (off by default, needs a restart) also serves it over HTTP/3 on
the same port number over UDP and announces that with `Alt-Svc`; the node's XDP firewall opens that
UDP port, but any other firewall needs it opened by hand. QUIC clients must answer a `Retry` before
the handshake, the allow list and connection caps apply as on TCP, and there is no 0-RTT. Browsers
only switch to HTTP/3 for a certificate they trust, such as `acme`.

`node_id` (default `default`) names the node in the panel, statistics, metrics, alerts and its
`ditch_configs` row. Rename it under Settings, Node name (`PUT /api/settings/identity`): 1 to 64
letters, digits, `-`, `_` or `.`. Rows already stored keep the old name, and a node configured from
PostgreSQL gets a row under the new one. Restart the node so every part uses the new name.

The panel guards itself, since no WAF stands in front of it. `panel.allowed_networks` (empty lets
anyone) is checked before the TLS handshake. One address or IPv6 `client_prefix` network holds at
most 16 of its 256 connections, and 64 are kept for loopback and for networks that hold a live
session. Sign-in allows five failures a minute per network and 30 from everyone together; past
those it pauses for all but loopback, refused before any password is hashed. Loopback always gets
in, so an SSH tunnel (`ssh -L 8998:127.0.0.1:8998`) reaches a panel bound to all addresses
whatever happens to the rest.

## Staying reachable

XDP drops by source address on every port, SSH included, so a geoblock, a feed or a ban that covers
the administrator shuts them out of the whole host. `xdp.trusted_networks` (Firewall, Trusted
networks in the panel) lists addresses or CIDRs that every node loads as L3 `trust` entries, together
with that node's own `panel.allowed_networks`: no list, country, feed or ban drops them, while the
per-source buckets, the stateless checks and the SYN proxy still apply. Bans that cover one are
refused without `force`, and feeds, country and ASN lists leave them out. Entries broader than `/8`
or `/12` are refused in `trusted_networks` and ignored in the allow list, so an allow list of
`0.0.0.0/0` trusts nobody. Add your address there before turning on geoblocks or feeds, and make
sure the provider's VNC or serial console works, so that `ditchddos-off` stays in reach: it turns XDP
and every L7 filter off at once and keeps them off across reboots until `ditchddos-on` (see
[the emergency switch](#the-emergency-switch) below).

### The emergency switch

When filtering shuts out traffic it should let through, or you out of SSH, log in through the
provider's console (VNC or serial) and run:

```sh
ditchddos-off       # = ditchddos-emergency off
```

It detaches XDP from every interface (through systemd, the loader, and by removing the link pins if
both fail) and makes L7 serve every request unfiltered within a second: no WAF rule, challenge, ban,
Under Attack check or per-address connection limit applies, and nobody is banned. Size limits,
timeouts, the TLS and protocol policy, the global connection budget and the panel's access list stay.
It needs no network, no running L7 and no panel, and it lasts across restarts and reboots, since it
works through the file `/etc/ditchddos/emergency-off`. `ditchddos-on` undoes it and starts the XDP
units that ran before; `ditchddos-emergency status` shows the state. While it is on,
`ditchddos_emergency_bypass` is 1, `check-config` warns, and L7 logs a reminder every 10 minutes.

## Domains

Each entry of `domains`:

| Field             | What it holds                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `domain`          | The name, or `*.example.com` for one label; an exact match wins over a wildcard.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `mode`            | `{ "type": "static", "root_dir": … }` (dot-files other than `/.well-known` are never served, nor are DitchDDoS' own files: a directory that holds the base directory is refused for a new site) or `{ "type": "proxy", "backend_url": … }`, or `backends` with `url`, `weight`, `backup`, plus `balancing` (`round_robin`, `least_connections`, `ip_hash`), `health_path`, `max_fails`, `verify_tls`, `ca_path`, `sni`, `http2` (HTTP/2 to HTTPS backends that offer it, on by default), `keepalive_connections` (idle HTTP/1.1 connections kept per backend, 64), `pass_client_headers` (below), `max_requests_per_backend` (requests in flight to one backend; more wait up to the connect timeout, then get `503`; open WebSocket tunnels do not count, only their handshakes; unlimited by default) and `max_requests_per_client` (requests in flight from one client to the domain's backends, 256; more get `503`), and `routes`, paths with their own backends as in nginx `location` blocks. |
| `tls`             | `{ "mode": "acme" }` (default), `{ "mode": "custom", "cert_path", "key_path", "sync_to_workers" }`, or `{ "mode": "none" }` (plain HTTP until a certificate is uploaded).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `protocols`       | `http1`, `http2`, `http3`, `tls12`, `tls13`, all on.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `limits`          | Request body (2 MiB), backend timeouts, WebSocket limits, streams per connection. `write_timeout_ms` (30 s) also closes a connection, or resets an HTTP/3 stream, whose client takes nothing of a response for that long, and `max_response_secs` bounds a whole response (unlimited). A request body must keep `body_min_rate_bytes` (512 B/s) on average after `body_grace_secs` (10 s), or it gets a 408 and the connection is closed, since `read_timeout_ms` alone only bounds the gap between two pieces. A client must also take a response at `send_min_rate_bytes` (1 KiB/s) on average, measured over each 30 seconds spent waiting on it after the same grace, or its connection is reset (the HTTP/3 stream reset); waiting on the backend does not count.                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `optimization`    | Gzip (on, from 1 KiB; a static file of up to 64 KiB is compressed once while it is held in memory), `brotli_enabled` and `zstd_enabled` for cached text (on; `gzip_enabled: false` turns all compression off), and the cache: ordered `cache.rules`, or the legacy extension list (on, 1 h), below.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `waf`             | IP lists, malicious, ASN and GeoIP set rules, anti-bot and JA4 actions with `custom_user_agents` and `unverified_crawler_action`, path filter with `lfi`, `sqli` and `xss`, rate limits (100 requests in 10 s, then a challenge; 300, then a one-hour ban), per-path rate limits, `under_attack` and `adaptive` overrides, and `paused`, which forwards everything without rules, challenges or Under Attack mode (bans still apply).                                                                                                                                                                                                                                                                                                                                     |
| `challenge`       | `active_type` (`js_pow`, `managed`, `total_basic`, `math`, `color`, `balloons`, `turnstile`; `managed` scores browser signals and serves `managed_fallback` only when in doubt), tiers, clearance lifetime (30 min), proof-of-work difficulty (each solved puzzle buys one clearance), and `page_language`, which overrides the global one for this domain's challenge and error pages.                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `uptime_monitor`  | Lets uptime monitors through without challenges, verified by IP (default), user agent or both. A user agent alone lets anyone who copies it read the health answer without WAF rules or rate limits.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `error_pages`     | `empty_body`, `default_template` or `custom_html` with templates in `templates/errors/`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `redirects`       | Redirect rules answered after the WAF: prefix, exact or regex, with `$1` and `{request_uri}` style targets (see `api/domain/domains.md`). |
| `waiting_room`    | Queues visitors past `max_active` per node on a page that reloads itself (off by default; see `api/domain/domains.md`). |
| `access`          | Lets only known people in: `mode` `off`, `oidc` or `client_certificate` (see [Access gate](#access-gate)). |
| `cors`, `headers` | CORS answered at the edge, and request and response header rules with a security preset.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `grpc`            | gRPC calls to the backend: `enabled` (off), `methods`, `max_message_bytes`, `idle_timeout_secs`, `max_calls_per_client`; see [waf.md](waf.md#grpc). |
| `rule_tests`      | Requests with the answer expected for them, checked whenever the domain is saved; see [waf.md](waf.md#tests-that-run-by-themselves). |

`waf.api` and `waf.graphql` hold the limits for APIs ([waf.md](waf.md#graphql)).

A WAF action is `pass`, `drop`, `challenge` or `full-drop` (which bans the client, at L3 when XDP
enforces), or an object such as `{ "action": "full-drop", "ban_secs": 86400 }` or
`{ "action": "challenge", "challenge": "turnstile" }`.

### Access gate

`access` lets only known people reach a domain, ahead of its cache, redirects and backend. The WAF,
bans and rate limits still apply to them, and a WAF whitelist, a paused WAF or the emergency switch
leaves the gate on. Fields and defaults are in `api/domain/access.md`.

- `oidc` sends visitors to an OpenID Connect provider (Authentik, Keycloak, Google and others).
  Register `https://<domain>/_ditch/access/callback` there as the redirect URL. Someone has to be in
  `allowed_emails` or `allowed_groups`; with both empty, `allow_any_account` must be set, which with a
  public provider means everyone. The lists are read on every request, so removing someone ends their
  session at once. `/_ditch/access/logout` signs out of this domain.
  A provider on a private address needs `allow_private_outbound`, or every sign-in ends with "The
  sign-in service does not answer".
- `client_certificate` asks for a TLS certificate signed by `ca_pem`. It needs HTTP/3 off for the
  domain, and cannot work behind a CDN that ends TLS.

The backend learns who it is from `user_header` (`X-Access-User`); what a client sends under that name
is removed. Whoever can reach the backend without passing this node goes around the gate, so close
the backend to everyone else. A node whose release has no gate gets no gated domain from the panel,
and the panel says so in the sync result.

### Sign-in protection

`waf.login` counts failed sign-ins by what the backend answers, for each account from every address
together and for each client over every account. `mode` is `off`, `observe` or `on`. By default ten
failures of one account in 15 minutes ask everyone who signs in to it for a challenge, and twenty of
one client refuse it with `429`. Refusing by account would let anyone lock an account out by failing on
it, so keep a challenge there. Fields are in `api/domain/WAF.md`.

## TCP and UDP streams

`streams` passes other services on to a backend unchanged, behind the same bans and IP sets:

```json
"streams": [
  { "name": "ssh", "protocol": "tcp", "bind": "0.0.0.0:2222", "backends": ["10.0.0.5:22"],
    "allow": { "countries": ["PL", "DE"] } },
  { "name": "voice", "protocol": "udp", "bind": "0.0.0.0:9987", "backends": ["10.0.0.6:9987"],
    "proxy_protocol": "v2", "nodes": ["edge-1"] }
]
```

| Field | Default | Meaning |
|---|---|---|
| `name`, `enabled`, `protocol` | —, `true`, `tcp` | `protocol` is `tcp` or `udp` |
| `bind` | — | Address and port clients connect to; the XDP firewall opens it |
| `backends` | — | `host:port`, at most 16, taken in turn; one that does not answer rests for 10 seconds |
| `proxy_protocol` | `off` | `v1` or `v2` tells the backend the client's address; over UDP every datagram carries a v2 header. The backend has to expect it |
| `max_connections`, `per_client`, `new_per_minute` | `1000`, `20`, `60` | Open connections in all and of one client, and new ones of one client a minute. `0` turns off the two client limits. A full UDP stream takes a new client in place of the oldest one that never sent anything after an answer, as forged addresses do |
| `connect_timeout_secs` | `5` | |
| `idle_timeout_secs` | 3600 for TCP, 60 for UDP | |
| `allow`, `deny` | empty | `networks`, `countries` and `asns`. With anything in `allow`, nobody else connects |
| `nodes` | every node | The `node_id`s that open the port |

A stream is not filtered by the WAF, which only reads HTTP. UDP sources can be forged: a stream to a
service that answers small packets with large ones could be used for amplification, so put a
[service filter](../../ditchddos-l3/docs/services.md#service-filters) or an `allow` list on it.
Streams go to every node with a full configuration push; a node that takes only some scopes from its
source gets none.

## Panel API tokens, restore points and appearance

`panel.api_tokens` holds tokens for scripts, made under Account: send `Authorization: Bearer ddp_…`
to `/api`. Only a SHA-256 digest is stored, a token is shown once, `read` tokens may only `GET`, and
no token reaches the account routes. `ditchddos admin` password resets revoke them all.

`panel.users` holds other people who sign in to the panel, each with `id`, `username`, `password_hash`
(PBKDF2-SHA256), `permissions`, optional `domains` and `networks`, `disabled` and `created`; at most 50. They
are managed under Account and through [the users API](api/users.md). `ditchddos admin` password resets
disable them all.

`panel.backups` (`every_hours`, 0 is off; `keep`, 14; `include_sets`; `include_templates`) writes
restore points to `state/backups/` (`0600`, secrets kept). The routes are `GET /api/backup/points`,
`POST /api/backup/points`, `PUT /api/backup/schedule`, `GET` and `DELETE /api/backup/points/{name}`,
and `POST /api/backup/points/{name}/preview|apply`.

`panel.appearance` is `{ "theme": "dark" | "oled" | "light", "accent": "orange" | "red" | "blue" | "green" |
"purple" | "yellow", "language": "en" | "pl" }`, which the panel also keeps in the browser so it applies
before the first paint. Without `language` each browser gets the first of its languages there is a
translation for.

## Languages

The panel, the setup, alerts and the challenge and error pages come in English, Czech, Danish,
Dutch, French, German, Italian, Polish, Russian, Slovak, Spanish and Swedish. Each language is one file in `locales/`, `{ "language", "name", "panel", "server" }`, whose sections map
the English text to its translation; a count takes one form per plural category of the language
(`one`, `few`, `many`, `other` in Polish and Russian, `one`, `few`, `other` in Czech and Slovak,
`one`, `other` in the rest). A new UI string needs an entry in every file. To add a language, copy `locales/pl.json`, translate the values,
and list the file in `LOCALE_FILES` in `src/i18n.rs`: `cargo test i18n` names every string the file
misses or no longer needs, and every placeholder it changes. Custom error pages fill `{{reason}}` and
`{{description}}` in the page's language too.

Other routes the panel's views use: `GET /api/analytics?hours=&domain=` (series, per-domain totals and
top lists from the request logs), `GET /api/traffic/domains` (the live window of every domain),
`GET /api/overview?domain=`, `GET /api/domains/{name}/cache?search=` (what each node has cached) and
`GET /api/domains/{name}/error-pages/{status}` (a sandboxed preview of the saved page).

## The base directory

```
/etc/ditchddos/
├── config.json
├── ipsets/{geoip,malicious,uptime,proxies,asn,bots}/*.cidr
├── certs/acme/       issued certificates and the ACME account
├── certs/custom/     certificates you provide
├── certs/cluster/    the cluster CA and certificates made by the setup
├── templates/errors/ custom error pages
├── state/            bans, ban snapshot, Under Attack switches, panel certificate, activity log,
│                     restore points in backups/, control socket (0700)
├── setup-token       while the browser setup waits
└── panel-initial-password   only for a hand-written file without a password hash
```
