# ditchddos-l7

The L7 part of DitchDDoS: a WAF and reverse proxy for HTTP/1.1, HTTP/2 and HTTP/3, challenge pages,
static hosting with a cache, ACME certificates, and the management panel with its cluster API. On a
host running the XDP filter from `ditchddos-l3`, it opens the pinned maps, writes its bans there and
drives the presets, so a client it bans is dropped at L3 from then on.

This is the detailed reference. For an overview of the project and a quick start, see the
[top-level README](../README.md); for the packet filter, see [`ditchddos-l3`](../ditchddos-l3/README.md).

**Contents:** [Build](#build) · [Install](#install) · [Operating modes](#operating-modes) ·
[Setup](#setup) · [Command line](#command-line) · [Example configurations](#example-configurations) ·
[Configuration reference](#configuration-reference) · [Monitoring with Prometheus](#monitoring-with-prometheus) ·
[Upgrade notes](#upgrade-notes) · [Load test baseline](#load-test-baseline)

Configuration reference subsections: [Staying reachable](#staying-reachable) · [Feeds](#feeds) ·
[Under Attack mode](#under-attack-mode) · [Cache rules](#cache-rules) ·
[File inclusion (LFI)](#file-inclusion-lfi) ·
[SQL injection, XSS and User-Agent rules](#sql-injection-xss-and-user-agent-rules) ·
[Panel API tokens, restore points and appearance](#panel-api-tokens-restore-points-and-appearance) ·
[Languages](#languages) · [SYN proxy and QUIC validation](#syn-proxy-and-quic-validation) ·
[The base directory](#the-base-directory)

## Build

Needs Rust 1.95 or newer (`rust-version`; CI and releases build with 1.100.0) and a C toolchain for
`ring`.

```sh
make                 # cargo build --profile release (or lowmem) --locked
cargo test           # the PostgreSQL tests are #[ignore]d without a server
```

`compose.yaml` runs a development PostgreSQL on `127.0.0.1:5432` and `[::1]:5432` for those tests:

```sh
docker compose up -d --wait
DITCHDDOS_TEST_POSTGRES_URL=postgres://ditch:ditch@127.0.0.1/ditch \
    cargo test --test telemetry_postgres --test panel_postgres --test config_database -- --ignored
docker compose down          # add -v to drop the data volume
```

The same URL works as `telemetry.postgres_url` or `database_config_url` for a local node. A panel does not push a
`telemetry.postgres_url` that logs in with the same role and password as its `database_config_url`
to its workers, since that role may rewrite any node's `ditch_configs` row; give workers a telemetry
role of their own. A `ditch_configs` row never changes a node's `telemetry.postgres_url`.

Release builds use fat LTO and a single codegen unit, which take about six minutes on 24 cores and
several gigabytes of memory. Below 4 GiB of RAM, `make` builds the `lowmem` profile instead (thin
LTO, 16 codegen units) into `target/lowmem/`; `PROFILE=release` or `PROFILE=lowmem` overrides the
choice. On a 1 or 2 GB VPS add swap as well, or set `CARGO_BUILD_JOBS=1`.

Build on the system that runs the node, or in a container of the same distribution: a binary built
on a newer distribution needs a newer glibc than Debian or Ubuntu LTS ship. Supported targets are
Debian 12 and 13 and Ubuntu 24.04 or newer; the L3 README lists what each kernel supports.

## Install

```sh
make -C ../ditchddos-l3 && sudo make -C ../ditchddos-l3 install   # skip on an L7-only host
make && sudo make install
sudo systemctl enable --now ditchddos-xdp@eth0                  # the uplink; skip without XDP
sudo systemctl enable --now ditchddos
journalctl -u ditchddos                                         # the setup URL on a first start
sudo cat /etc/ditchddos/setup-token                             # and the token it asks for
```

`make install` (with `PREFIX=/usr/local` and `CONFDIR=/etc/ditchddos` by default):

- puts `ditchddos` in `$(PREFIX)/bin` and `ditchddos.service` in `/etc/systemd/system`;
- creates the `ditchddos` system account and group through `/etc/sysusers.d/ditchddos.conf`
  (`useradd` where there is no `systemd-sysusers`);
- creates `/etc/ditchddos` (`0750`) and hands it and everything in it to that account.

`make` builds as the invoking user, and `sudo make install` only copies, unless the binary is missing.
`DESTDIR=` stages an installation and skips the account, ownership and `daemon-reload` steps.
`NOBUILD=1` never runs cargo: it installs `BIN` (default `target/<profile>/ditchddos`) as it is,
after `ldd` has confirmed that it runs on this host, which is how prebuilt packages install
(`make package` at the repository root; see
[Installing prebuilt binaries](../README.md#installing-prebuilt-binaries-on-a-server)).
`TARGET_DIR` moves cargo's output directory.
`make audit` checks the locked dependencies against the RustSec advisories with `cargo audit` and
`cargo deny` (`deny.toml`), which have to be installed first.

### The service

`ditchddos.service` runs as `ditchddos` with `CAP_NET_BIND_SERVICE` for ports 80 and 443 and `CAP_BPF`
for the maps, and nothing else; `NoNewPrivileges` keeps it that way. The file system is read-only
except `/etc/ditchddos` and `/sys/fs/bpf/ditchddos`, `/home` is read-only, `/tmp` is private, and the
usual kernel, namespace and system call restrictions apply (`systemd-analyze security` rates it 2.0).
For static sites and custom certificates this means:

- files must be readable by `ditchddos`, and a static root must not be under `/tmp`;
- a site that writes somewhere needs that path added with
  `systemctl edit ditchddos` → `[Service]` `ReadWritePaths=/srv/uploads`.

`systemctl reload ditchddos` sends `SIGHUP`, which rereads `config.json`, the `.cidr` sets, manual bans
and error pages, and keeps the running configuration when the new one fails the checks. Bind
addresses and the role need a restart.

The unit is `Type=notify`: the node reports ready once its listeners are bound (or while the
first-run setup waits), and pings `WatchdogSec=30s` from its async runtime. A runtime that stops
scheduling, or a panic in a task the node cannot work without (a listener, the XDP and ban sync,
ACME renewal, feeds, the attack detector, the firewall confirmation), shuts it down with a failure,
and `Restart=on-failure` starts it again. Other panics, such as one in a single connection, are
logged and counted in `ditchddos_panics_total`.

Enabling `ditchddos-xdp@IFACE` adds `Wants=` and `After=` on that instance to `ditchddos.service`, so
L7 starts once the filter is attached. It also starts, and serves, when the filter cannot attach (a
kernel whose verifier refuses the object, a driver that refuses XDP in every mode, or the emergency
switch across a reboot): L7 then logs an error, rejects banned clients itself, leaves the XDP
features off, and reports `ditchddos_xdp_enforced 0`, which raises the "XDP is not filtering" alert.
Once the instance attaches, it restarts L7 so that L7 takes the maps; an L7 that already holds them
keeps running. Stopping an instance detaches the filter and leaves L7 running. Use `systemctl reload
ditchddos-xdp@IFACE` to load a new BPF object without detaching. With no instance enabled there is no
dependency, which is what an L7-only node wants.

### Commands run as root

`ditchddos setup` and `ditchddos admin …` switch to the owner of the base directory before writing,
so the files they create stay readable by the service. Files named on their command line, such as
`--admin-password-file`, are still read with root's rights.

## Operating modes

| Mode           | Runs                                                  | Typical host                |
| -------------- | ----------------------------------------------------- | --------------------------- |
| `--all`        | WAF and proxy, XDP integration, panel                 | a single node               |
| `--waf-only`   | WAF and proxy, XDP integration, cluster API on `9443` | a worker managed by a panel |
| `--panel-only` | panel, cluster manager pushing to workers; never XDP  | a control node              |

`--no-xdp` runs the WAF without the pinned maps, for a host without the L3 filter or one behind a load
balancer, where XDP would only see the balancer. Bans are then enforced by L7 itself. A flag on the
command line wins; otherwise `role` in `config.json` decides (`{ "mode": "waf-only", "xdp": true }`),
and without either the node runs `--all` with XDP.

| Port | Protocol | What                                                         |
| ---- | -------- | ------------------------------------------------------------ |
| 80   | TCP      | HTTP, ACME HTTP-01                                           |
| 443  | TCP, UDP | HTTPS, HTTP/3                                                |
| 8998 | TCP      | panel (and the setup until it has finished)                  |
| 9443 | TCP      | cluster API on workers; loopback unless `cluster.tls` is set |
| 9100 | TCP      | Prometheus metrics; loopback unless `metrics.tls` is set     |

### Edges that sync each other

Two `--all` edges, such as a primary and a standby that both send clean traffic to the same homelab
over WireGuard, can share domains, WAF settings and certificates while each keeps its own backend
addresses. The pushing edge lists the other in `cluster.worker_nodes` and names what it sends in
`cluster.peer_scopes`; the receiving edge sets `cluster.accept` (which starts its cluster API, with
the same mutual TLS a worker uses) and may keep any path with `cluster.local_paths`:

```json
"cluster": { "worker_nodes": ["https://de.edge:9443"],
             "peer_scopes": { "https://de.edge:9443": ["domains", "waf", "certificates", "alerts"] } }
```

```json
"cluster": { "api_bind": "0.0.0.0:9443", "tls": { "…": "…" },
             "accept": ["domains", "waf", "under_attack", "certificates", "sets_custom", "alerts"],
             "local_paths": ["domains.*.mode.backends", "domains[\"homelab.example\"].limits"] }
```

| Scope | What it carries |
| --- | --- |
| `domains` | the domain list and everything about each domain no other scope claims, error page templates, the cookie secret |
| `domain_backends` | backends, their TLS and health settings, static roots, uptime monitors |
| `waf` | each domain's `waf` block, scan protection, User-Agent sets, the JA4 tool list, `ipv6` |
| `under_attack` | Under Attack settings, never the current switches |
| `certificates` | custom and ACME certificates and keys (over TLS only), `acme`; the receiver runs no ACME for those domains |
| `sets_custom`, `sets_feeds`, `sets_geo_asn` | own lists, feed definitions, country and ASN selections and files |
| `bans`, `alerts`, `xdp`, `telemetry` | manual bans and threat reporting; notification channels and reports; XDP settings; the statistics database |

The node's own settings (`node_id`, listeners, panel, cluster, metrics) are never synced. Domains are
merged by name: one that exists only on the receiver stays, and one the source deletes is deleted
on the receiver only if it came from that source (`state/cluster-sync.json` records the origin). A
scope edited on the receiver since its last push is held, not overwritten; the panel's Settings page
shows the held push with a diff per scope to take or discard. While a scope is taken from a source,
the receiver's panel refuses edits to it. When the source is gone, promote the receiver in the panel
or with `ditchddos cluster promote`: everything becomes editable, ACME runs there again, and pushes
from the old source wait for review when it comes back. A worker that predates scopes still receives
the whole configuration, as before. With `cluster.tls` used both ways, the certificate needs both
the server and the client usage.

## Setup

A first start without `config.json` runs the setup before anything else binds:

- **On a terminal** it asks in the console.
- **Without one**, as under systemd, it serves a browser wizard on `0.0.0.0:8998` with a self-signed
  certificate. The URL and the certificate's fingerprint are in the journal; the page asks for the
  one-time token in `/etc/ditchddos/setup-token`, which stays out of the journal. Once finished, the
  node carries on booting.
- **Unattended**, `ditchddos setup --non-interactive` takes the answers from flags and writes the file:

```sh
sudo ditchddos setup --non-interactive --role all --panel-host panel.example.com --panel-tls acme \
    --acme-email ops@example.com --admin-user admin --admin-password-file /root/panel-password \
    --domain example.com --backend http://127.0.0.1:8080 --panel-allow 203.0.113.0/24
```

Every path asks who may open the panel (`panel.allowed_networks`): the browser wizard fills in the
address it is used from, the console wizard the one of the SSH session, and `--panel-allow` sets it
unattended. Empty lets anyone. A worker that finds `ca.pem` and one `worker-<host>` pair copied from
the panel under `certs/cluster/` serves its API with them and admits only the panel's client
certificate.

`ditchddos setup` on an existing configuration edits it and keeps the secrets it is not given.
`ditchddos check-config` runs every check the node would run for its role and writes nothing. If the
panel password is lost, `ditchddos admin reset-password` and `ditchddos admin disable-totp` recover the
account; a running node applies them on reload.

During setup, a WAF node with XDP that finds no attached filter names the unit to enable, such as
`systemctl enable --now ditchddos-xdp@ens3` for the interface of the default route.

## Command line

```
ditchddos [--all | --waf-only | --panel-only] [--no-xdp] [--base-dir /etc/ditchddos] [COMMAND]
```

Without a command the binary runs the node. `--base-dir` (or `DITCHDDOS_BASE_DIR`, default
`/etc/ditchddos`) is where
`config.json`, the sets, certificates and state live. The commands below that talk to a running
node do so through the control socket in `state/`, so they must use the same base directory.

| Command                                                  | What it does                                                                                                      |
| -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `check-config`                                           | Runs every check the node would run for its role and exits non-zero on the first error. Writes nothing.           |
| `setup [--non-interactive …]`                            | Runs the setup in the console, or from flags, and writes `config.json`. `ditchddos setup --help` lists the flags. |
| `admin reset-password [--password-file F \| --generate]` | Sets a new panel password and revokes API tokens and sessions.                                                    |
| `admin disable-totp`                                     | Turns two-factor sign-in off: TOTP secret, recovery codes and passkeys.                                           |
| `under-attack on\|off\|auto\|status [domain] [--for 1h]` | Switches Under Attack mode on the running node, for one domain or all.                                            |
| `feeds update [name\|countries\|asns]`                   | Runs one feed, the RIPEstat jobs, or everything, and waits for the result.                                        |
| `cert renew <domain>`                                    | Orders a new ACME certificate now and waits for the result.                                                       |

## Example configurations

In `examples/configs/`, each passing `check-config` for its role (`tests/example_configs.rs`):

- `single-node.json`: one host with XDP, the panel on its own domain with Let's Encrypt, a proxied and
  a static site.
- `panel.json` and `worker.json`: a panel managing two workers over mTLS. The panel holds the domains
  and pushes them; a worker only knows how to reach the panel and which key it uses. Run the setup with
  `--generate-cluster-ca` on the panel, then copy `certs/cluster/ca.pem` and each worker's own
  `worker-<host>.pem` and `.key` to that worker.
- `behind-load-balancer.json`: L7 only behind a TCP load balancer sending PROXY protocol v2, with an
  upstream group and a backup backend, and the panel on a private address.
- `feeds.json`: uptime monitor and bitwire feeds, country sets from RIPEstat, ASN sets and groups,
  and the XDP sets they fill.
- `cache-rules.json`: ordered cache rules with custom keys, stale serving and collapsing, and
  automatic Under Attack mode.

Replace the placeholder API keys (`openssl rand -hex 32`, the same on the panel and its workers).
`server_secret_key` is left out: a node generates one on its first start, and a panel pushes its own.

## Configuration reference

Everything lives in `/etc/ditchddos/config.json` (`0600`, owned by the service account). Every field
has a default, so a file needs only what differs; the panel edits all of it. A node that has
`database_config_url` keeps its configuration in PostgreSQL's `ditch_configs` and follows changes.
As with a cluster push, a row never replaces the node's own settings, such as `node_id`, `role`,
`database_config_url`, `panel` (credentials and API tokens), `cluster`, `metrics`, `cache`, `reports`,
the bind addresses and the notification channels stay as config.json has them.

| Section                  | What it holds                                                                                                                                                                       |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `setup_completed`        | `false` runs the setup at the next start. Hand-written files leave it out.                                                                                                          |
| `role`                   | `mode` (`all`, `waf-only`, `panel-only`) and `xdp`, used when no mode flag is given.                                                                                                |
| `node_id`                | Unique per node: telemetry rows and `ditch_configs` rows are keyed by it.                                                                                                           |
| `server_secret_key`      | Signs clearance cookies and challenge tokens. Generated when missing or weak; shared across a cluster.                                                                              |
| `listeners`              | Bind addresses, ACME contact, connection limits, HTTP/1.1, HTTP/2 and QUIC limits, trusted proxies and PROXY protocol.                                                              |
| `ipv6`                   | `client_prefix` (64), the IPv6 prefix counted and banned as one client, `network_prefix` (48) and `network_factor` (16) for the wider count, and the node's `prefer` switch, below. |
| `panel`                  | Admin username, password hash, TOTP, session lifetime, `host`, `tls`, `allowed_networks`, `appearance`, `api_tokens` and `backups`, below.                                          |
| `cluster`                | `api_key`, `worker_nodes` (panel), `api_bind` (worker), `tls` with `cert_path`, `key_path`, `ca_path` for mTLS.                                                                     |
| `acme`                   | `auto_renew` (on) and `renew_before_days` (7), which a domain may override.                                                                                                         |
| `xdp`                    | `bpf_pin_dir`, `preset_*` switches, `.cidr` sets to mirror into the tries, `trusted_networks`, `limits` and the node's `node_limits`.                                               |
| `telemetry`              | `mode` (`off`, `overall`, `full`), `postgres_url`, retention. While a domain is under attack, `full` logs a sample of the refused requests; the counters stay exact.                |
| `metrics`                | `enabled` (on), `bind` (`127.0.0.1:9100`), `bearer_token`, `tls`; see [Monitoring with Prometheus](#monitoring-with-prometheus).                                                    |
| `logging`                | `format`: `text` or `json`.                                                                                                                                                         |
| `notifications`          | `discord`, `ntfy` and `email` channels and their `language` (kept on the panel node), and the attack detection thresholds every WAF node uses.                                      |
| `feeds`                  | Lists that update themselves into `ipsets/`, and the country sets, below.                                                                                                           |
| `under_attack`           | How Under Attack mode challenges and tightens, and when it turns on by itself, below.                                                                                               |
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

L7 uses the system allocator and hands memory a flood left free back to the system every 30
seconds. Measured locally after HTTP/2 and HTTP/3 floods of 100 000 to 180 000 requests a second,
RSS peaked near 100 MB and settled at 85 to 90 MB a minute later, against 43 MB idle. On a host with
1 or 2 GB, give the unit a drop-in with `MemoryHigh=` at about 70 % of the RAM, so that the kernel
reclaims from L7 first.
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
`trusted_proxies` lists CIDRs or sets in `ipsets/proxies/`; only those may name the client, through
`client_ip_header` (`x-forwarded-for`, `forwarded` or `none`) or `proxy_protocol` (`off`, `v1`, `v2`,
`any`, or per listener as `{ "http": …, "https": … }`).

Backends get `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto` and `X-Forwarded-Host` written by
DitchDDoS, never a client's `Forwarded`. `X-Forwarded-Port`, `X-Forwarded-Scheme`, `X-Forwarded-Ssl`,
`X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `X-Cluster-Client-IP` and `Fastly-Client-IP`
pass only from a trusted proxy, and `X-Original-URL`, `X-Rewrite-URL` and `X-Original-Host` never,
since proxies relay them as the client wrote them. A proxy domain's `pass_client_headers` lets named
ones through from anyone. A request with a body that a reused backend connection drops is sent again
on a new connection only for idempotent methods, or when none of it was written.

`panel.tls` is `{ "mode": "self_signed" }`, `{ "mode": "acme", "domain": … }` or
`{ "mode": "custom", "cert_path": …, "key_path": … }`. A panel on an IP address takes `self_signed` or
`custom`; a non-loopback panel without `tls` gets `self_signed`.

The panel guards itself, since no WAF stands in front of it. `panel.allowed_networks` (empty lets
anyone) is checked before the TLS handshake. One address or IPv6 `client_prefix` network holds at
most 16 of its 256 connections, and 64 are kept for loopback and for networks that hold a live
session. Sign-in allows five failures a minute per network and 30 from everyone together; past
those it pauses for all but loopback, refused before any password is hashed. Loopback always gets
in, so an SSH tunnel (`ssh -L 8998:127.0.0.1:8998`) reaches a panel bound to all addresses
whatever happens to the rest.

### Staying reachable

XDP drops by source address on every port, SSH included, so a geoblock, a feed or a ban that covers
the administrator shuts them out of the whole host. `xdp.trusted_networks` (Firewall, Trusted
networks in the panel) lists addresses or CIDRs that every node loads as L3 `trust` entries, together
with that node's own `panel.allowed_networks`: no list, country, feed or ban drops them, while the
per-source buckets, the stateless checks and the SYN proxy still apply. Bans that cover one are
refused without `force`, and feeds, country and ASN lists leave them out. Entries broader than `/8`
or `/12` are refused in `trusted_networks` and ignored in the allow list, so an allow list of
`0.0.0.0/0` trusts nobody. Add your address there before turning on geoblocks or feeds, and make
sure the provider's VNC or serial console works, so that `ditchddos-off` stays in reach: it turns XDP
and every L7 filter off at once and keeps them off across reboots until `ditchddos-on` (see the
[emergency switch](../README.md#emergency-switch)).

Each entry of `domains`:

| Field             | What it holds                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `domain`          | The name, or `*.example.com` for one label; an exact match wins over a wildcard.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `mode`            | `{ "type": "static", "root_dir": … }` (dot-files other than `/.well-known` are never served) or `{ "type": "proxy", "backend_url": … }`, or `backends` with `url`, `weight`, `backup`, plus `balancing` (`round_robin`, `least_connections`, `ip_hash`), `health_path`, `max_fails`, `verify_tls`, `ca_path`, `sni`, `http2` (HTTP/2 to HTTPS backends that offer it, on by default), `keepalive_connections` (idle HTTP/1.1 connections kept per backend, 64), `pass_client_headers` (below), `max_requests_per_backend` (requests in flight to one backend; more wait up to the connect timeout, then get `503`; unlimited by default) and `max_requests_per_client` (requests in flight from one client to the domain's backends, 256; more get `503`). |
| `tls`             | `{ "mode": "acme" }` (default) or `{ "mode": "custom", "cert_path", "key_path", "sync_to_workers" }`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `protocols`       | `http1`, `http2`, `http3`, `tls12`, `tls13`, all on.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `limits`          | Request body (2 MiB), backend timeouts, WebSocket limits, streams per connection. `write_timeout_ms` (30 s) also closes a connection, or resets an HTTP/3 stream, whose client takes nothing of a response for that long, and `max_response_secs` bounds a whole response (unlimited). A request body must keep `body_min_rate_bytes` (512 B/s) on average after `body_grace_secs` (10 s), or it gets a 408 and the connection is closed, since `read_timeout_ms` alone only bounds the gap between two pieces. A client must also take a response at `send_min_rate_bytes` (1 KiB/s) on average, measured over each 30 seconds spent waiting on it after the same grace, or its connection is reset (the HTTP/3 stream reset); waiting on the backend does not count.                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `optimization`    | Gzip (on, from 1 KiB), `brotli_enabled` and `zstd_enabled` for cached text (on; `gzip_enabled: false` turns all compression off), and the cache: ordered `cache.rules`, or the legacy extension list (on, 1 h), below.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `waf`             | IP lists, malicious, ASN and GeoIP set rules, anti-bot and JA4 actions with `custom_user_agents` and `unverified_crawler_action`, path filter with `lfi`, `sqli` and `xss`, rate limits (100 requests in 10 s, then a challenge; 300, then a one-hour ban), per-path rate limits, `under_attack` overrides, and `paused`, which forwards everything without rules, challenges or Under Attack mode (bans still apply).                                                                                                                                                                                                                                                                                                                                     |
| `challenge`       | `active_type` (`js_pow`, `managed`, `total_basic`, `math`, `color`, `balloons`, `turnstile`; `managed` scores browser signals and serves `managed_fallback` only when in doubt), tiers, clearance lifetime (30 min), proof-of-work difficulty (each solved puzzle buys one clearance), and `page_language`, which overrides the global one for this domain's challenge and error pages.                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `uptime_monitor`  | Lets uptime monitors through without challenges, verified by IP (default), user agent or both. A user agent alone lets anyone who copies it read the health answer without WAF rules or rate limits.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `error_pages`     | `empty_body`, `default_template` or `custom_html` with templates in `templates/errors/`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `cors`, `headers` | CORS answered at the edge, and request and response header rules with a security preset.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |

A WAF action is `pass`, `drop`, `challenge` or `full-drop` (which bans the client, at L3 when XDP
enforces), or an object such as `{ "action": "full-drop", "ban_secs": 86400 }` or
`{ "action": "challenge", "challenge": "turnstile" }`.

### Feeds

`feeds.sources` downloads lists on a schedule (`"manual"`, `{ "every": "12h" }` or
`{ "cron": "15 */6 * * *" }`) into `ipsets/<category>/<name>.cidr`, through guards that drop prefixes
broader than `/8` or `/16`, non-global addresses and protected ones from drop lists, refuse a result
under `min_entries` and hold one that shrank under `max_shrink_ratio` until "Apply anyway". Presets:
`hetrixtools`, `uptimerobot`, `betterstack` (uptime monitors), `bitwire_inbound` (bad networks,
every 6 h, up to 128 MiB), `googlebot` and `bingbot` (known bots, daily, in the `json` format,
which takes every quoted address or prefix), and from
[awesome-lists](https://github.com/mthcht/awesome-lists) `tor_exit` (every 6 h), `open_proxies`
(every 12 h, with a looser shrink guard since public proxies come and go by the hour) and `nordvpn`
(daily). Those three are bad networks only in that a domain may want to treat them apart: until its
`malicious_rules` names one, the default action for listed networks applies, so add a rule such as
`"tor_exit": "challenge"` before adding the preset if blocking is not what you want. The `columns`
format takes the first address on each line, with fields split by whitespace, commas, semicolons or
`|`, so it reads CSV lists; a line without digits is taken for a header.

An uploaded list (IP sets in the panel, `PUT /api/ipsets/{category}/{file}`) named `.txt`, `.csv`,
`.tsv`, `.json` or `.list`, or sent with `?format=txt|csv|json`, is rewritten as `<name>.cidr`: each
line is read as `.cidr` first and then as a table, JSON gives every quoted address, and prefixes
broader than `/8` or `/16` are left out. A `.cidr` upload is stored as it is. `"layers": ["xdp"]` on a malicious or GeoIP source keeps the list out of
L7's table while XDP enforces it whole; L7 loads it again within a second when XDP stops, and keeps
it on nodes with `trusted_proxies`, since XDP sees only the proxy there. XDP counts as enforcing only
while it is attached to every up interface that holds an address: one left out would let its traffic
past both layers, so L7 then keeps every set and checks bans itself, and logs the interfaces missing.

`feeds.countries` fills `ipsets/geoip/<ISO>.cidr`:

```json
"countries": {
  "provider": "ripe",
  "codes": ["CN", "RU", "PL", "DE"],
  "overrides": { "PL": "upload", "DE": "dbip" },
  "schedule": { "every": "24h" }
}
```

- `ripe` asks RIPEstat's `country-resource-list` one country at a time, 300 ms apart, at most every
  6 hours. It lists what the RIRs **registered** to a country, not where addresses are used: complete
  and free of upkeep, but it includes unannounced space and space used abroad.
- `upload` leaves the country to you: the IP sets upload (`<ISO>.cidr` or `<ISO>.txt`, ranges
  allowed) or `POST /api/countries/import` with a `.tar.gz` or `.zip` of country files, or a CSV with
  every country (`layout` `dbip_country_lite`, `maxmind_geolite2` from the vendor's zip, or `custom`
  columns). Countries RIPEstat or a feed fills are skipped.
- A feed name: a source with `"format": "csv"` or `"archive"` and `"category": "geoip"` fills the
  countries assigned to it from a vendor download. Its URL is treated as a secret.

`feeds.asns` fills `ipsets/asn/AS<n>.cidr` with what each AS announces in BGP (RIPEstat
`announced-prefixes`, through the same pacing and guards as the countries), and
`ipsets/asn/group-<name>.cidr` with the union of each group. Every AS a group names gets its own set
too, so the longest prefix can say which AS an address belongs to:

```json
"asns": {
  "numbers": ["AS13335"],
  "groups": { "hosting": ["AS16509", "AS14061", "AS24940"] },
  "schedule": { "every": "24h" }
}
```

A domain's `waf.asn_rules` (`{ "AS16509": "challenge", "group:hosting": "drop" }`) runs after the
malicious sets and before GeoIP. When an address is in several ASN sets, the AS announcing the
longest prefix decides: its own rule first, else the rules of the groups it belongs to. Path rules
can name `AS<n>` or `group:<name>` in `allowed_sources`. In XDP, `xdp.xdp_asn_sets` drops under the
`asn` preset (`preset_asn`), and `xdp.xdp_asn_pass_sets` whitelists, which also subtracts those
networks from every other drop list a feed writes. Like every pass set, it is a `trust` entry in XDP:
it exempts the networks from lists and bans, not from the SYN proxy or the per-source limits. Request logs and incidents name the AS. On a log
row, "Which AS is this address?" asks RIPEstat `network-info` from the panel, cached for a day, and
offers to add the AS. The routes are `GET /api/asns`, `POST /api/asns` (`{ "number", "group" }`),
`POST /api/asns/update`, `GET /api/asns/lookup?ip=`, `POST /api/asns/{AS<n>|group-<name>}/apply-held`
and `GET /api/asns/{name}/history`.

`ditchddos feeds update countries` and `ditchddos feeds update asns` run the RIPEstat jobs now;
`ditchddos feeds update` runs every feed and both jobs.

### Under Attack mode

While a domain is in the mode, every request that passes the ACME router, the ban check, the uptime
fast path, the whitelist and the WAF also needs a clearance of at least `challenge` (proof of work
by default, with `pow_extra_zeros` more). Rate limits are multiplied by `rate_limit_factor`, stale
cache entries are served for longer, and the challenge page says the site is under heightened
protection.

```json
"under_attack": {
  "auto": true,
  "auto_on_l3": false,
  "cluster_wide": false,
  "min_active_secs": 900,
  "auto_off_after_secs": 600,
  "challenge": "js_pow",
  "pow_extra_zeros": 1,
  "require_fresh": true,
  "clearance_ttl_secs": 600,
  "rate_limit_factor": 0.5,
  "cache_anonymous_html_secs": 0,
  "bypass_paths": [{ "match_type": "prefix", "pattern": "/api/" }],
  "bypass_sets": ["uptime-monitors"],
  "api_paths_action": "pass",
  "trusted_window_secs": 300,
  "new_client_policy": "challenge"
}
```

- **Switching.** By hand in the panel (Overview, the Domains list and each domain), with
  `POST /api/domains/{name}/under-attack` or `POST /api/under-attack` for every domain
  (`{ "mode": "on" | "off" | "auto", "for_secs": 3600 }`), or with
  `ditchddos under-attack on|off|auto|status [domain] [--for 1h]` on the node. A timed `off` holds
  automatic activation back for that long.
- **Automatically.** `auto` turns the mode on when the attack detector opens an L7 incident for the
  domain, on the node that sees it, without asking the panel; `auto_on_l3` does so for every domain of
  a node with an L3 incident; `cluster_wide` has the panel turn it on everywhere. It stays on for at
  least `min_active_secs` and turns off `auto_off_after_secs` after the incident ends.
- **Fresh clearances.** With `require_fresh`, a clearance issued before the mode turned on is
  refused. Clearance cookies carry the time they were issued for this; those issued by earlier
  releases carry none and are never fresh. `clearance_ttl_secs` shortens the clearances issued while
  the mode is on.
- **API paths.** A fetch call cannot solve a challenge page, so `bypass_paths` and `bypass_sets` (IP
  sets, `AS<n>`, `group:<name>` or addresses) are never challenged. `api_paths_action` `pass` leaves
  them to the rate limits; `drop` refuses them.
- **Clients seen before the attack.** Apps that cannot solve a challenge (a Matrix client, say) keep
  working: a client that made a request the WAF let through, with no refusal or rate limit since, in
  the `trusted_window_secs` before the mode turned on is never challenged. Nothing is learned while
  the mode is on, a violation removes the standing, and a violation blocks new standing for the same
  window. Whitelisted addresses and uptime monitors are never challenged either. Everyone else
  without a clearance gets `new_client_policy`: `challenge`, or `drop` to refuse with 403.
- **L3.** On a node where any domain is in the mode, `xdp.under_attack.synproxy` (`on` by default)
  forces the SYN proxy on, and `xdp.under_attack.limits` (shaped like `xdp.node_limits`) tightens the
  XDP limits.
- **State.** The panel's switches are in `state/under_attack.json`, pushed to every worker; a node's
  own automatic activations are in `state/under_attack-local.json`. Both survive a restart.
- **Visibility.** Notifications `under_attack_on` and `under_attack_off`, the gauge
  `ditchddos_under_attack{domain,source}`, the activity log for manual changes, and a badge in the
  panel while any domain on any node is in the mode.

A domain's `waf.under_attack` holds any of the same fields, which then replace the global ones for
that domain.

### Cache rules

`optimization.cache.rules` are tried in order, and the first match decides. Without them, the legacy
`cache_enabled`, `cache_ttl_secs`, `override_cache_control` and `cached_extensions` act as one rule
named `legacy`.

```json
"cache": {
  "rules": [
    { "id": "api", "when": { "match_type": "prefix", "pattern": "/api/" }, "action": "bypass" },
    { "id": "static", "when": { "extensions": [".css", ".js", ".woff2", ".mp4"] }, "action": "cache",
      "edge_ttl": { "mode": "override", "secs": 86400 },
      "browser_ttl": { "mode": "override", "secs": 3600 }, "key": { "query": "ignore" } }
  ],
  "serve_stale": { "while_revalidate_secs": 60, "if_error_secs": 86400 },
  "collapse_misses": true,
  "max_object_bytes": 67108864,
  "collapse_max_bytes": 8388608,
  "collapse_wait_ms": 5000
}
```

- **Conditions** (`when`): `match_type` and `pattern` (exact, prefix or regex), `extensions`,
  `methods` (GET and HEAD when empty), `hosts`, `query` (`present` or `absent`), `headers`
  (`{ "name", "equals" }`) and `cookies`.
- **TTLs.** `edge_ttl` is `respect_origin` (Cache-Control and Expires, else `default_secs`) or
  `override`; `status_ttl` sets one per status or class (`"404": 60`, `"5xx": 0`); `browser_ttl` is
  `respect` or `override`.
- **Key.** Domain, host, path and encoding always count. `key.query` is `include` (sorted),
  `ignore`, `{ "only": [...] }` or `{ "except": [...] }`; `key.headers` and `key.cookies` add more.
  A `Vary` on anything else is not stored unless the rule has `ignore_vary`.
- **Never stored:** answers that set cookies (unless `strip_set_cookie`, and never DitchDDoS's own),
  answers to requests with `Authorization`, `no-store` under `respect_origin`, `private` unless an
  `override` rule sets `cache_private`, answers to a rule with `extensions` whose `Content-Type`
  does not fit the requested one (a page or JSON under `.css`, `.js`, an image or a font), and
  challenge and error pages. Headers outside the key are not forwarded to the backend.
- **Ambiguous paths** never meet a rule: `;` parameters, backslashes, empty or dot segments,
  encoded `/`, `\`, `;`, `.`, `%`, `?`, `#` or controls, and trailing dots or spaces. Other escapes
  are decoded for matching; the key keeps the path as sent.
- **Serving.** HEAD from the GET entry, ranges as `206`, conditionals as `304`, `Age`, and `X-Cache`
  (`HIT`, `MISS`, `EXPIRED`, `STALE`, `UPDATING`, `REVALIDATED` or `BYPASS`). An expired entry with a
  validator is revalidated; `serve_stale` serves it during one background refresh, or while the
  backend fails. On a miss only one request per key reaches the origin; the others wait for it.
- **Purge.** `POST /api/domains/{name}/purge` with `{ "urls": [], "prefixes": [], "tags": [] }` on
  every node; tags come from the origin's `Cache-Tag`, which clients never see.

The node's top-level `cache.disk` keeps objects larger than `ram_max_object_bytes` (1 MiB) in files,
least recently used out first, across restarts:

```json
"cache": { "disk": { "path": "/var/cache/ditchddos", "max_bytes": 10737418240 } }
```

The unit's `CacheDirectory=ditchddos` makes `/var/cache/ditchddos` writable for the service. A
directory that cannot be used leaves the tier off and says so in the journal.

### File inclusion (LFI)

`waf.path_filter.lfi` catches traversal, absolute paths to well-known files, stream wrappers and NUL
bytes in the path, the query (`inspect_query`), cookies (`inspect_cookies`) and the first
`inspect_form_body_bytes` of form bodies, after `%u`, full-width and repeated percent decoding.
`extra_targets` adds files of your own to the built-in list. Each finding has its own rule ID
(`lfi-traversal`, `lfi-target`, `lfi-wrapper`, `lfi-nul`) in logs and metrics.

### SQL injection, XSS and User-Agent rules

`waf.path_filter.sqli` and `waf.path_filter.xss` are off by default, since their patterns can appear
in honest input. Each takes `enabled`, `action` (`drop` by default), `inspect_path`,
`inspect_query`, `inspect_cookies` and `inspect_form_body_bytes`, and decodes values as the LFI
filter does, plus numeric HTML entities for XSS. Rule IDs name what matched: `sqli-tautology`,
`sqli-union`, `sqli-stacked`, `sqli-time`, `sqli-comment`, `sqli-function`, `sqli-schema`,
`xss-script`, `xss-handler`, `xss-uri`, `xss-tag`, `xss-dom` and `xss-attribute`. When several
filters read form bodies, the largest limit is buffered and each filter reads up to its own.

`waf.anti_bot.custom_user_agents` is checked before the built-in bot categories, in order:
`{ "id", "pattern", "match_type": "contains" | "exact" | "regex", "action" }`, with rule ID `ua:<id>`;
`pass` exempts a client from the categories. `unverified_crawler_action` (`pass` by default) applies
to a crawler User-Agent from outside every `ipsets/bots/` set, as `bot:unverified-crawler`, and only
once at least one such set is loaded.

### User-Agent sets

The bot categories are User-Agent sets. Seven are built in, generated by `tools/agent_sets.py` from
[Crawler-Detect](https://github.com/JayBizzle/Crawler-Detect),
[ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) and
[awesome-lists](https://github.com/mthcht/awesome-lists) (all MIT, see `src/agents/builtin/NOTICE.md`):

| Category         | Action field                   | Rule ID             | Holds                                                   |
|------------------|--------------------------------|---------------------|---------------------------------------------------------|
| `search_crawler` | `crawlers_action`              | `bot:crawler`       | Search engines and link previews                        |
| `seo`            | `seo_action`                   | `bot:seo`           | SEO and backlink crawlers                               |
| `ai_crawler`     | `ai_scrapers_action`           | `bot:ai-scraper`    | AI crawlers, assistants and data scrapers               |
| `malicious`      | `scanners_action`              | `bot:scanner`       | Scanners, exploit tools and malware                     |
| `tool`           | `cli_tools_action`             | `bot:cli-tool`      | HTTP libraries and command line tools                   |
| `uptime_monitor` | `agent_rules.uptime_monitor`   | `agents:<category>` | Uptime and health check services                        |
| `other_bot`      | `agent_rules.other_bot`        | `agents:<category>` | Every other crawler Crawler-Detect knows                |

`agents/<category>/<name>.txt` adds a set: to a built-in category under its name, or to a category of
your own (lowercase letters, digits, `-` and `_`, 64 categories at most). A line is a glob matched
against the whole User-Agent without regard to case, where `*` stands for any run of characters
(`*GPTBot*` contains, `curl/*` starts with, a line without `*` is the exact User-Agent), or `re:` and
a regular expression that may match anywhere. A pattern that matches an ordinary browser is left out
and counted, whatever set it is in. The sets load and reload with the IP sets, and are synced to
workers as files of the `agents` kind, so update every node together.

`waf.anti_bot.agent_rules` gives an action to `uptime_monitor`, `other_bot` and custom categories
(`{ "partners": "pass", "other_bot": "challenge" }`); a category without an entry passes. In
advanced mode, the `agent_set` field takes category names, and `source` gains `other_bot`.

The panel (IP sets, User-Agent sets) uploads text, CSV or JSON, or pasted lines, and normalizes them
into this grammar: `PUT /api/agents/{category}/{name}?format=txt|csv|json&syntax=auto|glob|regex|contains|exact&column=&keep_column=&keep_values=`
(`dry_run=true` previews). `auto` reads `re:` and `/…/` as regexes, a `*` as a glob and anything
else as contained; CSV finds the column by a header such as `user_agent` or `http_user_agent`, and
JSON takes an array of strings or objects, an object under `patterns` or `agents`, or the keys of an
object as in ai.robots.txt. `POST /api/agents/test` (`{ "user_agent" }`) names the categories an
agent falls into and the pattern that put it there.

`agents.sources` downloads such lists on a schedule, on the nodes that fetch feeds, with the same
options plus `min_entries` and `max_shrink_ratio`; they share names, state, history and
`POST /api/feeds/{name}/update` with the IP feeds. Presets: `crawler_detect` (`other_bot`),
`ai_robots_txt` (`ai_crawler`) and `awesome_suspicious_agents` (`malicious`, the rows graded `none`
or `low` for false positives):

```json
"agents": {
  "sources": [
    { "name": "ai_robots_txt", "preset": "ai_robots_txt" },
    { "name": "partners", "category": "partners", "url": "https://example.com/bots.csv",
      "format": "csv", "column": "agent", "syntax": "contains" }
  ]
}
```

### Expression rules

In `advanced` mode a domain's `expression_rules` run in order. Negated tests of one field joined by
OR mean "is none of these": `client_ip is not A OR client_ip is not B` blocks only clients outside
both A and B, as `client_ip not_in [A, B]` would, where read literally it would hold for everyone.

### Panel API tokens, restore points and appearance

`panel.api_tokens` holds tokens for scripts, made under Account: send `Authorization: Bearer ddp_…`
to `/api`. Only a SHA-256 digest is stored, a token is shown once, `read` tokens may only `GET`, and
no token reaches the account routes. `ditchddos admin` password resets revoke them all.

`panel.backups` (`every_hours`, 0 is off; `keep`, 14; `include_sets`; `include_templates`) writes
restore points to `state/backups/` (`0600`, secrets kept). The routes are `GET /api/backup/points`,
`POST /api/backup/points`, `PUT /api/backup/schedule`, `GET` and `DELETE /api/backup/points/{name}`,
and `POST /api/backup/points/{name}/preview|apply`.

`panel.appearance` is `{ "theme": "dark" | "light", "accent": "orange" | "red" | "blue" | "green" |
"purple" | "yellow", "language": "en" | "pl" }`, which the panel also keeps in the browser so it applies
before the first paint. Without `language` each browser gets the first of its languages there is a
translation for.

### Languages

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

### SYN proxy and QUIC validation

`xdp.synproxy` sets `mode` (`off`, `on`, `auto`), when `auto` turns it on (`auto_above_pps` SYNs a
second for `auto_after_secs`) and off again (`auto_off_after_secs`), the SYN-ACK budget
(`synack_max_pps`, `synack_burst`) and how long a source that completed a handshake skips cookies
(`validated_ttl_secs`). `xdp.quic` sets `enabled` and the per-source rates of Initial packets and of
unknown versions. The L3 README explains both.

### Attack signatures

A botnet that keeps every address under the limits still tends to share a TLS stack, a header
order or a query shape. While a domain is under attack, the node looks for the smallest combination
of JA4, User-Agent, header order, method and query parameter names that covers 80 % of the attack
and at most 1 % of normal traffic, and offers it in the panel's Under Attack view
(`waf.auto_signatures.mode` `suggest`, the default) or applies it at once (`enforce`), as a
challenge or a block (`waf.auto_signatures.action`). Clients with a clearance are never stopped by
one; see `docs/api/general/under-attack.md`.

### API protection

`waf.api` on a domain names its API paths, which Under Attack mode never challenges, and can hold
a contract imported from an OpenAPI 3 JSON document (unknown endpoints 404, wrong methods 405,
bodies that break the schema 400), API keys or JWT authentication (HS256, or RS256 and ES256 from a
JWKS URL) and a limit per key or token subject. `mode` `log`, the default, only records what
`enforce` would refuse. See `docs/api/domain/api-protection.md`.

### OWASP CRS subset

`waf.crs` on a domain runs rules in OWASP CRS format with anomaly scoring at paranoia level 1 or
2, per-domain thresholds and exclusions by rule id or range and path, in `log` or `enforce` mode.
A rule set covering the main CRS attack families is bundled; `crs_feed.url` fetches newer rules.
Rules are compiled into regex and phrase sets per transformation chain (`cargo bench --bench
crs_rules`: about 10 µs for a typical request at PL1). See `docs/api/domain/WAF.md`.

### Checking protection

The panel's "Check protection" view (token permission `simulation`, never part of full access)
runs the L3 self-test, which sends crafted floods, amplification, fragments and firewall and
protocol cases through the live XDP program with `BPF_PROG_TEST_RUN`, and short L7 attacks
(slowloris, slow body, HTTP/2 rapid reset, a scripted bot) against this node over loopback, or from
a worker against another node over the network. Each part is capped at 30 seconds, 500 requests a
second and 200 connections, and a watchdog stops the run when the node stops answering. See
`docs/api/general/simulation.md`.

### Host firewall and services

`xdp.firewall` sets the XDP port firewall: `mode` (`no_block`, `allow_selected`, `deny_selected`),
`ssh_port`, `rules` (`proto` `tcp`, `udp` or `tcp_udp`, `ports` as `22` or `"1000-2000"`, optional
`sources` and `comment`), `admin_networks`, `icmp` (`allow`, `limit`, `deny`), `confirm_secs` (120)
and `flow_ttl_secs` (300). Nothing is filtered until `ssh_port` is set, and `check-config` warns
when nothing listens on it. This node's listeners, HTTP/3, the SSH port and declared services stay
open in every mode; the trusted networks, `panel.allowed_networks` and `admin_networks` pass every
rule. A stricter change from the panel is undone after `confirm_secs` unless it is confirmed.

`xdp.protocols` declares services filtered by protocol: `wireguard` (`port`, `peers`), `dns`
(`port`, `role` `authoritative` or `resolver`, `clients`), `ftp` (`control_port`, `passive_ports`)
and `ssh` (`port`, `new_per_min`, `burst`, `ban_after`, `ban_window_secs`, `ban_secs`), with shared
rates `wireguard_handshake_pps`, `dns_query_pps` and `dns_drop_any`. With either section set, L7
owns the firewall maps; without both, `ditchddos-xdp firewall` keeps them. The L3 README explains
the datapath, the lock-out guard and how replies to the host's own connections pass.

### Event export

`event_export.sinks` sends events beyond the panel: requests (every one, or only those the WAF
stopped, optionally one in `sample_one_in`), bans and unbans, incidents, Under Attack switches, and
configuration changes and other panel activity. Each sink names its `events`, `domains`,
`min_severity` (`debug` … `error`) and a `queue`; emitting never waits on a sink, and what does not
fit is dropped and counted in `ditchddos_export_events_total{outcome="dropped"}`.

| `target.type` | Sends |
| --- | --- |
| `syslog` | RFC 5424 to `address` over `udp` (one event per datagram), `tcp` or `tls` (octet counted), `facility` 16 by default |
| `file` | JSON lines to `path` (relative to the base directory), renamed to `.1` … `.keep` past `max_bytes` |
| `stdout` | JSON lines, for the journal |
| `loki` | Loki's push API with `labels`, an optional `tenant` and Basic auth |
| `otlp` | OpenTelemetry logs over OTLP/HTTP (JSON) with optional `headers` |

```json
"event_export": { "sinks": [
  { "name": "siem", "target": { "type": "syslog", "address": "10.0.0.5:6514", "transport": "tls" },
    "events": ["ban", "incident", "under_attack", "activity"] },
  { "name": "loki", "target": { "type": "loki", "url": "https://loki.example", "labels": { "env": "prod" } },
    "requests": "stopped", "sample_one_in": 10 }
] }
```

Request paths are exported without their query. Like the notification channels, sinks are node
settings that a cluster push never carries, except to an edge that takes the `alerts` scope. Grafana
dashboards for both the metrics and the Loki events are in `docs/grafana/`.

### The base directory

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

## Monitoring with Prometheus

Every node, whatever its role, serves its own metrics in the Prometheus text format at
`GET /metrics`. Prometheus scrapes each node directly: a cluster is one scrape job with one target
per node, and the panel does not aggregate them. A step-by-step guide with Grafana dashboards is in
[`docs/prometheus.md`](docs/prometheus.md); the panel shows the same guide under
**Settings → Metrics and logs**.

### Enabling the endpoint

```json
"metrics": {
  "enabled": true,
  "bind": "127.0.0.1:9100",
  "bearer_token": "output-of-openssl-rand-hex-24",
  "tls": { "cert_path": "certs/custom/metrics.crt", "key_path": "certs/custom/metrics.key" }
}
```

| Field          | Default          | Meaning                                                                                                                                                                   |
| -------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`      | `true`           | Serve the endpoint at all.                                                                                                                                                |
| `bind`         | `127.0.0.1:9100` | Listening address. Anything outside loopback requires `tls`, or the node refuses to start, because the metrics name your domains and rules.                               |
| `bearer_token` | none             | When set, every scrape must send `Authorization: Bearer <token>`; others get `401`. At least 16 characters. Without it, anyone who reaches the port can read the metrics. |
| `tls`          | none             | `cert_path` and `key_path` of the certificate the endpoint serves; relative paths resolve against the base directory.                                                     |

- `metrics` is node-local: a panel never pushes it, so each node keeps its own token and
  certificate. Changing `bind` or `tls` needs a restart; the token is read on every scrape.
- A port already in use (node_exporter also defaults to `9100`) is logged and the node keeps
  filtering without metrics. Pick another `bind` in that case.
- The endpoint takes at most 16 connections, answers only `GET /metrics`, and serves one scrape at a
  time, since reading the ban maps costs a system call per entry. A scrape interval of 15 to 60
  seconds is plenty.
- `ditchddos check-config` reports an unusable `metrics` section before the node starts.

Check it on the node:

```sh
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9100/metrics | grep '^ditchddos_' | head
```

### Scrape configuration

A Prometheus on the same host as a single node:

```yaml
scrape_configs:
 - job_name: ditchddos
   scrape_interval: 15s
   authorization:
    type: Bearer
    credentials_file: /etc/prometheus/ditchddos.token
   static_configs:
    - targets: ["127.0.0.1:9100"]
```

A cluster scraped over the network, with every node's `metrics.bind` on `0.0.0.0:9100`, a
certificate in `metrics.tls` and the same token:

```yaml
scrape_configs:
 - job_name: ditchddos
   scrape_interval: 15s
   scheme: https
   authorization:
    type: Bearer
    credentials_file: /etc/prometheus/ditchddos.token # the token alone, mode 0600
   tls_config:
    ca_file: /etc/prometheus/ditchddos-ca.crt # the CA, or each self-signed certificate
   static_configs:
    - targets: ["panel.example.net:9100", "edge-1.example.net:9100", "edge-2.example.net:9100"]
      labels:
       cluster: production
```

Nodes with different tokens need a job each. Restrict port `9100` to the Prometheus server's address
in your firewall as well; the endpoint is not behind the WAF. The metrics carry no node label of
their own: Prometheus's `instance` label tells the nodes apart.

### What is exported

Counters count since the node started (the XDP ones since the pinned maps were created), so always
take a `rate()` or `increase()`. A family appears once it has a value: the XDP families only on a
node with the filter attached, ACME ones only for ACME domains, cluster ones only on a panel.

| Metric                                                        | Type      | Labels                     | Meaning                                                                                                                                                                                                                                             |
| ------------------------------------------------------------- | --------- | -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ditchddos_requests_total`                                    | counter   | `domain`, `action`, `rule` | Requests by WAF verdict (`pass`, `drop`, `full-drop`, `challenge`) and the rule that decided them (`none` when no rule did).                                                                                                                        |
| `ditchddos_request_duration_seconds`                          | histogram | `domain`                   | Time from a request's arrival until the response head was ready.                                                                                                                                                                                    |
| `ditchddos_backend_duration_seconds`                          | histogram | `domain`                   | Time from picking a backend until its response head arrived.                                                                                                                                                                                        |
| `ditchddos_backend_errors_total`                              | counter   | `domain`, `kind`           | Failed backend attempts: `connect_timeout`, `connect`, `write_timeout`, `read_timeout`, `protocol`, `config`, `unavailable`, `server_error`, `saturated` (at `max_requests_per_backend`), `client_limit` (at `max_requests_per_client`).            |
| `ditchddos_header_rules_skipped_total`                        | counter   | `domain`                   | Header rules left out because a variable made their value invalid.                                                                                                                                                                                  |
| `ditchddos_active_connections`                                | gauge     | `protocol`                 | Open client connections: `http1`, `http2`, `http3`.                                                                                                                                                                                                 |
| `ditchddos_under_attack`                                      | gauge     | `domain`, `source`         | 1 while Under Attack mode is on, by `manual` or `auto`.                                                                                                                                                                                             |
| `ditchddos_client_tables_full_total`                          | counter   | `table`                    | New clients a full per-client table left out: `rate_limit`, `rate_limit_network`, `scan`, `trust`, `pow_salts`, `upstream_clients`.                                                                                                                 |
| `ditchddos_cache_requests_total`                              | counter   | `domain`, `result`         | Cacheable requests, `hit` or `miss`.                                                                                                                                                                                                                |
| `ditchddos_cache_hits_total`, `_misses_total`, `_stale_total` | counter   | `domain`, `rule`           | Hits, misses and stale answers by cache rule.                                                                                                                                                                                                       |
| `ditchddos_cache_collapsed_waiters_total`                     | counter   | `domain`, `rule`           | Misses that waited on an origin request already in flight.                                                                                                                                                                                          |
| `ditchddos_cache_bytes_served_total`                          | counter   | `domain`, `rule`           | Body bytes served from the cache.                                                                                                                                                                                                                   |
| `ditchddos_bans_active`                                       | gauge     | `preset`                   | Live bans by the preset that issued them.                                                                                                                                                                                                           |
| `ditchddos_xdp_enforced`                                      | gauge     |                            | 1 while XDP drops banned addresses, 0 while L7 refuses them itself.                                                                                                                                                                                 |
| `ditchddos_xdp_packets_total`                                 | counter   | `verdict`                  | Packets XDP let through: `passed`, `whitelisted`, `non_ip`.                                                                                                                                                                                         |
| `ditchddos_xdp_dropped_packets_total`                         | counter   | `preset`                   | Packets XDP dropped, by preset (`malformed`, `ditchddos`, `ratelimit`, `manual`, `geoblock`, `malicious`, `anti_amp`, `tls_anomaly`, `quic_anomaly`, `synflood`, `icmp`, `fragment`, `l4_anomaly`, `byte_rate`, `manual_block`, `asn`, `synproxy`). |
| `ditchddos_xdp_synproxy_active`                               | gauge     |                            | 1 while the SYN proxy answers SYNs with cookies.                                                                                                                                                                                                    |
| `ditchddos_xdp_synproxy_kernel_support`                       | gauge     |                            | 1 with full cookie completion, 0 in `budget_only`.                                                                                                                                                                                                  |
| `ditchddos_xdp_synproxy_validated_sources`                    | gauge     |                            | Sources that completed a cookie handshake and skip cookies.                                                                                                                                                                                         |
| `ditchddos_xdp_synproxy_events_total`                         | counter   | `event`                    | `syn`, `synack_sent`, `budget_drop`, `egress_drop`, `cookie_ok`, `cookie_bad`, `validated_pass`, `validated_capped`, `assign_failed`, `shape_drop`.                                                                                                 |
| `ditchddos_xdp_quic_keyed`                                    | gauge     |                            | 1 while XDP checks QUIC connection IDs against this node's key.                                                                                                                                                                                     |
| `ditchddos_certificate_expiry_timestamp_seconds`              | gauge     | `domain`, `source`         | When the domain's certificate expires (Unix time).                                                                                                                                                                                                  |
| `ditchddos_acme_last_renewal_success`                         | gauge     | `domain`                   | 1 if the last ACME order succeeded.                                                                                                                                                                                                                 |
| `ditchddos_acme_last_renewal_timestamp_seconds`               | gauge     | `domain`                   | When the last ACME order ended.                                                                                                                                                                                                                     |
| `ditchddos_acme_next_renewal_timestamp_seconds`               | gauge     | `domain`                   | When the next order is due; absent while auto-renew is off.                                                                                                                                                                                         |
| `ditchddos_acme_renewal_failures`                             | gauge     | `domain`                   | ACME orders that failed in a row.                                                                                                                                                                                                                   |
| `ditchddos_feed_last_success_timestamp_seconds`               | gauge     | `feed`                     | When the feed last fetched a usable list.                                                                                                                                                                                                           |
| `ditchddos_feed_entries`                                      | gauge     | `feed`, `family`           | Prefixes in the feed's set after aggregation, per address family.                                                                                                                                                                                   |
| `ditchddos_feed_failures_total`                               | counter   | `feed`                     | Feed runs that failed or a guard rejected.                                                                                                                                                                                                          |
| `ditchddos_cluster_node_in_sync`                              | gauge     | `node`                     | On a panel: 1 if the worker ended the last sync round in sync.                                                                                                                                                                                      |
| `ditchddos_cluster_node_last_success_timestamp_seconds`       | gauge     | `node`                     | On a panel: when the worker was last fully in sync.                                                                                                                                                                                                 |
| `ditchddos_telemetry_events_dropped_total`                    | counter   |                            | Telemetry events dropped because the writer fell behind.                                                                                                                                                                                            |
| `ditchddos_panics_total`                                      | counter   |                            | Panics since the process started; one in a critical task also restarts the node.                                                                                                                                                                    |

Both histograms use the buckets 1, 5, 10, 25, 50, 100, 250, 500 ms and 1, 2.5, 5, 10 s, and expose
the usual `_bucket`, `_sum` and `_count` series. Only configured domains appear in `domain`, so a
flood of random `Host` headers adds no series.

### Queries

| Question                         | PromQL                                                                                                        |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Requests per second by verdict   | `sum by (action) (rate(ditchddos_requests_total[1m]))`                                                        |
| Share of requests stopped        | `sum(rate(ditchddos_requests_total{action!="pass"}[5m])) / sum(rate(ditchddos_requests_total[5m]))`           |
| Top rules that stopped requests  | `topk(10, sum by (rule) (rate(ditchddos_requests_total{action!="pass"}[5m])))`                                |
| 95th percentile response time    | `histogram_quantile(0.95, sum by (le, domain) (rate(ditchddos_request_duration_seconds_bucket[5m])))`         |
| Backend errors per second        | `sum by (domain, kind) (rate(ditchddos_backend_errors_total[5m]))`                                            |
| Cache hit ratio                  | `sum(rate(ditchddos_cache_requests_total{result="hit"}[5m])) / sum(rate(ditchddos_cache_requests_total[5m]))` |
| XDP drops per second by preset   | `sum by (instance, preset) (rate(ditchddos_xdp_dropped_packets_total[1m]))`                                   |
| SYN-ACKs held back by the budget | `rate(ditchddos_xdp_synproxy_events_total{event="budget_drop"}[1m])`                                          |
| Live bans                        | `sum by (instance, preset) (ditchddos_bans_active)`                                                           |
| Days until a certificate expires | `(ditchddos_certificate_expiry_timestamp_seconds - time()) / 86400`                                           |

### Alerting rules

```yaml
groups:
 - name: ditchddos
   rules:
    - alert: DitchDDoSDown
      expr: up{job="ditchddos"} == 0
      for: 2m
    - alert: DitchDDoSXdpNotEnforced
      expr: ditchddos_xdp_enforced == 0
      for: 2m
      annotations:
       summary: "XDP is not dropping banned addresses on {{ $labels.instance }}"
    - alert: DitchDDoSEmergencyBypass
      expr: ditchddos_emergency_bypass == 1
      for: 30m
      annotations:
       summary: "{{ $labels.instance }} has filtered nothing for 30 minutes (ditchddos-emergency off)"
    - alert: DitchDDoSCertificateExpiring
      expr: (ditchddos_certificate_expiry_timestamp_seconds - time()) < 7 * 86400
      annotations:
       summary: "The certificate of {{ $labels.domain }} expires within a week"
    - alert: DitchDDoSAcmeFailing
      expr: ditchddos_acme_renewal_failures >= 3
      annotations:
       summary: "ACME renewal of {{ $labels.domain }} failed {{ $value }} times in a row"
    - alert: DitchDDoSFeedStale
      expr: time() - ditchddos_feed_last_success_timestamp_seconds > 3 * 86400
      annotations:
       summary: "Feed {{ $labels.feed }} has not updated for three days"
    - alert: DitchDDoSNodeOutOfSync
      expr: ditchddos_cluster_node_in_sync == 0
      for: 10m
      annotations:
       summary: "Worker {{ $labels.node }} does not run the panel's configuration"
    - alert: DitchDDoSUnderAttack
      expr: max by (instance, domain) (ditchddos_under_attack) == 1
      annotations:
       summary: "{{ $labels.domain }} is in Under Attack mode on {{ $labels.instance }}"
    - alert: DitchDDoSPanicked
      expr: increase(ditchddos_panics_total[15m]) > 0
      annotations:
       summary: "DitchDDoS panicked on {{ $labels.instance }}; the journal names the place"
```

Attack detection itself is built in, with DDoS reports in the panel and the notification channels;
these rules cover what a node cannot report about itself, such as being down.

## Upgrade notes

Take a restore point or a backup before any upgrade: unknown keys in `config.json` are refused, so
once a newer binary writes a new key, an older one no longer starts on that file.

To v0.9.0-beta.1: `ditchddos.service` is now `Type=notify` with `WatchdogSec=30s`; reinstall the unit
with the binary (`install.sh` and `make install` do), since the older unit does not expect the
readiness message and a newer binary under it works but is not watched. API protection with JWT
refuses tokens without `exp` unless `require_exp` is `false`. L7 now uses the system allocator
instead of mimalloc, which takes much less memory after a flood. `ditchddos-xdp@.service` is now
`WantedBy=ditchddos.service` instead of `RequiredBy=`: L7 starts without the filter when it cannot
attach, and stopping the filter no longer stops L7. `make install-l3` (and so `install.sh`) enables
each instance again so that its link moves from `ditchddos.service.requires` to `.wants`; after a
manual install, run `systemctl reenable ditchddos-xdp@IFACE`. The loader falls back to generic mode
when the driver refuses native XDP, where it used to fail. The emergency switch `ditchddos-off` /
`ditchddos-on` is new, and `install.sh` takes actions (install, update, repair, uninstall, status)
and checks a signature on the release; an older `install.sh` still installs this release. Releases
before this one shipped a BPF object built with clang 14, which the verifiers of 6.1 and 6.8 refuse:
on Debian 12 and Ubuntu 24.04 the filter never attached, and under the old `Requires=` link L7 did
not start either. The update starts both again. Building from source now needs clang 18 or newer
(`scripts/install-clang.sh`). WAF, scan and Under Attack bans skip addresses in
`xdp.trusted_networks` and `panel.allowed_networks`, which such a ban could only lock out later.

To the User-Agent sets release: update every node together. `agents` files are a new synced kind,
and `agents`, `waf.anti_bot.agent_rules` and the `agent_set` expression field are new keys that older
nodes refuse. The built-in bot lists are much longer, so check the `seo_action`, `ai_scrapers_action`
and `cli_tools_action` of each domain. The public HTTP, HTTPS and QUIC listeners on `0.0.0.0` now
also take IPv6 without `ipv6.prefer`; open the IPv6 ports in your firewall, or bind them to an IPv4
address to keep the old behaviour. In expression rules, `is not` tests of one field joined by OR now
mean "is none of these".

To the production-readiness release: `panel.allowed_networks` and the new `xdp.trusted_networks` are
loaded at L3 as `trust` (the `trusted` set in the sync report) and left out of feed, country and ASN
lists, so check the allow list before upgrading. `ditchddos-xdp attach` now sizes the ban and rate
tables by the RAM (the L3 README has the figures), but only when it creates them: existing pins keep
their size until they are removed after a detach.

To the trusted-ranges release: update `ditchddos-xdp` with L7, then run `attach` again
(`systemctl reload ditchddos-xdp@IFACE`). Pass sets (uptime monitors and the `xdp_*_pass_sets`) are
now written as `trust` entries, which skip drop lists and bans but no longer the SYN proxy, the
per-source buckets or the stateless checks, because any of these ranges can be spoofed. An older L3
object reads `trust` as no rule at the longest match, so drop lists still miss those sources while
their bans apply. `attach` no longer passes RFC 1918, CGNAT and ULA space unchecked: it trusts
loopback, link-local and the private prefixes of this host's interfaces, and removes the old entries.
A load balancer in front of the node that aggregates many clients needs `ditchddos-xdp cidr add pass`
for its address, or the per-source buckets will meter it. Update every node together:
`xdp.synproxy.validated_syn_pps` and `validated_syn_burst` (100 and 200: SYNs per second and validated
address that skip the proxy) and `xdp.quic.cid_pps` and `cid_burst` (100 000 and 200 000: packets
per connection ID this server issued, from all sources together) are new keys, which older nodes
refuse. Validation now covers the exact address instead of the bucket prefix, so an IPv6 client that
changes its address completes one cookie handshake again.

To the localized release: update every node together. A pushed configuration now carries
`notifications.language`, which older nodes refuse as an unknown field. The other new keys,
`page_language`, `challenge.page_language`, a channel's `language` and `panel.appearance.language`,
all have defaults.

From Stage 7 to the panel overhaul:

1. **Update every node together.** A new set category, `bots`, is synced as files of that kind, which
   older workers refuse.
2. **New keys**, all with defaults: `panel.appearance`, `panel.api_tokens`, `panel.backups`,
   `waf.paused`, `waf.path_filter.sqli`, `waf.path_filter.xss`, `waf.anti_bot.custom_user_agents`,
   `waf.anti_bot.unverified_crawler_action`, the `bots` feed category and the `json` feed format.
3. **Panel addresses.** Views moved: a domain's pages are under `#/d/<domain>/…`, the firewall is
   `#/xdp` and statistics are `#/analytics`; old bookmarks are redirected. The panel's CSP now allows
   `frame-src 'self'` for the error page preview.

From 6.18 to Stage 7:

1. **New maps and programs.** `ditchddos-l3` gains `xdp_synproxy_config`, `xdp_synproxy_keys`,
   `xdp_synproxy_ports`, `xdp_synproxy_stats`, `xdp_syn_validated`, `xdp_quic_config` and
   `xdp_quic_keys`, and TC programs on ingress and egress. Install it and attach again
   (`systemctl reload ditchddos-xdp@IFACE`). Until then L7 runs without the SYN proxy and QUIC
   validation, logs the missing maps, shows them in the panel's Firewall view, and
   `ditchddos check-config` warns about them.
2. **Kernel.** The full SYN proxy needs 6.9 or later; before that only the SYN-ACK budget applies.
3. **Clearance cookies** now carry their issue time. Existing ones stay valid, but never count as
   fresh for `under_attack.require_fresh`.
4. **New sections.** `feeds`, `under_attack`, top-level `cache`, `optimization.cache`,
   `waf.path_filter.lfi`, `xdp.synproxy`, `xdp.quic` and `xdp.under_attack`. All have defaults, so
   existing files work unchanged; legacy cache settings become the rule `legacy`.
5. **Unit.** `ditchddos.service` gains `CacheDirectory=ditchddos` for the disk cache.

From the releases before packaging (6.18):

1. **XDP unit.** `ditchddos-xdp.service`, hard-coded to `eth0`, is replaced by
   `ditchddos-xdp@.service`. Switch without a gap: enable the instance first, which attaches again
   and so swaps the program in place, then remove the old unit without stopping it, since its stop
   detaches every interface:

   ```sh
   sudo make -C ditchddos-l3 install
   sudo systemctl enable --now ditchddos-xdp@eth0
   sudo systemctl disable ditchddos-xdp
   sudo rm /etc/systemd/system/ditchddos-xdp.service && sudo systemctl daemon-reload
   ```

2. **BPF object.** It moved from `/etc/ditchddos/xdp/ditchddos_kern.o` to
   `/usr/local/lib/ditchddos/ditchddos_kern.o`; `make install` removes the old file. L7 no longer
   creates `/etc/ditchddos/xdp/`.
3. **Service account.** L7 now runs as `ditchddos` instead of root. `make install` hands
   `/etc/ditchddos` to it. Static roots and custom certificates elsewhere must be readable by it, and
   static roots under `/tmp` must move.
4. **Map access.** The account opens the maps through the group permissions `attach` sets. On a host
   that attached before the group existed, run `systemctl reload ditchddos-xdp@IFACE` once; until then
   L7 refuses to start and says so in the journal.
5. **Logs.** Without a terminal, log lines carry no colour codes, so the journal shows them cleanly.

## Load test baseline

`tests/deploy/load-test.sh` boots two KVM guests from this host's kernel and root file system, joined
by a private virtual link: a target installed with `make install` and run by systemd, with XDP on
the link, and an attacker. It needs `/dev/kvm` and `hping3`, and no root. `tests/deploy/vm-systemd.sh`
uses the same guests to check the installation itself: the units, the account, its capabilities and
its access to the maps. `tests/deploy/install-test.sh` checks `install.sh` without root or KVM, in a
user and mount namespace with stubs for systemd: signature and checksum refusals, install, update
with its backup, rollback after a crash (over a binary that still runs) or a refused configuration,
repair, uninstall and the menu.

`tests/deploy/cloud/run.sh all` runs the release package on the cloud images of Debian 12 and 13 and
Ubuntu 22.04 and 24.04 under KVM, with systemd, cloud-init and a virtio NIC whose network looks
public, so nothing trusts this host as private space: `install.sh` with a signed package, the
unattended and the browser setup (Chromium and Firefox through Playwright, every panel view, CSP
violations and failed requests counted), XDP on the only NIC with SSH over it, a lock-out by a WAF
ban rescued with `ditchddos-off` on the serial console, a reboot during the bypass, a BPF object the
kernel refuses, an update from `OLD_PACKAGE` or `OLD_REF`, a refused update, repair and uninstall.
`run.sh vps-nic on|off` runs QEMU in a privileged docker container on a tap NIC with vhost-net,
where the host's offloads reach the guest as on a VPS; `off` is a host the guest cannot turn them off
on, where virtio_net refuses native XDP and the loader falls back to generic mode.

`tests/deploy/stress-test.sh` is the acceptance run for a release: the same two guests, with
`stresskit` (`examples/stresskit.rs`: slow attacks, HTTP/2 frame abuse, QUIC and HTTP/3 floods, a
browser-like botnet) and hping3 on the attacker, and a legitimate visitor probing over HTTP/1.1,
HTTPS and HTTP/3, each from an address of its own. About 30 phases run in about 35 minutes, each
from no bans and no Under Attack switch; `START_AT=<phase>` resumes at a phase, and `KERNEL=` and
`MODULES=` boot a distro kernel. `stress-summary.py` prints the table and fails the run when a
probe falls under 99 % in an L7 phase, a slow or idle connection outlives its limit by more than 5
seconds, the botnet phase does not switch Under Attack on within `start_after_secs` + 5 seconds, an
ICMP or XMAS flood is not dropped above 95 %, the target restarts or panics, or RSS does not come
back within twice its idle level a minute after the HTTP/2 and HTTP/3 floods.
`tests/deploy/xdp-pps.sh` measures XDP alone, with pktgen over a four-queue veth inside one guest.

The private link between the guests carries about 260k packets a second, so a flood at full rate
measures the link, not the target: XDP's own rate is what `xdp-pps.sh` reports (about 4.5 Mpps
dropped on 4 vCPUs).

### Stress acceptance, 2026-11-24

`stress-test.sh` on an AMD Ryzen 9 7900X host, kernel 7.3, QEMU 11.1 and a release build; the target
has 4 vCPUs and 4 GiB. 29 of its 31 criteria passed. The two that did not: RSS stayed at 401 MB a
minute after the HTTP/2 and HTTP/3 floods, against 106 MB idle (plan.md S8), and fresh HTTPS
connections failed for about 15 seconds after the restart in `reload-under-load`, while the SYN
proxy answered no SYNs (plan.md S13). Both are fixed since. The stopping process waited for its
blocking tasks before it exited, so for that time no node listened; in a re-run on 2026-11-25 an
incident's packet capture held it for almost a minute. Captures now stop on shutdown and the process
exits 3 seconds after draining, which leaves about one second with no listener in
`reload-under-load`. Memory stayed because mimalloc kept it (see the memory note under
[Configuration reference](#configuration-reference)). The packet floods are capped by the link,
about 260k packets a second, and the probes suffer where a flood fills it. In `syn-closed-port` the
kernel also answers every SYN with a reset, which the port firewall (plan.md N1) is to drop;
`multi-vector` sends four floods at once.

| Phase | Packets in/s | XDP drops/s | L7 CPU | L7 RSS | Probes OK (HTTP / HTTPS / HTTP/3) |
| --- | --- | --- | --- | --- | --- |
| idle | 95 | 0 | 1% | 106 MB | 124/124 / 124/124 / 124/124 |
| slowloris | 2,617 | 0 | 2% | 227 MB | 125/125 / 124/124 / 125/125 |
| idle-tls | 3,407 | 0 | 8% | 252 MB | 124/124 / 119/119 / 125/125 |
| idle-tcp-one-source | 2,170 | 2,075 | 1% | 229 MB | 125/125 / 124/124 / 125/125 |
| slow-body | 3,136 | 0 | 3% | 226 MB | 125/125 / 124/124 / 125/125 |
| slow-read | 334 | 0 | 1% | 370 MB | 298/298 / 298/298 / 298/298 |
| h2-rapid-reset | 34,130 | 919 | 30% | 195 MB | 124/124 / 119/119 / 124/124 |
| h2-continuation | 148,092 | 0 | 89% | 213 MB | 96/96 / 88/89 / 123/123 |
| h2-ping | 135,572 | 0 | 106% | 240 MB | 102/102 / 89/89 / 123/123 |
| h2-settings | 130,070 | 0 | 106% | 271 MB | 106/106 / 89/89 / 123/123 |
| h2-capacity | 75,404 | 0 | 341% | 300 MB | 120/120 / 103/103 / 119/119 |
| h3-capacity | 92,189 | 0 | 322% | 330 MB | 118/118 / 122/122 / 122/122 |
| quic-handshake-flood | 29,778 | 164 | 141% | 393 MB | 124/124 / 124/124 / 123/123 |
| ack-flood | 263,352 | 263,297 | 1% | 398 MB | 67/68 / 59/60 / 93/93 |
| rst-flood | 270,055 | 0 | 1% | 401 MB | 51/54 / 40/42 / 54/56 |
| xmas-flood | 264,523 | 264,484 | 1% | 411 MB | 49/50 / 59/59 / 81/82 |
| icmp-flood | 257,202 | 255,182 | 1% | 420 MB | 57/58 / 62/62 / 82/82 |
| fragment-flood | 269,162 | 1 | 1% | 427 MB | 44/45 / 29/32 / 63/66 |
| syn-closed-port | 136,900 | 0 | 0% | 437 MB | 1/13 / 1/13 / 1/13 |
| udp-one-source-ports | 263,553 | 263,508 | 1% | 436 MB | 48/48 / 44/45 / 75/77 |
| ack-one-source | 267,254 | 267,197 | 1% | 440 MB | 64/67 / 74/74 / 114/114 |
| multi-vector | 159,247 | 81,681 | 1% | 430 MB | 1/13 / 1/13 / 1/13 |
| botnet-cache-bust | 138,043 | 0 | 128% | 422 MB | 452/452 / 436/436 / 493/493 |
| botnet-https | 115,443 | 0 | 193% | 442 MB | 293/293 / 301/303 / 368/368 |
| origin-down | 88,156 | 0 | 155% | 434 MB | 124/124 / 123/123 / 124/124 |
| reload-under-load | 91,532 | 0 | restart | 436 MB | 108/108 / 110/238 / 124/125 |
| soak | 8,706 | 0 | 25% | 203 MB | 1491/1491 / 1488/1488 / 1491/1491 |

### 6.18

Recorded on 2026-11-05 with an AMD Ryzen 9 7900X host, kernel 7.2.14, QEMU 11.1.3 and a release
build. The target has 4 vCPUs and 2 GiB; `e2e.test` keeps the default protection (CLI tools let
through, since the generator is one), and `bench.test`, on the same node, has every limit off to
measure capacity. Both serve a 2.7 KiB static page. Each phase lasts 20 seconds, and the rates are
taken from its middle. The probe is a legitimate client making five requests a second on fresh
connections from an address of its own, during the floods that name it.

| Phase                | Attacker                                                                                  | Packets in/s | XDP drops/s | Target CPU | softirq | L7 CPU | L7 RSS | Bans | Probe                   |
| -------------------- | ----------------------------------------------------------------------------------------- | ------------ | ----------- | ---------- | ------- | ------ | ------ | ---- | ----------------------- |
| idle                 |                                                                                           | 0            | 0           | 1%         | 0%      | 0%     | 19 MB  | 0    |                         |
| http-capacity        | 33,548 req/s, p50 5.74 ms, p99 15.82 ms, errors 0 (200: 678,003)                          | 69,886       | 0           | 93%        | 6%      | 340%   | 40 MB  | 0    |                         |
| https-capacity       | 32,091 req/s, p50 6.87 ms, p99 15.16 ms, errors 0 (200: 648,732)                          | 66,871       | 0           | 90%        | 6%      | 332%   | 48 MB  | 0    |                         |
| tls-handshake        | 17,082 handshakes/s, p50 3.16 ms, p99 212.73 ms, errors 64 (362,075)                      | 146,244      | 0           | 80%        | 14%     | 263%   | 48 MB  | 0    |                         |
| http-flood           | 3,615 req/s, p50 1.21 ms, p99 12.65 ms, errors 2,560 (200: 25,400, 307: 50,800, 429: 289) | 472          | 436         | 1%         | 0%      | 0%     | 46 MB  | 254  | 99/99 ok, p50 0.49 ms   |
| syn-flood            | 305,803 packets/s sent                                                                    | 140,605      | 1           | 16%        | 14%     | 0%     | 46 MB  | 254  | 3/12 ok, p50 2.54 ms    |
| syn-flood-paced      | 54,119 packets/s sent                                                                     | 54,774       | 4           | 9%         | 7%      | 0%     | 45 MB  | 254  | 100/100 ok, p50 0.47 ms |
| syn-flood-one-source | 308,040 packets/s sent                                                                    | 267,024      | 266,729     | 7%         | 4%      | 0%     | 45 MB  | 254  | 30/31 ok, p50 4.84 ms   |
| udp-amplification    | 296,301 packets/s sent                                                                    | 259,776      | 255,847     | 7%         | 4%      | 0%     | 45 MB  | 254  | 11/15 ok, p50 34.90 ms  |
| udp-443              | 283,856 packets/s sent                                                                    | 263,739      | 121         | 34%        | 18%     | 61%    | 47 MB  | 254  | 33/36 ok, p50 5.20 ms   |

Target CPU and softirq are shares of all four vCPUs; L7 CPU is a share of one.

- **Capacity:** about 33,000 requests a second over HTTP and 32,000 over HTTPS with keep-alive, and
  17,000 full TLS handshakes a second, with L7 using about 3.3 of the 4 vCPUs. L7 stays under 50 MB.
- **HTTP flood from 254 addresses:** in its first seconds the flood got 25,400 pages, then 50,800
  challenge redirects and 289 refusals, as each source passed the soft and then the hard limit. All
  254 were then banned at L3, so for the rest of the phase only their retransmitted SYNs arrive and
  XDP drops them. The probe never noticed.
- **Single-source SYN flood and UDP reflection:** dropped at XDP, about 265,000 packets a second for
  under 8% CPU.
- **SYN flood from random sources:** XDP cannot tell these SYNs from real ones, so they go to the
  kernel's SYN cookies. At 54,000 packets a second that costs 9% CPU and the probe is unaffected. At
  full rate, the replies saturate the virtual link, which then loses about half of everything in both
  directions, the probe's packets included, while the target still has 84% of its CPU idle. On real
  hardware that limit is the uplink, and a flood of this kind needs upstream filtering.
- **UDP garbage to 443:** these are not QUIC Initials, so they reach quinn, which discards them for
  about 60% of one core.

The virtual link is one QEMU thread per direction and tops out at about 270,000 packets a second,
which caps every packet flood above. Run it with
`tests/deploy/load-test.sh` (about eight minutes; `SECONDS_PER_PHASE` changes the length of a phase).

### Stage 7

Recorded on 2026-11-09, same host and guests, the target with 4 GiB for the feed phase. The phases of
6.18 run as before, now with the SYN proxy on `auto`, QUIC validation on, and the column Stage 7 for
what they add. Three phases are new:

- **http-cache-flood:** 256 connections on one cacheable URL of `cache.test`, a proxy whose origin
  counts the requests that reach it.
- **http-flood-under-attack:** the attacker switches `ua.test` into Under Attack mode through the
  panel and floods it, while the probe is a real Chromium (`browser-probe.mjs`) visiting once a
  second in a fresh browser context; its latency is the time from the request to the page, the
  proof of work included.
- **feed-update:** during a paced SYN flood, the attacker has the target fetch a list of 4.6 million
  addresses (`"layers": ["xdp"]`) from it, which goes through the guards into XDP.

| Phase                   | Attacker                                                                                  | Packets in/s | XDP drops/s | Target CPU | softirq | L7 CPU | L7 RSS | Bans | Probe                   | Stage 7                                                                                   |
| ----------------------- | ----------------------------------------------------------------------------------------- | ------------ | ----------- | ---------- | ------- | ------ | ------ | ---- | ----------------------- | ----------------------------------------------------------------------------------------- |
| idle                    |                                                                                           | 0            | 0           | 2%         | 0%      | 0%     | 22 MB  | 0    |                         |                                                                                           |
| http-capacity           | 30,126 req/s, p50 6.67 ms, p99 17.01 ms, errors 0 (200: 608,019)                          | 62,333       | 0           | 90%        | 6%      | 325%   | 45 MB  | 0    |                         | SYN proxy: 31 SYN-ACKs/s, 0 over budget/s                                                 |
| https-capacity          | 29,046 req/s, p50 7.39 ms, p99 16.93 ms, errors 0 (200: 587,179)                          | 59,618       | 0           | 89%        | 6%      | 322%   | 51 MB  | 0    |                         | SYN proxy: 30 SYN-ACKs/s, 0 over budget/s                                                 |
| tls-handshake           | 15,908 handshakes/s, p50 3.38 ms, p99 214.29 ms, errors 22 (343,121)                      | 139,157      | 0           | 85%        | 15%     | 272%   | 51 MB  | 0    |                         |                                                                                           |
| http-flood              | 3,555 req/s, p50 1.42 ms, p99 15.85 ms, errors 2,560 (200: 25,400, 307: 50,800, 429: 285) | 456          | 420         | 2%         | 0%      | 1%     | 50 MB  | 254  | 99/99 ok, p50 0.50 ms   |                                                                                           |
| syn-flood               | 307,337 packets/s sent                                                                    | 139,216      | 29,759      | 13%        | 9%      | 1%     | 50 MB  | 254  | 2/11 ok, p50 0.63 ms    | SYN proxy: 108,208 SYN-ACKs/s, 29,720 over budget/s                                       |
| syn-flood-paced         | 54,056 packets/s sent                                                                     | 54,685       | 15          | 8%         | 5%      | 1%     | 50 MB  | 254  | 100/100 ok, p50 0.55 ms | SYN proxy: 53,477 SYN-ACKs/s, 0 over budget/s                                             |
| syn-flood-one-source    | 303,313 packets/s sent                                                                    | 259,111      | 258,838     | 8%         | 4%      | 1%     | 50 MB  | 254  | 36/36 ok, p50 4.84 ms   | SYN proxy: 137 SYN-ACKs/s, 0 over budget/s                                                |
| udp-amplification       | 304,457 packets/s sent                                                                    | 251,724      | 246,146     | 8%         | 4%      | 0%     | 50 MB  | 254  | 5/12 ok, p50 105.60 ms  |                                                                                           |
| udp-443                 | 306,740 packets/s sent                                                                    | 259,570      | 256,408     | 8%         | 4%      | 3%     | 50 MB  | 254  | 26/28 ok, p50 5.00 ms   |                                                                                           |
| http-cache-flood        | 43,841 req/s, p50 1.12 ms, p99 208.39 ms, errors 120 (200: 907,520)                       | 95,201       | 22          | 42%        | 11%     | 110%   | 50 MB  | 254  | 88/88 ok, p50 1.28 ms   | 1 origin request                                                                          |
| http-flood-under-attack | 1,804 req/s, p50 1.06 ms, p99 2.23 ms, errors 2,560 (307: 38,100, 429: 255)               | 294          | 282         | 2%         | 0%      | 0%     | 51 MB  | 508  | 19/19 ok, p50 412 ms    |                                                                                           |
| feed-update             | 54,141 packets/s sent                                                                     | 54,868       | 80          | 32%        | 6%      | 88%    | 345 MB | 508  | 100/100 ok, p50 0.56 ms | SYN proxy: 54,684 SYN-ACKs/s, 0 over budget/s; update updated, 4,549,384 entries in 2.5 s |

- **SYN flood from random sources:** XDP now answers every SYN with a cookie and caps the replies at
  the default budget of 100,000 a second, dropping the rest (29,700 a second here). The target
  spends 13% of its CPU instead of 16%, and the kernel sees none of these SYNs. The replies still
  fill the virtual link at full rate, so the probe fares no better than before; a budget below what
  the uplink carries (`xdp.synproxy.synack_max_pps`) is what keeps room for real traffic.
- **UDP garbage to 443:** XDP now drops it as packets that carry no connection ID this server
  issued, 256,000 a second, and L7 spends 3% of a core instead of 61%.
- **Cache:** 907,520 answers from one origin request, at 44,000 a second.
- **Under Attack:** every browser visit reached the page, after 412 ms in the middle case, while
  the flood was challenged and its sources banned.
- **Feed update:** 4,549,384 entries fetched, guarded and applied in 2.5 s, with all 100 probe
  requests answered while XDP took the list; L7 peaked at 345 MB.

### The bitwire list

Measured on 2026-11-06, same host, release build, the XDP figures in a KVM guest with 2 vCPUs and
6 GiB. The list was 67.1 MB with 4,666,927 lines (2,956 IPv6), already aggregated: after the guards
it holds 4,663,946 IPv4 and 2,956 IPv6 prefixes, 26 non-global entries having been removed.

| Step                                                      | Time                                    | Memory                    |
| --------------------------------------------------------- | --------------------------------------- | ------------------------- |
| Parse and guard a download                                | 0.3 s                                   |                           |
| First update, from download to reloaded sets              | 1.5 s                                   |                           |
| Update answered `304`, or a download with nothing changed | 6 ms, no reload                         |                           |
| First XDP sync                                            | 4.7 s, 4,666,927 writes                 | kernel slab +569 MiB      |
| Any later sync: walking the live trie                     | 8.4 s, zero writes when unchanged       |                           |
| A 1% change                                               | 9.1 s, 46,669 writes and 46,670 deletes |                           |
| L7 with `"layers": ["xdp"]`, XDP enforcing                |                                         | RSS +12 MB, peak +241 MB  |
| L7 keeping the list in its own table                      |                                         | RSS +104 MB, peak +327 MB |

The peaks come from the sync, which holds the list and the walked trie side by side. The trie walk
needs two system calls per prefix and runs whenever any set reloads, so it bounds how quickly
changes to other sets reach XDP while this list is selected. The map's own `memlock` figure
(142 MiB) undercounts the trie, whose nodes come from the slab.
