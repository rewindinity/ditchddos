# ditchddos-l7

The L7 half of DitchDDoS: a WAF and reverse proxy for HTTP/1.1, HTTP/2 and HTTP/3, challenge pages,
static hosting with a cache, ACME certificates, and the management panel with its cluster API. On a
host running the XDP filter from `ditchddos-l3`, it opens the pinned maps, writes its bans there and
drives the presets, so a client it bans is dropped at L3 from then on.

## Build

Needs Rust 1.88 or newer (edition 2024 with `let` chains; developed on 1.99) and a C toolchain for
`ring`.

```sh
make                 # cargo build --release --locked
cargo test           # the PostgreSQL tests are #[ignore]d without a server
```

Release builds use thin LTO and a single codegen unit, which take about two and a half minutes on 24
cores and make a faster binary.

## Install

```sh
make -C ../ditchddos-l3 && sudo make -C ../ditchddos-l3 install   # skip on an L7-only host
make && sudo make install
sudo systemctl enable --now ditchddos-xdp@eth0                  # the uplink; skip without XDP
sudo systemctl enable --now ditchddos
journalctl -u ditchddos                                         # the setup URL on a first start
```

`make install` (with `PREFIX=/usr/local` and `CONFDIR=/etc/ditchddos` by default):

- puts `ditchddos` in `$(PREFIX)/bin` and `ditchddos.service` in `/etc/systemd/system`;
- creates the `ditchddos` system account and group through `/etc/sysusers.d/ditchddos.conf`
  (`useradd` where there is no `systemd-sysusers`);
- creates `/etc/ditchddos` (`0750`) and hands it and everything in it to that account.

`make` builds as the invoking user, and `sudo make install` only copies, unless the binary is missing.
`DESTDIR=` stages an installation and skips the account, ownership and `daemon-reload` steps.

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

Enabling `ditchddos-xdp@IFACE` adds `Requires=` and `After=` on that instance to `ditchddos.service`,
so L7 starts once the filter is attached, and stops when the instance is stopped explicitly. Use
`systemctl reload ditchddos-xdp@IFACE` to load a new BPF object without detaching. With no instance
enabled there is no dependency, which is what an L7-only node wants.

### Commands run as root

`ditchddos setup` and `ditchddos admin …` switch to the owner of the base directory before writing,
so the files they create stay readable by the service. Files named on their command line, such as
`--admin-password-file`, are still read with root's rights.

## Operating modes

| Mode           | Runs                                                   | Typical host                  |
| -------------- | ------------------------------------------------------ | ----------------------------- |
| `--all`        | WAF and proxy, XDP integration, panel                  | a single node                 |
| `--waf-only`   | WAF and proxy, XDP integration, cluster API on `9443`  | a worker managed by a panel   |
| `--panel-only` | panel, cluster manager pushing to workers; never XDP   | a control node                |

`--no-xdp` runs the WAF without the pinned maps, for a host without the L3 filter or one behind a load
balancer, where XDP would only see the balancer. Bans are then enforced by L7 itself. A flag on the
command line wins; otherwise `role` in `config.json` decides (`{ "mode": "waf-only", "xdp": true }`),
and without either the node runs `--all` with XDP.

| Port         | Protocol | What                                                             |
| ------------ | -------- | ---------------------------------------------------------------- |
| 80           | TCP      | HTTP, ACME HTTP-01                                               |
| 443          | TCP, UDP | HTTPS, HTTP/3                                                    |
| 8998         | TCP      | panel (and the setup until it has finished)                      |
| 9443         | TCP      | cluster API on workers; loopback unless `cluster.tls` is set     |
| 9100         | TCP      | Prometheus metrics; loopback unless `metrics.tls` is set         |

## Setup

A first start without `config.json` runs the setup before anything else binds:

- **On a terminal** it asks in the console.
- **Without one**, as under systemd, it serves a browser wizard on `0.0.0.0:8998` with a self-signed
  certificate. The URL with a one-time token and the certificate's fingerprint are in the journal;
  the token is also in `/etc/ditchddos/setup-token`. Once finished, the node carries on booting.
- **Unattended**, `ditchddos setup --non-interactive` takes the answers from flags and writes the file:

```sh
sudo ditchddos setup --non-interactive --role all --panel-host panel.example.com --panel-tls acme \
    --acme-email ops@example.com --admin-user admin --admin-password-file /root/panel-password \
    --domain example.com --backend http://127.0.0.1:8080
```

`ditchddos setup` on an existing configuration edits it and keeps the secrets it is not given.
`ditchddos check-config` runs every check the node would run for its role and writes nothing. If the
panel password is lost, `ditchddos admin reset-password` and `ditchddos admin disable-totp` recover the
account; a running node applies them on reload.

During setup, a WAF node with XDP that finds no attached filter names the unit to enable, such as
`systemctl enable --now ditchddos-xdp@ens3` for the interface of the default route.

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

Replace the placeholder API keys (`openssl rand -hex 32`, the same on the panel and its workers).
`server_secret_key` is left out: a node generates one on its first start, and a panel pushes its own.

## Configuration reference

Everything lives in `/etc/ditchddos/config.json` (`0600`, owned by the service account). Every field
has a default, so a file needs only what differs; the panel edits all of it. A node that has
`database_config_url` keeps its configuration in PostgreSQL's `ditch_configs` and follows changes.

| Section            | What it holds                                                                                                              |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------- |
| `setup_completed`  | `false` runs the setup at the next start. Hand-written files leave it out.                                                 |
| `role`             | `mode` (`all`, `waf-only`, `panel-only`) and `xdp`, used when no mode flag is given.                                       |
| `node_id`          | Unique per node: telemetry rows and `ditch_configs` rows are keyed by it.                                                  |
| `server_secret_key`| Signs clearance cookies and challenge tokens. Generated when missing or weak; shared across a cluster.                      |
| `listeners`        | Bind addresses, ACME contact, connection limits, HTTP/1.1, HTTP/2 and QUIC limits, trusted proxies and PROXY protocol.     |
| `panel`            | Admin username, password hash, TOTP, session lifetime, `host` and `tls`.                                                   |
| `cluster`          | `api_key`, `worker_nodes` (panel), `api_bind` (worker), `tls` with `cert_path`, `key_path`, `ca_path` for mTLS.            |
| `acme`             | `auto_renew` (on) and `renew_before_days` (7), which a domain may override.                                                |
| `xdp`              | `bpf_pin_dir`, `preset_*` switches, `.cidr` sets to mirror into the tries, `limits` and the node's `node_limits`.          |
| `telemetry`        | `mode` (`off`, `overall`, `full`), `postgres_url`, retention.                                                              |
| `metrics`          | `enabled` (on), `bind` (`127.0.0.1:9100`), `bearer_token`, `tls`.                                                          |
| `logging`          | `format`: `text` or `json`.                                                                                                |
| `notifications`    | Discord webhooks (kept on the panel node) and the attack detection thresholds every WAF node uses.                         |
| `feeds`            | Lists that update themselves into `ipsets/`, and the country sets, below.                                                  |
| `ja4_tool_fingerprints` | JA4 fingerprints of tools, added to the built-in list for every domain.                                               |
| `global_cache_max_bytes` | Memory for the response cache across domains (1 GiB).                                                                |
| `domains`          | One entry per protected domain or `*.wildcard`, below.                                                                     |

`listeners` defaults: `http_bind` `0.0.0.0:80`, `https_bind` `0.0.0.0:443`, `panel_bind`
`0.0.0.0:8998`, `max_connections` from `RLIMIT_NOFILE` (the unit raises it to 1048576),
`max_connections_per_ip` 256, `http1` header timeout 10 s, keep-alive 30 s and 1000 requests per
connection, `http2` 128 streams, `quic` 128 streams and a `Retry` above 256 handshakes in progress.
`trusted_proxies` lists CIDRs or sets in `ipsets/proxies/`; only those may name the client, through
`client_ip_header` (`x-forwarded-for`, `forwarded` or `none`) or `proxy_protocol` (`off`, `v1`, `v2`,
`any`, or per listener as `{ "http": …, "https": … }`).

`panel.tls` is `{ "mode": "self_signed" }`, `{ "mode": "acme", "domain": … }` or
`{ "mode": "custom", "cert_path": …, "key_path": … }`. A panel on an IP address takes `self_signed` or
`custom`; a non-loopback panel without `tls` gets `self_signed`.

Each entry of `domains`:

| Field          | What it holds                                                                                                              |
| -------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `domain`       | The name, or `*.example.com` for one label; an exact match wins over a wildcard.                                           |
| `mode`         | `{ "type": "static", "root_dir": … }` or `{ "type": "proxy", "backend_url": … }`, or `backends` with `url`, `weight`, `backup`, plus `balancing` (`round_robin`, `least_connections`, `ip_hash`), `health_path`, `max_fails`, `verify_tls`, `ca_path`, `sni`. |
| `tls`          | `{ "mode": "acme" }` (default) or `{ "mode": "custom", "cert_path", "key_path", "sync_to_workers" }`.                      |
| `protocols`    | `http1`, `http2`, `http3`, `tls12`, `tls13`, all on.                                                                       |
| `limits`       | Request body (2 MiB), backend timeouts, WebSocket limits, streams per connection.                                          |
| `optimization` | Cache (on, 1 h, by extension) and gzip (on, from 1 KiB).                                                                   |
| `waf`          | IP lists, malicious, ASN and GeoIP set rules, anti-bot and JA4 actions, path filter, rate limits (100 requests in 10 s, then a challenge; 300, then a one-hour ban) and per-path rate limits. |
| `challenge`    | `active_type` (`js_pow`, `total_basic`, `math`, `color`, `balloons`, `turnstile`), tiers, clearance lifetime (30 min), proof-of-work difficulty. |
| `uptime_monitor` | Lets uptime monitors through without challenges, verified by IP, user agent or both.                                     |
| `error_pages`  | `empty_body`, `default_template` or `custom_html` with templates in `templates/errors/`.                                  |
| `cors`, `headers` | CORS answered at the edge, and request and response header rules with a security preset.                               |

A WAF action is `pass`, `drop`, `challenge` or `full-drop` (which bans the client, at L3 when XDP
enforces), or an object such as `{ "action": "full-drop", "ban_secs": 86400 }` or
`{ "action": "challenge", "challenge": "turnstile" }`.

### Feeds

`feeds.sources` downloads lists on a schedule (`"manual"`, `{ "every": "12h" }` or
`{ "cron": "15 */6 * * *" }`) into `ipsets/<category>/<name>.cidr`, through guards that drop prefixes
broader than `/8` or `/16`, non-global addresses and protected ones from drop lists, refuse a result
under `min_entries` and hold one that shrank under `max_shrink_ratio` until "Apply anyway". Presets:
`hetrixtools`, `uptimerobot`, `betterstack` (uptime monitors) and `bitwire_inbound` (bad networks,
every 6 h, up to 128 MiB). `"layers": ["xdp"]` on a malicious or GeoIP source keeps the list out of
L7's table while XDP enforces it whole; L7 loads it again within a second when XDP stops, and keeps
it on nodes with `trusted_proxies`, since XDP sees only the proxy there.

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
networks from every other drop list a feed writes. Request logs and incidents name the AS. On a log
row, "Which AS is this address?" asks RIPEstat `network-info` from the panel, cached for a day, and
offers to add the AS. The routes are `GET /api/asns`, `POST /api/asns` (`{ "number", "group" }`),
`POST /api/asns/update`, `GET /api/asns/lookup?ip=`, `POST /api/asns/{AS<n>|group-<name>}/apply-held`
and `GET /api/asns/{name}/history`.

`ditchddos feeds update countries` and `ditchddos feeds update asns` run the RIPEstat jobs now;
`ditchddos feeds update` runs every feed and both jobs.

### The base directory

```
/etc/ditchddos/
├── config.json
├── ipsets/{geoip,malicious,uptime,proxies,asn}/*.cidr
├── certs/acme/       issued certificates and the ACME account
├── certs/custom/     certificates you provide
├── certs/cluster/    the cluster CA and certificates made by the setup
├── templates/errors/ custom error pages
├── state/            bans, ban snapshot, panel certificate, activity log, control socket (0700)
├── setup-token       while the browser setup waits
└── panel-initial-password   only for a hand-written file without a password hash
```

## Upgrade notes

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
its access to the maps.

Recorded on 2026-11-05 with an AMD Ryzen 9 7900X host, kernel 7.2.14, QEMU 11.1.3 and a release
build. The target has 4 vCPUs and 2 GiB; `e2e.test` keeps the default protection (CLI tools let
through, since the generator is one), and `bench.test`, on the same node, has every limit off to
measure capacity. Both serve a 2.7 KiB static page. Each phase lasts 20 seconds, and the rates are
taken from its middle. The probe is a legitimate client making five requests a second on fresh
connections from an address of its own, during the floods that name it.

| Phase | Attacker | Packets in/s | XDP drops/s | Target CPU | softirq | L7 CPU | L7 RSS | Bans | Probe |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| idle |  | 0 | 0 | 1% | 0% | 0% | 19 MB | 0 |  |
| http-capacity | 33,548 req/s, p50 5.74 ms, p99 15.82 ms, errors 0 (200: 678,003) | 69,886 | 0 | 93% | 6% | 340% | 40 MB | 0 |  |
| https-capacity | 32,091 req/s, p50 6.87 ms, p99 15.16 ms, errors 0 (200: 648,732) | 66,871 | 0 | 90% | 6% | 332% | 48 MB | 0 |  |
| tls-handshake | 17,082 handshakes/s, p50 3.16 ms, p99 212.73 ms, errors 64 (362,075) | 146,244 | 0 | 80% | 14% | 263% | 48 MB | 0 |  |
| http-flood | 3,615 req/s, p50 1.21 ms, p99 12.65 ms, errors 2,560 (200: 25,400, 307: 50,800, 429: 289) | 472 | 436 | 1% | 0% | 0% | 46 MB | 254 | 99/99 ok, p50 0.49 ms |
| syn-flood | 305,803 packets/s sent | 140,605 | 1 | 16% | 14% | 0% | 46 MB | 254 | 3/12 ok, p50 2.54 ms |
| syn-flood-paced | 54,119 packets/s sent | 54,774 | 4 | 9% | 7% | 0% | 45 MB | 254 | 100/100 ok, p50 0.47 ms |
| syn-flood-one-source | 308,040 packets/s sent | 267,024 | 266,729 | 7% | 4% | 0% | 45 MB | 254 | 30/31 ok, p50 4.84 ms |
| udp-amplification | 296,301 packets/s sent | 259,776 | 255,847 | 7% | 4% | 0% | 45 MB | 254 | 11/15 ok, p50 34.90 ms |
| udp-443 | 283,856 packets/s sent | 263,739 | 121 | 34% | 18% | 61% | 47 MB | 254 | 33/36 ok, p50 5.20 ms |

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
`tests/deploy/load-test.sh` (about five minutes; `SECONDS_PER_PHASE` changes the length of a phase).

### The bitwire list

Measured on 2026-11-06, same host, release build, the XDP figures in a KVM guest with 2 vCPUs and
6 GiB. The list was 67.1 MB with 4,666,927 lines (2,956 IPv6), already aggregated: after the guards
it holds 4,663,946 IPv4 and 2,956 IPv6 prefixes, 26 non-global entries having been removed.

| Step | Time | Memory |
| --- | --- | --- |
| Parse and guard a download | 0.3 s | |
| First update, from download to reloaded sets | 1.5 s | |
| Update answered `304`, or a download with nothing changed | 6 ms, no reload | |
| First XDP sync | 4.7 s, 4,666,927 writes | kernel slab +569 MiB |
| Any later sync: walking the live trie | 8.4 s, zero writes when unchanged | |
| A 1% change | 9.1 s, 46,669 writes and 46,670 deletes | |
| L7 with `"layers": ["xdp"]`, XDP enforcing | | RSS +12 MB, peak +241 MB |
| L7 keeping the list in its own table | | RSS +104 MB, peak +327 MB |

The peaks come from the sync, which holds the list and the walked trie side by side. The trie walk
needs two system calls per prefix and runs whenever any set reloads, so it bounds how quickly
changes to other sets reach XDP while this list is selected. The map's own `memlock` figure
(142 MiB) undercounts the trie, whose nodes come from the slab.
