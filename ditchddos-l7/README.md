# ditchddos-l7

The L7 part of DitchDDoS: a WAF and reverse proxy for HTTP/1.1, HTTP/2 and HTTP/3, with challenge
pages, a response cache, static hosting, Let's Encrypt certificates, and the management panel with
its cluster API. On a host that runs the XDP filter from [`ditchddos-l3`](../ditchddos-l3/README.md),
it writes its bans into the filter, so a client it bans is dropped at L3 from then on.

For an overview of the whole project, the installer and the emergency switch, see the
[top-level README](../README.md). The full reference is in [`docs/`](#documentation).

## What it does

A request passes these steps in order, and any of them can stop it:

1. **Bans and lists.** Banned clients, IP lists, malicious-network feeds, ASN and country rules.
2. **WAF rules.** Bot detection (User-Agent sets and JA4 TLS fingerprints), path filters against
   file inclusion, SQL injection and XSS, an OWASP CRS subset, API protection and your own
   expression rules.
3. **Rate limits.** Per client, per IPv6 network and per path, with a challenge first and a ban for
   clients that keep going. A path scanner detector bans clients that probe for files.
4. **Challenges.** Proof of work, several captchas or Cloudflare Turnstile. A solved challenge gives
   a clearance cookie, so a visitor solves it once.
5. **Under Attack mode.** While it is on, every new client must pass a challenge; clients seen
   before the attack and API paths keep working. It can turn on by itself when an attack is detected.
6. **Cache and proxy.** Cached answers are served directly; the rest goes to the backends, with
   health checks, load balancing and compression.

Around that:

- **Attack detection** opens an incident when traffic on a domain or at L3 rises far above its
  usual level, sends notifications to Discord, ntfy or e-mail, and keeps a report of each attack.
- **Feeds** keep IP lists up to date: uptime monitors, bad networks, verified crawlers, countries
  and ASNs.
- **The panel** on port `8998` edits everything, shows live traffic, bans, attacks and analytics,
  and drives a cluster of WAF workers.
- **Metrics** for Prometheus and an **event export** to syslog, files, Loki or OpenTelemetry.

## Operating modes

| Mode           | Runs                                                  | Typical host                |
| -------------- | ----------------------------------------------------- | --------------------------- |
| `--all`        | WAF and proxy, XDP integration, panel                 | a single node               |
| `--waf-only`   | WAF and proxy, XDP integration, cluster API on `9443` | a worker managed by a panel |
| `--panel-only` | panel, cluster manager pushing to workers; never XDP  | a control node              |

`--no-xdp` runs the WAF without the XDP filter, for a host without it or one behind a load
balancer; L7 then enforces bans itself. Without a flag, `role` in `config.json` decides, and without
that the node runs `--all` with XDP. Clusters and edges that sync each other are described in
[operating modes and clusters](docs/cluster.md).

## Install and set up

The simplest way is the installer from the [top-level README](../README.md#install). From source:

```sh
make -C ../ditchddos-l3 && sudo make -C ../ditchddos-l3 install   # skip on an L7-only host
make && sudo make install
sudo systemctl enable --now ditchddos-xdp@eth0                  # the uplink; skip without XDP
sudo systemctl enable --now ditchddos
journalctl -u ditchddos                                         # the setup URL on a first start
sudo cat /etc/ditchddos/setup-token                             # and the token it asks for
```

Building needs Rust 1.95 or newer and a C compiler; details, the service account and how the
systemd unit behaves are in [building and installing](docs/building.md).

A first start without `config.json` runs the setup: in the browser (under systemd), in the console
(on a terminal), or unattended with `ditchddos setup --non-interactive`. It asks for the role, the
panel's address and certificate, the admin account, who may open the panel, and the first domain.
See [first-run setup](docs/setup.md).

## Configuration

Everything lives in `/etc/ditchddos/config.json`, which the panel edits for you. Every field has a
default, so a hand-written file needs only what differs. A small single-node file:

```json
{
  "listeners": { "acme_contact_email": "ops@example.com" },
  "panel": {
    "admin_username": "admin",
    "host": "panel.example.com",
    "tls": { "mode": "acme", "domain": "panel.example.com" },
    "allowed_networks": ["203.0.113.0/24"]
  },
  "under_attack": { "auto": true },
  "domains": [
    {
      "domain": "example.com",
      "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:8080" },
      "tls": { "mode": "acme" }
    }
  ]
}
```

The main sections:

| Section         | What it holds                                                                                   | Reference                                                     |
| --------------- | ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| `domains`       | Each protected site: proxy or static, TLS, WAF rules, challenge, cache, limits, error pages     | [configuration](docs/configuration.md#domains)                |
| `listeners`     | Bind addresses, connection limits, trusted proxies and PROXY protocol                           | [configuration](docs/configuration.md)                        |
| `panel`         | Admin account, panel TLS, who may open it, API tokens, restore points                           | [configuration](docs/configuration.md)                        |
| `under_attack`  | How Under Attack mode challenges, and when it switches on by itself                             | [Under Attack mode](docs/under-attack.md)                     |
| `defense`       | How full the link is, escalation, help from the provider, bans shared in a cluster               | [Attack response](docs/attack-response.md)                    |
| `ha`            | An address shared with other nodes, networks announced by anycast                               | [High availability](docs/high-availability.md)                |
| `feeds`         | Lists that update themselves, country and ASN sets                                              | [feeds](docs/feeds.md)                                        |
| `notifications` | Discord, ntfy and e-mail channels, and the attack detection thresholds                          | [configuration](docs/configuration.md)                        |
| `xdp`           | Presets, lists mirrored into XDP, trusted networks, limits, SYN proxy, firewall                 | [XDP settings](docs/xdp.md)                                   |
| `cluster`       | Panel and worker addresses, keys and mutual TLS                                                 | [clusters](docs/cluster.md)                                   |
| `metrics`       | The Prometheus endpoint                                                                         | [monitoring](docs/monitoring.md)                              |

A WAF action is `pass`, `drop`, `challenge` or `full-drop` (which bans the client, at L3 when XDP
runs), for example `"tor_exit": "challenge"` in a domain's `waf.malicious_rules`.

Ready-made files that pass `check-config` are in `examples/configs/`:

- `single-node.json`: one host with XDP, the panel on its own domain with Let's Encrypt, a proxied and
  a static site.
- `panel.json` and `worker.json`: a panel managing two workers over mutual TLS. Run the setup with
  `--generate-cluster-ca` on the panel, then copy `certs/cluster/ca.pem` and each worker's own
  `worker-<host>.pem` and `.key` to that worker.
- `behind-load-balancer.json`: L7 only behind a TCP load balancer sending PROXY protocol v2, with an
  upstream group and a backup backend.
- `feeds.json`: uptime monitor and bad-network feeds, country and ASN sets, and the XDP sets they fill.
- `cache-rules.json`: ordered cache rules and automatic Under Attack mode.

Replace the placeholder API keys (`openssl rand -hex 32`, the same on the panel and its workers).

## Command line

```
ditchddos [--all | --waf-only | --panel-only] [--no-xdp] [--base-dir /etc/ditchddos] [COMMAND]
```

Without a command the binary runs the node. `--base-dir` (or `DITCHDDOS_BASE_DIR`, default
`/etc/ditchddos`) is where `config.json`, the sets, certificates and state live; the commands that
talk to a running node use the control socket there, so they need the same base directory.

| Command                                                  | What it does                                                                                                      |
| -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `status`                                                 | Whether everything works, the domains, and what needs attention. Always exits zero when it can read the config.   |
| `doctor`                                                 | Checks configuration, backends, certificates, DNS, XDP and the database; exits non-zero when a part is broken.    |
| `menu`                                                   | The everyday tasks as a list to choose from.                                                                      |
| `domain list\|add\|remove`                               | `add NAME TARGET` takes `host:port`, a URL or a directory, and applies it at once.                                |
| `ban ADDRESS [--for 1h]`, `unban`, `bans`                | Manual bans on the running node, sent to the workers of a panel.                                                  |
| `panel`                                                  | The panel's address and how to recover the account.                                                               |
| `reload`                                                 | What `systemctl reload` does, and reports what was refused.                                                       |
| `check-config`                                           | Runs every check the node would run for its role and exits non-zero on the first error. Writes nothing.           |
| `setup [--non-interactive …]`                            | Runs the setup in the console, or from flags, and writes `config.json`. `ditchddos setup --help` lists the flags. |
| `admin reset-password [--password-file F \| --generate]` | Sets a new panel password and revokes API tokens and sessions.                                                    |
| `admin disable-totp`                                     | Turns two-factor sign-in off: TOTP secret, recovery codes and passkeys.                                           |
| `under-attack on\|off\|auto\|status [domain] [--for 1h]` | Switches Under Attack mode on the running node, for one domain or all.                                            |
| `feeds update [name\|countries\|asns]`                   | Runs one feed, the RIPEstat jobs, or everything, and waits for the result.                                        |
| `cert renew <domain>`                                    | Orders a new ACME certificate now and waits for the result.                                                       |

`systemctl reload ditchddos` rereads `config.json`, the sets, manual bans and error pages, and keeps
the running configuration when the new one fails the checks. Bind addresses and the role need a
restart.

## Ports

| Port | Protocol | What                                                         |
| ---- | -------- | ------------------------------------------------------------ |
| 80   | TCP      | HTTP, ACME HTTP-01                                           |
| 443  | TCP, UDP | HTTPS, HTTP/3                                                |
| 8998 | TCP      | panel (and the setup until it has finished)                  |
| 9443 | TCP      | cluster API on workers; loopback unless `cluster.tls` is set |
| 9100 | TCP      | Prometheus metrics; loopback unless `metrics.tls` is set     |

## Documentation

| Document                                     | Contents                                                                                     |
| -------------------------------------------- | -------------------------------------------------------------------------------------------- |
| [Installing and updating](docs/installing.md) | `install.sh` in full, prebuilt packages, how releases are built                             |
| [Building and installing](docs/building.md)  | Build options, `make install`, the systemd service and its sandbox                           |
| [First-run setup](docs/setup.md)             | Browser, console and unattended setup, recovering the panel account                          |
| [Operating modes and clusters](docs/cluster.md) | Roles, panel and workers, edges that sync each other and the sync scopes                  |
| [Configuration reference](docs/configuration.md) | Every section of `config.json`, listeners, IPv6, notifications, panel, domains, base directory |
| [WAF filters](docs/waf.md)                   | LFI, SQL injection and XSS, User-Agent sets, expression rules, API protection, CRS subset   |
| [Under Attack mode](docs/under-attack.md)    | Switching, fresh clearances, API paths, known clients, attack signatures                     |
| [Attack response](docs/attack-response.md)   | Link monitor, carpet bombing, escalation, BGP and provider APIs, shared bans                 |
| [High availability](docs/high-availability.md) | A shared address with keepalived, anycast over BGP, drain                                  |
| [Cache rules](docs/cache.md)                 | Rules, keys, TTLs, stale serving, purge, the disk tier                                       |
| [Feeds](docs/feeds.md)                       | Feed sources and guards, country and ASN sets                                                |
| [XDP settings](docs/xdp.md)                  | SYN proxy, QUIC validation, host firewall and protocol filters as set from L7               |
| [Monitoring](docs/monitoring.md)             | Metrics reference, scrape configuration, queries, alerting rules, event export               |
| [Prometheus and Grafana](docs/prometheus.md) | Step-by-step monitoring setup with dashboards                                                |
| [Panel API](docs/api/README.md)              | Every panel route, token permissions and examples                                            |
| [Upgrade notes](docs/upgrade-notes.md)       | What to check when updating to a release                                                     |
| [Load tests](docs/load-tests.md)             | Capacity limits, how the load and stress tests run, past results                             |

### Development

```sh
cargo test                       # the PostgreSQL and pinned-XDP tests are #[ignore]d
cargo clippy --all-targets
```

`compose.yaml` runs a PostgreSQL for the ignored tests; see [building](docs/building.md#build).
