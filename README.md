<p align="center">
  <img src="ditchddos.svg" alt="DitchDDoS" width="180" />
</p>

# DitchDDoS

DitchDDoS is a self-hosted anti-DDoS stack for Linux servers. It puts two layers in front of your
sites:

- **`ditchddos-l3`**, an XDP/eBPF packet filter written in C. It runs in the network driver and drops
  floods, spoofed SYNs, reflection traffic and banned addresses before the kernel spends anything
  on them.
- **`ditchddos-l7`**, a WAF and reverse proxy written in Rust. It terminates HTTP/1.1, HTTP/2 and
  HTTP/3, judges every request, challenges suspicious clients, caches responses, issues
  certificates, and ships with a web management panel that can run a whole cluster of nodes.

The layers work alone or together. When both run on one host, L7 writes its bans and settings into
the filter's maps, so a client L7 bans is dropped at L3 from then on, on every port.

```
Internet ─▶ NIC ─▶ ditchddos-l3 (XDP) ─▶ kernel TCP/UDP ─▶ ditchddos-l7 ─▶ backends or static files
                   lists, bans, buckets,                  WAF, challenges,
                   SYN proxy, QUIC checks                 cache, TLS, ACME
                           ▲                                   │
                           └──── bans, sets, presets, limits ──┘

panel node (optional) ── config, bans, sets, certificates over mTLS ─▶ many WAF workers
```

## What it can and cannot stop

DitchDDoS filters traffic that has already reached your machine. It is not a scrubbing network.

**The uplink comes first.** A VPS with a 1 Gbps port cannot be saved by any filter on the VPS from a
2 Gbps flood: the link is full before a single packet reaches XDP. Many providers also null-route an
address under a large attack. Against floods larger than your port you need protection upstream
(the provider's DDoS filtering, a scrubbing service or a proxy network); DitchDDoS then handles what
gets through.

**The machine sets the rest.** XDP throughput scales with CPU cores and the NIC: native mode handles
millions of packets a second per core (about 4.5 Mpps dropped on 4 vCPUs in our test), while the
generic mode many virtual NICs fall back to costs several times more. L7 work (TLS, HTTP/2 and
HTTP/3, challenges) is CPU-bound, and RAM bounds the connection tables, caches and IP sets. Measure
your own host before relying on a number; past results are in
[load tests](ditchddos-l7/docs/load-tests.md).

Where it shines: HTTP floods, bots and scrapers, slow-connection attacks, protocol abuse, SYN, ACK,
UDP and ICMP floods, reflection and scanning, as long as their volume fits the link and the CPU.

## Features

**Network layer (L3/L4, XDP)**

- Address and prefix bans for IPv4 and IPv6, with IPv6 bans covering the client's whole prefix.
- Country, ASN, malicious-network and manual block lists, with `trust` and `pass` exemptions.
- Per-source limits for SYNs, ICMP, fragments and bytes, and stateless checks for reflection,
  impossible TCP flags, malformed headers and bad fragments.
- A SYN proxy that answers spoofed SYN floods in XDP, and QUIC validation of connection IDs.
- A host port firewall and protocol filters for WireGuard, DNS, FTP and SSH.
- Reload without a gap.

**Application layer (L7)**

- Reverse proxy for HTTP/1.1, HTTP/2 and HTTP/3, WebSockets, upstream groups with health checks and
  load balancing; static site hosting.
- WAF: IP, ASN and country rules, bot detection with JA4 TLS fingerprints and User-Agent sets, LFI,
  SQL injection and XSS filters, an OWASP CRS subset, rate limits, a path scanner detector, API
  protection and expression rules.
- Challenges: proof of work, several captchas and Cloudflare Turnstile.
- **Under Attack mode**, by hand or automatic, which challenges every new client while known
  clients and API paths keep working.
- Response cache in memory and on disk, with gzip, Brotli and zstd compression.
- TLS with Let's Encrypt (ACME) or your own certificates, renewed automatically.
- Attack detection with DDoS reports, and notifications to Discord, ntfy and e-mail.
- Self-updating feeds: uptime monitors, bad networks, verified crawlers, countries, ASNs.

**Management**

- A web panel in English and 11 other languages, protected by an allow list, TOTP and passkeys,
  with API tokens for scripts.
- Cluster mode: one panel manages many WAF workers over mutual TLS.
- Prometheus metrics, PostgreSQL telemetry, restore points and a first-run setup wizard.

## Requirements

|          |                                                                                       |
| -------- | ------------------------------------------------------------------------------------- |
| OS       | Debian 12 or 13, Ubuntu 22.04 or newer (other distributions with systemd should work) |
| Kernel   | Linux 6.1 or newer for XDP; 6.9 or newer for the full SYN proxy                       |
| CPU      | x86_64 for the prebuilt releases; other architectures build from source               |
| Memory   | 2–4 GB recommended; 1 GB works with swap                                              |
| Optional | PostgreSQL for telemetry, analytics and shared configuration                          |

## Install

On a server with systemd:

```sh
curl -fsSL https://sh.rewindinity.dev/ditchddos.sh | sudo bash
```

The installer asks which layers to install and which network interface the XDP filter goes on,
then starts everything and prints the setup link and token. Run it again later to update, repair,
uninstall or show the status:

```sh
sudo bash install.sh update --yes                      # newest release
sudo bash install.sh install --yes --interface eth0    # unattended install of both layers
bash install.sh status
```

An update checks the configuration with the new release first, and puts the previous release back
if the node does not start. All options, prebuilt packages and how releases are made:
[installing and updating](ditchddos-l7/docs/installing.md). To build from source instead, see
[building L7](ditchddos-l7/docs/building.md) and [building L3](ditchddos-l3/docs/building.md).

## First setup

On the first start, open the setup in a browser:

```sh
journalctl -u ditchddos            # prints the setup URL (https://<host>:8998) and its fingerprint
sudo cat /etc/ditchddos/setup-token
```

The setup asks for the node's role, the panel's address and certificate, the admin account, who may
open the panel, and your first domain and backend. From then on everything is managed in the panel
on port `8998`. Two things to do right away:

- Limit who may open the panel: the setup asks for it (`panel.allowed_networks`), and an empty list
  lets anyone reach the sign-in page.
- Add your own address to **Firewall → Trusted networks** before turning on country blocks or
  feeds, so a list can never lock you out of SSH.

The setup can also run in the console or unattended; see [first-run setup](ditchddos-l7/docs/setup.md).

## Emergency switch

When filtering shuts out traffic it should let through, or you out of SSH, log in through the
provider's console (VNC or serial) and run:

```sh
ditchddos-off       # = ditchddos-emergency off
ditchddos-on        # turns filtering back on
```

`ditchddos-off` detaches XDP from every interface and makes L7 serve every request unfiltered within
a second: no WAF rule, challenge, ban or Under Attack check applies. It needs no network, no running
L7 and no panel, and it lasts across restarts and reboots (it works through the file
`/etc/ditchddos/emergency-off`) until `ditchddos-on`. Size limits, timeouts, the TLS policy and the
panel's access list stay. `ditchddos-emergency status` shows the state.

## Everyday operation

```sh
sudo ditchddos status                        # is everything all right, and what to do if not
sudo ditchddos doctor                        # check every part and say how to fix it
sudo ditchddos menu                          # pick what to do from a list
sudo ditchddos domain add shop.example.com 192.168.1.20:8080
sudo ditchddos ban 203.0.113.7 --for 1h      # and `unban`, `bans`
sudo ditchddos panel                         # the panel's address, and how to get back in
```

In the panel, `Ctrl K` finds any page, task, domain or address. Its **Simple** view folds rare
settings away; **Expert** shows them all. New to this? Read [the homelab guide](docs/homelab.md).

```sh
sudo systemctl reload ditchddos              # reread config.json, sets, bans and error pages
sudo systemctl reload ditchddos-xdp@eth0     # load a new BPF object without a gap
ditchddos check-config                       # validate the configuration, write nothing
ditchddos under-attack on example.com --for 1h
ditchddos feeds update                       # run every feed now
ditchddos admin reset-password               # recover the panel account
ditchddos-xdp status                         # filter state, drop counters, attach mode
ditchddos-xdp ban 192.0.2.1 3600
```

Metrics for Prometheus are served on `127.0.0.1:9100/metrics`; see
[Prometheus and Grafana](ditchddos-l7/docs/prometheus.md).

## Ports

| Port | Protocol | Purpose                                 |
| ---- | -------- | --------------------------------------- |
| 80   | TCP      | HTTP and ACME HTTP-01                   |
| 443  | TCP, UDP | HTTPS and HTTP/3                        |
| 8998 | TCP      | Management panel and first-run setup    |
| 9443 | TCP      | Cluster API on workers (mTLS)           |
| 9100 | TCP      | Prometheus metrics, loopback by default |

## Deployment shapes

| Shape                      | How                                                                                                   |
| -------------------------- | ----------------------------------------------------------------------------------------------------- |
| **Single node**            | `--all` (the default): WAF, XDP and panel on one host.                                                |
| **Cluster**                | One `--panel-only` node runs the panel and pushes to several `--waf-only` workers, each with its XDP. |
| **Behind a load balancer** | `--no-xdp`, with the balancer in `trusted_proxies` and PROXY protocol on.                             |
| **XDP only**               | `ditchddos-l3` alone protects any host, managed with the `ditchddos-xdp` CLI.                         |

Ready-made configurations for each shape are in `ditchddos-l7/examples/configs/`, and
[operating modes and clusters](ditchddos-l7/docs/cluster.md) explains them.

## Documentation

Start at [`docs/`](docs/README.md): an index of every document, the architecture of the whole
stack, getting started and development.

- [`ditchddos-l7/README.md`](ditchddos-l7/README.md): the WAF, proxy and panel, their main settings
  and commands.
- [`ditchddos-l3/README.md`](ditchddos-l3/README.md): the XDP filter, its presets and the
  `ditchddos-xdp` command.
- [`ditchddos-l7/docs/`](ditchddos-l7/docs/) and [`ditchddos-l3/docs/`](ditchddos-l3/docs/): the full
  reference for each part, the panel API ([by category](ditchddos-l7/docs/api/README.md) and as
  [OpenAPI](ditchddos-l7/docs/api/openapi.yaml)), upgrade notes and test results.

| Repository path | What it holds                                                             |
| --------------- | ------------------------------------------------------------------------- |
| `ditchddos-l3/` | XDP/eBPF filter, its maps and the `ditchddos-xdp` loader and CLI          |
| `ditchddos-l7/` | Rust WAF, proxy, panel, cluster API, setup, systemd unit, examples, tests |
| `scripts/`      | `ditchddos-emergency`, the console switch that turns all filtering off    |
| `install.sh`    | installs, updates, repairs or removes a release on a server               |
| `update.sh`     | shortcut for `install.sh update`                                          |
| `docs/`         | documentation of the stack as a whole                                     |
| `tools/`        | code map pin (`tools/codemap/`), OpenAPI generator (`tools/openapi/`)     |
| `AGENTS.md`     | instructions for code agents                                              |

## License

MIT, see [`LICENSE`](LICENSE).
