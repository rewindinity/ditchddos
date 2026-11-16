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

## Features

**Network layer (L3/L4, XDP)**

- Address and prefix bans for IPv4 and IPv6, with IPv6 bans covering the client's whole prefix.
- CIDR lists in longest-prefix tries: geoblocking by country, malicious-network feeds, ASN lists,
  manual blocks, and `trust` and `pass` exemptions.
- Per-source token buckets for SYNs, ICMP, fragments and bytes.
- Stateless checks: reflection (amplification) ports, impossible TCP flags, malformed headers,
  tiny and overlapping fragments, abusive IPv6 extension chains, TLS ClientHello anomalies.
- A SYN proxy that answers SYNs with cookies in XDP and caps the SYN-ACKs it sends, so a spoofed
  SYN flood never reaches the kernel's SYN queue.
- QUIC validation: only connection IDs this server issued get through, metered per ID.
- Hot reload without a gap, VLAN tags and IPv6 extension headers handled.

**Application layer (L7)**

- Reverse proxy for HTTP/1.1, HTTP/2 and HTTP/3 (QUIC), WebSockets, upstream groups with health
  checks, weights, backups and load-balancing modes; static site hosting.
- WAF: IP, ASN and country rules, bot and crawler detection with JA4 TLS fingerprints, path filters
  against file inclusion (LFI), SQL injection and XSS, rate limits per client, per IPv6 network and
  per path, a path scanner detector, and expression rules.
- Challenges: proof of work, several captchas and Cloudflare Turnstile, with signed clearance
  cookies.
- **Under Attack mode**, by hand or automatic when an attack is detected, which challenges every new
  client while keeping known clients and API paths working.
- Response cache in memory and on disk, with ordered rules, stale serving, request collapsing and
  purge by URL, prefix or tag; gzip, Brotli and zstd compression.
- TLS with Let's Encrypt (ACME) or your own certificates, automatic renewal, TLS 1.2/1.3 policy.
- Edge CORS and request and response header rules.
- Attack detection with DDoS reports, and notifications to Discord, ntfy and e-mail.
- Self-updating feeds: uptime-monitor ranges, bad-network lists, verified crawler ranges, country
  sets from RIPEstat, ASN sets.

**Management**

- A web panel (English plus 11 translations: cs, da, de, es, fr, it, nl, pl, ru, sk, sv) with live traffic, analytics, bans, firewall, feeds, domains,
  cache and certificates, protected by an allow list, TOTP and passkeys, plus API tokens for scripts.
- Cluster mode: one panel pushes configuration, bans, sets and certificates to many WAF workers
  over mutual TLS.
- Prometheus metrics, PostgreSQL telemetry, restore points, and a first-run setup wizard in the
  browser or the console.

## Requirements

|          |                                                                                       |
| -------- | ------------------------------------------------------------------------------------- |
| OS       | Debian 12 or 13, Ubuntu 24.04 or newer (other distributions with systemd should work) |
| Kernel   | Linux 6.1 or newer for XDP; 6.9 or newer for the full SYN proxy                       |
| L3 build | clang, make, `libelf-dev`, `zlib1g-dev`                                               |
| L7 build | Rust 1.88 or newer and a C compiler                                                   |
| Memory   | 1 GB works with the `lowmem` build profile and swap; 2–4 GB recommended               |
| Optional | PostgreSQL for telemetry, analytics and shared configuration                          |

Build on the machine that will run the node, or in a container of the same distribution, so the
binary links against the glibc the target has.

## Quick start: one protected host

```sh
# 1. Build and install the XDP filter (skip on a host that only wants L7)
sudo apt install clang make libelf-dev zlib1g-dev
make -C ditchddos-l3 && sudo make -C ditchddos-l3 install

# 2. Build and install the L7 backend
cd ditchddos-l7
make && sudo make install

# 3. Attach XDP to the uplink interface, then start L7
sudo systemctl enable --now ditchddos-xdp@eth0
sudo systemctl enable --now ditchddos

# 4. Finish the setup in the browser
journalctl -u ditchddos            # prints the setup URL (https://<host>:8998) and its fingerprint
sudo cat /etc/ditchddos/setup-token
```

The setup asks for the node's role, the panel's address and certificate, the admin account, who may
open the panel, and your first domain and backend. It then writes `/etc/ditchddos/config.json` and
the node starts serving. From then on everything is managed in the panel at port `8998`.

Before turning on geoblocks or feeds, add your own address to **Firewall → Trusted networks**, so a
list can never lock you out of SSH.

The setup can also run unattended:

```sh
sudo ditchddos setup --non-interactive --role all --panel-host panel.example.com --panel-tls acme \
    --acme-email ops@example.com --admin-user admin --admin-password-file /root/panel-password \
    --domain example.com --backend http://127.0.0.1:8080 --panel-allow 203.0.113.0/24
```

## Installing prebuilt binaries on a server

A small VPS does not need Rust or clang: build a package on a workstation and install it there.

```sh
# on the workstation, at the repository root
make package-container DISTRO=debian:12     # or debian:13, ubuntu:24.04: the server's distribution
scp packages/ditchddos-*-debian-12-x86_64.tar.gz vps:

# on the server
tar xzf ditchddos-*-debian-12-x86_64.tar.gz && cd ditchddos-*-debian-12-x86_64
sudo make install            # or install-l7 on a host without XDP, install-l3 for the filter only
sudo systemctl enable --now ditchddos-xdp@eth0 ditchddos
```

- `package-container` builds inside a container (podman or docker) of the server's distribution,
  because a binary needs a glibc at least as new as the one it was built against: a binary built on
  Arch or Fedora will not run on Debian or Ubuntu LTS. When the workstation runs the same
  distribution as the server, `make package` builds directly on it.
- libbpf is linked into `ditchddos-xdp`, so the server needs only libelf and zlib, which most
  installs already have (otherwise `apt install libelf1 zlib1g`, or `libelf1t64` on Debian 13 and
  Ubuntu 24.04).
- The package's `make install` checks with `ldd` that the binaries run on the server and stops
  before copying anything if they do not. It sets up the service account, units and
  `/etc/ditchddos` exactly as a build from source does.
- `PREFIX` is compiled into `ditchddos-xdp`: pass the same `PREFIX=` to `make package` and to the
  install (`/usr/local` by default).
- The architecture must match too: build an `aarch64` server's package on an `aarch64` machine.

## Deployment shapes

| Shape                      | How                                                                                                                                                                                                                      |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Single node**            | `--all` (the default): WAF, XDP and panel on one host.                                                                                                                                                                   |
| **Cluster**                | One `--panel-only` node runs the panel and pushes to several `--waf-only` workers, each with its own XDP filter. Generate the cluster CA with `--generate-cluster-ca` on the panel and copy each worker its certificate. |
| **Behind a load balancer** | `--no-xdp`, with the balancer in `trusted_proxies` and PROXY protocol on, since XDP would only see the balancer's address.                                                                                               |
| **XDP only**               | `ditchddos-l3` alone protects any host, managed with the `ditchddos-xdp` CLI.                                                                                                                                            |

Ready-made configurations for each shape are in `ditchddos-l7/examples/configs/`.

## Ports

| Port | Protocol | Purpose                                 |
| ---- | -------- | --------------------------------------- |
| 80   | TCP      | HTTP and ACME HTTP-01                   |
| 443  | TCP, UDP | HTTPS and HTTP/3                        |
| 8998 | TCP      | Management panel and first-run setup    |
| 9443 | TCP      | Cluster API on workers (mTLS)           |
| 9100 | TCP      | Prometheus metrics, loopback by default |

## Everyday operation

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
[Monitoring with Prometheus](ditchddos-l7/README.md#monitoring-with-prometheus).

## Repository layout

```
ditchddos-l3/   XDP/eBPF filter, its maps and the ditchddos-xdp loader and CLI
ditchddos-l7/   Rust WAF, proxy, panel, cluster API, setup, systemd unit, examples, tests
Makefile        `make dist` packs the tracked sources to build on a target
```

## Documentation

- [`ditchddos-l7/README.md`](ditchddos-l7/README.md): building and installing L7, operating modes,
  setup, the full `config.json` reference, WAF, cache, Under Attack mode, feeds, Prometheus metrics,
  upgrade notes and load-test results.
- [`ditchddos-l3/README.md`](ditchddos-l3/README.md): building the filter, kernel support, the
  `ditchddos-xdp` CLI, filters and presets, SYN proxy, QUIC validation, map layout, memory, tests.
- [`ditchddos-l7/docs/prometheus.md`](ditchddos-l7/docs/prometheus.md): Prometheus and Grafana
  step by step.

## License

MIT, see [`LICENSE`](LICENSE).
