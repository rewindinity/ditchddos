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

DitchDDoS filters traffic that has already reached your machine. It is not a scrubbing network, and
two limits decide how large an attack it can absorb.

**The uplink comes first.** XDP drops packets in the network driver, after they have crossed your
provider's network and your port. A VPS with a 1 Gbps port cannot be saved by any filter on the VPS
from a 100 Gbps flood, or even a 2 Gbps one: the link is full before a single packet reaches XDP, and
legitimate visitors are lost in the queue upstream. Many providers also null-route an address under
a large attack, which takes it offline regardless of what runs on it. Against volumetric floods
larger than your port you need protection upstream: the provider's own DDoS filtering, a scrubbing
service, or a proxy network in front of the origin. DitchDDoS then handles what gets through.

**The machine sets the rest.** Everything below the link's capacity is limited by the host:

- XDP throughput scales with CPU cores and the NIC. Native mode in the driver handles millions of
  packets a second per core on real hardware (about 4.5 Mpps dropped on 4 vCPUs in our veth test);
  generic mode, which many virtual NICs fall back to, costs several times more per packet. For
  scale, a 1 Gbps link carries up to about 1.49 Mpps of minimum-size packets, a 10 Gbps link about
  14.9 Mpps. `ditchddos-xdp status` shows which mode each interface runs in.
- L7 work (TLS handshakes, HTTP/2 and HTTP/3 parsing, challenges, compression) is CPU-bound, and a
  shared-vCPU VPS loses capacity to steal time exactly when neighbours are busy. RAM bounds the
  connection tables, caches and IP sets.
- The [load test baseline](ditchddos-l7/README.md#load-test-baseline) shows what a 4-vCPU, 4 GiB
  guest held in our runs; measure your own host with `ditchddos-l7/tests/deploy/stress-test.sh`
  before relying on a number.

Where it shines: HTTP floods, bots and scrapers, slow-connection attacks, protocol abuse, SYN, ACK,
UDP and ICMP floods, reflection and scanning, as long as their volume fits the link and the CPU.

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
| L3 build | clang 18 or newer (`scripts/install-clang.sh`), make, `libelf-dev`, `zlib1g-dev`      |
| L7 build | Rust 1.95 or newer (`rust-version` in Cargo.toml) and a C compiler                    |
| Memory   | 1 GB works with the `lowmem` build profile and swap; 2–4 GB recommended               |
| Optional | PostgreSQL for telemetry, analytics and shared configuration                          |

Build on the machine that will run the node, or in a container of the same distribution, so the
binary links against the glibc the target has.

## Quick start: one protected host

```sh
# 1. Build and install the XDP filter (skip on a host that only wants L7)
sudo apt install make libelf-dev zlib1g-dev
sudo scripts/install-clang.sh     # clang 18; Debian 12 and Ubuntu 22.04 ship only older ones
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

## Installing, updating and removing

On an x86_64 server with systemd and glibc 2.35 or newer (Debian 12, Ubuntu 22.04, RHEL 9 and later):

```sh
curl -fsSL https://raw.githubusercontent.com/rewindinity/ditchddos/main/install.sh | sudo bash
```

In a terminal, `install.sh` asks what to do: install, update, repair (install the same release
again over damaged files), uninstall, or show the status. A new installation asks which layers to
install, which interface the XDP filter goes on and whether to start everything, and shows the setup
link and token at the end. The same steps run without questions for automation:

```sh
sudo bash install.sh install --yes --interface eth0   # both layers, attached and started
sudo bash install.sh install --yes --l7-only          # L7 alone, not started
sudo bash install.sh update --yes                      # newest release; --version v1.2.0 for one
sudo bash install.sh repair --yes
sudo bash install.sh uninstall --yes                   # keeps /etc/ditchddos; --purge removes it
bash install.sh status
```

Without a terminal and without an action it installs, or updates what is installed, as before.
Every download is checked against `SHA256SUMS`, and `SHA256SUMS` against the release signature
(see [Release builds](#release-builds)); a package that fails either is refused. `--package FILE`
installs a local package (with its `SHA256SUMS` and `SHA256SUMS.sig` beside it) instead of
downloading, and `--no-verify-signature` accepts an unsigned test build.

An update:

- saves `/etc/ditchddos` (without the IP lists feeds fetch again and the packet captures) to
  `/var/backups/ditchddos/`, keeping the last five copies;
- checks `config.json` with the new binary before restarting anything;
- reloads every running `ditchddos-xdp@IFACE` in place, then restarts `ditchddos` and watches it for
  20 seconds;
- if the check fails, or the node fails to start or restarts in those 20 seconds, puts the previous
  binaries, units and `config.json` back and starts the previous release again.

`--prerelease` takes the newest release even when it is a beta (while no stable release exists, the
newest beta is taken anyway), and `--force` installs the requested release even when it is the
installed one.

While the repository is private, pass a GitHub token that can read it; the script then fetches the
release files through the API:

```sh
export GITHUB_TOKEN=github_pat_…
curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" \
    https://raw.githubusercontent.com/rewindinity/ditchddos/main/install.sh | sudo -E bash
```

A release may be skipped: any newer release of the same major version updates in one step and
migrates the configuration when it loads it. An older release refuses keys a newer one has written,
so going back means restoring the copy the update saved, or a restore point from the panel. Read the
[upgrade notes](ditchddos-l7/README.md#upgrade-notes) for anything an update asks you to check.

## Emergency switch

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

### Release builds

Every push and pull request runs `.github/workflows/ci.yml`: the XDP datapath checks
(`datapath_test` through `BPF_PROG_TEST_RUN` in the runner's kernel), shellcheck over `install.sh`
and the emergency switch, the L7 tests with clippy, the PostgreSQL tests and `make audit`. Pushing a
tag such as `v1.2.0` runs `.github/workflows/release.yml`, which runs the same checks on the tag and,
when all of them pass, builds on Ubuntu 22.04, signs the checksums and attaches the result to the
tag's GitHub release. The tag must match `version` in `ditchddos-l7/Cargo.toml`. The binaries need
glibc 2.35 or newer: Debian 12, Ubuntu 22.04, RHEL 9 and later.

- `ditchddos-<tag>-linux-x86_64.tar.gz`, the package above with both layers, installed with
  `sudo make install` (`PREFIX=/usr/local`);
- `ditchddos-l7-<tag>-linux-x86_64`, the L7 binary alone;
- `install.sh`, the installer of that release;
- `SHA256SUMS` and `SHA256SUMS.sig`, its SSH signature.

A tag with a hyphen (`v1.2.0-rc.1`) makes a pre-release. Other architectures build from source.
The real-kernel tests in `ditchddos-l3/tests/vm-test.sh` and the stress run need KVM and stay local.

**Release key.** The release job refuses to publish without the `RELEASE_SIGNING_KEY` secret, and
`install.sh` refuses a package whose `SHA256SUMS` the key in its `RELEASE_SIGNERS` did not sign.
Set both up once, on a trusted machine:

```sh
ssh-keygen -t ed25519 -N '' -C ditchddos-release -f ditchddos-release
gh secret set RELEASE_SIGNING_KEY < ditchddos-release   # or Settings → Secrets → Actions
cut -d' ' -f1,2 ditchddos-release.pub                    # paste into RELEASE_SIGNERS in install.sh
```

Keep the private key offline as well (a password manager or an encrypted drive), then delete the
file. Anyone can check a release by hand:

```sh
echo "ditchddos-release $(sed -n 's/^RELEASE_SIGNERS="\(.*\)"$/\1/p' install.sh)" >allowed_signers
ssh-keygen -Y verify -f allowed_signers -I ditchddos-release -n ditchddos-release \
    -s SHA256SUMS.sig <SHA256SUMS && sha256sum -c --ignore-missing SHA256SUMS
```

A new key means a new `install.sh` on every server, since each one checks with the key it carries.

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
sudo ditchddos-off                           # emergency: stop all filtering now (ditchddos-on undoes it)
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
scripts/        ditchddos-emergency, the console switch that turns all filtering off
install.sh      installs, updates, repairs or removes a release on a server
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
