# Architecture

DitchDDoS is two programs that work alone or together on Linux:

| Layer | Program | Language | Runs as |
|---|---|---|---|
| L3/L4 | `ditchddos-l3`: an XDP/eBPF program (`ditchddos_kern.o`) and its loader and CLI `ditchddos-xdp` | C, libbpf (linked statically) | `ditchddos-xdp@IFACE.service` per interface |
| L7 | `ditchddos-l7`: WAF, reverse proxy, cache, TLS/ACME, panel, cluster API | Rust (tokio, hyper, quinn) | `ditchddos.service` |

The file and symbol map of the code is `.codemap/CODEMAP.md`; `.agent/schema_summary.md` lists the
SQL tables, every HTTP route, the `config.json` tree and the BPF maps.

## Packet and request path

```text
Internet ─▶ NIC ─▶ ditchddos-l3 (XDP) ─▶ kernel TCP/UDP ─▶ ditchddos-l7 ─▶ backends or static files
                   lists, bans, buckets,                  WAF, challenges,
                   SYN proxy, QUIC checks                 cache, TLS, ACME
                           ▲                                   │
                           └──── bans, sets, presets, limits ──┘
```

1. **XDP** runs in the network driver, before the kernel allocates anything for a packet. In order
   it drops malformed frames, sources on drop lists (countries, ASNs, malicious networks, manual
   blocks; `trust`/`pass` entries exempt), stateless anomalies (reflection, impossible TCP flags,
   bad fragments, broken TLS/QUIC), closed ports and refused protocols, banned addresses, then
   spoofed SYN floods (SYN proxy) and sources over their per-source limits.
   [ditchddos-l3/docs/filters.md](../ditchddos-l3/docs/filters.md)
2. **L7** accepts TCP and QUIC on the listeners, applies connection limits, reads the client
   address (PROXY protocol or trusted `X-Forwarded-For`), terminates TLS (with JA4 fingerprints),
   and runs each request through the WAF layers: network, path, injection, LFI, anti-bot, rate
   limits, expressions, scan detection, Under Attack mode, trust.
   [ditchddos-l7/docs/waf.md](../ditchddos-l7/docs/waf.md)
3. A request the WAF doubts gets a **challenge** (proof of work or captcha); passing it sets a
   clearance cookie. A request the WAF refuses can become a **ban**.
4. Allowed requests are served from the **cache**, from static files, or **proxied** to the
   domain's upstream pool (health-checked; HTTP/1.1, HTTP/2, WebSocket).

## How the layers talk

L3 pins its maps under `/sys/fs/bpf/ditchddos`. L7 opens them (raw `bpf()` calls,
`ditchddos-l7/src/xdp/`) and writes:

- **bans** from the WAF, so a client L7 bans is dropped at L3 on every port from then on;
- **IP sets** from feeds, countries and ASNs, and the trusted networks;
- **presets and limits** (SYN, ICMP, fragment and byte buckets), the SYN proxy and QUIC settings,
  the host firewall.

The map layout is a shared ABI (`ditchddos-l3/include/ditchddos_maps.h` mirrored in
`ditchddos-l7/src/xdp/maps/abi.rs`) that only ever grows, so L7 keeps working against the maps of
an older L3 object during an update. Without XDP (no L3, or `--no-xdp`), L7 runs alone and notes
`state/xdp-unavailable`.

## Operating modes and clusters

| Mode | What runs |
|---|---|
| `--all` (default) | WAF, XDP control and panel on one host |
| `--panel-only` | The panel, which pushes configuration to workers |
| `--waf-only` | A worker: WAF and XDP, driven by a panel |

A panel drives workers over the cluster API (`/cluster/v1/`, mutual TLS with the cluster CA plus a
key per node): it pushes `config.json`, sets, templates and certificates, reads their state,
statistics and bans, and fans out actions (purges, unbans, feed updates). Workers and panel may run
different releases during a rollout. [ditchddos-l7/docs/cluster.md](../ditchddos-l7/docs/cluster.md)

## Where state lives

| What | Where |
|---|---|
| Configuration | `/etc/ditchddos/config.json` (validated by `ditchddos check-config`; changed through the panel, which saves through the config engine) |
| Certificates | `/etc/ditchddos/certs/` (`acme/`, `custom/`, `cluster/`) |
| IP and User-Agent sets | `/etc/ditchddos/ipsets/`, `/etc/ditchddos/agents/` |
| Error page templates | `/etc/ditchddos/templates/` |
| Runtime state (bans, threats, feed state, reports, Under Attack, cluster sync, control socket) | `/etc/ditchddos/state/` |
| Emergency switch marker | `/etc/ditchddos/emergency-off` |
| Pinned BPF maps | `/sys/fs/bpf/ditchddos/` |
| Telemetry, analytics, activity log, shared configuration (optional) | PostgreSQL |
| Update backups | `/var/backups/ditchddos/` |

## The panel

The panel (port 8998) is a static ES-module front end embedded in the binary, talking to the panel
API (`/api/`). Browsers use a session cookie; scripts use API tokens with per-area permissions.
The API is described by category in [ditchddos-l7/docs/api/](../ditchddos-l7/docs/api/README.md) and
completely in [openapi.yaml](../ditchddos-l7/docs/api/openapi.yaml).

## Safety nets

- **Emergency switch** (`ditchddos-off`): detaches XDP everywhere and makes L7 pass everything,
  without network, panel or a running L7; it lasts until `ditchddos-on`.
- **Supervision**: a panic in a task the node cannot work without (a listener, the ban sync)
  stops the node with a failure so systemd starts it again, instead of leaving a node that looks
  healthy and protects nothing; systemd readiness and watchdog pings.
- **Updates** check the configuration with the new binary, watch the restarted node, and put the
  previous release back on failure.
- **Upgrades in place** from any earlier release of the same major version: configuration,
  state files, PostgreSQL schema, BPF ABI and cluster wire all stay backwards compatible
  ([AGENTS.md](../AGENTS.md#releases-and-upgrades-between-versions)).
