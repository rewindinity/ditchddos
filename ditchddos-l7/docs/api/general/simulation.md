# Checking protection

A protection check runs crafted attacks and reports which limit stopped each. It has its own
token permission, `simulation`, which a "full access" token never holds; see
[permissions.md](../permissions.md). One check runs at a time on each node.

| Action | Route | Permission |
|---|---|---|
| State and last report | `GET /api/simulation` (`?node=<worker URL>` for a worker) | `simulation: read` |
| Start | `POST /api/simulation` | `simulation: write` |
| Stop | `POST /api/simulation/abort` (`{"from": "<worker URL>"}` for a worker) | `simulation: write` |

## Starting

```json
{ "l3": true, "checks": ["slowloris", "slow_body", "h2_rapid_reset", "bot"], "domain": "shop.example" }
```

Without `from`, the check runs on this node: `l3` runs the L3 self-test and `checks` run against
this node's own HTTP and HTTPS listeners over loopback, with `domain` (the first domain by default)
as the host name. Loopback never passes the network card, so XDP sees none of the L7 checks, and
the report says so.

With `from` (a URL from `cluster.worker_nodes`), that worker runs `checks` over the network
against `target` (an address), `http_port` (80) and `https_port` (443), which does pass the
target's XDP filter. The L3 self-test cannot run this way.

`domain` has to be a configured one. A token or panel user can name as `target` a public address, an
address of this node or one that `cluster` names a node by; only the administrator can aim a worker
at another private address.

## The L3 self-test

It sends nothing. It runs crafted frames through the attached XDP program with
`BPF_PROG_TEST_RUN`, on one CPU and against the live maps: SYN, ACK and RST floods of 5000
packets, an XMAS segment, DNS and memcached amplification, a fragment, an ICMP flood, and, when
configured, a SYN to a port the host firewall keeps closed, a malformed WireGuard datagram and a
DNS response aimed at the server. Each case reports the verdict of its last packet and the counter
it went to (`synflood`, `firewall`, `protocol`…). Sources are in 192.0.2.0/24 (TEST-NET-1), so a
ban the test earns never hits a client, but the drop counters, rate buckets and auto-bans move as
in an attack. It needs `prog_xdp_filter` and `xdp_capture_scratch` pinned, which
`ditchddos-xdp attach` does from this version on.

## The L7 checks

| Check | What it does | Acted when |
|---|---|---|
| `slowloris` | 50 connections send headers one line every 2 s | Most are closed or answered within 25 s |
| `slow_body` | 50 uploads send one byte every 2 s | Most are closed or answered within 25 s |
| `h2_rapid_reset` | HTTP/2 streams opened and reset at once, at most 500 a second | The server sends GOAWAY or closes |
| `bot` | Up to 200 requests as `python-requests` | Any 403, 429 or 503, or a refused connection |

Each check stops after 30 s, sends at most 500 requests a second and opens at most 200
connections. On loopback each check comes from its own address in 127.77.0.0/16, so a ban never
lands on 127.0.0.1. A watchdog sends a plain request every second and stops the run when three in
a row go unanswered.

## The report

`GET` answers `{"running", "l3_available", "report"}`. `report` holds `started`, `finished`,
`target`, `domain`, `l3` (`name`, `description`, `packets`, `verdict`, `counter`), `l3_error`,
`l7` (`check`, `outcome` `acted`, `not_acted` or `skipped`, `detail`, `millis`), `notes` and
`stopped`. Each start and its options are written to the activity log as `simulation`.
