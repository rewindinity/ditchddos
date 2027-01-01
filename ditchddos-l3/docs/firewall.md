# Host firewall and protocol filters

The XDP port firewall, its lock-out guard, and protocol filters for other services.

Back to the [ditchddos-l3 README](../README.md).

## Host firewall

A port firewall in XDP for hosts that run more than the web stack. It has three modes:

| Mode | Inbound TCP and UDP |
| --- | --- |
| `no_block` (default) | everything passes |
| `allow_selected` | only the listed ports pass; other protocols than TCP, UDP and ICMP drop too |
| `deny_selected` | everything passes except the listed ports |

A rule names `tcp`, `udp` or `tcp_udp`, one port or a range, and optionally a source prefix: a rule
with a source applies to that source alone ("3306 only from 10.8.0.0/24"). Drops count as
`drop_firewall`. These sources pass every rule in every mode: what an operator added with `cidr add
trust`, `cidr add pass` or `firewall admin add`, the private networks of the filtered interfaces, and
L7's administrator networks, cluster peers and backends. The other `trust` entries L7 writes (pass
sets of countries, networks and ASNs, uptime monitors, trusted proxies, resolvers) are exempt from
lists and bans only: a CDN or a country let through a geoblock has no business at a closed port. Name
such a network in a rule with a source when it needs one. An IPv6 packet whose extension headers hide
its port is dropped while the firewall is enforced. `icmp deny` drops echo requests only; ICMP
errors always pass, since dropping them breaks path MTU discovery.

**Lock-out guard.** Nothing is enforced until an SSH port is set: `firewall status` shows
`pending (no SSH port configured)`. `firewall ssh PORT` refuses a port without a TCP listener in
`/proc/net/tcp` or `tcp6` unless `-f` is given. The SSH port stays open in every mode and cannot be
closed by a `deny` rule. While the firewall is enforced, every change made with the CLI is undone
after 120 seconds (`DITCHDDOS_FIREWALL_CONFIRM_SECS` changes this) unless `firewall confirm` runs
first, by a detached timer that survives a lost SSH session. The previous state is kept in
`/run/ditchddos-xdp/firewall-rollback`.

**Replies to the host's own connections.** XDP sees only ingress. The TC egress program records each
flow the host opens from a closed port (protocol, local port, remote address and port) in the LRU
map `xdp_fw_flows`, and in `allow_selected` an inbound packet that is not a bare SYN passes when it
matches a recorded flow; UDP flows expire `flow_ttl_secs` (300) after their last packet out. Flows
from open ports, such as web responses, are never recorded, so the busiest path pays no map update.
Flows this host only forwards go to `xdp_fw_forwards`, a table of their own, so that a client behind
this host cannot push out the host's flows by opening many.
Where TC could not attach, `status` says `replies by the ephemeral range`: TCP without SYN, and UDP
from ports 53 and 123, then pass into `ip_local_port_range`.

Traffic DNAT-ed onward, for example into a WireGuard tunnel to another site, is matched on its
original destination port, because XDP runs before routing.

```sh
ditchddos-xdp firewall mode allow_selected
ditchddos-xdp firewall ssh 22                       # enforces, then confirm within 120 s
ditchddos-xdp firewall allow tcp_udp 51820
ditchddos-xdp firewall allow tcp 3306 10.8.0.0/24
ditchddos-xdp firewall admin add 203.0.113.7
ditchddos-xdp firewall confirm
```

While L7 runs with `xdp.firewall` or `xdp.protocols` in `config.json`, it owns these maps and puts its
own rules back within 30 seconds; L7 also keeps its own listeners and the declared services open.

## Protocol filters

Services besides the web stack, on this host or forwarded onward, can be filtered by protocol. L7
declares them from `xdp.protocols`, and each one opens its ports in the firewall. The filters run in a
global BPF function entered only for a declared port, so web traffic pays nothing but the port
lookup the firewall makes anyway. Drops count as `drop_protocol`, and per filter and reason in
`xdp_proto_stats`.

| Service | What the filter checks |
| --- | --- |
| WireGuard (UDP) | Only the four message types with zero reserved bytes and their exact sizes (initiation 148, response 92, cookie reply 64, data at least 32 with `(len - 16) % 16 == 0`); initiations metered per source (10/s, burst 20) and optionally only from the known peers |
| DNS (UDP) | At least 12 bytes, QR = 0 (a response to a server port is reflection), opcode QUERY, one question and no answers; a per-source query bucket; optionally no `ANY`; a `resolver` answers only its `clients`. TCP keeps the existing SYN limits. Response rate limiting is outbound and is left to the DNS server. |
| FTP control (TCP) | New connections per source, with an automatic ban after a sustained excess; the passive range is opened in the firewall |
| SSH and SFTP (TCP) | New connections per source (12 a minute, burst 20), banned after 5 excess within a minute; no payload is read |

A source is an IPv4 address or an IPv6 network of `v6_prefix` bits (/64 by default), since one host
can use every address of its /64. The automatic ban covers the IPv6 network of `v6_ban_prefix` bits,
and names it in `bans`.

A declared DNS port receives queries from ephemeral ports, which the anti-amplification preset
leaves alone, so the two do not conflict.

Game and voice servers, TLS, HTTP, Redis, RDP, QUIC, OpenVPN, SIP and other TCP and UDP services have
presets: see [Service filters](services.md#service-filters).
