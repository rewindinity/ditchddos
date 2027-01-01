# Filters and presets

The order packets are judged in, the CIDR tries, the per-source buckets and every preset.

Back to the [ditchddos-l3 README](../README.md).

## What it drops, in order

1. Frames and IP headers that are not sane, including TCP or UDP headers cut short.
2. Sources whose longest matching CIDR entry is a drop list (geoblock, malicious, ASN, manual
   block); `trust` and `pass` entries exempt them.
3. Stateless anomalies: reflection ports, impossible TCP flags, bad fragments, TLS and QUIC shapes.
4. The protocol filters of declared services, then the host firewall, which spares only some of the
   `trust` entries (see [Host firewall](firewall.md#host-firewall)
   and [Protocol filters](firewall.md#protocol-filters)).
5. Banned addresses and, for IPv6, banned prefixes.
6. The SYN proxy on protected ports, then per-source buckets for SYNs, ICMP, fragments and bytes.
7. Where they are in use: a target's source lists, the TCP state filter, the
   [service filters](services.md) and packet signatures.

Traffic to a [protected target](services.md#protected-targets) goes through the same steps with the
target's limits and presets in place of the host's.

## Filters

Packets are judged in this order: frame and IP header sanity, the CIDR tries, the ban lists, then the
transport filters below. Stateless checks run before the per-source buckets, so a dropped packet costs
no bucket insert. VLAN tags (two at most) and IPv6 extension headers are walked first, so neither hides
a packet from the filters. An IPv4 TCP or UDP header cut short by the IP length is refused before the
tries are read, so not even a `pass` entry lets it through.

While the SYN proxy answers for a port, a bare SYN from a source that has not completed a handshake
is answered before any per-source bucket: a spoofed flood then fills none of the bucket maps, and
`syn_pps` and `rate_bytes` meter only SYNs that go on to the kernel. Once the SYN-ACK budget falls
below half its burst, each source is also held to `syn_pps` of it in a map of its own, so that one
real address cannot keep the budget empty. At most 16 validated addresses of one IPv6 /64, and 256
of one /48, are live at a time: a network's count starts over only once every validation it counted
has expired. IPv4 validations have their own table, so that a /64 cannot push out anyone else's.

The IPv4 trie has a hint in front of it: one bit for every /24 that holds any entry, which lets every
other source skip the lookup. `cidr add` and `cidr load` set the bits themselves, but the filter
trusts them only while L7 vouches for them, with a lease it renews every two seconds after rebuilding
the bits from the trie. Without a running L7 every source is looked up in the trie, as before.
`ditchddos-xdp status` shows `cidr hint in use` or `idle`. The IPv6 trie has the same hint over
2000::/3, one bit per /27, with a lease of its own: only an L7 that holds the IPv6 hint map renews
it, so an older L7 still running after an upgrade of L3 leaves IPv6 sources on the trie.

Each family has two tries, and the filter reads the one that `xdp_cidr_v4_active` or
`xdp_cidr_v6_active` points at. L7 replaces a set by filling the idle trie and switching that cell,
so packets see the old set or the new one, never half of either. `cidr add`, `del` and `load` find the
trie in use themselves, and take a lock on the pin directory that the L7 sync also takes, so a
`cidr load` waits for a running sync and the other way round.

The per-source buckets are updated without a lock. When several CPUs handle one source at once, only
one of them refills its bucket, and each can overdraw it by one packet at most. A clock that another
CPU moved past the packet's own counts as no time at all, and a source's first packet never replaces
a bucket that another CPU created in the meantime, so neither hands out a second burst.

| Preset         | Drops                                                                      |
| -------------- | -------------------------------------------------------------------------- |
| `anti_amp`     | UDP from a reflector port, unless it lands on an ephemeral port            |
| `tls_anomaly`  | On the SYN proxy's ports, a ClientHello with an impossible version or length |
| `quic_anomaly` | On the QUIC ports, packets whose connection ID this server never issued (below) |
| `synflood`     | SYNs over `syn_pps`, and SYN-ACKs aimed at a port below the ephemeral range |
| `icmp`         | Echo over `icmp_pps` or `icmp_echo_total_pps`, routing tricks, Path MTU messages below the minimum |
| `fragment`     | RFC 1858 tiny and overlapping fragments, and fragments over `frag_pps`     |
| `l4_anomaly`   | Impossible TCP flags, malformed headers, abusive IPv6 extension chains     |
| `byte_rate`    | Bytes over `rate_bytes` from one source                                    |
| `target`       | Sources a target's own lists refuse ([services.md](services.md#protected-targets)) |
| `tcp_state`    | TCP segments of no known connection ([services.md](services.md#tcp-state)) |
| `signature`    | Packets that match a flood's signature ([services.md](services.md#packet-signatures)) |

A flood of echo requests from random sources fills no per-source bucket, and the kernel answers
each one, which doubles the load on the uplink. `icmp_echo_total_pps` holds the echo requests of
every source together to one host-wide budget, as the SYN proxy does for its SYN-ACKs; ICMP errors
and echo replies are not counted in it.

On a host without XDP, the kernel can hold back the replies itself. Add echo reply (type 0) to
`net.ipv4.icmp_ratemask` and set the rate, in milliseconds between replies to one destination:

```sh
sysctl -w net.ipv4.icmp_ratemask=6169      # the default 6168 plus echo reply
sysctl -w net.ipv4.icmp_ratelimit=100
sysctl -w net.ipv4.icmp_msgs_per_sec=1000  # every destination together
```

These sysctls do not hold back the RSTs the kernel sends for SYNs to closed ports.

Path MTU discovery and IPv6 neighbour discovery are never dropped for being what they are, because
losing them looks like random hangs. Tune the limits live, and see them with `ditchddos-xdp status`:

```sh
ditchddos-xdp limit syn_pps 500 syn_burst 1000 v4_prefix 24
ditchddos-xdp amp del 500                  # for a host running an IKE responder
```

Buckets key on `v4_prefix` and `v6_prefix`, /32 and /64 by default: per-address IPv6 limits are free to
sidestep. For the same reason a ban flagged as a prefix ban holds an IPv6 network of `v6_ban_prefix`
bits (64, written by L7 from `ipv6.client_prefix`); after the exact lookup misses, the source masked
to that length is looked up too. `0` or `128` turns this off. `amp_ephemeral` starts at the kernel's `ip_local_port_range`, and must follow it if that sysctl
changes. Set it to `0` to drop on the source port alone, which is right only on a host whose DNS and NTP
servers are all whitelisted with `cidr add pass`. It also turns off the SYN-ACK check.
