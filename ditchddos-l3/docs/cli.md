# The ditchddos-xdp command

Everyday use, every command and limit, trusted and passed sources, and the attach mode.

Back to the [ditchddos-l3 README](../README.md).

## Use

`ditchddos-xdp help` shows the everyday commands, `help all` every command, and `help NAME` one of
them, such as `help firewall`.

```sh
ditchddos-xdp attach eth0                  # or -P ditchddos,malicious to pick the presets
ditchddos-xdp status

ditchddos-xdp ban 192.0.2.1 3600           # seconds; omit them for a permanent ban
ditchddos-xdp unban 192.0.2.1
ditchddos-xdp bans
ditchddos-xdp flush ratelimit

ditchddos-xdp preset geoblock on
ditchddos-xdp cidr load geoblock 1 /etc/ditchddos/ipsets/geoip/CN.cidr
ditchddos-xdp cidr add trust 203.0.113.0/24  # exempt from lists and bans, still rate limited
ditchddos-xdp cidr add pass 192.0.2.10       # exempt from every check
ditchddos-xdp cidr load asn 3 /etc/ditchddos/ipsets/asn/AS64500.cidr
ditchddos-xdp cidr add manual 198.51.100.0/24   # blocks a subnet whatever the presets say
ditchddos-xdp cidr del 203.0.113.0/24

ditchddos-xdp detach                       # stops filtering, keeps the maps and their contents
```

In an emergency, `ditchddos-off` (installed with either layer) detaches every interface even when
the loader cannot run, by removing the link pins, and keeps the filter off across reboots until
`ditchddos-on`; see the [emergency switch](../../README.md#emergency-switch).

A CIDR entry decides by its longest prefix. `pass` skips every check, including the SYN proxy and
the per-source buckets, so keep it for sources that cannot be spoofed and need no limit, such as a
load balancer that forwards many clients from one address. `trust` skips only the drop lists and
the bans: the stateless checks, the buckets and the SYN proxy still apply, so a flood spoofed from a
trusted range is metered like any other. A `trust` entry added here also passes the [host
firewall](firewall.md#host-firewall). The pass sets L7 mirrors (uptime monitors, ASN, GeoIP and
malicious pass sets) are written as `trust` too, but the host firewall applies to them.

`attach` trusts IPv6 link-local and the private prefixes (RFC 1918, CGNAT, ULA) configured on the
interfaces it filters, and prints each one, because a list or ban that catches them cuts off the
host's own infrastructure. An interface counts as filtered when the filter is on it or on a card under
it (VLAN, bridge, bond). Loopback, IPv4 link-local and the private prefixes of other interfaces, such
as a container bridge, are printed with `(lists and bans only)`: a packet that arrives with such a
source is spoofed or routed, so the host firewall still applies to it. Private space that no interface uses is not trusted, since an upstream
that does not filter bogons lets anyone spoof it, and neither is a public interface prefix, since a
hosting subnet holds other tenants. Attach records what it trusted and removes a prefix once no
interface has it; an entry an operator put at the same prefix is kept. It also removes the full
`pass` entries that earlier versions seeded for all private space. Pass `-B` on a host that shares a
private segment with untrusted neighbours: it withdraws the trust instead.

## CLI reference

```
ditchddos-xdp [-d pin_dir] COMMAND
```

`-d` defaults to `/sys/fs/bpf/ditchddos`. `attach` and `detach` need root, and `attach` refuses a
pin directory that is not on bpffs, is owned by another user, or is writable by group or others; the
other commands only open the map pins, which root and members of the pin group can do (see
[Access for the L7 service](building.md#access-for-the-l7-service)).

| Command | What it does |
| --- | --- |
| `attach [-o object] [-P preset,…\|none] [-B] [-L] [-g group] [-m 1\|2\|4\|8\|16] IFACE…` | Creates or reuses the pins and attaches XDP and the TC programs. `-P` picks the presets turned on, `-B` withdraws trust from local private prefixes, `-L` forces clsact, `-g` names the group given access, `-m` divides the ban and rate tables. |
| `detach [IFACE…]` | Stops filtering on the interfaces (all without arguments); maps and contents stay. |
| `status` | Attach mode per interface, presets, limits, counters, the CIDR hint. |
| `limit [NAME VALUE]…` | Shows or sets the limits below. |
| `amp add\|del PORT` | Edits the reflector port list used by `anti_amp`. |
| `preset NAME on\|off\|observe` | Switches a preset; `observe` counts what it would drop and lets it pass. |
| `ban IP [SECONDS] [ditchddos\|ratelimit\|manual]` | Bans an address; no or `0` seconds is permanent. |
| `unban IP\|IPV6_PREFIX`, `bans`, `flush ditchddos\|ratelimit\|manual` | Removes one ban, also the one of the IPv6 network an address lies in, lists bans, removes the bans of one kind. |
| `cidr add pass\|trust\|geoblock\|malicious\|asn\|manual PREFIX [SET_ID]` | Adds one prefix. `/0` is refused here and skipped in a file: it would take every address. |
| `cidr del PREFIX` | Removes one prefix. |
| `cidr load KIND SET_ID FILE` | Loads a `.cidr` file, one prefix per line, under a set id. |
| `synproxy on\|off\|auto\|status`, `budget PPS [BURST]`, `validated PPS [BURST]`, `port add\|del PORT` | See [SYN proxy](synproxy-quic.md#syn-proxy). |
| `quic on\|off\|status`, `ports PORT…`, `initial PPS [BURST]`, `unknown PPS [BURST]`, `cid PPS [BURST]` | See [QUIC validation](synproxy-quic.md#quic-validation). |
| `capture -w FILE\|- [-s SECONDS] [-d drop\|pass\|both] [-P preset] [-p port] [-r proto] [-n one_in] [-m max_pps]` | Writes a pcap of the first 128 bytes of chosen packets from the `xdp_capture` ring, 10 s of dropped packets at most 2000 a second by default. One reader at a time: not while L7 captures. |
| `firewall status\|list\|confirm`, `mode MODE`, `ssh PORT [-f]`, `icmp allow\|limit\|deny`, `allow\|deny\|del PROTO PORTS [SOURCE]`, `admin add\|del PREFIX` | See [Host firewall](firewall.md#host-firewall). |
| `target list`, `target add PROFILE PREFIX [tcp\|udp\|tcp_udp [PORT[-PORT]]]`, `target del PREFIX`, `target profile PROFILE [SETTING VALUE]…`, `target allow\|deny\|unlist PROFILE PREFIX` | See [Protected targets](services.md#protected-targets). |
| `service list`, `service port add NAME PORT[-PORT]`, `service port del tcp\|udp\|tcp_udp PORT[-PORT]`, `service NAME rate\|packets\|total PER_SECOND [BURST]` | See [Service filters](services.md#service-filters). |
| `tcpstate on\|off\|observe\|status`, `tcpstate budget PPS [BURST]` | See [TCP state](services.md#tcp-state). |
| `signature list\|clear` | See [Packet signatures](services.md#packet-signatures). |

Limits for `limit`, with their defaults:

| Name | Default | Meaning |
| --- | --- | --- |
| `rate_bytes`, `rate_burst` | 125 000 000, 250 000 000 | Bytes per second per source (1 Gbit/s), preset `byte_rate` |
| `syn_pps`, `syn_burst` | 200, 400 | SYNs per second per source, preset `synflood` |
| `icmp_pps`, `icmp_burst` | 100, 200 | ICMP echo per second per source, preset `icmp` |
| `icmp_errors` | 0 | Non-zero meters ICMP error messages in the ICMP bucket too, not only echo |
| `icmp_echo_total_pps` | 2000 | Echo requests per second from all sources together, preset `icmp`; 0 is off |
| `frag_pps`, `frag_burst` | 100, 200 | Fragments per second per source, preset `fragment` |
| `amp_ephemeral` | `ip_local_port_range` start (32768) | First ephemeral port; `0` drops reflector ports whatever the destination |
| `v4_prefix`, `v6_prefix` | 32, 64 | Prefix length a bucket counts as one source |
| `v6_max_ext` | 0 | Extension headers walked before a packet counts as abusive (`l4_anomaly`); `0` means the built-in cap of 4 |
| `v6_ban_prefix` | 64 | Prefix a prefix ban covers; written by L7 from `ipv6.client_prefix` |

While L7 runs with an `xdp.limits` or `xdp.node_limits` section, it puts its own values back within
30 seconds (see [L7 set sync](maps.md#l7-set-sync)).

### Attach mode

`attach` and `status` name the mode the kernel chose for each interface. `native` runs in the driver,
before a packet buffer exists, and is what the filter is built for. `generic` means the driver has no
XDP support, or refused it: the kernel runs the program after it has allocated the buffer, each packet
costs several times more, and a flood is dropped too late to save the host. Both commands then print a
warning, and the L7 log and the panel repeat it. `offload` runs on the NIC itself.

A driver with native XDP can still refuse it, and `attach` then falls back to generic mode and says
why. `virtio_net`, the NIC of most KVM servers, refuses native XDP above the MTU it can run it at, and
while the host keeps GRO or checksum offload on without letting the guest turn it off; `ethtool -K
<iface> gro off` or a smaller MTU may let it run natively. `tests/vm-test.sh` attaches to two
`virtio_net` devices on an isolated QEMU network, natively and through the MTU fallback.
