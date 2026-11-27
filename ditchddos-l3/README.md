# ditchddos-l3

The XDP filter of DitchDDoS. It protects a host on its own: `ditchddos-xdp` creates and pins the maps
and attaches through pinned BPF links, so filtering continues after the tool exits and whether or not
the L7 backend is running. When the backend runs, it opens the same maps, writes its bans there and
drives the presets from `config.json`.

This is the detailed reference for the filter. For an overview of the project and a quick start,
see the [top-level README](../README.md); for the L7 backend and its `xdp` configuration section,
see [`ditchddos-l7`](../ditchddos-l7/README.md).

XDP only sees packets that have reached the host, so it cannot help against a flood larger than the
uplink, and its packet rate depends on the CPU, the NIC and whether the driver runs XDP natively. See
[What it can and cannot stop](../README.md#what-it-can-and-cannot-stop).

**Contents:** [Build](#build) · [Use](#use) · [CLI reference](#cli-reference) ·
[Access for the L7 service](#access-for-the-l7-service) · [Filters](#filters) ·
[SYN proxy](#syn-proxy) · [QUIC validation](#quic-validation) · [Reloading](#reloading) ·
[Shared maps](#shared-maps) · [L7 set sync](#l7-set-sync) · [Monitoring](#monitoring) · [Test](#test)

### What it drops, in order

1. Frames and IP headers that are not sane, including TCP or UDP headers cut short.
2. Sources whose longest matching CIDR entry is a drop list (geoblock, malicious, ASN, manual
   block); `trust` and `pass` entries exempt them.
3. Stateless anomalies: reflection ports, impossible TCP flags, bad fragments, TLS and QUIC shapes.
4. The protocol filters of declared services, then the host firewall (see [Host firewall](#host-firewall)
   and [Protocol filters](#protocol-filters)).
5. Banned addresses and, for IPv6, banned prefixes.
6. The SYN proxy on protected ports, then per-source buckets for SYNs, ICMP, fragments and bytes.

## Build

Needs clang 18 or newer, make, the libelf and zlib headers (`libelf-dev zlib1g-dev` on Debian and
Ubuntu) and Linux 6.1 or newer. clang 14 to 17, the default on Debian 12 and Ubuntu 22.04, make an
object whose call chain needs 544 bytes of stack, which the 6.1 verifier refuses, so `make` picks
the newest `clang-NN` it finds and stops with a message when it is older than 18
(`ALLOW_OLD_CLANG=1` overrides that). `sudo scripts/install-clang.sh` installs clang 18 from the
distribution where it has one (Ubuntu 24.04, Debian 13) and from apt.llvm.org otherwise, after
checking the key's fingerprint. The object is reproducible: the same source and clang give the same
bytes in any directory, which the release uses to ship the object CI loaded on 6.1 and 6.8. `make` links the system libbpf when it is 1.3 or newer, and otherwise downloads
libbpf 1.5.0 once, checks its SHA-256 and links it statically; `LIBBPF=system` or `LIBBPF=bundled`
overrides the choice.

| Kernel | Tested on | What runs |
| --- | --- | --- |
| 6.1 – 6.5 | Debian 12 (6.1.0-50) | Everything except cookie completion: the SYN proxy runs `budget_only`, its TC programs attach through clsact |
| 6.6 – 6.8 | Ubuntu 24.04 (6.8.0-149) | The same, with tcx |
| 6.9 or newer | Arch (7.2), Ubuntu 24.04 HWE | Everything, including SYN cookie completion |

Older kernels are untested. `tests/vm-test.sh` boots any of them, see Test.

```sh
make
sudo make install                          # PREFIX=/usr/local by default
sudo systemctl enable --now ditchddos-xdp@eth0
```

`NOBUILD=1 make install` installs what is already in `BUILD` (default `build/`) without compiling,
after checking that the binary runs on this host and was built for the same `PREFIX`; prebuilt
packages from `make package` at the repository root install this way, with libbpf linked in
statically (`LIBBPF=bundled`).

`make install` puts `ditchddos-xdp` in `$(PREFIX)/bin`, the BPF object in `$(PREFIX)/lib/ditchddos/`
and `ditchddos-xdp@.service` in `/etc/systemd/system`. The object path is compiled into the tool, so a
different `PREFIX` needs it at build time too. The object stays out of `/etc/ditchddos`, which the L7
service account can write, because root loads it into the kernel.

The unit is a template: enable one instance per interface. Each instance starts before the network is
configured, follows its interface (`BindsTo=` the device), and is required by `ditchddos.service`, so
the L7 backend starts after it. Without an instance, L7 depends on nothing here.

```sh
systemctl reload ditchddos-xdp@eth0        # attaches again: swaps the program in place, no gap
systemctl stop ditchddos-xdp@eth0          # detaches eth0, and stops ditchddos.service with it
```

## Use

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
`ditchddos-on`; see the [emergency switch](../README.md#emergency-switch).

A CIDR entry decides by its longest prefix. `pass` skips every check, including the SYN proxy and
the per-source buckets, so keep it for sources that cannot be spoofed and need no limit, such as a
load balancer that forwards many clients from one address. `trust` skips only the drop lists and
the bans: the stateless checks, the buckets and the SYN proxy still apply, so a flood spoofed from a
trusted range is metered like any other. The pass sets L7 mirrors (uptime monitors, ASN, GeoIP and
malicious pass sets) are written as `trust`.

`attach` trusts loopback, link-local and the private prefixes (RFC 1918, CGNAT, ULA) configured on
this host's interfaces, and prints each one, because a list or ban that catches them cuts off the
host's own infrastructure. Private space that no interface uses is not trusted, since an upstream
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
[Access for the L7 service](#access-for-the-l7-service)).

| Command | What it does |
| --- | --- |
| `attach [-o object] [-P preset,…\|none] [-B] [-L] [-g group] [-m 1\|2\|4\|8\|16] IFACE…` | Creates or reuses the pins and attaches XDP and the TC programs. `-P` picks the presets turned on, `-B` withdraws trust from local private prefixes, `-L` forces clsact, `-g` names the group given access, `-m` divides the ban and rate tables. |
| `detach [IFACE…]` | Stops filtering on the interfaces (all without arguments); maps and contents stay. |
| `status` | Attach mode per interface, presets, limits, counters, the CIDR hint. |
| `limit [NAME VALUE]…` | Shows or sets the limits below. |
| `amp add\|del PORT` | Edits the reflector port list used by `anti_amp`. |
| `preset NAME on\|off` | Switches a preset. |
| `ban IP [SECONDS] [ditchddos\|ratelimit\|manual]` | Bans an address; no or `0` seconds is permanent. |
| `unban IP`, `bans`, `flush ditchddos\|ratelimit\|manual` | Removes one ban, lists bans, removes the bans of one kind. |
| `cidr add pass\|trust\|geoblock\|malicious\|asn\|manual PREFIX [SET_ID]` | Adds one prefix. |
| `cidr del PREFIX` | Removes one prefix. |
| `cidr load KIND SET_ID FILE` | Loads a `.cidr` file, one prefix per line, under a set id. |
| `synproxy on\|off\|auto\|status`, `budget PPS [BURST]`, `validated PPS [BURST]`, `port add\|del PORT` | See [SYN proxy](#syn-proxy). |
| `quic on\|off\|status`, `ports PORT…`, `initial PPS [BURST]`, `unknown PPS [BURST]`, `cid PPS [BURST]` | See [QUIC validation](#quic-validation). |
| `capture -w FILE\|- [-s SECONDS] [-d drop\|pass\|both] [-P preset] [-p port] [-r proto] [-n one_in] [-m max_pps]` | Writes a pcap of the first 128 bytes of chosen packets from the `xdp_capture` ring, 10 s of dropped packets at most 2000 a second by default. One reader at a time: not while L7 captures. |
| `firewall status\|list\|confirm`, `mode MODE`, `ssh PORT [-f]`, `icmp allow\|limit\|deny`, `allow\|deny\|del PROTO PORTS [SOURCE]`, `admin add\|del PREFIX` | See [Host firewall](#host-firewall). |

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
30 seconds (see [L7 set sync](#l7-set-sync)).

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

## Access for the L7 service

Pins are created `0600` for root, and opening one needs read and write permission on it. When a
`ditchddos` group exists (the L7 `make install` creates it), `attach` gives that group the pin
directory (`0750`) and every map pin (`0660`), and adds search permission for others to the bpffs root,
which systemd mounts `0700`. The `link_*` and `tc_*` pins stay `0600`, because opening a link is
enough to detach it. `prog_xdp_filter`, the attached program, is a group pin like the maps: it
cannot attach or detach anything without `CAP_NET_ADMIN`, and L7's protection check runs crafted
packets through it with `BPF_PROG_TEST_RUN`, which only moves the counters and buckets the group
can already write. `-g GROUP` names another group. Created the group after attaching? Attach
again, or `systemctl reload ditchddos-xdp@IFACE`.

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

## Host firewall

A port firewall in XDP for hosts that run more than the web stack. It has three modes:

| Mode | Inbound TCP and UDP |
| --- | --- |
| `no_block` (default) | everything passes |
| `allow_selected` | only the listed ports pass; other protocols than TCP, UDP and ICMP drop too |
| `deny_selected` | everything passes except the listed ports |

A rule names `tcp`, `udp` or `tcp_udp`, one port or a range, and optionally a source prefix: a rule
with a source applies to that source alone ("3306 only from 10.8.0.0/24"). Drops count as
`drop_firewall`. Sources with `trust` or `pass` in the CIDR tries, and prefixes added with
`firewall admin add`, pass every rule in every mode. `icmp deny` drops echo requests only; ICMP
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

A declared DNS port receives queries from ephemeral ports, which the anti-amplification preset
leaves alone, so the two do not conflict.

## SYN proxy

A spoofed SYN flood passes every per-source limit, and the kernel's own SYN cookies answer each SYN,
so the replies fill the uplink. On the ports listed in `xdp_synproxy_ports` (80 and 443 by default,
L7's listeners while it runs), the proxy answers SYNs in XDP with its own cookie and lets the
handshake complete in the TC ingress program through `bpf_sk_assign_tcp_reqsk`, after which
`accept()` works as usual. An address that completed a handshake is validated for an hour and its
SYNs reach the kernel directly from then on, up to `validated_syn` per second (100, burst 200);
past that it gets cookies again. Validation covers the exact address, not the bucket prefix, so
neither one handshake from a /64 nor someone spoofing a validated address can push more than that
into the kernel's SYN queue. TC egress holds the kernel's SYN-ACKs to a validated address to the
same rate before the budget applies. Bans and the `syn_pps` bucket still run first. A `pass` source
skips the proxy, a `trust` source does not.

While the proxy answers, a bare SYN to a protected port that it cannot rebuild is dropped: one with
IPv4 options, behind IPv6 extension headers, or in a fragment. So is an IPv6 packet whose extension
chain is too long to find its transport header, even with `l4_anomaly` off. Real clients send none
of these, and TC ingress would refuse to complete such a handshake anyway. They count as
`drop_synproxy` and as `synproxy shape_drop`, whether or not the source is validated.

```sh
ditchddos-xdp synproxy status
ditchddos-xdp synproxy on                  # or off, or auto (L7 switches it on under a flood)
ditchddos-xdp synproxy budget 50000 100000 # SYN-ACKs per second to unvalidated sources, 0 = unlimited
ditchddos-xdp synproxy validated 100 200   # SYNs per second a validated address sends past it
ditchddos-xdp synproxy port add 8443
```

- **Options.** A client that sends timestamps gets window scaling, SACK and ECN back, encoded in the
  low bits of our timestamp as the kernel does. Without timestamps (Windows by default) that one
  connection runs without them, which is why validated sources skip cookies.
- **Budget.** One token bucket for the host caps the SYN-ACKs sent to unvalidated sources. TC egress
  applies it to the kernel's own SYN-ACKs too, so it holds with the proxy off and in `budget_only`.
- **`budget_only`.** Without the kfunc, with `tcp_syncookies` at 0 or without the TC programs,
  `attach` says so and XDP leaves SYNs to the kernel: only the budget applies.
- **Mode.** While L7 runs, `xdp.synproxy` in `config.json` decides: `auto` turns the proxy on after
  `auto_after_secs` above `auto_above_pps` SYNs per second, or at once when `ListenOverflows` or
  `TCPReqQFullDrop` grows, and off after `auto_off_after_secs` below half the threshold. Without L7,
  `auto` keeps whatever state it found.

`attach -L` uses clsact even where tcx exists.

## QUIC validation

L7 issues 8-byte connection IDs that carry a tag: SipHash-2-4 of their first four bytes, under one
of the two keys in `xdp_quic_keys`. A short-header or Handshake packet must name such an ID. An
Initial may also carry a DCID the client chose, which must be 8 bytes or more, and Initials and 0-RTT
packets with such DCIDs are metered per source (`initial_pps`). Versions other than 1 and 2 pass at
`unknown_version_pps`, Version Negotiation and Retry packets never reach a server and are dropped.

A tag proves that this server issued the ID, not to whom, and an ID must keep working when a client
migrates. So packets that name one of our IDs are metered per ID, from all sources together
(`cid`, 100 000 per second, burst 200 000): an ID read from one real handshake and replayed from
spoofed sources gets one client's worth of packets, not one per source.

```sh
ditchddos-xdp quic status
ditchddos-xdp quic ports 443 8443
ditchddos-xdp quic initial 100 200
ditchddos-xdp quic cid 100000 200000
```

With both key slots empty nothing is checked, so this filter drops no valid QUIC before L7 starts or
when `ditchddos-l3` runs alone. L7 writes a fresh key before its listener opens, rotates it daily
(quinn retires every ID within an hour) and empties both slots when it stops.

A stateless reset sent to the server looks like a short header with a random ID and is dropped.
Clients rarely send one, and the connection then times out instead of closing at once.

## Reloading

Running `attach` again swaps the program in place without a gap; under systemd that is
`systemctl reload`, while `restart` detaches first. The maps live in bpffs, so they are empty after a
reboot. A filter from before the trie pairs is upgraded the same way: `attach` adds the new maps and
keeps the loaded prefixes. If a build changes a map definition, `attach` refuses the old pins: remove
`/sys/fs/bpf/ditchddos`, attach again and restart the L7 backend, which holds descriptors to the old
maps and reports `enforced: false` until then. L7 also reports `enforced: false` while any up
interface with an address has no XDP program, and keeps enforcing in L7 for that time.

## Shared maps

Everything lives in `/sys/fs/bpf/ditchddos`, and `include/ditchddos_maps.h` defines the binary layout
that `ditchddos-l7/src/xdp/maps.rs` mirrors. A preset id is its cell in `xdp_presets_config` and its
drop counter in `xdp_stats`.

| Map                                | Type          | Key             | Value               |
| ---------------------------------- | ------------- | --------------- | ------------------- |
| `xdp_banlist_v4`, `xdp_banlist_v6` | LRU hash      | source address  | `struct ban_entry`  |
| `xdp_autoban_v4`, `xdp_autoban_v6` | LRU hash      | source address  | `struct ban_entry` written by the filter itself, apart so that a flood never evicts a CLI or L7 ban |
| `xdp_cidr_v4`, `xdp_cidr_v6`       | LPM trie      | prefix, address | `struct cidr_rule`  |
| `xdp_cidr_v4_alt`, `xdp_cidr_v6_alt` | LPM trie    | prefix, address | `struct cidr_rule`  |
| `xdp_cidr_v4_active`, `xdp_cidr_v6_active` | array of maps | `0`    | the trie in use     |
| `xdp_presets_config`               | array         | preset id       | `0` or `1`          |
| `xdp_stats`                        | per-CPU array | preset id       | packets             |
| `xdp_limits`                       | array         | `0`             | `struct xdp_limits` |
| `xdp_amp_ports`                    | array         | UDP port        | `1` for a reflector |
| `xdp_synproxy_config`              | array         | `0`             | `struct xdp_synproxy_config` |
| `xdp_synproxy_keys`                | array         | slot `0`, `1`   | `struct siphash_key` |
| `xdp_synproxy_ports`               | array         | TCP port        | `1` when protected  |
| `xdp_synproxy_stats`               | per-CPU array | event           | count               |
| `xdp_syn_validated`                | LRU hash      | IPv6 source     | expiry (ns)         |
| `xdp_syn_validated_v4`             | LRU hash      | IPv4 source     | expiry (ns)         |
| `xdp_syn_validated_nets`           | LRU hash      | IPv6 /64, /48   | validations counted |
| `xdp_synack_budget`                | array         | `0`             | `struct synack_budget` |
| `xdp_quic_config`                  | array         | `0`             | `struct xdp_quic_config` |
| `xdp_quic_keys`                    | array         | slot `0`, `1`   | `struct siphash_key` |
| `xdp_fw_config`                    | array         | `0`             | `struct xdp_fw_config` |
| `xdp_fw_ports`                     | array         | port            | firewall bits and service kinds |
| `xdp_fw_src_rules`                 | LPM trie      | kind, port, address | `1`             |
| `xdp_fw_flows`                     | LRU hash      | `struct fw_flow_key` | last packet out (ns) |
| `xdp_proto_config`                 | array         | service kind    | `struct xdp_proto_config` |
| `xdp_proto_stats`                  | per-CPU array | kind × reason   | packets             |
| `xdp_bucket_proto`                 | LRU hash      | source, kind    | `struct bucket`     |
| `xdp_capture_config`               | array         | `0`             | `struct xdp_capture_config` |
| `xdp_capture`                      | ring buffer   | —               | `struct capture_record`, 4 MB |
| `xdp_capture_budget`               | array         | `0`             | records per second, as `synack_budget` |
| `xdp_capture_scratch`              | per-CPU array | `0`, `1`        | the last counter a verdict went to on this CPU; the sampling count |

The TC programs are pinned as `tc_in_IFACE` and `tc_eg_IFACE` next to `link_IFACE`. Pins from
before the SYN proxy lack its maps: `attach` creates and seeds them, and L7 reports them missing
until then.

### Memory

Since Linux 5.11 a map is charged to the memory cgroup of the process that created it, which is
`ditchddos-xdp attach`, and that includes the prefixes L7 inserts later. Older kernels count it
against that process's `memlock` limit instead. Measured on Linux 7.2, x86-64:

- About 400 MB as soon as the object is loaded with full-size tables, of which the auto-ban tables
  take 210 MB and the operator ban lists 26 MB. The tables are allocated in full, whether or not
  they hold anything, so `attach` divides them by the RAM when it creates them: by 8 below 1 GiB, by
  4 below 2 GiB and by 2 below 4 GiB, which leaves about 78, 124 and 217 MB. The operator ban lists
  keep their 131 072 entries per family on every host, room for L7's manual list. `attach -m
  1|2|4|8|16` picks the divisor. Pinned tables keep the size they were created with, which `attach`
  reads back, so resizing them takes a `detach` and `rm -rf` of the pin directory. A quarter-size
  table still holds 262 144 auto-bans per family.
- About 130 bytes for each prefix in a trie, IPv4 or IPv6, since the tries allocate per entry. A
  full IPv4 trie (8 388 608 prefixes) takes about 1.1 GB and a full IPv6 trie (2 097 152) about
  270 MB.
- While L7 replaces a set, the old and the new one are both held until the switch, so allow twice
  the size of the loaded sets.

## L7 set sync

The L7 backend mirrors the sets `config.json` lists under `xdp_geoblock_sets`,
`xdp_malicious_sets` and `xdp_asn_sets` (preset `asn`, 21) into the CIDR maps, at startup and
whenever the configuration or a `.cidr` file changes. `xdp_asn_pass_sets` loads ASN sets as `pass`
entries, ahead of every drop list, to keep a network such as a payment provider reachable through a
geoblock. It owns `set_id` values from `0x8000` and never touches other entries, so whatever is
loaded here stays, and such an entry wins when both claim the same prefix. Sets of a disabled preset
leave the map, and prefixes broader than `/8` or `/12` are refused. A sync that changes at least half
of the loaded prefixes builds the whole set in the idle tries, copies the entries it does not own, and
switches; a smaller change is written in place. While L7 runs, its configuration
decides the presets. Turning one off here while its sets are loaded only stops that preset: a longer
prefix of it still hides a shorter prefix of another preset.

When `config.json` has `xdp.limits` (or the node has `xdp.node_limits`, a per-node override the
panel sets and never pushes), L7 writes `xdp_limits` and `xdp_amp_ports` from it, and puts back
within 30 seconds whatever `ditchddos-xdp limit` or `amp` changed. Without either section L7 leaves
both maps alone, apart from `v6_ban_prefix`, which only L7 knows, so tuning them here keeps working.

Bans L7 writes carry `BAN_FLAG_L7`, which tells them apart from bans made with `ditchddos-xdp ban`.

Manual bans made in the panel live in L7's `state/bans.json`, which the panel pushes to every node.
Their subnets are managed entries of preset `manual_block` (20), whose cell has no switch and stays
on. Their addresses go to the ban maps with preset `manual` and `BAN_FLAG_STORED`, and L7 removes
only flagged entries, so a ban made here with `ditchddos-xdp ban` is never lifted by the sync. While
an address is banned by hand, a WAF or rate-limit ban does not replace it.

## Monitoring

`ditchddos-xdp status`, `synproxy status` and `quic status` print the counters of `xdp_stats` and
`xdp_synproxy_stats`. On a host where L7 runs, its Prometheus endpoint exports the same counters as
`ditchddos_xdp_packets_total{verdict}`, `ditchddos_xdp_dropped_packets_total{preset}`,
`ditchddos_xdp_synproxy_events_total{event}`, `ditchddos_bans_active{preset}` and a few gauges; see
[Monitoring with Prometheus](../ditchddos-l7/README.md#monitoring-with-prometheus). The counters
start when the maps are created, so they survive a re-attach and an L7 restart, but not a reboot.

## Test

`sudo make test` runs packet checks through `BPF_PROG_TEST_RUN`. `tests/vm-test.sh` needs no root: it
boots the host kernel under KVM with its own throwaway network and runs those checks, the CLI, the
Rust map tests, the real L7 binary against live traffic, the emergency switch, and attaches to two
`virtio_net` devices on QEMU user networks isolated with `restrict=on`.

To test a distribution kernel, unpack its packages and point the harness at them. Ubuntu needs
`linux-image-unsigned-*` and `linux-modules-*`, Debian `linux-image-*-amd64`. Checks a kernel cannot
pass (cookies before 6.9, tcx before 6.6) are skipped there, and the older behaviour is checked
instead. `VM_SMP` and `VM_MEM` (MiB) set the guest's CPUs and memory, and with them the table sizes.

```sh
KERNEL=<dir>/boot/vmlinuz-<ver> MODULES=<dir>/lib/modules/<ver> tests/vm-test.sh
VM_SMP=3 tests/vm-test.sh
```

`PREVIOUS_L3` adds an upgrade check: the previous release's loader and object attach first and write a
ban, then this build must attach over their pins and keep the ban. Point it at a built copy:

```sh
git archive <previous-tag> ditchddos-l3 | tar -x -C /tmp/prev && make -C /tmp/prev/ditchddos-l3
PREVIOUS_L3=/tmp/prev/ditchddos-l3 tests/vm-test.sh
```
