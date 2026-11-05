# ditchddos-l3

The XDP filter of DitchDDoS. It protects a host on its own: `ditchddos-xdp` creates and pins the maps
and attaches through pinned BPF links, so filtering continues after the tool exits and whether or not
the L7 backend is running. When the backend runs, it opens the same maps, writes its bans there and
drives the presets from `config.json`.

## Build

Needs clang, libbpf and kernel 5.9 or newer.

```sh
make
sudo make install                          # PREFIX=/usr/local by default
sudo systemctl enable --now ditchddos-xdp@eth0
```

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
ditchddos-xdp cidr add pass 203.0.113.0/24
ditchddos-xdp cidr add manual 198.51.100.0/24   # blocks a subnet whatever the presets say
ditchddos-xdp cidr del 203.0.113.0/24

ditchddos-xdp detach                       # stops filtering, keeps the maps and their contents
```

`attach` whitelists local address space (RFC1918, CGNAT, loopback, link-local, IPv6 ULA), because a
list or ban that catches those sources cuts off the host's own infrastructure. Pass `-B` on a host
that shares a private segment with untrusted neighbours.

## Access for the L7 service

Pins are created `0600` for root, and opening one needs read and write permission on it. When a
`ditchddos` group exists (the L7 `make install` creates it), `attach` gives that group the pin
directory (`0750`) and every pin (`0660`), and adds search permission for others to the bpffs root,
which systemd mounts `0700`. `-g GROUP` names another group. Created the group after attaching? Attach
again, or `systemctl reload ditchddos-xdp@IFACE`.

## Filters

Packets are judged in this order: frame and IP header sanity, the CIDR tries, the ban lists, then the
transport filters below. Stateless checks run before the per-source buckets, so a dropped packet costs
no bucket insert. VLAN tags (two at most) and IPv6 extension headers are walked first, so neither hides
a packet from the filters.

| Preset         | Drops                                                                      |
| -------------- | -------------------------------------------------------------------------- |
| `anti_amp`     | UDP from a reflector port, unless it lands on an ephemeral port            |
| `tls_anomaly`  | On 443/tcp, a ClientHello with an impossible record version or length      |
| `quic_anomaly` | On 443/udp, an Initial under 1200 bytes or with an over-long connection ID |
| `synflood`     | SYNs over `syn_pps`, and SYN-ACKs aimed at a port below the ephemeral range |
| `icmp`         | Echo over `icmp_pps`, routing tricks, Path MTU messages below the minimum  |
| `fragment`     | RFC 1858 tiny and overlapping fragments, and fragments over `frag_pps`     |
| `l4_anomaly`   | Impossible TCP flags, malformed headers, abusive IPv6 extension chains     |
| `byte_rate`    | Bytes over `rate_bytes` from one source                                    |

Path MTU discovery and IPv6 neighbour discovery are never dropped for being what they are, because
losing them looks like random hangs. Tune the limits live, and see them with `ditchddos-xdp status`:

```sh
ditchddos-xdp limit syn_pps 500 syn_burst 1000 v4_prefix 24
ditchddos-xdp amp del 500                  # for a host running an IKE responder
```

Buckets key on `v4_prefix` and `v6_prefix`, /32 and /64 by default: per-address IPv6 limits are free to
sidestep. `amp_ephemeral` starts at the kernel's `ip_local_port_range`, and must follow it if that sysctl
changes. Set it to `0` to drop on the source port alone, which is right only on a host whose DNS and NTP
servers are all whitelisted with `cidr add pass`. It also turns off the SYN-ACK check.

## Reloading

Running `attach` again swaps the program in place without a gap; under systemd that is
`systemctl reload`, while `restart` detaches first. The maps live in bpffs, so they are empty after a
reboot. If a build changes a map definition, `attach` refuses the old pins: remove
`/sys/fs/bpf/ditchddos`, attach again and restart the L7 backend, which holds descriptors to the old
maps and reports `enforced: false` until then.

## Shared maps

Everything lives in `/sys/fs/bpf/ditchddos`, and `include/ditchddos_maps.h` defines the binary layout
that `ditchddos-l7/src/xdp/maps.rs` mirrors. A preset id is its cell in `xdp_presets_config` and its
drop counter in `xdp_stats`.

| Map                                | Type          | Key             | Value               |
| ---------------------------------- | ------------- | --------------- | ------------------- |
| `xdp_banlist_v4`, `xdp_banlist_v6` | LRU hash      | source address  | `struct ban_entry`  |
| `xdp_cidr_v4`, `xdp_cidr_v6`       | LPM trie      | prefix, address | `struct cidr_rule`  |
| `xdp_presets_config`               | array         | preset id       | `0` or `1`          |
| `xdp_stats`                        | per-CPU array | preset id       | packets             |
| `xdp_limits`                       | array         | `0`             | `struct xdp_limits` |
| `xdp_amp_ports`                    | array         | UDP port        | `1` for a reflector |

## L7 set sync

The L7 backend mirrors the sets `config.json` lists under `xdp_geoblock_sets` and
`xdp_malicious_sets` into the CIDR maps, at startup and whenever the configuration or a `.cidr` file
changes. It owns `set_id` values from `0x8000` and never touches other entries, so whatever is
loaded here stays, and such an entry wins when both claim the same prefix. Sets of a disabled preset
leave the map, and prefixes broader than `/8` or `/12` are refused. While L7 runs, its configuration
decides the presets. Turning one off here while its sets are loaded only stops that preset: a longer
prefix of it still hides a shorter prefix of another preset.

When `config.json` has `xdp.limits` (or the node has `xdp.node_limits`, a per-node override the
panel sets and never pushes), L7 writes `xdp_limits` and `xdp_amp_ports` from it, and puts back
within 30 seconds whatever `ditchddos-xdp limit` or `amp` changed. Without either section L7 leaves
both maps alone, so tuning them here keeps working.

Bans L7 writes carry `BAN_FLAG_L7`, which tells them apart from bans made with `ditchddos-xdp ban`.

Manual bans made in the panel live in L7's `state/bans.json`, which the panel pushes to every node.
Their subnets are managed entries of preset `manual_block` (20), whose cell has no switch and stays
on. Their addresses go to the ban maps with preset `manual` and `BAN_FLAG_STORED`, and L7 removes
only flagged entries, so a ban made here with `ditchddos-xdp ban` is never lifted by the sync. While
an address is banned by hand, a WAF or rate-limit ban does not replace it.

## Test

`sudo make test` runs packet checks through `BPF_PROG_TEST_RUN`. `tests/vm-test.sh` needs no root: it
boots the host kernel under KVM with its own throwaway network and runs those checks, the CLI, the
Rust map tests and the real L7 binary against live traffic.
