# ditchddos-l3

The XDP filter of DitchDDoS. It protects a host on its own: `ditchddos-xdp` creates and pins the maps
and attaches through pinned BPF links, so filtering continues after the tool exits and whether or not
the L7 backend is running. When the backend runs, it opens the same maps, writes its bans there and
drives the presets from `config.json`.

## Build

Needs clang, libbpf and kernel 5.9 or newer.

```sh
make
sudo make install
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
ditchddos-xdp cidr del 203.0.113.0/24

ditchddos-xdp detach                       # stops filtering, keeps the maps and their contents
```

`attach` whitelists local address space (RFC1918, CGNAT, loopback, link-local, IPv6 ULA), because a
list or ban that catches those sources cuts off the host's own infrastructure. Pass `-B` on a host
that shares a private segment with untrusted neighbours.

Running `attach` again swaps the program in place without a gap. The maps live in bpffs, so they are
empty after a reboot. If a build changes a map definition, `attach` refuses the old pins: remove
`/sys/fs/bpf/ditchddos`, attach again and restart the L7 backend, which holds descriptors to the old
maps and reports `enforced: false` until then.

## Shared maps

Everything lives in `/sys/fs/bpf/ditchddos`, and `include/ditchddos_maps.h` defines the binary layout
that `ditchddos-l7/src/xdp/maps.rs` mirrors. A preset id is its cell in `xdp_presets_config` and its
drop counter in `xdp_stats`.

| Map                                | Type          | Key             | Value              |
| ---------------------------------- | ------------- | --------------- | ------------------ |
| `xdp_banlist_v4`, `xdp_banlist_v6` | LRU hash      | source address  | `struct ban_entry` |
| `xdp_cidr_v4`, `xdp_cidr_v6`       | LPM trie      | prefix, address | `struct cidr_rule` |
| `xdp_presets_config`               | array         | preset id       | `0` or `1`         |
| `xdp_stats`                        | per-CPU array | preset id       | packets            |

## L7 set sync

The L7 backend mirrors the sets `config.json` lists under `xdp_geoblock_sets` and
`xdp_malicious_sets` into the CIDR maps, at startup and whenever the configuration or a `.cidr` file
changes. It owns `set_id` values from `0x8000` and never touches other entries, so whatever is
loaded here stays, and such an entry wins when both claim the same prefix. Sets of a disabled preset
leave the map, and prefixes broader than `/8` or `/12` are refused. While L7 runs, its configuration
decides the presets. Turning one off here while its sets are loaded only stops that preset: a longer
prefix of it still hides a shorter prefix of another preset.

## Test

`sudo make test` runs packet checks through `BPF_PROG_TEST_RUN`. `tests/vm-test.sh` needs no root: it
boots the host kernel under KVM with its own throwaway network and runs those checks, the CLI, the
Rust map tests and the real L7 binary against live traffic.
