# Shared maps, memory and the L7 sync

The pinned maps L3 and L7 share, their memory use, what L7 keeps in sync, and the counters.

Back to the [ditchddos-l3 README](../README.md).

## Shared maps

Everything lives in `/sys/fs/bpf/ditchddos`, and `include/ditchddos_maps.h` defines the binary layout
that `ditchddos-l7/src/xdp/maps/abi.rs` mirrors. A preset id is its cell in `xdp_presets_config` and its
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
| `xdp_fw_forwards`                  | LRU hash      | `struct fw_flow_key` | the same for forwarded flows |
| `xdp_proto_config`                 | array         | service kind    | `struct xdp_proto_config` |
| `xdp_proto_stats`                  | per-CPU array | kind × reason   | packets             |
| `xdp_bucket_proto`                 | LRU hash      | source, kind    | `struct bucket`     |
| `xdp_capture_config`               | array         | `0`             | `struct xdp_capture_config` |
| `xdp_capture`                      | ring buffer   | —               | `struct capture_record`, 4 MB |
| `xdp_capture_budget`               | array         | `0`             | records per second, as `synack_budget` |
| `xdp_capture_scratch`              | per-CPU array | `0`, `1`        | the last counter a verdict went to on this CPU; the sampling count |
| `xdp_stage_config`                 | array         | `0`             | `struct xdp_stage_config`: which later stages run |
| `xdp_observed`                     | per-CPU array | preset id       | packets an observing preset let pass |
| `xdp_targets`                      | LPM trie      | prefix, address | `struct target_entry` |
| `xdp_target_lists`                 | LPM trie      | profile, address | `1` deny, `2` allow |
| `xdp_profiles`                     | array         | profile         | `struct xdp_profile` |
| `xdp_target_stats`                 | per-CPU array | profile         | packets and bytes passed and dropped |
| `xdp_local_addrs`                  | hash          | address         | `1` for an address of this host |
| `xdp_service_config`, `xdp_service_budget` | array | service kind    | rates, and the budget of all sources |
| `xdp_service_stats`                | per-CPU array | kind × reason   | packets             |
| `xdp_service_pending`              | LRU hash      | connection      | where a Minecraft handshake has to start |
| `xdp_tcp_flows`, `xdp_tcp_half`    | LRU hash      | connection      | forwarded connections, and those not confirmed yet |
| `xdp_unknown_budget`               | array         | `0`             | segments of no connection that still pass |
| `xdp_signatures`                   | array         | slot            | `struct xdp_signature` |
| `xdp_signature_stats`              | per-CPU array | slot            | packets that matched |
| `xdp_samples`, `xdp_sample_budget` | ring buffer, array | —          | packet samples for L7, 512 KB, and their rate |
| `xdp_destinations`                 | per-CPU LRU hash | destination address, IPv4 as `::ffff:a.b.c.d` | `struct dst_traffic`: packets and bytes that arrived, by class, while L7 asks for it. Past 128 new destinations a second on one CPU, one packet in 64 opens an entry and counts for 64 |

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
whenever the configuration or a `.cidr` file changes. `xdp_asn_pass_sets` loads ASN sets as `trust`
entries, ahead of every drop list, to keep a network such as a payment provider reachable through a
geoblock. Only the set with the id `0xf135` (`CIDR_SET_TRUSTED`: administrators, cluster, backends)
also passes the host firewall. A prefix of any list inside a trusted network is left out, since the
longest match would shut out part of it; a manual block is not. It owns `set_id` values from `0x8000` and never touches other entries, so whatever is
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
[Monitoring with Prometheus](../../ditchddos-l7/docs/monitoring.md#monitoring-with-prometheus). The counters
start when the maps are created, so they survive a re-attach and an L7 restart, but not a reboot.
