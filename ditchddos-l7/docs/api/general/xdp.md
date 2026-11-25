# XDP firewall

The L3/L4 filter runs in the kernel as an XDP program (`ditchddos-l3`). L7 writes its settings into
the pinned BPF maps of each node. If a node has no XDP, these settings are kept and L7 enforces bans
itself; `enforced` in the replies says which is the case.

| Route | Permission |
|---|---|
| `GET /api/xdp` | `xdp: read` |
| `GET /api/xdp/drops` | `xdp: read` |
| `PUT /api/settings/xdp` | `xdp: write` |
| `PUT /api/xdp/limits` | `xdp: write` |
| `PUT /api/xdp/node-limits` | `xdp: write` |
| `PUT /api/xdp/synproxy` | `xdp: write` |
| `PUT /api/xdp/quic` | `xdp: write` |
| `PUT /api/xdp/trusted` | `xdp: write` |

Ban lists are in [bans.md](bans.md); which IP sets XDP drops is set per set in
[datasets.md](datasets.md#put-apiipsetscategoryfilexdp).

## Presets

### `PUT /api/settings/xdp`

Switches the XDP presets. Every field is required except `preset_asn`, which defaults to `true`.
The current values are `xdp` in `GET /api/settings`.

| Field | Drops |
|---|---|
| `preset_ditchddos` | Addresses the WAF banned with `full-drop` |
| `preset_ratelimit` | Addresses banned for rate or connection limits |
| `preset_geoblock` | Country sets in the XDP geoblock list |
| `preset_malicious` | Malicious sets in the XDP list |
| `preset_asn` | ASN sets in the XDP list |
| `preset_anti_amp` | UDP reflection from amplifier ports (`limits.amp_ports`) |
| `preset_tls_anomaly` | Malformed TLS ClientHellos to the node's HTTPS ports |
| `preset_quic_anomaly` | QUIC packets with forged connection IDs or impossible headers (see `quic`) |
| `preset_synflood` | SYNs over `limits.syn_pps` per source |
| `preset_icmp` | ICMP over `limits.icmp_pps` per source |
| `preset_fragment` | Fragments over `limits.frag_pps` per source |
| `preset_l4_anomaly` | Impossible TCP flag combinations, short TCP headers and short UDP lengths |
| `preset_byte_rate` | Sources over `limits.rate_bytes` or `limits.pps` |

Reply: the body of `GET /api/settings`.

## `GET /api/xdp`

```json
{
  "limits": { "rate_bytes": 50000000, "…": "…" },
  "defaults": { "rate_bytes": 50000000, "…": "…" },
  "synproxy": { "mode": "auto", "…": "…" },
  "quic": { "enabled": true, "…": "…" },
  "trusted_networks": ["198.51.100.0/24"],
  "trusted_effective": ["198.51.100.0/24", "10.0.0.12/32"],
  "nodes": [
    {
      "node": "edge-1",
      "local": true,
      "status": {
        "node_id": "edge-1",
        "status": {
          "loaded": true, "enforced": true, "interfaces": ["eth0"], "attach_modes": ["native"],
          "passed": [ { "…": "per preset" } ], "dropped": [ { "…": "per preset" } ],
          "limits": { "…": "values in force" }, "guard": { "…": "…" }, "amp_ports": [19, 53, 123],
          "sync": { "…": "per IP set" }, "synproxy": { "…": "…" }, "quic": { "…": "…" },
          "error": null, "missing_maps": []
        },
        "limits_managed": true,
        "node_limits": null
      },
      "error": null
    }
  ]
}
```

- `limits` is `null` until set; the nodes then keep what `ditchddos-xdp attach` wrote, and
  `defaults` shows those values.
- `trusted_effective` adds the panel and cluster addresses that are always trusted to
  `trusted_networks`.
- Per node, `status.enforced` is `false` without an attached program, and `missing_maps` lists maps
  an older L3 build lacks.

## `PUT /api/xdp/limits`

Cluster-wide limits. `{ "limits": null }` hands the limits back to each node's `ditchddos-xdp attach`
values.

| Field | Default | Meaning |
|---|---|---|
| `rate_bytes`, `rate_burst` | `50000000`, `100000000` | Bytes per second and burst per source (`preset_byte_rate`) |
| `pps`, `pps_burst` | `100000`, `200000` | Packets per second and burst per source, any protocol; `0` off |
| `syn_pps`, `syn_burst` | `200`, `400` | SYNs per source (`preset_synflood`) |
| `icmp_pps`, `icmp_burst` | `100`, `200` | ICMP per source (`preset_icmp`) |
| `icmp_errors` | `false` | Count ICMP error messages too |
| `icmp_echo_total_pps` | `2000` | Echo requests per second from all sources together (`preset_icmp`); `0` off |
| `frag_pps`, `frag_burst` | `100`, `200` | Fragments per source (`preset_fragment`) |
| `amp_ports` | built-in list | UDP source ports treated as reflectors (`preset_anti_amp`) |
| `amp_ephemeral` | `null` | First ephemeral port; `null` reads `ip_local_port_range` |
| `v4_prefix` | `32` | IPv4 prefix one source is counted by |
| `v6_prefix` | `64` | IPv6 prefix one source is counted by |
| `v6_max_ext` | `0` | IPv6 extension headers walked for the limits |
| `auto_ban_after` | `3000` | Bans a source whose limit drops pass this many in the window; `0` off |
| `auto_ban_window_secs` | `10` | |
| `auto_ban_secs` | `600` | |

```json
{ "limits": { "rate_bytes": 50000000, "rate_burst": 100000000, "syn_pps": 100, "syn_burst": 200, "…": "every field" } }
```

Reply: the body of `GET /api/xdp`. Errors: `422` a value over the kernel's caps.

## `PUT /api/xdp/node-limits`

One node's departures from the cluster limits, field by field. Every field of the limits is optional
here; `null` removes the override.

```json
{ "node": "edge-2", "limits": { "rate_bytes": 200000000, "pps": 400000 } }
```

`node` is a node ID as `GET /api/xdp` lists it. Reply: the body of `GET /api/xdp`. Errors: `404` no
node with that ID; `502` the worker did not take it.

## `PUT /api/xdp/synproxy`

The XDP SYN proxy answers SYNs with cookies and lets only completed handshakes reach the kernel.

| Field | Default | Meaning |
|---|---|---|
| `mode` | `auto` | `off`, `on`, or `auto` (on while SYNs exceed `auto_above_pps`) |
| `auto_above_pps` | `5000` | SYNs per second to protected ports that switch `auto` on |
| `auto_after_secs` | `3` | How long that must last |
| `auto_off_after_secs` | `60` | Seconds below half the threshold before `auto` turns it off |
| `synack_max_pps`, `synack_burst` | `100000`, `200000` | SYN-ACKs per second to sources that never completed a handshake; `0` unlimited |
| `validated_ttl_secs` | `3600` | How long a source that completed a handshake skips the proxy |
| `validated_syn_pps`, `validated_syn_burst` | `100`, `200` | SYNs per second a validated source may send before it gets cookies again |

The body is the whole object. Reply: the body of `GET /api/xdp`. Under Attack mode can force the
proxy on ([under-attack.md](under-attack.md)).

## `PUT /api/xdp/quic`

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `initial_pps`, `initial_burst` | `100`, `200` | Initial and 0-RTT packets per source with a client-chosen connection ID; `0` off |
| `unknown_version_pps`, `unknown_version_burst` | `10`, `20` | Other QUIC versions, so that version negotiation works; `0` drops them |
| `cid_pps`, `cid_burst` | `100000`, `200000` | Packets per second to one connection ID this server issued, from all sources |

The body is the whole object. Reply: the body of `GET /api/xdp`.

## `PUT /api/xdp/trusted`

Networks XDP never limits or bans, such as your offices and monitoring.

```json
{ "trusted_networks": ["198.51.100.0/24", "2001:db8:100::/48"] }
```

Reply: the body of `GET /api/xdp`. Errors: `422` more than 1024 entries, an entry that is not an
address or CIDR, or one broader than `/8` (IPv4) or `/12` (IPv6).

## `GET /api/xdp/drops`

Packets XDP dropped, by preset and node, sampled since the panel started.

| Query | Default | Meaning |
|---|---|---|
| `hours` | `24` | Window, 1 to 2160 |

```json
{
  "bucket_secs": 60,
  "times": [1763290800, 1763290860],
  "total": [120.5, 98.0],
  "by_preset": [ { "preset": "synflood", "packets": 1820001, "values": [110.0, 90.0] } ],
  "by_node": [ { "node": "edge-1", "packets": 1830021, "by_preset": [ { "…": "…" } ] } ],
  "packets": 1830021,
  "since": 1763200000
}
```

`total` and `values` are packets per second in each bucket. `since` is when sampling began.
