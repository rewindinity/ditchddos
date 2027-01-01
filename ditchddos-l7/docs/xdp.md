# XDP settings in config.json

The `xdp` settings L7 writes into the filter: SYN proxy, QUIC validation, host firewall and protocol filters. The datapath itself is described in `ditchddos-l3/docs/`.

Back to the [ditchddos-l7 README](../README.md).

## SYN proxy and QUIC validation

`xdp.synproxy` sets `mode` (`off`, `on`, `auto`), when `auto` turns it on (`auto_above_pps` SYNs a
second for `auto_after_secs`) and off again (`auto_off_after_secs`), the SYN-ACK budget
(`synack_max_pps`, `synack_burst`) and how long a source that completed a handshake skips cookies
(`validated_ttl_secs`). `xdp.quic` sets `enabled` and the per-source rates of Initial packets and of
unknown versions. [SYN proxy and QUIC validation](../../ditchddos-l3/docs/synproxy-quic.md) in the L3
docs explains both.

## Interfaces XDP runs on

XDP counts as working on a node as soon as it is attached to one of its interfaces: the panel shows
the node as filtering, `enforced` is true and no alert is sent. Which interfaces it runs on is your
choice. Firewall, Interfaces lists where it runs and where it does not.

Traffic arriving on an interface without the filter is still checked: while there is one with an
address, L7 checks bans and XDP-only lists (`layers: ["xdp"]`) itself too. Floods of packets on such
an interface are not dropped early, so attach the filter to every interface that takes traffic from
the internet, such as a tunnel that brings in public traffic
(`systemctl enable --now ditchddos-xdp@wg0`).

`xdp.internal_interfaces` lists interfaces that carry no traffic from outside: what arrives there was
already filtered on the interface that brought it to the host, or comes from the host's own
containers. They are not listed as interfaces without XDP, and L7 does not check bans again for
them. A trailing `*` matches the rest of a name. The default is `docker0`, `br-*`, `veth*`,
`virbr*`, `cni*`, `cali*`, `flannel*`, `cilium_*`, `lxcbr*`, `lxdbr*`, `podman*` and `kube-*`. It is a
node setting, edited under Firewall, Interfaces.

## Host firewall and services

`xdp.firewall` sets the XDP port firewall: `mode` (`no_block`, `allow_selected`, `deny_selected`),
`ssh_port`, `rules` (`proto` `tcp`, `udp` or `tcp_udp`, `ports` as `22` or `"1000-2000"`, optional
`sources`, `comment`, `action` `pass` or `drop`, and `enabled`, true by default), `admin_networks`, `icmp` (`allow`, `limit`, `deny`), `confirm_secs` (120)
and `flow_ttl_secs` (300). Nothing is filtered until `ssh_port` is set, and `check-config` warns
when nothing listens on it. This node's listeners, HTTP/3, the SSH port and declared services stay
open in every mode; the trusted networks, `panel.allowed_networks`, `admin_networks`, the cluster's
nodes and backends given as addresses pass every rule. Pass sets, uptime monitors and
`listeners.trusted_proxies` do not: they are exempt from lists and bans, not from the firewall, the
service filters or a target's `allow_only`. Add a network to `admin_networks` or to a rule's `sources`
if it needs a closed port. A stricter change from the panel is undone after `confirm_secs` unless it is confirmed.

A rule without `action`, as every rule saved before v0.0.5, does what its mode did with a listed
port: it passes in `allow_selected` and drops in `deny_selected`. With actions, one port can mix
both: a rule with `sources` decides for those sources (the longest prefix wins), and otherwise the
rules for every source decide, then the mode. A drop beats a pass at a tie. So `drop 3306` plus
`pass 3306 from 10.0.0.0/8` closes the port to everyone but that network, and `pass 8080` plus
`drop 8080 from 198.51.100.7` opens it to everyone but that address. L7 turns these into the same
port bits and source prefixes the datapath has always read (an exception becomes the prefixes
around it), so no new ditchddos-l3 object is needed. A drop for every source cannot cover a port
that must stay open.

`xdp.protocols` declares services filtered by protocol: `wireguard` (`port`, `peers`), `dns`
(`port`, `role` `authoritative` or `resolver`, `clients`), `ftp` (`control_port`, `passive_ports`)
and `ssh` (`port`, `new_per_min`, `burst`, `ban_after`, `ban_window_secs`, `ban_secs`), with shared
rates `wireguard_handshake_pps`, `dns_query_pps` and `dns_drop_any`. With either section set, L7
owns the firewall maps; without both, `ditchddos-xdp firewall` keeps them. The L3 [firewall docs](../../ditchddos-l3/docs/firewall.md) explain
the datapath, the lock-out guard and how replies to the host's own connections pass.

## Targets, services, TCP state and signatures

These sections drive what [services.md](../../ditchddos-l3/docs/services.md) of ditchddos-l3 describes.
As with the firewall, a section that is absent stays with `ditchddos-xdp`. They need a ditchddos-l3
object of the same release; without one L7 keeps the settings and the panel says they are not in force.

- `xdp.observe` lists presets that count what they would drop and let it pass: `geoblock`,
  `malicious`, `asn`, `anti_amp`, `tls_anomaly`, `quic_anomaly`, `synflood`, `icmp`, `fragment`,
  `l4_anomaly`, `byte_rate`, `firewall`, `protocol`, `target` or `signature`. A preset switched off
  stays off.
- `xdp.targets` holds up to 63 protected targets: `name`, `matches` (`network`, optional `proto` and
  `ports`), `limits` (departures from `xdp.limits`), `presets`, `deny` and `allow` (`networks`,
  `countries`, `asns`; the most specific entry decides and `allow` wins a tie), `allow_only`,
  `ignore_host_lists`, `observe`, `syn_reset` and `skip_tcp_state`. The narrowest network that
  matches decides, and what its rules do not name goes to the target of the next wider network.
- `xdp.services` holds `entries` of `service` and `ports`, and `rates` (`fivem_tcp` for FiveM's TCP
  side) to replace the published ones. It opens the ports in the firewall. Presets: `cs2`,
  `csgo`, `source` (other A2S games), `scpsl`, `fivem`, `minecraft` (Java), `raknet` (Bedrock before
  26.60), `webrtc` (Bedrock from 26.60), `teamspeak` and `mumble`; over TCP `dns_tcp`, `tls`, `http`,
  `redis`, `rdp` and `tcp` (any service); over UDP `dns`, `wireguard`, `openvpn`, `quic`, `rdp_udp`,
  `sip` and `udp` (any service). Each comes from a published filter or
  protocol:
  [sources of the presets](../../ditchddos-l3/docs/services.md#sources-of-the-presets).
- `xdp.tcp_state` has `mode` (`off`, `observe`, `on`), `unknown_pps` (100), `unknown_burst` (200),
  `flow_idle_secs` (7200) and `learn_secs` (300).
- `xdp.signatures` has `mode` (`off`, `suggest`, `enforce`) and `linger_secs` (600). `suggest` finds
  signatures and only counts their matches until someone switches one to drop.

```json
"xdp": {
  "observe": ["protocol"],
  "targets": [ { "name": "game", "matches": [ { "network": "203.0.113.20", "proto": "udp", "ports": ["27015-27020"] } ],
                 "limits": { "pps": 2000, "pps_burst": 4000 }, "deny": { "countries": ["XX"] } } ],
  "services": { "entries": [ { "service": "source", "ports": ["27015-27020"] } ] },
  "tcp_state": { "mode": "observe" },
  "signatures": { "mode": "suggest" }
}
```

Observe first, look at the counters in the panel (**Network firewall**) or in
`ditchddos_xdp_observed_packets_total`, and only then let a filter drop.
