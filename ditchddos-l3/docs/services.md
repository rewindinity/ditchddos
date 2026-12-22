# Targets, services, TCP state and signatures

What the filter does for servers behind this host and for services that are not websites: protected
targets, observe mode, service filters with the source of every shape and rate, the TCP state filter
and packet signatures.

Back to the [ditchddos-l3 README](../README.md).

`xdp_filter` hands a packet on to two more programs only when it has to: `xdp_filter_target` judges
it again under a target's profile, and `xdp_services` holds the service filters, the TCP state
filter and the signatures. A host that uses none of these runs one program. See [Cost per
packet](#cost-per-packet).

L7 writes the settings from `xdp.targets`, `xdp.services`, `xdp.tcp_state`, `xdp.signatures` and
`xdp.observe`; a section that is not in `config.json` stays with `ditchddos-xdp`.

## Observe mode

`ditchddos-xdp preset NAME observe` counts what a preset would drop in `xdp_observed` and lets the
packet pass. It works for every preset that judges traffic, not for the ones that carry out bans
(`ditchddos`, `ratelimit`, `manual`, `manual_block`) nor for `synproxy`. An observed packet goes on to
the later checks, so one packet can count for several presets.

## Protected targets

A target is an address, a network or a port, on this host or forwarded through it. Traffic to it is
judged by the target's own profile: limits, presets, source lists and observe mode. The most specific
match decides. Up to 63 profiles and 4096 prefixes fit, with eight port rules on one prefix. The
per-source buckets of a target are its own, so traffic to one target never uses up another's limit.

```sh
ditchddos-xdp target add 1 203.0.113.20/32 udp 27015-27020
ditchddos-xdp target profile 1 byte_rate on observe on
ditchddos-xdp target deny 1 198.51.100.0/24
ditchddos-xdp target list
```

Bans, trusted networks and header sanity stay the host's. Ports in later fragments and behind IPv6
extension headers are not seen, so only a match on every port takes those packets.

`syn_reset` puts the SYN proxy in front of a server behind this host. This host cannot finish such a
handshake itself, so during a SYN flood a new source gets a cookie, and once it answers correctly it
is reset once and its next attempt goes through. Browsers and most clients try again by themselves; a
program that does not will report one failed connection. An address counts as local only when it is
configured on an interface. One that only a `local` route or AnyIP covers counts as forwarded.

## Service filters

`ditchddos-xdp service port add NAME PORT` declares a service on a port, for this host and for what
it forwards. A packet whose shape the server would refuse is dropped, and what a flood repeats
(queries, handshakes, new connections) is metered per source and for all sources together.
`ditchddos-xdp service NAME rate|packets|total PER_SECOND [BURST]` changes a rate, and `0` turns it
off. Shapes and rates are taken from published filters or from the protocol itself. Where nobody has
published a rate, there is none.

| Service | Shape that passes | Metered by default | Source |
| --- | --- | --- | --- |
| `source` (UDP) | Any packet, except an A2S_INFO query shorter than its fixed text | Queries (`FF FF FF FF`): 10/s, burst 20 per source | [KernelHost, CS2 and Source servers](https://www.kernelhost.com/en/blog/protect-a-cs2-or-source-server-from-ddos) |
| `fivem` (UDP and TCP) | Any packet; out-of-band packets are metered, never refused, since the server list needs them | UDP out-of-band 1/s, burst 3; all UDP 600/s, burst 900; out-of-band in total 2000/s. TCP connections 5/s, burst 16; 20 000/s in total | [fivem-filter-v3](https://github.com/valerisn/fivem-filter-v3), [KernelHost, FiveM](https://www.kernelhost.com/en/blog/protect-a-fivem-server-from-ddos) |
| `minecraft` (TCP, Java Edition) | A connection whose first data is a valid handshake: length, packet 0, host length, intent 1 to 3 | New connections: 10 in 3 seconds per source | [Minecraft-XDP-eBPF](https://github.com/Outfluencer/Minecraft-XDP-eBPF) |
| `raknet` (UDP) | Offline messages with the RakNet magic, and connected datagrams | All packets: 300/s, burst 600 per source | [RakNet](https://github.com/facebookarchive/RakNet) (shape), [minecraft-bedrock-xdp-ebpf](https://github.com/upioti/minecraft-bedrock-xdp-ebpf) (rate) |
| `webrtc` (UDP) | STUN with its cookie and exact length, and DTLS records | — | [RFC 8489](https://www.rfc-editor.org/rfc/rfc8489), [RFC 7983](https://www.rfc-editor.org/rfc/rfc7983), [NetherNet specification](https://github.com/df-mc/nethernet-spec) |
| `teamspeak` (UDP) | `TS3INIT1` packets only as a client sends them; everything else | — | [ts3init](https://github.com/X4BNet/ts3init_linux_netfilter_module) |
| `openvpn` (UDP) | The opcodes a client sends, with a full first packet | New sessions: 100 in 10 seconds per source | [ssl_pkt.h](https://github.com/OpenVPN/openvpn), [protocol](https://openvpn.net/community-docs/openvpn-protocol) (`connect-freq-initial`) |
| `mumble` (UDP) | 5 to 1024 bytes | — | [Mumble](https://github.com/mumble-voip/mumble) |
| `sip` (UDP) | SIP requests, replies and keepalives | Requests: 16 in 2 seconds per source | [Kamailio](https://github.com/kamailio/kamailio) (`pike` in `etc/kamailio.cfg`) |

- **Minecraft Bedrock.** Clients from version 26.60 connect through NetherNet, which is WebRTC, and no
  longer speak RakNet ([RakNet](https://wiki.bedrock.dev/servers/raknet),
  [NetherNet](https://wiki.bedrock.dev/servers/nethernet)). Use `webrtc` for such a server. `raknet`
  is for older Bedrock servers and for other RakNet games, and drops every NetherNet packet.
- **RakNet rates.** The published filter this rate comes from looks for the magic at offsets that do
  not match RakNet's own source; the shape here follows RakNet.
- **OpenVPN with a static key** has no opcodes. Do not declare such a port.
- **Rates count one address.** Players behind one CGNAT address share them. Run a new service with
  `ditchddos-xdp preset protocol observe` first and compare `ditchddos-xdp service list` over a busy
  evening.

A port holds one service. L7 opens the ports of the services it declares in the host firewall, as it
does for `xdp.protocols`.

### Sources of the presets

No shape or rate was guessed. What each game and voice preset takes from its source, and where it
departs from it:

| Preset | Taken from the source | Set by DitchDDoS |
| --- | --- | --- |
| `source` | [KernelHost, CS2 and Source servers](https://www.kernelhost.com/en/blog/protect-a-cs2-or-source-server-from-ddos): 10 queries per second and burst 20 per source | An A2S_INFO query shorter than its fixed text is refused |
| `fivem` (UDP) | [fivem-filter-v3](https://github.com/valerisn/fivem-filter-v3) (`packaging/fivem-filter.conf`): `oob-rate` 1, `oob-burst` 3, `global-oob-pps` 2000. [KernelHost, FiveM](https://www.kernelhost.com/en/blog/protect-a-fivem-server-from-ddos): 600 packets per second and burst 900 per source | Burst of the total: 4000 |
| `fivem_tcp` | [fivem-filter-v3](https://github.com/valerisn/fivem-filter-v3): `syn-rate` 5, `syn-burst` 16, `global-syn-pps` 20000 | Burst of the total: 40 000 |
| `minecraft` | [Minecraft-XDP-eBPF](https://github.com/Outfluencer/Minecraft-XDP-eBPF): the handshake check, `hit_count` 10 in `hit_count_reset_secs` 3 | A bucket that refills steadily instead of a fixed window |
| `raknet` | [RakNet](https://github.com/facebookarchive/RakNet): message numbers and the 16-byte magic. [minecraft-bedrock-xdp-ebpf](https://github.com/upioti/minecraft-bedrock-xdp-ebpf) (`config/init.go`): `limit` 300 packets per second per source | Burst: 600 |
| `webrtc` | [NetherNet specification](https://github.com/df-mc/nethernet-spec), [RFC 8489](https://www.rfc-editor.org/rfc/rfc8489) (STUN), [RFC 7983](https://www.rfc-editor.org/rfc/rfc7983) (telling STUN from DTLS) | No rate |
| `teamspeak` | [ts3init](https://github.com/X4BNet/ts3init_linux_netfilter_module): header and commands of a client's `TS3INIT1` packets | No rate |
| `mumble` | [Mumble](https://github.com/mumble-voip/mumble) (`MumbleProtocol.h`): `MAX_UDP_PACKET_SIZE` 1024 | No rate |

The rates are starting points of other operators, not measurements of your server. Change them with
`ditchddos-xdp service` or `xdp.services.rates`.

## TCP state

`ditchddos-xdp tcpstate on` drops ACK, FIN and RST floods: a TCP segment other than a SYN has to
belong to a socket of this host, to a valid SYN cookie, or to a forwarded connection whose server the
TC egress program saw answer. Unknown segments still pass at 100 per second for the whole host
(`tcpstate budget`), so that connections lost in a restart end with a reset instead of a timeout.

- Forwarded connections need the replies to leave through this host as well. If they take another
  route, the filter never learns the connection and drops it. Start with `tcpstate observe`, and use
  `no_tcp_state` for a target whose replies go elsewhere.
- Existing forwarded connections are learned from their next packet out. L7 only observes for the
  first 300 seconds after the filter is turned on (`learn_secs`).
- The table holds 262 144 forwarded connections, and forgets one that was silent for two hours.

Drops count as `tcp_state`.

## Packet signatures

A flood from many sources can keep each of them below every limit. While an attack lasts, the filter
sends L7 a sample of the packets it let through, and L7 looks for up to three fields (TTL, length,
TCP window, ports, first payload bytes) whose values at least 80 % of one kind of attack packet share
and at most 1 % of normal packets of that kind have. It needs 500 attack packets from at least 32
sources. Up to eight signatures go into `xdp_signatures`; each counts its matches, and one with too
few normal packets to compare with is only ever suggested. `ditchddos-xdp signature list` shows them
and `signature clear` removes them. Without L7 there are no signatures.

## Cost per packet

Nanoseconds per packet on one core (Ryzen 9 7900X, Linux 7.3), measured with `BPF_PROG_TEST_RUN` on
a 256-byte IPv4 packet. An empty XDP program costs 16 ns there. One source sends every packet, so the
maps stay in the CPU cache: a real flood from many sources costs more.

| Packet | v0.0.5 | This release |
| --- | --- | --- |
| TCP, passes, default presets | 114 | 118 |
| UDP, passes, default presets | 110 | 120 |
| TCP, passes, `byte_rate` off | 90 | 92 |
| UDP, passes, `byte_rate` off | 85 | 92 |
| UDP from a banned source, dropped | 92 | 97 |
| UDP reflection, dropped | 54 | 66 |

- `byte_rate`, which also counts packets per source, is the most expensive single preset (about
  26 ns). It is what bans flooding sources on its own, so leave it on unless a filter in front of
  this host already does that.
- A service filter adds about 40 ns, a target about 25 ns, and the TCP state filter up to 180 ns to
  the TCP packets it judges. Declare services only on the ports that need them.
- Native mode matters more than any preset: generic mode builds a kernel packet buffer before the
  filter runs. `ditchddos-xdp status` shows the mode.
- Spread the load: the filter runs on every core that has a receive queue (`ethtool -l`, `ethtool -L`).
