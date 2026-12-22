# ditchddos-l3

The XDP filter of DitchDDoS. It runs in the network driver and drops bad packets before the kernel
spends anything on them. It protects a host on its own, managed with the `ditchddos-xdp` command,
and keeps filtering whether or not the L7 backend runs. When [`ditchddos-l7`](../ditchddos-l7/README.md)
runs on the same host, it writes its bans, lists and settings into the filter.

XDP only sees packets that have reached the host, so it cannot help against a flood larger than the
uplink; see [what it can and cannot stop](../README.md#what-it-can-and-cannot-stop).

## What it drops

In this order:

1. Frames and IP headers that are not sane.
2. Sources on a drop list: countries, ASNs, malicious networks and manual blocks. `trust` and `pass`
   entries exempt a source.
3. Stateless anomalies: reflection (amplification) traffic, impossible TCP flags, bad fragments,
   broken TLS and QUIC packets.
4. Ports the host firewall closes, and traffic the protocol filters refuse (WireGuard, DNS, FTP, SSH).
5. Banned addresses and, for IPv6, banned prefixes.
6. Spoofed SYN floods (the SYN proxy), then sources over their per-source limits for SYNs, ICMP,
   fragments and bytes.

## Kernel support

| Kernel       | Tested on                    | What runs                                                         |
| ------------ | ---------------------------- | ----------------------------------------------------------------- |
| 6.1 – 6.5    | Debian 12                    | Everything except SYN cookie completion (the SYN proxy only caps SYN-ACKs) |
| 6.6 – 6.8    | Ubuntu 24.04                 | The same                                                          |
| 6.9 or newer | Arch, Ubuntu 24.04 HWE       | Everything, including SYN cookie completion                       |

Older kernels are untested.

## Build and install

The installer in the [top-level README](../README.md#install) sets everything up. From source you
need clang 18 or newer (`sudo ../scripts/install-clang.sh` installs it on Debian and Ubuntu), make,
and the libelf and zlib headers:

```sh
sudo apt install make libelf-dev zlib1g-dev
make
sudo make install
sudo systemctl enable --now ditchddos-xdp@eth0      # one instance per interface
```

`systemctl reload ditchddos-xdp@eth0` loads a new build without a gap; `systemctl stop` detaches the
filter from that interface. More in [building, installing and reloading](docs/building.md).

## Use

```sh
ditchddos-xdp status                         # attach mode, presets, limits, counters

ditchddos-xdp ban 192.0.2.1 3600             # seconds; omit them for a permanent ban
ditchddos-xdp unban 192.0.2.1
ditchddos-xdp bans

ditchddos-xdp preset geoblock on
ditchddos-xdp cidr load geoblock 1 /etc/ditchddos/ipsets/geoip/CN.cidr
ditchddos-xdp cidr add trust 203.0.113.0/24  # exempt from lists and bans, still rate limited
ditchddos-xdp cidr add pass 192.0.2.10       # exempt from every check

ditchddos-xdp limit syn_pps 500 syn_burst 1000
ditchddos-xdp detach                         # stops filtering, keeps the maps and their contents
```

`status` shows the attach mode of each interface. `native` runs in the driver and is what the
filter is built for; `generic` means the driver refused native XDP, and each packet then costs
several times more. While L7 runs, its `config.json` decides the presets, lists and limits, and puts
its own values back within 30 seconds. Every command and limit is in
[the ditchddos-xdp command](docs/cli.md).

Before turning on country blocks or feeds, add your own address as `trust`
(`ditchddos-xdp cidr add trust …`, or Firewall → Trusted networks in the panel), so a list can never
lock you out of SSH. If it happens anyway, `ditchddos-off` from the provider's console turns all
filtering off; see the [emergency switch](../README.md#emergency-switch).

## Presets

| Preset         | Drops                                                                          |
| -------------- | ------------------------------------------------------------------------------ |
| `ditchddos`    | addresses banned by the WAF, and the filter's own automatic bans               |
| `ratelimit`    | addresses banned for rate limits                                               |
| `geoblock`     | countries on the geoblock lists                                                |
| `malicious`    | networks on the malicious lists                                                |
| `asn`          | networks of the listed ASNs                                                    |
| `anti_amp`     | UDP from a reflector port, unless it lands on an ephemeral port                |
| `tls_anomaly`  | on the SYN proxy's ports, a TLS ClientHello with an impossible version or length |
| `quic_anomaly` | on the QUIC ports, packets whose connection ID this server never issued        |
| `synflood`     | SYNs over the per-source limit                                                 |
| `icmp`         | ICMP echo over the per-source or host-wide limit, and ICMP routing tricks      |
| `fragment`     | tiny and overlapping fragments, and fragments over the per-source limit        |
| `l4_anomaly`   | impossible TCP flags, malformed headers, abusive IPv6 extension chains         |
| `byte_rate`    | bytes over the per-source limit                                                |

`ditchddos-xdp attach -P ditchddos,malicious eth0` picks the presets turned on at attach;
`ditchddos-xdp preset NAME on|off` switches one later. How each check works is in
[filters and presets](docs/filters.md).

## Host firewall

For hosts that run more than the web stack, the filter can close ports in XDP. Nothing is enforced
until the SSH port is set, the SSH port always stays open, and every change is undone after 120
seconds unless it is confirmed, so a mistake cannot lock you out:

```sh
ditchddos-xdp firewall mode allow_selected          # only the listed ports pass
ditchddos-xdp firewall ssh 22
ditchddos-xdp firewall allow tcp_udp 51820
ditchddos-xdp firewall allow tcp 3306 10.8.0.0/24   # only from that network
ditchddos-xdp firewall admin add 203.0.113.7        # passes every rule
ditchddos-xdp firewall confirm
```

Protocol filters check the packets of WireGuard, DNS, FTP and SSH services. See
[host firewall and protocol filters](docs/firewall.md).

## SYN proxy and QUIC

A spoofed SYN flood passes every per-source limit, and the kernel would answer each SYN. On the
protected ports (80 and 443 by default) the SYN proxy answers SYNs in XDP with its own cookie and caps
the SYN-ACKs the host sends, so the flood never reaches the kernel's SYN queue. A client that
completed a handshake skips the cookies for an hour. QUIC validation lets through only packets that
name a connection ID this server issued. In `auto` mode L7 turns the SYN proxy on under a flood.

```sh
ditchddos-xdp synproxy status
ditchddos-xdp synproxy on                  # or off, or auto
ditchddos-xdp quic status
```

See [SYN proxy and QUIC validation](docs/synproxy-quic.md).

## Documentation

| Document                                               | Contents                                                                 |
| ------------------------------------------------------ | ------------------------------------------------------------------------ |
| [Building, installing and reloading](docs/building.md) | Build requirements, install paths, the unit, access for the L7 service   |
| [The ditchddos-xdp command](docs/cli.md)               | Every command and limit, `trust` and `pass`, attach mode                 |
| [Filters and presets](docs/filters.md)                 | Packet order, CIDR tries, per-source buckets, every preset, ICMP         |
| [Host firewall and protocol filters](docs/firewall.md) | Modes, lock-out guard, replies to the host's own connections, services   |
| [Targets, services, TCP state, signatures](docs/services.md) | Servers behind this host, observe mode, game and voice filters with their sources |
| [SYN proxy and QUIC validation](docs/synproxy-quic.md) | Cookies, validated sources, the SYN-ACK budget, QUIC connection IDs      |
| [Shared maps and memory](docs/maps.md)                 | The pinned maps, their memory use, the L7 sync, counters                 |
| [Tests](docs/testing.md)                               | Packet checks, the KVM harness, distribution kernels, upgrade checks     |
