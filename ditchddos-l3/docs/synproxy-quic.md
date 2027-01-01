# SYN proxy and QUIC validation

How SYN floods are answered in XDP, and how QUIC packets are checked against issued IDs.

Back to the [ditchddos-l3 README](../README.md).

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

Servers behind this host can have the SYN proxy too, with one reset for each new source: see
`syn_reset` under [Protected targets](services.md#protected-targets).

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
