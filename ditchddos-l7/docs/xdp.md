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

## Host firewall and services

`xdp.firewall` sets the XDP port firewall: `mode` (`no_block`, `allow_selected`, `deny_selected`),
`ssh_port`, `rules` (`proto` `tcp`, `udp` or `tcp_udp`, `ports` as `22` or `"1000-2000"`, optional
`sources` and `comment`), `admin_networks`, `icmp` (`allow`, `limit`, `deny`), `confirm_secs` (120)
and `flow_ttl_secs` (300). Nothing is filtered until `ssh_port` is set, and `check-config` warns
when nothing listens on it. This node's listeners, HTTP/3, the SSH port and declared services stay
open in every mode; the trusted networks, `panel.allowed_networks` and `admin_networks` pass every
rule. A stricter change from the panel is undone after `confirm_secs` unless it is confirmed.

`xdp.protocols` declares services filtered by protocol: `wireguard` (`port`, `peers`), `dns`
(`port`, `role` `authoritative` or `resolver`, `clients`), `ftp` (`control_port`, `passive_ports`)
and `ssh` (`port`, `new_per_min`, `burst`, `ban_after`, `ban_window_secs`, `ban_secs`), with shared
rates `wireguard_handshake_pps`, `dns_query_pps` and `dns_drop_any`. With either section set, L7
owns the firewall maps; without both, `ditchddos-xdp firewall` keeps them. The L3 [firewall docs](../../ditchddos-l3/docs/firewall.md) explain
the datapath, the lock-out guard and how replies to the host's own connections pass.
