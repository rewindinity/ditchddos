# Upgrade notes

What to check when updating to a release. Read the notes of every release newer than yours.

Back to the [ditchddos-l7 README](../README.md).

Take a restore point or a backup before any upgrade: unknown keys in `config.json` are refused, so
once a newer binary writes a new key, an older one no longer starts on that file.

To v0.0.1 (from builds made before the first release): `ditchddos.service` is now `Type=notify` with `WatchdogSec=30s`; reinstall the unit
with the binary (`install.sh` and `make install` do), since the older unit does not expect the
readiness message and a newer binary under it works but is not watched. API protection with JWT
refuses tokens without `exp` unless `require_exp` is `false`. L7 now uses the system allocator
instead of mimalloc, which takes much less memory after a flood. `ditchddos-xdp@.service` is now
`WantedBy=ditchddos.service` instead of `RequiredBy=`: L7 starts without the filter when it cannot
attach, and stopping the filter no longer stops L7. `make install-l3` (and so `install.sh`) enables
each instance again so that its link moves from `ditchddos.service.requires` to `.wants`; after a
manual install, run `systemctl reenable ditchddos-xdp@IFACE`. The loader falls back to generic mode
when the driver refuses native XDP, where it used to fail. The emergency switch `ditchddos-off` /
`ditchddos-on` is new, and `install.sh` takes actions (install, update, repair, uninstall, status)
and checks the release against its `SHA256SUMS`; an older `install.sh` still installs this release. Releases
before this one shipped a BPF object built with clang 14, which the verifiers of 6.1 and 6.8 refuse:
on Debian 12 and Ubuntu 24.04 the filter never attached, and under the old `Requires=` link L7 did
not start either. The update starts both again. Building from source now needs clang 18 or newer
(`scripts/install-clang.sh`). WAF, scan and Under Attack bans skip addresses in
`xdp.trusted_networks` and `panel.allowed_networks`, which such a ban could only lock out later.

To the release after v0.0.1 (panel protocols): the panel on `0.0.0.0` now also takes IPv6, as the
public listeners do, without `ipv6.prefer`; `panel.allowed_networks` applies to both families, but a
host firewall with rules for IPv4 only leaves the panel open over IPv6, so add the IPv6 rules or bind
the panel to an IPv4 address. A TLS panel now offers HTTP/2; `panel.http3` turns on HTTP/3 over UDP
on the panel's port (off by default). `xdp.internal_interfaces` is new and by default leaves
container bridges and veth interfaces out of the check that XDP covers every interface, so on a host
with Docker, L7 may now leave bans and XDP-only lists to XDP where it kept them before. A feed may
hold up to 6,000,000 prefixes (it was 2,000,000, which refused `bitwire_inbound`). L7 no longer
waits for the first XDP sync before it serves: the pinned maps keep what the last run wrote while it
runs. `node_id` can be renamed in the panel; statistics already stored keep the old name. The new
`oled` panel theme is refused by older binaries, so pick another theme before a downgrade.

To the User-Agent sets release: update every node together. `agents` files are a new synced kind,
and `agents`, `waf.anti_bot.agent_rules` and the `agent_set` expression field are new keys that older
nodes refuse. The built-in bot lists are much longer, so check the `seo_action`, `ai_scrapers_action`
and `cli_tools_action` of each domain. The public HTTP, HTTPS and QUIC listeners on `0.0.0.0` now
also take IPv6 without `ipv6.prefer`; open the IPv6 ports in your firewall, or bind them to an IPv4
address to keep the old behaviour. In expression rules, `is not` tests of one field joined by OR now
mean "is none of these".

To the production-readiness release: `panel.allowed_networks` and the new `xdp.trusted_networks` are
loaded at L3 as `trust` (the `trusted` set in the sync report) and left out of feed, country and ASN
lists, so check the allow list before upgrading. `ditchddos-xdp attach` now sizes the ban and rate
tables by the RAM ([the L3 docs](../../ditchddos-l3/docs/maps.md#memory) have the figures), but only when it creates them: existing pins keep
their size until they are removed after a detach.

To the trusted-ranges release: update `ditchddos-xdp` with L7, then run `attach` again
(`systemctl reload ditchddos-xdp@IFACE`). Pass sets (uptime monitors and the `xdp_*_pass_sets`) are
now written as `trust` entries, which skip drop lists and bans but no longer the SYN proxy, the
per-source buckets or the stateless checks, because any of these ranges can be spoofed. An older L3
object reads `trust` as no rule at the longest match, so drop lists still miss those sources while
their bans apply. `attach` no longer passes RFC 1918, CGNAT and ULA space unchecked: it trusts
loopback, link-local and the private prefixes of this host's interfaces, and removes the old entries.
A load balancer in front of the node that aggregates many clients needs `ditchddos-xdp cidr add pass`
for its address, or the per-source buckets will meter it. Update every node together:
`xdp.synproxy.validated_syn_pps` and `validated_syn_burst` (100 and 200: SYNs per second and validated
address that skip the proxy) and `xdp.quic.cid_pps` and `cid_burst` (100 000 and 200 000: packets
per connection ID this server issued, from all sources together) are new keys, which older nodes
refuse. Validation now covers the exact address instead of the bucket prefix, so an IPv6 client that
changes its address completes one cookie handshake again.

To the localized release: update every node together. A pushed configuration now carries
`notifications.language`, which older nodes refuse as an unknown field. The other new keys,
`page_language`, `challenge.page_language`, a channel's `language` and `panel.appearance.language`,
all have defaults.

From Stage 7 to the panel overhaul:

1. **Update every node together.** A new set category, `bots`, is synced as files of that kind, which
   older workers refuse.
2. **New keys**, all with defaults: `panel.appearance`, `panel.api_tokens`, `panel.backups`,
   `waf.paused`, `waf.path_filter.sqli`, `waf.path_filter.xss`, `waf.anti_bot.custom_user_agents`,
   `waf.anti_bot.unverified_crawler_action`, the `bots` feed category and the `json` feed format.
3. **Panel addresses.** Views moved: a domain's pages are under `#/d/<domain>/…`, the firewall is
   `#/xdp` and statistics are `#/analytics`; old bookmarks are redirected. The panel's CSP now allows
   `frame-src 'self'` for the error page preview.

From 6.18 to Stage 7:

1. **New maps and programs.** `ditchddos-l3` gains `xdp_synproxy_config`, `xdp_synproxy_keys`,
   `xdp_synproxy_ports`, `xdp_synproxy_stats`, `xdp_syn_validated`, `xdp_quic_config` and
   `xdp_quic_keys`, and TC programs on ingress and egress. Install it and attach again
   (`systemctl reload ditchddos-xdp@IFACE`). Until then L7 runs without the SYN proxy and QUIC
   validation, logs the missing maps, shows them in the panel's Firewall view, and
   `ditchddos check-config` warns about them.
2. **Kernel.** The full SYN proxy needs 6.9 or later; before that only the SYN-ACK budget applies.
3. **Clearance cookies** now carry their issue time. Existing ones stay valid, but never count as
   fresh for `under_attack.require_fresh`.
4. **New sections.** `feeds`, `under_attack`, top-level `cache`, `optimization.cache`,
   `waf.path_filter.lfi`, `xdp.synproxy`, `xdp.quic` and `xdp.under_attack`. All have defaults, so
   existing files work unchanged; legacy cache settings become the rule `legacy`.
5. **Unit.** `ditchddos.service` gains `CacheDirectory=ditchddos` for the disk cache.

From the releases before packaging (6.18):

1. **XDP unit.** `ditchddos-xdp.service`, hard-coded to `eth0`, is replaced by
   `ditchddos-xdp@.service`. Switch without a gap: enable the instance first, which attaches again
   and so swaps the program in place, then remove the old unit without stopping it, since its stop
   detaches every interface:

   ```sh
   sudo make -C ditchddos-l3 install
   sudo systemctl enable --now ditchddos-xdp@eth0
   sudo systemctl disable ditchddos-xdp
   sudo rm /etc/systemd/system/ditchddos-xdp.service && sudo systemctl daemon-reload
   ```

2. **BPF object.** It moved from `/etc/ditchddos/xdp/ditchddos_kern.o` to
   `/usr/local/lib/ditchddos/ditchddos_kern.o`; `make install` removes the old file. L7 no longer
   creates `/etc/ditchddos/xdp/`.
3. **Service account.** L7 now runs as `ditchddos` instead of root. `make install` hands
   `/etc/ditchddos` to it. Static roots and custom certificates elsewhere must be readable by it, and
   static roots under `/tmp` must move.
4. **Map access.** The account opens the maps through the group permissions `attach` sets. On a host
   that attached before the group existed, run `systemctl reload ditchddos-xdp@IFACE` once; until then
   L7 refuses to start and says so in the journal.
5. **Logs.** Without a terminal, log lines carry no colour codes, so the journal shows them cleanly.
